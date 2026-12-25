"""Unit and PostgreSQL constraint tests for Honeytoken model, security utilities, and schemas."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Generator
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import CheckConstraint, Index, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import ConfigurationError, Settings, get_settings
from app.core.security import (
    SYNTHETIC_HONEYTOKEN_PREFIX,
    build_token_hint,
    generate_synthetic_honeytoken,
    hash_honeytoken,
    is_synthetic_honeytoken,
    verify_honeytoken,
)
from app.database.connection import dispose_engine, get_engine
from app.models import Base, Honeytoken
from app.schemas import HoneytokenCreate, HoneytokenCreatedResponse, HoneytokenResponse


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated PostgreSQL session wrapped in a rolled-back transaction."""
    get_settings.cache_clear()
    engine = get_engine()
    connection = engine.connect()
    outer_transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        outer_transaction.rollback()
        connection.close()
        dispose_engine()
        get_settings.cache_clear()


def test_synthetic_honeytoken_generation_format_and_uniqueness() -> None:
    """Server-generated synthetic honeytokens use htk_sim_ prefix, CSPRNG entropy, and unique hashes."""
    pepper = "test-honeytoken-hmac-pepper-32bytes"
    generated_batch = [generate_synthetic_honeytoken(secret=pepper) for _ in range(25)]

    tokens = [item.token for item in generated_batch]
    hashes = [item.token_hash for item in generated_batch]

    assert len(set(tokens)) == 25
    assert len(set(hashes)) == 25

    for item in generated_batch:
        assert item.token.startswith(SYNTHETIC_HONEYTOKEN_PREFIX)
        assert is_synthetic_honeytoken(item.token)
        assert item.token_hint == build_token_hint(item.token)
        assert item.token_hint.startswith(f"{SYNTHETIC_HONEYTOKEN_PREFIX}****")
        assert item.token not in item.token_hint
        assert len(item.token_hash) == 64
        # repr must never leak plaintext token or hash
        assert item.token not in repr(item)
        assert item.token_hash not in repr(item)


def test_hmac_sha256_hashing_and_constant_time_verification() -> None:
    """hash_honeytoken matches HMAC-SHA256 with the server pepper and verifies deterministically."""
    pepper = "unit-test-hmac-secret-key-0123456789"
    generated = generate_synthetic_honeytoken(secret=pepper)

    expected_digest = hmac.new(
        pepper.encode("utf-8"),
        generated.token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    assert generated.token_hash == expected_digest
    assert hash_honeytoken(generated.token, secret=pepper) == expected_digest
    assert verify_honeytoken(generated.token, generated.token_hash, secret=pepper) is True
    assert verify_honeytoken(generated.token + "0", generated.token_hash, secret=pepper) is False
    assert (
        verify_honeytoken(generated.token, generated.token_hash, secret="different-secret-key-999")
        is False
    )


def test_production_requires_explicit_honeytoken_hmac_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Production settings fail closed if HONEYTOKEN_HMAC_SECRET is not configured."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/honeytrace")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("HONEYTOKEN_HMAC_SECRET", raising=False)

    with pytest.raises(ConfigurationError):
        Settings.from_env()


def test_honeytoken_model_defaults_no_plaintext_persisted_and_safe_repr(
    db_session: Session,
) -> None:
    """Honeytoken model stores only hash/hint in PostgreSQL with expected defaults."""
    generated = generate_synthetic_honeytoken(secret="db-persistence-test-pepper-1234")
    orm_obj = Honeytoken(
        label="Decoy Admin API Key",
        token_type="api_key",
        token_hash=generated.token_hash,
        token_hint=generated.token_hint,
        placement="http-honeypot:/api/config",
    )

    assert isinstance(orm_obj.honeytoken_id, UUID)
    assert orm_obj.honeytoken_id.version == 4
    assert orm_obj.status == "active"
    assert orm_obj.trigger_count == 0
    assert orm_obj.last_triggered_at is None
    assert orm_obj.severity == "high"
    assert isinstance(orm_obj.created_at, datetime)
    assert orm_obj.created_at.tzinfo is not None
    assert isinstance(orm_obj.updated_at, datetime)
    assert orm_obj.updated_at.tzinfo is not None

    # No plaintext column exists on Honeytoken and repr omits token_hash
    column_names = {col.name for col in Honeytoken.__table__.columns}
    assert "token" not in column_names
    assert "plaintext_token" not in column_names
    assert generated.token_hash not in repr(orm_obj)
    assert generated.token not in repr(orm_obj)

    with pytest.raises(TypeError):
        Honeytoken(
            label="Bad",
            token_type="api_key",
            token_hash=generated.token_hash,
            token_hint=generated.token_hint,
            placement="http-honeypot",
            token=generated.token,
        )

    db_session.add(orm_obj)
    db_session.commit()
    db_session.expire_all()

    loaded = db_session.get(Honeytoken, orm_obj.honeytoken_id)
    assert loaded is not None
    assert loaded.token_hash == generated.token_hash
    assert loaded.token_hash != generated.token
    assert loaded.token_hint == generated.token_hint
    assert generated.token not in loaded.token_hint


def test_response_schemas_hide_token_hash_and_ordinary_schema_hides_plaintext() -> None:
    """HoneytokenResponse hides both plaintext and hash; CreatedResponse returns token once without hash."""
    generated = generate_synthetic_honeytoken(secret="schema-test-pepper-9876543210")
    orm_obj = Honeytoken(
        label="Decoy DB Credential",
        token_type="db_credential",
        token_hash=generated.token_hash,
        token_hint=generated.token_hint,
        placement="database-decoy:api_keys",
        severity="critical",
    )

    ordinary = HoneytokenResponse.model_validate(orm_obj)
    ordinary_dump = ordinary.model_dump()
    ordinary_json = ordinary.model_dump_json()

    assert "token_hash" not in ordinary_dump
    assert "token" not in ordinary_dump
    assert generated.token_hash not in ordinary_json
    assert generated.token not in ordinary_json
    assert ordinary.token_hint == generated.token_hint
    assert ordinary.status == "active"

    created = HoneytokenCreatedResponse(
        **ordinary_dump,
        token=generated.token,
    )
    created_dump = created.model_dump()
    created_json = created.model_dump_json()

    assert created.token == generated.token
    assert "token_hash" not in created_dump
    assert generated.token_hash not in created_json


@pytest.mark.parametrize(
    "forbidden_field",
    ["token", "plaintext_token", "token_hash", "status", "trigger_count"],
)
def test_create_schema_rejects_client_supplied_credentials_or_protected_fields(
    forbidden_field: str,
) -> None:
    """HoneytokenCreate rejects arbitrary plaintext credentials or client-controlled hash/status."""
    payload: dict[str, object] = {
        "label": "Decoy Key",
        "token_type": "api_key",
        "placement": "http-honeypot:/env",
        "severity": "high",
        forbidden_field: "arbitrary-value-or-real-secret",
    }
    with pytest.raises(ValidationError):
        HoneytokenCreate(**payload)


@pytest.mark.parametrize("status_val", ["active", "triggered", "revoked"])
def test_honeytoken_response_valid_statuses(status_val: str) -> None:
    """HoneytokenResponse accepts all valid honeytoken status values."""
    now_utc = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    resp = HoneytokenResponse(
        honeytoken_id=uuid4(),
        label="Decoy Token",
        token_type="api_key",
        token_hint="htk_sim_****abcd",
        placement="ssh-decoy:~/.env",
        status=status_val,  # type: ignore[arg-type]
        trigger_count=0,
        last_triggered_at=None,
        severity="high",
        created_at=now_utc,
        updated_at=now_utc,
    )
    assert resp.status == status_val


@pytest.mark.parametrize("bad_status", ["open", "disabled", "ACTIVE", "", "deleted"])
def test_honeytoken_response_invalid_status_rejected(bad_status: str) -> None:
    """HoneytokenResponse rejects statuses outside active, triggered, revoked."""
    now_utc = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(ValidationError):
        HoneytokenResponse(
            honeytoken_id=uuid4(),
            label="Decoy Token",
            token_type="api_key",
            token_hint="htk_sim_****abcd",
            placement="ssh-decoy:~/.env",
            status=bad_status,  # type: ignore[arg-type]
            trigger_count=0,
            last_triggered_at=None,
            severity="high",
            created_at=now_utc,
            updated_at=now_utc,
        )


def test_honeytoken_metadata_and_postgresql_constraints(db_session: Session) -> None:
    """PostgreSQL enforces check constraints, unique token_hash, and expected indexes."""
    assert "honeytokens" in Base.metadata.tables

    check_names = {
        c.name for c in Honeytoken.__table__.constraints if isinstance(c, CheckConstraint)
    }
    assert {
        "ck_honeytokens_status",
        "ck_honeytokens_severity",
        "ck_honeytokens_trigger_count_non_negative",
    }.issubset(check_names)

    unique_hash_indexes = [
        idx
        for idx in Honeytoken.__table__.indexes
        if isinstance(idx, Index) and "token_hash" in {c.name for c in idx.columns} and idx.unique
    ]
    assert len(unique_hash_indexes) == 1

    inspector = inspect(db_session.get_bind())
    assert "honeytokens" in inspector.get_table_names()

    # Duplicate token_hash rejected
    gen = generate_synthetic_honeytoken(secret="unique-hash-test-pepper-12345")
    first = Honeytoken(
        label="Token 1",
        token_type="api_key",
        token_hash=gen.token_hash,
        token_hint=gen.token_hint,
        placement="http-honeypot:/admin",
    )
    db_session.add(first)
    db_session.commit()

    duplicate = Honeytoken(
        label="Token 2",
        token_type="api_key",
        token_hash=gen.token_hash,
        token_hint=gen.token_hint,
        placement="ssh-decoy:~/.env",
    )
    sp = db_session.begin_nested()
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        db_session.flush()
    sp.rollback()

    # Check constraints enforced in PostgreSQL
    for bad_overrides in (
        {"status": "open"},
        {"severity": "urgent"},
        {"trigger_count": -1},
    ):
        g_bad = generate_synthetic_honeytoken(secret="check-constraint-pepper-12345")
        bad_row = Honeytoken(
            label="Bad Row",
            token_type="api_key",
            token_hash=g_bad.token_hash,
            token_hint=g_bad.token_hint,
            placement="http-honeypot",
            **bad_overrides,
        )
        sp_check = db_session.begin_nested()
        db_session.add(bad_row)
        with pytest.raises(IntegrityError):
            db_session.flush()
        sp_check.rollback()
