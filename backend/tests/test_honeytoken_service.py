"""Unit and PostgreSQL integration tests for honeytoken_service."""

from __future__ import annotations

import logging
from collections.abc import Generator
from unittest.mock import patch
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import SYNTHETIC_HONEYTOKEN_PREFIX, hash_honeytoken, is_synthetic_honeytoken
from app.database.connection import dispose_engine, get_engine
from app.repositories.honeytoken_repository import (
    DuplicateHoneytokenError,
    get_honeytoken_by_id,
    record_honeytoken_trigger,
)
from app.schemas.honeytoken import HoneytokenCreate, HoneytokenCreatedResponse
from app.services.honeytoken_service import (
    HoneytokenAlreadyRevokedError,
    HoneytokenConflictError,
    HoneytokenNotFoundError,
    create_honeytoken,
    get_honeytoken_details,
    get_honeytokens,
    revoke_honeytoken,
)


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


def test_create_honeytoken_returns_plaintext_once_stores_hash_and_never_logs_secrets(
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Service creates synthetic token, returns plaintext once, stores HMAC hash, and logs no secrets."""
    payload = HoneytokenCreate(
        label="Service Decoy Key",
        token_type="api_key",
        placement="http-honeypot:/api/config",
        severity="critical",
    )

    with caplog.at_level(logging.DEBUG):
        created = create_honeytoken(db_session, payload)

    assert isinstance(created, HoneytokenCreatedResponse)
    assert created.token.startswith(SYNTHETIC_HONEYTOKEN_PREFIX)
    assert is_synthetic_honeytoken(created.token)
    assert created.token_hint.startswith(f"{SYNTHETIC_HONEYTOKEN_PREFIX}****")
    assert created.status == "active"
    assert created.severity == "critical"
    assert "token_hash" not in created.model_dump()

    expected_hash = hash_honeytoken(created.token)
    stored = get_honeytoken_by_id(db_session, created.honeytoken_id)
    assert stored is not None
    assert stored.token_hash == expected_hash
    assert stored.token_hash != created.token

    # Logs must never contain the generated plaintext token or its HMAC hash
    log_text = caplog.text
    assert created.token not in log_text
    assert expected_hash not in log_text


def test_service_token_uniqueness_and_conflict_handling(db_session: Session) -> None:
    """Successive creations yield unique tokens and hash conflicts raise HoneytokenConflictError."""
    payload = HoneytokenCreate(
        label="Unique Token",
        token_type="jwt",
        placement="http-honeypot:/login",
    )
    first = create_honeytoken(db_session, payload)
    second = create_honeytoken(db_session, payload)
    assert first.honeytoken_id != second.honeytoken_id
    assert first.token != second.token

    with patch(
        "app.services.honeytoken_service.repo_create_honeytoken",
        side_effect=DuplicateHoneytokenError("conflict"),
    ):
        with pytest.raises(HoneytokenConflictError):
            create_honeytoken(db_session, payload)


def test_service_get_list_and_revoke_lifecycle(
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Service retrieves metadata, revokes active/triggered tokens, and prevents reactivation."""
    unique_type = f"ssh_key_{uuid4().hex[:8]}"
    created = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="SSH Decoy Key",
            token_type=unique_type,
            placement="ssh-decoy:~/.ssh/id_rsa",
        ),
    )

    listed = get_honeytokens(db_session, token_type=f"  {unique_type}  ")
    assert [item.honeytoken_id for item in listed] == [created.honeytoken_id]

    detail = get_honeytoken_details(db_session, created.honeytoken_id)
    assert detail.honeytoken_id == created.honeytoken_id

    with pytest.raises(HoneytokenNotFoundError):
        get_honeytoken_details(db_session, uuid4())

    # Trigger once, then revoke
    record_honeytoken_trigger(db_session, created.honeytoken_id)
    with caplog.at_level(logging.INFO):
        revoked = revoke_honeytoken(db_session, created.honeytoken_id)

    assert revoked.status == "revoked"
    assert revoked.trigger_count == 1
    assert created.token not in caplog.text

    # Revoking again or missing raises explicit domain errors
    with pytest.raises(HoneytokenAlreadyRevokedError):
        revoke_honeytoken(db_session, created.honeytoken_id)
    with pytest.raises(HoneytokenNotFoundError):
        revoke_honeytoken(db_session, uuid4())

    # Revoked token cannot be reactivated by trigger recording
    assert record_honeytoken_trigger(db_session, created.honeytoken_id) is None
    reloaded = get_honeytoken_details(db_session, created.honeytoken_id)
    assert reloaded.status == "revoked"
