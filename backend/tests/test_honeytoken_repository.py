"""Unit and PostgreSQL concurrency tests for honeytoken_repository."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import generate_synthetic_honeytoken
from app.database.connection import dispose_engine, get_engine, get_session_factory
from app.models import Honeytoken
from app.repositories.honeytoken_repository import (
    DuplicateHoneytokenError,
    create_honeytoken,
    find_matching_active_tokens,
    get_honeytoken_by_id,
    list_honeytokens,
    record_honeytoken_trigger,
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


def test_create_get_and_duplicate_hash_handling(db_session: Session) -> None:
    """create_honeytoken stores metadata safely and raises DuplicateHoneytokenError on conflicts."""
    gen = generate_synthetic_honeytoken(secret="repo-test-pepper-1234567890")
    created = create_honeytoken(
        db_session,
        label="Repo Decoy Key",
        token_type="api_key",
        token_hash=gen.token_hash,
        token_hint=gen.token_hint,
        placement="http-honeypot:/api/config",
        severity="high",
    )

    loaded = get_honeytoken_by_id(db_session, created.honeytoken_id)
    assert loaded is not None
    assert loaded.honeytoken_id == created.honeytoken_id
    assert loaded.token_hash == gen.token_hash
    assert loaded.status == "active"
    assert loaded.trigger_count == 0
    assert get_honeytoken_by_id(db_session, uuid4()) is None

    with pytest.raises(DuplicateHoneytokenError) as exc_info:
        create_honeytoken(
            db_session,
            label="Duplicate Hash",
            token_type="api_key",
            token_hash=gen.token_hash,
            token_hint=gen.token_hint,
            placement="ssh-decoy:~/.env",
        )
    assert gen.token_hash not in str(exc_info.value)


def test_list_honeytokens_filters_and_pagination(db_session: Session) -> None:
    """list_honeytokens filters by status, token_type, and severity with pagination."""
    t_type_a = f"api_key_{uuid4().hex[:8]}"
    t_type_b = f"db_cred_{uuid4().hex[:8]}"

    g1 = generate_synthetic_honeytoken(secret="repo-list-pepper-1234567890")
    g2 = generate_synthetic_honeytoken(secret="repo-list-pepper-1234567890")
    g3 = generate_synthetic_honeytoken(secret="repo-list-pepper-1234567890")

    h1 = create_honeytoken(
        db_session,
        label="First",
        token_type=t_type_a,
        token_hash=g1.token_hash,
        token_hint=g1.token_hint,
        placement="p1",
        severity="medium",
    )
    h2 = create_honeytoken(
        db_session,
        label="Second",
        token_type=t_type_b,
        token_hash=g2.token_hash,
        token_hint=g2.token_hint,
        placement="p2",
        severity="critical",
    )
    h3 = create_honeytoken(
        db_session,
        label="Third",
        token_type=t_type_a,
        token_hash=g3.token_hash,
        token_hint=g3.token_hint,
        placement="p3",
        severity="high",
    )
    revoke_honeytoken(db_session, h2.honeytoken_id)

    by_type = list_honeytokens(db_session, token_type=t_type_a)
    assert [item.honeytoken_id for item in by_type] == [h3.honeytoken_id, h1.honeytoken_id]

    active_type_a = list_honeytokens(db_session, status="active", token_type=t_type_a)
    assert len(active_type_a) == 2

    revoked_type_b = list_honeytokens(db_session, status="revoked", token_type=t_type_b)
    assert [item.honeytoken_id for item in revoked_type_b] == [h2.honeytoken_id]

    paged = list_honeytokens(db_session, token_type=t_type_a, skip=1, limit=1)
    assert [item.honeytoken_id for item in paged] == [h1.honeytoken_id]


def test_find_matching_active_tokens_and_atomic_trigger_and_revoke(
    db_session: Session,
) -> None:
    """Active and triggered tokens match and increment atomically; revoked tokens are excluded."""
    g_active = generate_synthetic_honeytoken(secret="repo-match-pepper-1234567890")
    g_revoked = generate_synthetic_honeytoken(secret="repo-match-pepper-1234567890")

    h_active = create_honeytoken(
        db_session,
        label="Active Token",
        token_type="api_key",
        token_hash=g_active.token_hash,
        token_hint=g_active.token_hint,
        placement="http-honeypot",
    )
    h_revoked = create_honeytoken(
        db_session,
        label="Revoked Token",
        token_type="api_key",
        token_hash=g_revoked.token_hash,
        token_hint=g_revoked.token_hint,
        placement="ssh-decoy",
    )
    assert revoke_honeytoken(db_session, h_revoked.honeytoken_id) is not None
    assert revoke_honeytoken(db_session, h_revoked.honeytoken_id) is None
    assert revoke_honeytoken(db_session, uuid4()) is None

    assert find_matching_active_tokens(db_session, []) == []
    matches = find_matching_active_tokens(
        db_session,
        [g_active.token_hash.upper(), g_revoked.token_hash, "nonexistent_hash"],
    )
    assert [m.honeytoken_id for m in matches] == [h_active.honeytoken_id]

    t1 = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    t_older = t1 - timedelta(minutes=5)
    t2 = t1 + timedelta(minutes=2)

    trig1 = record_honeytoken_trigger(db_session, h_active.honeytoken_id, triggered_at=t1)
    assert trig1 is not None
    assert trig1.status == "triggered"
    assert trig1.trigger_count == 1
    assert trig1.last_triggered_at == t1

    # Triggered tokens remain detectable and keep monotonic last_triggered_at
    matches_after = find_matching_active_tokens(db_session, [g_active.token_hash])
    assert [m.honeytoken_id for m in matches_after] == [h_active.honeytoken_id]

    trig2 = record_honeytoken_trigger(db_session, h_active.honeytoken_id, triggered_at=t_older)
    assert trig2 is not None
    assert trig2.trigger_count == 2
    assert trig2.last_triggered_at == t1

    trig3 = record_honeytoken_trigger(db_session, h_active.honeytoken_id, triggered_at=t2)
    assert trig3 is not None
    assert trig3.trigger_count == 3
    assert trig3.last_triggered_at == t2

    # Revoked tokens cannot be triggered or reactivated
    assert record_honeytoken_trigger(db_session, h_revoked.honeytoken_id) is None
    reloaded_revoked = get_honeytoken_by_id(db_session, h_revoked.honeytoken_id)
    assert reloaded_revoked is not None
    assert reloaded_revoked.status == "revoked"
    assert reloaded_revoked.trigger_count == 0


def test_concurrent_record_honeytoken_trigger_is_atomic() -> None:
    """Concurrent triggers across separate sessions atomically preserve exact trigger_count."""
    get_settings.cache_clear()
    dispose_engine()
    gen = generate_synthetic_honeytoken(secret="repo-concurrency-pepper-123456")
    token_id: object = None
    workers = 6

    try:
        with get_session_factory()() as seed_session:
            created = create_honeytoken(
                seed_session,
                label="Concurrent Trigger Token",
                token_type="api_key",
                token_hash=gen.token_hash,
                token_hint=gen.token_hint,
                placement="http-honeypot:/api/config",
            )
            token_id = created.honeytoken_id

        def _trigger_once(_: int) -> bool:
            with get_session_factory()() as worker_session:
                res = record_honeytoken_trigger(worker_session, token_id)  # type: ignore[arg-type]
                return res is not None

        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(_trigger_once, range(workers)))

        assert all(outcomes)
        with get_session_factory()() as verify_session:
            final_row = get_honeytoken_by_id(verify_session, token_id)  # type: ignore[arg-type]
            assert final_row is not None
            assert final_row.trigger_count == workers
            assert final_row.status == "triggered"
    finally:
        if token_id is not None:
            with get_session_factory()() as cleanup_session:
                cleanup_session.execute(
                    delete(Honeytoken).where(Honeytoken.honeytoken_id == token_id)
                )
                cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()


def test_repository_rolls_back_on_sqlalchemy_errors() -> None:
    """Repository write operations roll back cleanly on SQLAlchemyError."""
    mock_session = MagicMock(spec=Session)
    mock_session.commit.side_effect = SQLAlchemyError("db error")

    with pytest.raises(SQLAlchemyError):
        create_honeytoken(
            mock_session,
            label="Err",
            token_type="api_key",
            token_hash="a" * 64,
            token_hint="htk_sim_****aaaa",
            placement="p",
        )
    mock_session.rollback.assert_called_once()

    mock_session.reset_mock()
    mock_session.execute.side_effect = SQLAlchemyError("update err")
    with pytest.raises(SQLAlchemyError):
        record_honeytoken_trigger(mock_session, uuid4())
    mock_session.rollback.assert_called_once()

    mock_session.reset_mock()
    mock_session.execute.side_effect = SQLAlchemyError("revoke err")
    with pytest.raises(SQLAlchemyError):
        revoke_honeytoken(mock_session, uuid4())
    mock_session.rollback.assert_called_once()
