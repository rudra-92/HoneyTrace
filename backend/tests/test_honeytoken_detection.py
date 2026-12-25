"""Unit and integration tests for Step 3A honeytoken candidate extraction, matching, and redaction."""

from __future__ import annotations

import logging
from collections.abc import Generator
from datetime import datetime, timezone
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import generate_synthetic_honeytoken, hash_honeytoken
from app.database.connection import dispose_engine, get_db, get_engine
from app.detection.detectors.honeytoken_detector import (
    REDACTED_HONEYTOKEN,
    HoneytokenDetectionDatabaseError,
    HoneytokenDetectionResult,
    HoneytokenDetector,
)
from app.detection.honeytoken_extractor import extract_honeytoken_candidates
from app.main import create_app
from app.models import Alert, Event, alert_events
from app.repositories.honeytoken_repository import (
    get_honeytoken_by_id,
    record_honeytoken_trigger,
)
from app.schemas.event import EventCreate
from app.schemas.honeytoken import HoneytokenCreate
from app.services.honeytoken_service import create_honeytoken, revoke_honeytoken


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


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated PostgreSQL session."""
    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _make_event_create(
    *,
    honeypot_id: str,
    event_type: str,
    details: dict[str, object],
    threat_indicators: list[object] | None = None,
    session_id: str | None = None,
) -> EventCreate:
    return EventCreate(
        honeypot_id=honeypot_id,
        event_type=event_type,
        timestamp_utc=datetime(2026, 12, 16, 15, 0, tzinfo=timezone.utc),
        source_ip="203.0.113.77",
        session_id=session_id,
        severity="low",
        threat_indicators=threat_indicators if threat_indicators is not None else [],
        details=details,
    )


def test_valid_registered_token_detection_in_approved_http_fields(
    db_session: Session,
) -> None:
    """Registered active token in approved HTTP path/user_agent is detected without secrets in result."""
    created = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="HTTP Canary Key",
            token_type="api_key",
            placement="http-honeypot:/api/config",
            severity="critical",
        ),
    )
    detector = HoneytokenDetector()
    ev = _make_event_create(
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={
            "protocol": "http",
            "method": "GET",
            "path": f"/api/items/{created.token}",
            "user_agent": "Mozilla/5.0",
        },
    )

    result, sanitized = detector.inspect_and_sanitize(db_session, ev)
    assert isinstance(result, HoneytokenDetectionResult)
    assert result.detected is True
    assert result.matched_honeytoken_ids == (created.honeytoken_id,)
    assert result.detection_sources == ("details.path",)
    assert result.matches[0].token_type == "api_key"
    assert result.matches[0].label == "HTTP Canary Key"
    assert result.matches[0].severity == "critical"

    # Non-secret result never contains plaintext token or token_hash
    token_hash = hash_honeytoken(created.token)
    assert created.token not in repr(result)
    assert token_hash not in repr(result)

    assert sanitized.details["path"] == f"/api/items/{REDACTED_HONEYTOKEN}"
    assert sanitized.details["method"] == "GET"


def test_unknown_and_revoked_tokens_rejected_while_triggered_token_matches(
    db_session: Session,
) -> None:
    """Unknown and revoked tokens never match; already-triggered tokens continue matching."""
    active_tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Active->Triggered", token_type="api_key", placement="ssh"),
    )
    revoked_tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Revoked", token_type="api_key", placement="ssh"),
    )
    revoke_honeytoken(db_session, revoked_tok.honeytoken_id)
    unregistered = generate_synthetic_honeytoken()

    detector = HoneytokenDetector()

    # Unknown token -> not detected, MUST still be redacted
    unknown_ev = _make_event_create(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        details={"command": f"echo {unregistered.token}"},
    )
    res_unknown, san_unknown = detector.inspect_and_sanitize(db_session, unknown_ev)
    assert res_unknown.detected is False
    assert res_unknown.matches == ()
    assert san_unknown.details["command"] == f"echo {REDACTED_HONEYTOKEN}"
    assert unregistered.token not in san_unknown.details["command"]

    # Revoked token -> not detected, MUST still be redacted
    revoked_ev = _make_event_create(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        details={"command": f"echo {revoked_tok.token}"},
    )
    res_revoked, san_revoked = detector.inspect_and_sanitize(db_session, revoked_ev)
    assert res_revoked.detected is False
    assert res_revoked.matches == ()
    assert san_revoked.details["command"] == f"echo {REDACTED_HONEYTOKEN}"
    assert revoked_tok.token not in san_revoked.details["command"]

    # Triggered token -> still matches in memory (Step 3A does not mutate trigger_count yet)
    record_honeytoken_trigger(db_session, active_tok.honeytoken_id)
    triggered_ev = _make_event_create(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        details={"command": f"curl -u {active_tok.token}:x http://10.0.0.1"},
    )
    res_trig, sanitized_trig = detector.inspect_and_sanitize(db_session, triggered_ev)
    assert res_trig.detected is True
    assert res_trig.matched_honeytoken_ids == (active_tok.honeytoken_id,)
    assert res_trig.matches[0].status == "triggered"
    assert REDACTED_HONEYTOKEN in sanitized_trig.details["command"]
    assert active_tok.token not in sanitized_trig.details["command"]


def test_multiple_candidates_across_ssh_username_and_command(
    db_session: Session,
) -> None:
    """Multiple registered tokens in SSH username and command are all detected and redacted."""
    tok_user = create_honeytoken(
        db_session,
        HoneytokenCreate(label="SSH User Token", token_type="ssh_cred", placement="ssh:users"),
    )
    tok_cmd = create_honeytoken(
        db_session,
        HoneytokenCreate(label="SSH Cmd Token", token_type="api_key", placement="ssh:.env"),
    )
    unregistered = generate_synthetic_honeytoken()

    detector = HoneytokenDetector()
    ev = _make_event_create(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        details={
            "protocol": "ssh",
            "username": tok_user.token,
            "auth_outcome": "success",
            "command": f"export KEY={tok_cmd.token}; echo {unregistered.token}",
        },
    )

    result, sanitized = detector.inspect_and_sanitize(db_session, ev)
    assert result.detected is True
    assert set(result.matched_honeytoken_ids) == {
        tok_user.honeytoken_id,
        tok_cmd.honeytoken_id,
    }
    assert set(result.detection_sources) == {"details.username", "details.command"}
    assert sanitized.details["username"] == REDACTED_HONEYTOKEN
    assert f"export KEY={REDACTED_HONEYTOKEN}; echo {REDACTED_HONEYTOKEN}" == sanitized.details["command"]
    assert tok_user.token not in sanitized.details["username"]
    assert tok_cmd.token not in sanitized.details["command"]
    assert unregistered.token not in sanitized.details["command"]
    assert sanitized.details["auth_outcome"] == "success"


def test_database_query_and_username_detection_and_redaction_via_ingestion_api(
    client: TestClient,
    db_session: Session,
) -> None:
    """Registered token inside a DB query is redacted before PostgreSQL persistence with no alert yet."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="DB Decoy API Key",
            token_type="db_credential",
            placement="database-decoy:api_keys",
            severity="critical",
        ),
    )

    sensor_event_id = str(uuid4())
    resp = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "database-decoy",
            "event_type": "db_query",
            "timestamp_utc": "2026-12-16T15:10:00Z",
            "source_ip": "203.0.113.88",
            "session_id": f"db-{tok.token}",
            "severity": "low",
            "threat_indicators": [f"token:{tok.token}"],
            "details": {
                "protocol": "database",
                "sensor_event_id": sensor_event_id,
                "database": "sales_sim",
                "username": "analyst",
                "query": f"SELECT id FROM accounts WHERE api_key = '{tok.token}';",
                "executed": False,
            },
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    event_id = UUID(body["event_id"])

    # API response and stored Event row must never contain the raw token
    assert tok.token not in resp.text
    assert REDACTED_HONEYTOKEN in body["details"]["query"]
    assert body["details"]["database"] == "sales_sim"
    assert body["details"]["sensor_event_id"] == sensor_event_id

    persisted = db_session.get(Event, event_id)
    assert persisted is not None
    assert tok.token not in str(persisted.details)
    assert tok.token not in str(persisted.threat_indicators)
    assert tok.token not in (persisted.session_id or "")
    assert persisted.details["query"] == f"SELECT id FROM accounts WHERE api_key = '{REDACTED_HONEYTOKEN}';"
    assert persisted.session_id == f"db-{REDACTED_HONEYTOKEN}"

    # Step 3B increments trigger_count and creates HTK001 critical alert
    honeytoken_row = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert honeytoken_row is not None
    assert honeytoken_row.trigger_count == 1
    assert honeytoken_row.status == "triggered"

    linked_alerts = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == event_id)
        )
        .scalars()
        .all()
    )
    assert {a.rule_id for a in linked_alerts} == {"DB001", "HTK001"}

    # Also test honeytoken in DB username with benign query -> redacted and HTK001 alert created
    resp_user = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "database-decoy",
            "event_type": "db_query",
            "timestamp_utc": "2026-12-16T15:11:00Z",
            "source_ip": "203.0.113.88",
            "severity": "low",
            "details": {
                "protocol": "database",
                "sensor_event_id": str(uuid4()),
                "database": "sales_sim",
                "username": tok.token,
                "query": "SELECT 1;",
                "executed": False,
            },
        },
    )
    assert resp_user.status_code == 201
    user_event_id = UUID(resp_user.json()["event_id"])
    assert tok.token not in resp_user.text
    assert resp_user.json()["details"]["username"] == REDACTED_HONEYTOKEN
    persisted_user_ev = db_session.get(Event, user_event_id)
    assert persisted_user_ev is not None
    assert persisted_user_ev.details["username"] == REDACTED_HONEYTOKEN
    user_alerts = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == user_event_id)
        )
        .scalars()
        .all()
    )
    assert [a.rule_id for a in user_alerts] == ["HTK001"]
    assert user_alerts[0].severity == "critical"


def test_http_privacy_restrictions_unchanged_and_no_recursive_json_inspection(
    db_session: Session,
) -> None:
    """Headers, cookies, passwords, bodies, query values, and arbitrary nested JSON are NOT inspected."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="Hidden HTTP Secret",
            token_type="api_key",
            placement="http-honeypot",
        ),
    )

    # Put token ONLY inside privacy-restricted / non-approved fields and query string values
    ev = _make_event_create(
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={
            "protocol": "http",
            "method": "POST",
            "path": f"/login?api_key={tok.token}&next=/home",
            "query_params": {"api_key": tok.token},
            "headers": {"Authorization": f"Bearer {tok.token}", "Cookie": f"sid={tok.token}"},
            "cookies": {"sid": tok.token},
            "password": tok.token,
            "body": f'{{"token": "{tok.token}"}}',
            "nested": {"deep": {"secret": tok.token}},
        },
    )

    candidates = extract_honeytoken_candidates(ev)
    assert candidates == []

    result = HoneytokenDetector().detect_candidates(db_session, ev)
    assert result.detected is False
    assert result.matches == ()

    # Unknown protocol also ignores arbitrary JSON fields
    unknown_ev = _make_event_create(
        honeypot_id="custom-sensor",
        event_type="custom_event",
        details={"arbitrary_blob": tok.token},
    )
    assert extract_honeytoken_candidates(unknown_ev) == []


def test_no_plaintext_or_hashes_in_logs_or_exceptions(
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Neither debug/info/error logs nor database exceptions expose candidate tokens or hashes."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Log Isolation Token", token_type="jwt", placement="http:/login"),
    )
    tok_hash = hash_honeytoken(tok.token)

    ev = _make_event_create(
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/api", "user_agent": f"TestAgent {tok.token}"},
    )

    detector = HoneytokenDetector()
    with caplog.at_level(logging.DEBUG):
        result, _ = detector.inspect_and_sanitize(db_session, ev)
    assert result.detected is True
    assert tok.token not in caplog.text
    assert tok_hash not in caplog.text

    # Database error during lookup must never expose candidate value or hash
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = OperationalError(
        "SELECT * FROM honeytokens",
        {},
        Exception("db_down_internal_secret"),
    )

    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(HoneytokenDetectionDatabaseError) as exc_info:
            detector.inspect_and_sanitize(mock_session, ev)

    mock_session.rollback.assert_called_once()
    assert tok.token not in str(exc_info.value)
    assert tok_hash not in str(exc_info.value)
    assert "db_down_internal_secret" not in str(exc_info.value)
    assert tok.token not in caplog.text
    assert tok_hash not in caplog.text


def test_duplicate_event_ingestion_idempotent_and_safe(
    client: TestClient,
    db_session: Session,
) -> None:
    """Duplicate event containing a honeytoken stays idempotent, redacted, and has no unsafe side effects."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Idempotent Token", token_type="api_key", placement="ssh:/etc/env"),
    )
    payload = {
        "honeypot_id": "ssh-decoy",
        "event_type": "ssh_command",
        "timestamp_utc": "2026-12-16T15:20:00Z",
        "source_ip": "198.51.100.91",
        "severity": "low",
        "details": {
            "protocol": "ssh",
            "sensor_event_id": str(uuid4()),
            "username": "ops",
            "command": f"echo {tok.token}",
        },
    }

    r1 = client.post("/api/v1/events", json=payload)
    r2 = client.post("/api/v1/events", json=payload)

    assert r1.status_code == 201
    assert r2.status_code == 200
    assert r1.json()["event_id"] == r2.json()["event_id"]
    assert tok.token not in r1.text
    assert tok.token not in r2.text
    assert REDACTED_HONEYTOKEN in r2.json()["details"]["command"]

    # Ensure API DB-error handling stays sanitized even when a candidate triggers a lookup
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = SQLAlchemyError("internal_lookup_secret")

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as err_client:
        err_resp = err_client.post("/api/v1/events", json=payload)
    app.dependency_overrides.clear()

    assert err_resp.status_code == 500
    assert tok.token not in err_resp.text
    assert "internal_lookup_secret" not in err_resp.text


def test_unknown_and_revoked_tokens_redacted_in_postgresql_and_all_event_fields(
    client: TestClient,
    db_session: Session,
) -> None:
    """Unknown/revoked synthetic tokens are redacted across ALL persisted Event fields."""
    revoked_tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Revoked Persistence", token_type="api_key", placement="ssh"),
    )
    revoke_honeytoken(db_session, revoked_tok.honeytoken_id)
    unknown_tok = generate_synthetic_honeytoken()

    # Submit unknown and revoked tokens across every string/JSON Event field
    resp = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": f"ssh-decoy-{unknown_tok.token}",
            "event_type": f"ssh_command_{revoked_tok.token}",
            "timestamp_utc": "2026-12-16T15:30:00Z",
            "source_ip": f"ip-{unknown_tok.token}",
            "session_id": f"sess-{unknown_tok.token}-{revoked_tok.token}",
            "severity": "low",
            "threat_indicators": [unknown_tok.token, {"nested": revoked_tok.token}],
            "details": {
                "protocol": "ssh",
                "sensor_event_id": str(uuid4()),
                "username": unknown_tok.token,
                "command": f"echo {unknown_tok.token} {revoked_tok.token}",
                "extra_note": revoked_tok.token,
            },
        },
    )
    assert resp.status_code == 201
    event_id = UUID(resp.json()["event_id"])

    assert unknown_tok.token not in resp.text
    assert revoked_tok.token not in resp.text

    persisted = db_session.get(Event, event_id)
    assert persisted is not None
    for secret in (unknown_tok.token, revoked_tok.token):
        assert secret not in persisted.honeypot_id
        assert secret not in persisted.event_type
        assert secret not in persisted.source_ip
        assert secret not in (persisted.session_id or "")
        assert secret not in str(persisted.threat_indicators)
        assert secret not in str(persisted.details)

    assert persisted.honeypot_id == f"ssh-decoy-{REDACTED_HONEYTOKEN}"
    assert persisted.event_type == f"ssh_command_{REDACTED_HONEYTOKEN}"
    assert persisted.source_ip == f"ip-{REDACTED_HONEYTOKEN}"
    assert persisted.session_id == f"sess-{REDACTED_HONEYTOKEN}-{REDACTED_HONEYTOKEN}"
    assert persisted.threat_indicators == [REDACTED_HONEYTOKEN, {"nested": REDACTED_HONEYTOKEN}]
    assert persisted.details["command"] == f"echo {REDACTED_HONEYTOKEN} {REDACTED_HONEYTOKEN}"
    assert persisted.details["extra_note"] == REDACTED_HONEYTOKEN


def test_registry_lookup_failure_prevents_plaintext_persistence(
    db_session: Session,
) -> None:
    """When honeytoken registry lookup fails, ingestion fails safely and persists zero rows."""
    unknown_tok = generate_synthetic_honeytoken()
    sensor_event_id = str(uuid4())

    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = OperationalError(
        "SELECT * FROM honeytokens",
        {},
        Exception("registry_unavailable_secret"),
    )

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as err_client:
        resp = err_client.post(
            "/api/v1/events",
            json={
                "honeypot_id": "database-decoy",
                "event_type": "db_query",
                "timestamp_utc": "2026-12-16T15:35:00Z",
                "source_ip": "203.0.113.99",
                "severity": "low",
                "details": {
                    "protocol": "database",
                    "sensor_event_id": sensor_event_id,
                    "query": f"SELECT * FROM orders WHERE k='{unknown_tok.token}';",
                },
            },
        )
    app.dependency_overrides.clear()

    assert resp.status_code == 503
    assert unknown_tok.token not in resp.text
    assert "registry_unavailable_secret" not in resp.text
    mock_session.rollback.assert_called_once()
    mock_session.add.assert_not_called()
    mock_session.commit.assert_not_called()

    # Confirm nothing with that sensor_event_id was persisted in PostgreSQL
    rows = db_session.execute(
        select(Event).where(Event.details.op("->>")("sensor_event_id") == sensor_event_id)
    ).scalars().all()
    assert rows == []
