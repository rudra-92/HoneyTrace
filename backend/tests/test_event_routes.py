"""Integration and unit tests for HoneyTrace Event Ingestion API, service, and repository."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app
from app.models.event import Event
from app.repositories.event_repository import create_event as repo_create_event
from app.schemas.event import EventCreate
from app.services.event_service import ingest_event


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


def _valid_payload() -> dict[str, object]:
    """Return a valid event ingestion JSON payload."""
    return {
        "honeypot_id": "hp-ssh-01",
        "event_type": "ssh_bruteforce",
        "timestamp_utc": "2026-12-12T13:15:00Z",
        "source_ip": "203.0.113.55",
        "session_id": "sess-001",
        "severity": "high",
        "threat_indicators": ["brute_force", "known_scanner"],
        "details": {"username": "admin", "attempts": 12},
    }


def test_post_event_creates_and_persists_in_postgresql(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/events returns 201, a valid UUID, and persists the row in PostgreSQL."""
    payload = _valid_payload()

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    body = response.json()

    returned_uuid = UUID(body["event_id"])
    assert returned_uuid.version == 4
    assert body["honeypot_id"] == "hp-ssh-01"
    assert body["event_type"] == "ssh_bruteforce"
    assert body["source_ip"] == "203.0.113.55"
    assert body["session_id"] == "sess-001"
    assert body["severity"] == "high"
    assert body["threat_indicators"] == ["brute_force", "known_scanner"]
    assert body["details"] == {"username": "admin", "attempts": 12}
    assert body["created_at"] is not None

    persisted = db_session.execute(
        select(Event).where(Event.event_id == returned_uuid)
    ).scalar_one_or_none()
    assert persisted is not None
    assert persisted.honeypot_id == "hp-ssh-01"
    assert persisted.event_type == "ssh_bruteforce"
    assert persisted.source_ip == "203.0.113.55"
    assert persisted.severity == "high"
    assert persisted.threat_indicators == ["brute_force", "known_scanner"]
    assert persisted.details == {"username": "admin", "attempts": 12}


def test_post_event_with_optional_fields_omitted(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/events applies defaults when optional fields are omitted."""
    minimal_payload = {
        "honeypot_id": "hp-http-02",
        "event_type": "http_scan",
        "timestamp_utc": "2026-12-12T13:20:00+05:30",
        "source_ip": "198.51.100.24",
        "severity": "low",
    }

    response = client.post("/api/v1/events", json=minimal_payload)

    assert response.status_code == 201
    body = response.json()
    assert body["session_id"] is None
    assert body["threat_indicators"] == []
    assert body["details"] == {}

    persisted = db_session.get(Event, UUID(body["event_id"]))
    assert persisted is not None
    assert persisted.timestamp_utc == datetime(2026, 12, 12, 7, 50, tzinfo=timezone.utc)


def test_post_event_invalid_severity_rejected(client: TestClient) -> None:
    """POST /api/v1/events rejects invalid severity values with HTTP 422."""
    payload = _valid_payload()
    payload["severity"] = "urgent"

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422
    assert response.json()["error_code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize(
    "missing_field",
    ["honeypot_id", "event_type", "timestamp_utc", "source_ip", "severity"],
)
def test_post_event_missing_required_fields_rejected(
    client: TestClient, missing_field: str
) -> None:
    """POST /api/v1/events rejects payloads missing required fields with HTTP 422."""
    payload = _valid_payload()
    del payload[missing_field]

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422
    assert response.json()["error_code"] == "VALIDATION_ERROR"


def test_post_event_handles_database_operational_error_safely() -> None:
    """POST /api/v1/events returns sanitized 503 and rolls back on OperationalError."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.commit.side_effect = OperationalError(
        "INSERT INTO events ...", {}, Exception("connection refused for secret_password")
    )

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.post("/api/v1/events", json=_valid_payload())
    app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {"detail": "Database service is currently unavailable."}
    assert "secret_password" not in response.text
    mock_session.rollback.assert_called_once()


def test_post_event_handles_database_sqlalchemy_error_safely() -> None:
    """POST /api/v1/events returns sanitized 500 and rolls back on SQLAlchemyError."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.commit.side_effect = SQLAlchemyError("internal constraint secret_detail")

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.post("/api/v1/events", json=_valid_payload())
    app.dependency_overrides.clear()

    assert response.status_code == 500
    assert response.json() == {"detail": "Failed to store event due to a database error."}
    assert "secret_detail" not in response.text
    mock_session.rollback.assert_called_once()


def test_repository_and_service_persist_and_normalize_utc(db_session: Session) -> None:
    """Service normalizes timestamp to UTC and repository commits and refreshes Event."""
    event_in = EventCreate(
        honeypot_id="hp-telnet-01",
        event_type="telnet_command",
        timestamp_utc="2026-12-12T18:00:00+05:30",
        source_ip="192.0.2.88",
        severity="medium",
        threat_indicators=["suspicious_shell"],
        details={"cmd": "cat /etc/passwd"},
    )

    saved_via_service = ingest_event(db_session, event_in)
    assert isinstance(saved_via_service.event_id, UUID)
    assert saved_via_service.timestamp_utc == datetime(2026, 12, 12, 12, 30, tzinfo=timezone.utc)

    saved_via_repo = repo_create_event(db_session, event_in)
    assert saved_via_repo.event_id != saved_via_service.event_id


def _seed_event(
    db_session: Session,
    *,
    honeypot_id: str,
    event_type: str,
    severity: str,
    created_at: datetime,
    source_ip: str = "203.0.113.10",
) -> Event:
    """Insert an Event directly into the isolated PostgreSQL session for retrieval tests."""
    event = Event(
        honeypot_id=honeypot_id,
        event_type=event_type,
        timestamp_utc=created_at,
        source_ip=source_ip,
        severity=severity,
        threat_indicators=[],
        details={},
        created_at=created_at,
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)
    return event


def test_get_events_empty_database() -> None:
    """GET /api/v1/events returns 200 and an empty list when the query returns no events."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.return_value.scalars.return_value.all.return_value = []

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/events")
    app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == []


def test_get_events_multiple_ordered_by_created_at_desc(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/events returns stored events ordered newest first by created_at."""
    base_time = datetime(2099, 1, 1, 10, 0, tzinfo=timezone.utc)
    oldest = _seed_event(
        db_session,
        honeypot_id="hp-order-ssh-01",
        event_type="order_ssh_login",
        severity="low",
        created_at=base_time,
    )
    middle = _seed_event(
        db_session,
        honeypot_id="hp-order-http-01",
        event_type="order_http_probe",
        severity="medium",
        created_at=base_time + timedelta(minutes=5),
    )
    newest = _seed_event(
        db_session,
        honeypot_id="hp-order-db-01",
        event_type="order_sqli_attempt",
        severity="critical",
        created_at=base_time + timedelta(minutes=10),
    )

    response = client.get("/api/v1/events")

    assert response.status_code == 200
    data = response.json()
    timestamps = [datetime.fromisoformat(item["created_at"]) for item in data]
    assert timestamps == sorted(timestamps, reverse=True)
    assert [UUID(item["event_id"]) for item in data[:3]] == [
        newest.event_id,
        middle.event_id,
        oldest.event_id,
    ]


def test_get_events_individual_filters(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/events filters accurately by honeypot_id, severity, and event_type."""
    base_time = datetime(2099, 1, 2, 11, 0, tzinfo=timezone.utc)
    e1 = _seed_event(
        db_session,
        honeypot_id="hp-filter-ssh-01",
        event_type="filter_ssh_bruteforce",
        severity="high",
        created_at=base_time,
    )
    e2 = _seed_event(
        db_session,
        honeypot_id="hp-filter-http-01",
        event_type="filter_http_scan",
        severity="low",
        created_at=base_time + timedelta(minutes=1),
    )
    e3 = _seed_event(
        db_session,
        honeypot_id="hp-filter-ssh-01",
        event_type="filter_http_scan",
        severity="critical",
        created_at=base_time + timedelta(minutes=2),
    )

    by_honeypot = client.get("/api/v1/events", params={"honeypot_id": "hp-filter-ssh-01"})
    assert by_honeypot.status_code == 200
    assert [UUID(item["event_id"]) for item in by_honeypot.json()] == [
        e3.event_id,
        e1.event_id,
    ]

    by_severity = client.get("/api/v1/events", params={"severity": "low"})
    assert by_severity.status_code == 200
    assert e2.event_id in [UUID(item["event_id"]) for item in by_severity.json()]
    assert all(item["severity"] == "low" for item in by_severity.json())

    by_event_type = client.get("/api/v1/events", params={"event_type": "filter_http_scan"})
    assert by_event_type.status_code == 200
    assert [UUID(item["event_id"]) for item in by_event_type.json()] == [
        e3.event_id,
        e2.event_id,
    ]


def test_get_events_combined_filters(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/events combines honeypot_id, severity, and event_type filters."""
    base_time = datetime(2099, 1, 3, 12, 0, tzinfo=timezone.utc)
    match = _seed_event(
        db_session,
        honeypot_id="hp-combo-ssh-01",
        event_type="combo_ssh_bruteforce",
        severity="high",
        created_at=base_time,
    )
    _seed_event(
        db_session,
        honeypot_id="hp-combo-ssh-01",
        event_type="combo_ssh_bruteforce",
        severity="low",
        created_at=base_time + timedelta(minutes=1),
    )
    _seed_event(
        db_session,
        honeypot_id="hp-combo-ssh-02",
        event_type="combo_ssh_bruteforce",
        severity="high",
        created_at=base_time + timedelta(minutes=2),
    )

    response = client.get(
        "/api/v1/events",
        params={
            "honeypot_id": "hp-combo-ssh-01",
            "severity": "high",
            "event_type": "combo_ssh_bruteforce",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert UUID(data[0]["event_id"]) == match.event_id

    no_match = client.get(
        "/api/v1/events",
        params={
            "honeypot_id": "hp-combo-ssh-01",
            "severity": "critical",
            "event_type": "combo_ssh_bruteforce",
        },
    )
    assert no_match.status_code == 200
    assert no_match.json() == []


def test_get_events_pagination(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/events supports skip and limit pagination on ordered results."""
    base_time = datetime(2099, 1, 4, 13, 0, tzinfo=timezone.utc)
    seeded = [
        _seed_event(
            db_session,
            honeypot_id="hp-page-01",
            event_type="page_probe",
            severity="medium",
            created_at=base_time + timedelta(minutes=i),
        )
        for i in range(5)
    ]
    # Newest first: seeded[4], seeded[3], seeded[2], seeded[1], seeded[0]
    expected_desc = [e.event_id for e in reversed(seeded)]

    page_1 = client.get("/api/v1/events", params={"skip": 0, "limit": 2})
    assert page_1.status_code == 200
    assert [UUID(item["event_id"]) for item in page_1.json()] == expected_desc[0:2]

    page_2 = client.get("/api/v1/events", params={"skip": 2, "limit": 2})
    assert page_2.status_code == 200
    assert [UUID(item["event_id"]) for item in page_2.json()] == expected_desc[2:4]

    page_3 = client.get(
        "/api/v1/events",
        params={"honeypot_id": "hp-page-01", "skip": 4, "limit": 2},
    )
    assert page_3.status_code == 200
    assert [UUID(item["event_id"]) for item in page_3.json()] == expected_desc[4:5]

    past_end = client.get(
        "/api/v1/events",
        params={"honeypot_id": "hp-page-01", "skip": 10, "limit": 10},
    )
    assert past_end.status_code == 200
    assert past_end.json() == []


@pytest.mark.parametrize(
    "params",
    [
        {"severity": "invalid"},
        {"severity": "HIGH"},
        {"severity": ""},
        {"skip": -1},
        {"limit": 0},
        {"limit": 101},
        {"honeypot_id": "   "},
        {"event_type": ""},
    ],
)
def test_get_events_invalid_query_parameters_rejected(
    client: TestClient, params: dict[str, object]
) -> None:
    """GET /api/v1/events rejects invalid filter or pagination parameters with 422."""
    response = client.get("/api/v1/events", params=params)

    assert response.status_code == 422
    assert response.json()["error_code"] == "VALIDATION_ERROR"


def test_get_events_handles_database_operational_error_safely() -> None:
    """GET /api/v1/events returns sanitized 503 on OperationalError."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = OperationalError(
        "SELECT * FROM events ...", {}, Exception("connection refused secret_pw")
    )

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/events")
    app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {"detail": "Database service is currently unavailable."}
    assert "secret_pw" not in response.text


def test_get_events_handles_database_sqlalchemy_error_safely() -> None:
    """GET /api/v1/events returns sanitized 500 on SQLAlchemyError."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = SQLAlchemyError("query failed secret_detail")

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/events")
    app.dependency_overrides.clear()

    assert response.status_code == 500
    assert response.json() == {"detail": "Failed to retrieve events due to a database error."}
    assert "secret_detail" not in response.text
