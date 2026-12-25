"""Integration and error-handling tests for HoneyTrace Alert API endpoints."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app
from app.models import Alert, Event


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


def _seed_alert(
    db_session: Session,
    *,
    rule_id: str = "D001",
    title: str = "Sensitive Path Access",
    honeypot_id: str = "hp-http-01",
    source_ip: str | None = "203.0.113.10",
    severity: str = "medium",
    status: str = "open",
    created_at: datetime | None = None,
    events: list[Event] | None = None,
) -> Alert:
    """Create and persist an Alert (and optional linked Events) in PostgreSQL."""
    ts = created_at or datetime(2099, 2, 1, 12, 0, tzinfo=timezone.utc)
    alert = Alert(
        rule_id=rule_id,
        title=title,
        description=f"{title} detected on {honeypot_id}.",
        honeypot_id=honeypot_id,
        source_ip=source_ip,
        severity=severity,
        status=status,
        event_count=len(events) if events else 1,
        first_seen=ts,
        last_seen=ts,
        created_at=ts,
    )
    if events:
        alert.events = events
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)
    return alert


def test_list_all_alerts_ordered_newest_first(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/alerts returns alerts ordered newest first by created_at."""
    base_ts = datetime(2099, 2, 1, 10, 0, tzinfo=timezone.utc)
    oldest = _seed_alert(db_session, honeypot_id="hp-list-1", created_at=base_ts)
    middle = _seed_alert(
        db_session,
        honeypot_id="hp-list-2",
        created_at=base_ts + timedelta(minutes=5),
    )
    newest = _seed_alert(
        db_session,
        honeypot_id="hp-list-3",
        created_at=base_ts + timedelta(minutes=10),
    )

    response = client.get("/api/v1/alerts")

    assert response.status_code == 200
    data = response.json()
    timestamps = [datetime.fromisoformat(item["created_at"]) for item in data]
    assert timestamps == sorted(timestamps, reverse=True)
    assert [UUID(item["alert_id"]) for item in data[:3]] == [
        newest.alert_id,
        middle.alert_id,
        oldest.alert_id,
    ]


def test_list_alerts_empty_result() -> None:
    """GET /api/v1/alerts returns 200 and [] when no alerts match."""
    app = create_app()
    mock_session = MagicMock(spec=Session)
    mock_session.execute.return_value.scalars.return_value.all.return_value = []

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/alerts")
    app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == []


def test_list_alerts_every_supported_filter(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/alerts filters by severity, status, rule_id, honeypot_id, and source_ip."""
    base_ts = datetime(2099, 2, 2, 10, 0, tzinfo=timezone.utc)
    target = _seed_alert(
        db_session,
        rule_id="D002-TEST",
        honeypot_id="hp-filter-alpha",
        source_ip="198.51.100.77",
        severity="critical",
        status="investigating",
        created_at=base_ts,
    )
    _seed_alert(
        db_session,
        rule_id="D001-TEST",
        honeypot_id="hp-filter-beta",
        source_ip="198.51.100.88",
        severity="low",
        status="open",
        created_at=base_ts + timedelta(minutes=1),
    )

    for param_name, param_value in [
        ("severity", "critical"),
        ("status", "investigating"),
        ("rule_id", "D002-TEST"),
        ("honeypot_id", "hp-filter-alpha"),
        ("source_ip", "198.51.100.77"),
    ]:
        resp = client.get("/api/v1/alerts", params={param_name: param_value})
        assert resp.status_code == 200
        ids = [UUID(item["alert_id"]) for item in resp.json()]
        assert target.alert_id in ids
        assert all(item[param_name] == param_value for item in resp.json())


def test_list_alerts_combined_filters(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/alerts combines multiple filters accurately."""
    base_ts = datetime(2099, 2, 3, 10, 0, tzinfo=timezone.utc)
    match = _seed_alert(
        db_session,
        rule_id="D001-COMBO",
        honeypot_id="hp-combo-1",
        source_ip="203.0.113.44",
        severity="high",
        status="open",
        created_at=base_ts,
    )
    _seed_alert(
        db_session,
        rule_id="D001-COMBO",
        honeypot_id="hp-combo-1",
        source_ip="203.0.113.44",
        severity="high",
        status="resolved",
        created_at=base_ts + timedelta(minutes=1),
    )

    resp = client.get(
        "/api/v1/alerts",
        params={
            "severity": "high",
            "status": "open",
            "rule_id": "D001-COMBO",
            "honeypot_id": "hp-combo-1",
            "source_ip": "203.0.113.44",
        },
    )
    assert resp.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp.json()] == [match.alert_id]

    no_match = client.get(
        "/api/v1/alerts",
        params={"rule_id": "D001-COMBO", "status": "investigating"},
    )
    assert no_match.status_code == 200
    assert no_match.json() == []


def test_list_alerts_pagination_and_invalid_params(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/alerts paginates ordered results and rejects invalid query params."""
    base_ts = datetime(2099, 2, 4, 10, 0, tzinfo=timezone.utc)
    seeded = [
        _seed_alert(
            db_session,
            honeypot_id="hp-alert-page",
            created_at=base_ts + timedelta(minutes=i),
        )
        for i in range(5)
    ]
    expected_desc = [a.alert_id for a in reversed(seeded)]

    page_1 = client.get("/api/v1/alerts", params={"skip": 0, "limit": 2})
    assert page_1.status_code == 200
    assert [UUID(item["alert_id"]) for item in page_1.json()] == expected_desc[0:2]

    page_2 = client.get(
        "/api/v1/alerts",
        params={"honeypot_id": "hp-alert-page", "skip": 2, "limit": 2},
    )
    assert page_2.status_code == 200
    assert [UUID(item["alert_id"]) for item in page_2.json()] == expected_desc[2:4]

    page_3 = client.get(
        "/api/v1/alerts",
        params={"honeypot_id": "hp-alert-page", "skip": 4, "limit": 2},
    )
    assert page_3.status_code == 200
    assert [UUID(item["alert_id"]) for item in page_3.json()] == expected_desc[4:5]

    for bad_params in [
        {"severity": "urgent"},
        {"status": "closed"},
        {"skip": -1},
        {"limit": 0},
        {"limit": 101},
        {"honeypot_id": "   "},
    ]:
        bad_resp = client.get("/api/v1/alerts", params=bad_params)
        assert bad_resp.status_code == 422


def test_get_alert_details_with_associated_events(
    client: TestClient, db_session: Session
) -> None:
    """GET /api/v1/alerts/{alert_id} returns alert metadata and full associated events."""
    ts1 = datetime(2099, 2, 5, 10, 0, tzinfo=timezone.utc)
    ts2 = ts1 + timedelta(seconds=15)
    ev1 = Event(
        honeypot_id="http-honeypot",
        event_type="sensitive_path_access",
        timestamp_utc=ts1,
        source_ip="203.0.113.90",
        severity="low",
        threat_indicators=["sensitive_path"],
        details={"path": "/admin", "method": "GET"},
    )
    ev2 = Event(
        honeypot_id="http-honeypot",
        event_type="sensitive_path_access",
        timestamp_utc=ts2,
        source_ip="203.0.113.90",
        severity="low",
        threat_indicators=["config_probe"],
        details={"path": "/api/config", "method": "GET"},
    )
    alert = _seed_alert(
        db_session,
        rule_id="D001",
        honeypot_id="http-honeypot",
        source_ip="203.0.113.90",
        severity="medium",
        created_at=ts2,
        events=[ev2, ev1],
    )

    response = client.get(f"/api/v1/alerts/{alert.alert_id}")

    assert response.status_code == 200
    body = response.json()
    assert UUID(body["alert_id"]) == alert.alert_id
    assert body["rule_id"] == "D001"
    assert body["severity"] == "medium"
    assert body["event_count"] == 2
    assert [UUID(item["event_id"]) for item in body["events"]] == [
        ev1.event_id,
        ev2.event_id,
    ]
    assert body["events"][0]["timestamp_utc"] is not None
    assert body["events"][0]["source_ip"] == "203.0.113.90"
    assert body["events"][0]["threat_indicators"] == ["sensitive_path"]
    assert body["events"][0]["details"] == {"path": "/admin", "method": "GET"}
    assert body["events"][1]["threat_indicators"] == ["config_probe"]
    assert body["events"][1]["details"] == {"path": "/api/config", "method": "GET"}


def test_nonexistent_alert_returns_404(client: TestClient) -> None:
    """GET and PATCH return 404 when alert_id does not exist."""
    missing_id = uuid4()

    get_resp = client.get(f"/api/v1/alerts/{missing_id}")
    assert get_resp.status_code == 404

    patch_resp = client.patch(
        f"/api/v1/alerts/{missing_id}/status",
        json={"status": "investigating"},
    )
    assert patch_resp.status_code == 404


@pytest.mark.parametrize(
    ("initial_status", "target_status"),
    [
        ("open", "investigating"),
        ("investigating", "resolved"),
        ("investigating", "open"),
        ("open", "resolved"),
    ],
)
def test_valid_alert_status_transitions(
    client: TestClient,
    db_session: Session,
    initial_status: str,
    target_status: str,
) -> None:
    """PATCH /api/v1/alerts/{alert_id}/status applies allowed lifecycle transitions."""
    alert = _seed_alert(db_session, status=initial_status)

    response = client.patch(
        f"/api/v1/alerts/{alert.alert_id}/status",
        json={"status": target_status},
    )

    assert response.status_code == 200
    assert response.json()["status"] == target_status

    db_session.refresh(alert)
    assert alert.status == target_status


@pytest.mark.parametrize(
    ("initial_status", "target_status"),
    [
        ("resolved", "open"),
        ("resolved", "investigating"),
        ("resolved", "resolved"),
        ("open", "open"),
        ("investigating", "investigating"),
    ],
)
def test_invalid_alert_status_transitions_rejected(
    client: TestClient,
    db_session: Session,
    initial_status: str,
    target_status: str,
) -> None:
    """PATCH /api/v1/alerts/{alert_id}/status rejects disallowed transitions with 409."""
    alert = _seed_alert(db_session, status=initial_status)

    response = client.patch(
        f"/api/v1/alerts/{alert.alert_id}/status",
        json={"status": target_status},
    )

    assert response.status_code == 409
    db_session.refresh(alert)
    assert alert.status == initial_status


@pytest.mark.parametrize("bad_status", ["closed", "pending", "OPEN", ""])
def test_invalid_alert_status_value_rejected_with_422(
    client: TestClient, db_session: Session, bad_status: str
) -> None:
    """PATCH /api/v1/alerts/{alert_id}/status rejects invalid status strings with 422."""
    alert = _seed_alert(db_session, status="open")

    response = client.patch(
        f"/api/v1/alerts/{alert.alert_id}/status",
        json={"status": bad_status},
    )

    assert response.status_code == 422
    assert response.json()["error_code"] == "VALIDATION_ERROR"


def test_alert_endpoints_handle_database_errors_safely() -> None:
    """Alert endpoints return sanitized 503/500 responses on SQLAlchemy failures."""
    app = create_app()
    mock_session = MagicMock(spec=Session)

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        mock_session.execute.side_effect = OperationalError(
            "SELECT * FROM alerts", {}, Exception("db down secret_password")
        )
        list_resp = test_client.get("/api/v1/alerts")
        assert list_resp.status_code == 503
        assert "secret_password" not in list_resp.text

        mock_session.execute.side_effect = SQLAlchemyError("read error secret_token")
        detail_resp = test_client.get(f"/api/v1/alerts/{uuid4()}")
        assert detail_resp.status_code == 500
        assert "secret_token" not in detail_resp.text

        existing_alert = Alert(
            rule_id="D001",
            title="Test",
            description="Test",
            honeypot_id="hp-1",
            severity="medium",
            status="open",
            first_seen=datetime(2099, 2, 1, 10, 0, tzinfo=timezone.utc),
            last_seen=datetime(2099, 2, 1, 10, 0, tzinfo=timezone.utc),
        )
        mock_session.execute.side_effect = None
        mock_session.execute.return_value.scalar_one_or_none.return_value = existing_alert
        mock_session.commit.side_effect = SQLAlchemyError("write error secret_pw")
        patch_resp = test_client.patch(
            f"/api/v1/alerts/{existing_alert.alert_id}/status",
            json={"status": "investigating"},
        )
        assert patch_resp.status_code == 500
        assert "secret_pw" not in patch_resp.text
        mock_session.rollback.assert_called_once()

    app.dependency_overrides.clear()
