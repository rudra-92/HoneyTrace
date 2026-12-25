"""Integration tests for automatic detection during event ingestion."""

from __future__ import annotations

import logging
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.detection.engine import DetectionDatabaseError, DetectionEngine
from app.main import create_app
from app.models import Alert, Event, alert_events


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


def test_ingest_sensitive_http_event_triggers_alert_and_preserves_response(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/events returns 201 EventResponse and triggers D001 Alert association."""
    payload = {
        "honeypot_id": "hp-ingest-detect-01",
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T19:30:00Z",
        "source_ip": "203.0.113.101",
        "session_id": "sess-detect-1",
        "severity": "low",
        "threat_indicators": [],
        "details": {"method": "GET", "path": "/admin"},
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    body = response.json()
    event_id = UUID(body["event_id"])
    assert body["honeypot_id"] == "hp-ingest-detect-01"
    assert body["severity"] == "low"
    assert set(body.keys()) == {
        "event_id",
        "honeypot_id",
        "event_type",
        "timestamp_utc",
        "source_ip",
        "session_id",
        "severity",
        "threat_indicators",
        "details",
        "created_at",
    }

    persisted_event = db_session.get(Event, event_id)
    assert persisted_event is not None

    linked_alerts = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == event_id)
        )
        .scalars()
        .all()
    )
    assert len(linked_alerts) == 1
    alert = linked_alerts[0]
    assert alert.rule_id == "D001"
    assert alert.severity == "medium"
    assert alert.status == "open"
    assert alert.event_count == 1
    assert [e.event_id for e in alert.events] == [event_id]


def test_ingest_normal_http_event_triggers_no_alert(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/events with a normal path stores the event with no alert created."""
    payload = {
        "honeypot_id": "hp-ingest-normal-01",
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T19:31:00Z",
        "source_ip": "203.0.113.102",
        "severity": "low",
        "details": {"method": "GET", "path": "/index.html", "status_code": 200},
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    event_id = UUID(response.json()["event_id"])
    assert db_session.get(Event, event_id) is not None

    assoc_rows = db_session.execute(
        select(alert_events).where(alert_events.c.event_id == event_id)
    ).all()
    assert assoc_rows == []


def test_ingest_scan_sequence_triggers_d002_and_links_all_events(
    client: TestClient, db_session: Session
) -> None:
    """Ingesting 10 unusual HTTP path events within 60s creates a D002 alert linked to all 10."""
    base_ts = datetime(2026, 12, 12, 19, 32, tzinfo=timezone.utc)
    ingested_ids: list[UUID] = []

    for i in range(10):
        resp = client.post(
            "/api/v1/events",
            json={
                "honeypot_id": "hp-ingest-scan-01",
                "event_type": "http_request",
                "timestamp_utc": (base_ts + timedelta(seconds=i * 3)).isoformat(),
                "source_ip": "198.51.100.210",
                "severity": "low",
                "details": {"path": f"/probe-{i}"},
            },
        )
        assert resp.status_code == 201
        ingested_ids.append(UUID(resp.json()["event_id"]))

    d002_alerts = list(
        db_session.execute(
            select(Alert).where(
                Alert.honeypot_id == "hp-ingest-scan-01",
                Alert.rule_id == "D002",
            )
        )
        .scalars()
        .all()
    )
    assert len(d002_alerts) == 1
    assert d002_alerts[0].severity == "high"
    assert d002_alerts[0].event_count == 10
    assert {e.event_id for e in d002_alerts[0].events} == set(ingested_ids)


def test_event_remains_stored_when_detection_fails(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """If detection raises after event commit, POST /api/v1/events still returns 201 and keeps the event."""

    def failing_evaluate(self: DetectionEngine, db: Session, event: Event) -> list[object]:
        db.rollback()
        raise DetectionDatabaseError("Simulated detection failure")

    monkeypatch.setattr(DetectionEngine, "evaluate_event", failing_evaluate)

    payload = {
        "honeypot_id": "hp-ingest-detfail-01",
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T19:35:00Z",
        "source_ip": "203.0.113.150",
        "severity": "low",
        "details": {"path": "/admin"},
    }

    with caplog.at_level(logging.ERROR, logger="app.services.event_service"):
        response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    event_id = UUID(response.json()["event_id"])

    persisted_event = db_session.get(Event, event_id)
    assert persisted_event is not None
    assert persisted_event.honeypot_id == "hp-ingest-detfail-01"

    assoc_rows = db_session.execute(
        select(alert_events).where(alert_events.c.event_id == event_id)
    ).all()
    assert assoc_rows == []
    assert any("Detection failed after event" in rec.message for rec in caplog.records)


def test_duplicate_alert_not_created_on_re_evaluation(
    client: TestClient, db_session: Session
) -> None:
    """Re-running detection on an already-alerted ingested event creates no duplicate alert."""
    response = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "hp-ingest-dedup-01",
            "event_type": "http_request",
            "timestamp_utc": "2026-12-12T19:36:00Z",
            "source_ip": "203.0.113.175",
            "severity": "low",
            "details": {"path": "/api/config"},
        },
    )
    assert response.status_code == 201
    event_id = UUID(response.json()["event_id"])

    re_eval_results = DetectionEngine().evaluate_event_by_id(db_session, event_id)
    assert re_eval_results == []

    alerts_for_event = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == event_id)
        )
        .scalars()
        .all()
    )
    assert len(alerts_for_event) == 1
    assert alerts_for_event[0].rule_id == "D001"


def test_ingest_exact_regression_payload_sensitive_path_access_creates_d001_alert(
    client: TestClient, db_session: Session
) -> None:
    """Exact previously failing payload triggers D001 alert and alert_events link on POST."""
    payload = {
        "honeypot_id": "http-honeypot",
        "event_type": "sensitive_path_access",
        "timestamp_utc": "2026-12-12T19:44:41Z",
        "source_ip": "203.0.113.50",
        "severity": "low",
        "details": {"path": "/admin", "method": "GET"},
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    body = response.json()
    event_id = UUID(body["event_id"])
    assert body["honeypot_id"] == "http-honeypot"
    assert body["event_type"] == "sensitive_path_access"
    assert body["severity"] == "low"

    linked_alerts = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == event_id)
        )
        .scalars()
        .all()
    )
    assert len(linked_alerts) == 1
    alert = linked_alerts[0]
    assert alert.rule_id == "D001"
    assert alert.severity == "medium"
    assert alert.status == "open"
    assert alert.honeypot_id == "http-honeypot"
    assert alert.event_count == 1
    assert [e.event_id for e in alert.events] == [event_id]
