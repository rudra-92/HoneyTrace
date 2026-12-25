"""Tests for server-side event ingestion idempotency and concurrent duplicate safety."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import (
    dispose_engine,
    get_db,
    get_engine,
    get_session_factory,
)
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


def test_repeated_sensor_event_returns_consistent_response_without_duplicate_row(
    client: TestClient, db_session: Session
) -> None:
    """Repeated POST with the same (honeypot_id, details.sensor_event_id) is idempotent."""
    sensor_event_id = str(uuid4())
    payload = {
        "honeypot_id": "http-honeypot",
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T20:30:00Z",
        "source_ip": "203.0.113.45",
        "severity": "low",
        "details": {
            "protocol": "http",
            "sensor_event_id": sensor_event_id,
            "path": "/admin",
            "method": "GET",
        },
    }

    first = client.post("/api/v1/events", json=payload)
    second = client.post("/api/v1/events", json=payload)

    assert first.status_code == 201
    assert second.status_code == 200
    assert first.json()["event_id"] == second.json()["event_id"]
    assert first.json()["created_at"] == second.json()["created_at"]
    assert first.json() == second.json()

    stored = list(
        db_session.execute(
            select(Event).where(
                Event.honeypot_id == "http-honeypot",
                Event.details.op("->>")("sensor_event_id") == sensor_event_id,
            )
        )
        .scalars()
        .all()
    )
    assert len(stored) == 1


def test_same_sensor_event_id_allowed_across_different_honeypots(
    client: TestClient, db_session: Session
) -> None:
    """Idempotency is scoped by (honeypot_id, details.sensor_event_id)."""
    shared_sensor_id = str(uuid4())
    base = {
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T20:31:00Z",
        "source_ip": "203.0.113.46",
        "severity": "low",
        "details": {"sensor_event_id": shared_sensor_id, "path": "/"},
    }

    res_a = client.post("/api/v1/events", json={**base, "honeypot_id": "hp-idem-a"})
    res_b = client.post("/api/v1/events", json={**base, "honeypot_id": "hp-idem-b"})

    assert res_a.status_code == 201
    assert res_b.status_code == 201
    assert res_a.json()["event_id"] != res_b.json()["event_id"]


def test_events_without_sensor_event_id_are_not_deduplicated(
    client: TestClient,
) -> None:
    """Events lacking details.sensor_event_id continue to ingest normally."""
    payload = {
        "honeypot_id": "hp-no-sensor-id",
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T20:32:00Z",
        "source_ip": "203.0.113.47",
        "severity": "low",
        "details": {"path": "/"},
    }

    r1 = client.post("/api/v1/events", json=payload)
    r2 = client.post("/api/v1/events", json=payload)

    assert r1.status_code == 201
    assert r2.status_code == 201
    assert r1.json()["event_id"] != r2.json()["event_id"]


def test_database_unique_index_enforces_sensor_event_uniqueness(
    db_session: Session,
) -> None:
    """PostgreSQL unique partial index rejects duplicate (honeypot_id, sensor_event_id) inserts."""
    assert "uq_events_honeypot_sensor_event_id" in {
        idx.name for idx in Event.__table__.indexes
    }

    sensor_id = str(uuid4())
    ts = datetime(2026, 12, 12, 20, 33, tzinfo=timezone.utc)
    e1 = Event(
        honeypot_id="hp-unique-idx",
        event_type="http_request",
        timestamp_utc=ts,
        source_ip="203.0.113.48",
        severity="low",
        details={"sensor_event_id": sensor_id},
    )
    e2 = Event(
        honeypot_id="hp-unique-idx",
        event_type="http_request",
        timestamp_utc=ts,
        source_ip="203.0.113.48",
        severity="low",
        details={"sensor_event_id": sensor_id},
    )
    db_session.add(e1)
    db_session.commit()

    savepoint = db_session.begin_nested()
    db_session.add(e2)
    with pytest.raises(IntegrityError):
        db_session.flush()
    savepoint.rollback()


def test_concurrent_duplicate_ingestion_produces_single_row() -> None:
    """Concurrent POST requests with identical (honeypot_id, sensor_event_id) store 1 row."""
    get_settings.cache_clear()
    dispose_engine()
    app = create_app()
    unique_honeypot = f"hp-conc-{uuid4()}"
    sensor_event_id = str(uuid4())
    payload = {
        "honeypot_id": unique_honeypot,
        "event_type": "http_request",
        "timestamp_utc": "2026-12-12T20:34:00Z",
        "source_ip": "203.0.113.49",
        "severity": "low",
        "details": {
            "protocol": "http",
            "sensor_event_id": sensor_event_id,
            "path": "/admin",
            "method": "GET",
        },
    }

    def send_once() -> tuple[int, str]:
        with TestClient(app) as local_client:
            resp = local_client.post("/api/v1/events", json=payload)
            return resp.status_code, resp.json()["event_id"]

    try:
        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(lambda _: send_once(), range(5)))

        statuses = [status_code for status_code, _ in results]
        returned_ids = {event_id for _, event_id in results}

        assert all(code in (200, 201) for code in statuses)
        assert statuses.count(201) == 1
        assert statuses.count(200) == 4
        assert len(returned_ids) == 1

        with get_session_factory()() as verify_session:
            rows = list(
                verify_session.execute(
                    select(Event).where(Event.honeypot_id == unique_honeypot)
                )
                .scalars()
                .all()
            )
            assert len(rows) == 1
            assert str(rows[0].event_id) == next(iter(returned_ids))
    finally:
        with get_session_factory()() as cleanup_session:
            cleanup_session.execute(
                delete(Alert).where(Alert.honeypot_id == unique_honeypot)
            )
            cleanup_session.execute(
                delete(Event).where(Event.honeypot_id == unique_honeypot)
            )
            cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()
