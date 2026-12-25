"""Tests for Phase 6 Honeypot Health Monitoring backend foundation."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.config import ConfigurationError, Settings, get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app
from app.models import SensorHealth
from app.services.sensor_service import compute_sensor_status


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated PostgreSQL session wrapped in a rolled-back transaction.

    Resets seeded sensor_health rows inside the savepoint so tests are completely
    independent of execution order and any committed data in the dev database,
    while rolling back all changes on teardown.
    """
    get_settings.cache_clear()
    engine = get_engine()
    connection = engine.connect()
    outer_transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        session.execute(
            update(SensorHealth)
            .where(SensorHealth.sensor_id.in_(("http-honeypot", "ssh-decoy", "database-decoy")))
            .values(
                last_heartbeat_at=None,
                last_event_at=None,
                total_events_received=0,
                last_successful_forward_at=None,
                consecutive_forwarding_failures=None,
                pending_event_count=None,
            )
        )
        session.commit()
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


@pytest.fixture()
def sensor_tokens() -> dict[str, str]:
    settings = get_settings()
    return {
        "http-honeypot": settings.sensor_heartbeat_token_http,
        "ssh-decoy": settings.sensor_heartbeat_token_ssh,
        "database-decoy": settings.sensor_heartbeat_token_database,
    }


def _http_event_payload(sensor_event_id: str | None = None) -> dict[str, object]:
    return {
        "honeypot_id": "http-honeypot",
        "event_type": "http_request",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_ip": "198.51.100.77",
        "session_id": None,
        "severity": "low",
        "threat_indicators": [],
        "details": {
            "protocol": "http",
            "method": "GET",
            "path": "/health-test",
            "status_code": 200,
            "simulation_id": "sim-sensor-health-test",
            "sensor_event_id": sensor_event_id or str(uuid4()),
        },
    }


def test_list_sensors_health_includes_canonical_seeded_sensors(client: TestClient) -> None:
    resp = client.get("/api/v1/sensors/health")
    assert resp.status_code == 200
    items = resp.json()
    ids = {item["sensor_id"] for item in items}
    assert {"http-honeypot", "ssh-decoy", "database-decoy"}.issubset(ids)

    by_id = {item["sensor_id"]: item for item in items}
    assert by_id["http-honeypot"]["protocol"] == "http"
    assert by_id["http-honeypot"]["port"] == 8001
    assert by_id["ssh-decoy"]["protocol"] == "ssh"
    assert by_id["ssh-decoy"]["port"] == 2222
    assert by_id["database-decoy"]["protocol"] == "database"
    assert by_id["database-decoy"]["port"] == 8002
    assert by_id["http-honeypot"]["status"] == "unknown"
    assert by_id["http-honeypot"]["total_events_received"] == 0


def test_unknown_sensor_returns_404(client: TestClient, sensor_tokens: dict[str, str]) -> None:
    get_resp = client.get("/api/v1/sensors/nonexistent-sensor/health")
    assert get_resp.status_code == 404

    hb_resp = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "nonexistent-sensor", "protocol": "http"},
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert hb_resp.status_code == 404


def test_heartbeat_authentication_missing_and_invalid_return_401(client: TestClient) -> None:
    missing = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
    )
    assert missing.status_code == 401

    invalid = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
        headers={"X-Sensor-Token": "wrong-token-value-12345"},
    )
    assert invalid.status_code == 401


def test_per_sensor_credential_isolation(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    http_token = sensor_tokens["http-honeypot"]

    # HTTP credential authenticates HTTP sensor
    ok_http = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
        headers={"X-Sensor-Token": http_token},
    )
    assert ok_http.status_code == 200
    assert ok_http.json()["sensor_id"] == "http-honeypot"
    assert ok_http.json()["status"] == "online"

    # HTTP credential MUST NOT authenticate SSH sensor
    deny_ssh = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "ssh-decoy", "protocol": "ssh"},
        headers={"X-Sensor-Token": http_token},
    )
    assert deny_ssh.status_code == 401

    # HTTP credential MUST NOT authenticate database sensor
    deny_db = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "database-decoy", "protocol": "database"},
        headers={"X-Sensor-Token": http_token},
    )
    assert deny_db.status_code == 401

    # SSH and Database credentials authenticate their respective sensors only
    assert (
        client.post(
            "/api/v1/sensors/heartbeat",
            json={"sensor_id": "ssh-decoy", "protocol": "ssh"},
            headers={"X-Sensor-Token": sensor_tokens["ssh-decoy"]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/sensors/heartbeat",
            json={"sensor_id": "database-decoy", "protocol": "database"},
            headers={"X-Sensor-Token": sensor_tokens["database-decoy"]},
        ).status_code
        == 200
    )


def test_settings_require_distinct_per_sensor_tokens_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            database_url="postgresql+psycopg://user:pass@localhost:5432/honeytrace",
            sensor_heartbeat_token_http="duplicate-token-value-123456",
            sensor_heartbeat_token_ssh="duplicate-token-value-123456",
            sensor_heartbeat_token_database="unique-db-token-value-123456",
        )

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/honeytrace")
    monkeypatch.setenv("HONEYTOKEN_HMAC_SECRET", "prod-honeytoken-secret-1234567890")
    monkeypatch.setenv("SENSOR_HEARTBEAT_TOKEN_HTTP", "prod-http-token-1234567890")
    monkeypatch.delenv("SENSOR_HEARTBEAT_TOKEN_SSH", raising=False)
    monkeypatch.setenv("SENSOR_HEARTBEAT_TOKEN_DATABASE", "prod-db-token-1234567890")
    with pytest.raises(ConfigurationError, match="SENSOR_HEARTBEAT_TOKEN_SSH"):
        Settings.from_env()


def test_valid_and_repeated_heartbeat_records_utc_timestamp(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    first = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "ssh-decoy",
            "protocol": "ssh",
            "consecutive_forwarding_failures": 2,
        },
        headers={"X-Sensor-Token": sensor_tokens["ssh-decoy"]},
    )
    assert first.status_code == 200
    body1 = first.json()
    assert body1["sensor_id"] == "ssh-decoy"
    assert body1["status"] == "online"
    assert body1["consecutive_forwarding_failures"] == 2
    assert body1["last_heartbeat_at"] is not None
    ts1 = datetime.fromisoformat(body1["last_heartbeat_at"])
    assert ts1.tzinfo is not None
    assert ts1.utcoffset() == timedelta(0)

    second = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "ssh-decoy",
            "protocol": "ssh",
            "consecutive_forwarding_failures": 0,
        },
        headers={"X-Sensor-Token": sensor_tokens["ssh-decoy"]},
    )
    assert second.status_code == 200
    body2 = second.json()
    ts2 = datetime.fromisoformat(body2["last_heartbeat_at"])
    assert ts2 >= ts1
    assert body2["status"] == "online"
    assert body2["consecutive_forwarding_failures"] == 0


def test_invalid_sensor_protocol_or_spoofed_fields_rejected(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    mismatch = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "ssh-decoy", "protocol": "http"},
        headers={"X-Sensor-Token": sensor_tokens["ssh-decoy"]},
    )
    assert mismatch.status_code == 422

    spoofed_status = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http", "status": "online"},
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert spoofed_status.status_code == 422

    spoofed_count = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "total_events_received": 9999,
        },
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert spoofed_count.status_code == 422

    spoofed_ts = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "last_heartbeat_at": "2026-01-01T00:00:00+00:00",
        },
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert spoofed_ts.status_code == 422


def test_compute_sensor_status_online_offline_unknown() -> None:
    now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)

    status_unknown, elapsed_unknown = compute_sensor_status(None, now_utc=now, timeout_seconds=60)
    assert status_unknown == "unknown"
    assert elapsed_unknown is None

    status_online, elapsed_online = compute_sensor_status(
        now - timedelta(seconds=30), now_utc=now, timeout_seconds=60
    )
    assert status_online == "online"
    assert elapsed_online == 30.0

    status_boundary, elapsed_boundary = compute_sensor_status(
        now - timedelta(seconds=60), now_utc=now, timeout_seconds=60
    )
    assert status_boundary == "online"
    assert elapsed_boundary == 60.0

    status_offline, elapsed_offline = compute_sensor_status(
        now - timedelta(seconds=61), now_utc=now, timeout_seconds=60
    )
    assert status_offline == "offline"
    assert elapsed_offline == 61.0


def test_offline_status_via_health_api(client: TestClient, db_session: Session) -> None:
    stale_ts = datetime.now(timezone.utc) - timedelta(seconds=120)
    db_session.execute(
        update(SensorHealth)
        .where(SensorHealth.sensor_id == "database-decoy")
        .values(last_heartbeat_at=stale_ts)
    )
    db_session.commit()

    resp = client.get("/api/v1/sensors/database-decoy/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "offline"
    assert body["seconds_since_heartbeat"] >= 119.0


def test_event_ingestion_updates_health_without_touching_heartbeat_or_duplicates(
    client: TestClient, db_session: Session
) -> None:
    before = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert before["total_events_received"] == 0
    assert before["last_heartbeat_at"] is None
    assert before["last_event_at"] is None

    sensor_event_id = str(uuid4())
    payload = _http_event_payload(sensor_event_id)

    first = client.post("/api/v1/events", json=payload)
    assert first.status_code == 201

    after_first = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert after_first["total_events_received"] == 1
    assert after_first["last_event_at"] is not None
    # Event ingestion must never spoof heartbeat liveness OR forwarding telemetry
    assert after_first["last_successful_forward_at"] is None
    assert after_first["consecutive_forwarding_failures"] is None
    assert after_first["last_heartbeat_at"] is None
    assert after_first["status"] == "unknown"

    # Duplicate event ingestion must NOT inflate total_events_received
    duplicate = client.post("/api/v1/events", json=payload)
    assert duplicate.status_code == 200

    after_dup = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert after_dup["total_events_received"] == 1
    assert after_dup["last_event_at"] == after_first["last_event_at"]

    # Failed event ingestion must NOT update health counters
    invalid_ev = client.post("/api/v1/events", json={"honeypot_id": "http-honeypot"})
    assert invalid_ev.status_code == 422

    after_invalid = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert after_invalid["total_events_received"] == 1


def test_health_update_failure_does_not_break_event_ingestion(client: TestClient) -> None:
    with patch(
        "app.services.event_service.record_event_sensor_health",
        side_effect=RuntimeError("simulated health update outage"),
    ):
        resp = client.post("/api/v1/events", json=_http_event_payload())
    assert resp.status_code == 201


def test_forwarding_telemetry_null_vs_zero_and_preservation(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    # Initial state: missing telemetry is None (distinct from genuine 0)
    initial = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert initial["last_successful_forward_at"] is None
    assert initial["consecutive_forwarding_failures"] is None

    # Heartbeat WITHOUT forwarding telemetry (legacy client) must keep both None
    legacy_hb = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert legacy_hb.status_code == 200
    assert legacy_hb.json()["last_successful_forward_at"] is None
    assert legacy_hb.json()["consecutive_forwarding_failures"] is None

    # Genuine zero-failure telemetry report with valid UTC forward timestamp
    fwd_ts = datetime.now(timezone.utc) - timedelta(seconds=10)
    zero_hb = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "consecutive_forwarding_failures": 0,
            "last_successful_forward_at": fwd_ts.isoformat(),
        },
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert zero_hb.status_code == 200
    zero_body = zero_hb.json()
    assert zero_body["consecutive_forwarding_failures"] == 0
    assert zero_body["last_successful_forward_at"] is not None
    parsed_fwd = datetime.fromisoformat(zero_body["last_successful_forward_at"])
    assert parsed_fwd.utcoffset() == timedelta(0)

    # Positive failure count updates cleanly
    fail_hb = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "consecutive_forwarding_failures": 3,
        },
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert fail_hb.status_code == 200
    assert fail_hb.json()["consecutive_forwarding_failures"] == 3
    # Omitted last_successful_forward_at must NOT be cleared
    assert fail_hb.json()["last_successful_forward_at"] == zero_body["last_successful_forward_at"]

    # Older client omitting both fields must NOT reset previously reported metrics
    omitted_hb = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
        headers={"X-Sensor-Token": sensor_tokens["http-honeypot"]},
    )
    assert omitted_hb.status_code == 200
    assert omitted_hb.json()["consecutive_forwarding_failures"] == 3
    assert omitted_hb.json()["last_successful_forward_at"] == zero_body["last_successful_forward_at"]


def test_forwarding_telemetry_validation_rejects_invalid_values(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    headers = {"X-Sensor-Token": sensor_tokens["http-honeypot"]}

    negative = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "consecutive_forwarding_failures": -1,
        },
        headers=headers,
    )
    assert negative.status_code == 422

    naive_ts = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "last_successful_forward_at": "2026-12-21T05:00:00",
        },
        headers=headers,
    )
    assert naive_ts.status_code == 422

    future_ts = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    future_resp = client.post(
        "/api/v1/sensors/heartbeat",
        json={
            "sensor_id": "http-honeypot",
            "protocol": "http",
            "last_successful_forward_at": future_ts,
        },
        headers=headers,
    )
    assert future_resp.status_code == 422


def test_pending_event_count_null_vs_zero_positive_and_validation(
    client: TestClient, sensor_tokens: dict[str, str]
) -> None:
    headers = {"X-Sensor-Token": sensor_tokens["http-honeypot"]}

    # Initial state: null (not yet reported)
    initial = client.get("/api/v1/sensors/http-honeypot/health").json()
    assert initial["pending_event_count"] is None

    # Genuine 0 report
    r0 = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http", "pending_event_count": 0},
        headers=headers,
    )
    assert r0.status_code == 200
    assert r0.json()["pending_event_count"] == 0

    # Positive pending count
    r5 = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http", "pending_event_count": 5},
        headers=headers,
    )
    assert r5.status_code == 200
    assert r5.json()["pending_event_count"] == 5

    # Omitted field preserves previous value (backward compatibility)
    r_omit = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http"},
        headers=headers,
    )
    assert r_omit.status_code == 200
    assert r_omit.json()["pending_event_count"] == 5

    # Negative count rejected
    r_neg = client.post(
        "/api/v1/sensors/heartbeat",
        json={"sensor_id": "http-honeypot", "protocol": "http", "pending_event_count": -1},
        headers=headers,
    )
    assert r_neg.status_code == 422
