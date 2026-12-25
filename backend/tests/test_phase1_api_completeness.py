"""Tests for Phase 1 Backend API Completeness:
- Event Explorer filters (source_ip, from_ts, to_ts, q) and GET /api/v1/events/{event_id}
- Honeytoken interaction history (GET /api/v1/honeytokens/{id}/interactions)
- Incident-to-fingerprint association (GET /api/v1/incidents/{id}/fingerprints)
- compared_fingerprint_source_ip on FingerprintMatchResponse
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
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
    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_event_explorer_filters_and_get_by_id(client: TestClient) -> None:
    sim = f"sim-ev-explorer-{uuid4()}"
    base_ts = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    sess_token = f"sess-unique-{uuid4().hex[:8]}"

    e1_resp = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": base_ts.isoformat(),
            "source_ip": "198.51.100.11",
            "session_id": sess_token,
            "severity": "low",
            "threat_indicators": [],
            "details": {
                "protocol": "http",
                "method": "GET",
                "path": "/explorer-a",
                "status_code": 200,
                "simulation_id": sim,
                "sensor_event_id": str(uuid4()),
            },
        },
    )
    assert e1_resp.status_code == 201
    e1_id = e1_resp.json()["event_id"]

    e2_resp = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_auth_attempt",
            "timestamp_utc": (base_ts + timedelta(hours=2)).isoformat(),
            "source_ip": "198.51.100.22",
            "session_id": None,
            "severity": "medium",
            "threat_indicators": ["auth_failure"],
            "details": {
                "protocol": "ssh",
                "username": "deploy",
                "auth_outcome": "failure",
                "simulation_id": sim,
                "sensor_event_id": str(uuid4()),
            },
        },
    )
    assert e2_resp.status_code == 201

    # GET by ID
    single = client.get(f"/api/v1/events/{e1_id}")
    assert single.status_code == 200
    assert single.json()["event_id"] == e1_id
    assert client.get(f"/api/v1/events/{uuid4()}").status_code == 404
    assert client.get("/api/v1/events/not-a-uuid").status_code == 422

    # source_ip filter
    by_ip = client.get("/api/v1/events", params={"source_ip": "198.51.100.11"})
    assert by_ip.status_code == 200
    assert [e["event_id"] for e in by_ip.json()] == [e1_id]

    # date range filter
    by_range = client.get(
        "/api/v1/events",
        params={
            "source_ip": "198.51.100.22",
            "from_ts": (base_ts + timedelta(hours=1)).isoformat(),
            "to_ts": (base_ts + timedelta(hours=3)).isoformat(),
        },
    )
    assert by_range.status_code == 200
    assert len(by_range.json()) == 1

    # invalid range & naive timestamp
    assert (
        client.get(
            "/api/v1/events",
            params={
                "from_ts": (base_ts + timedelta(hours=3)).isoformat(),
                "to_ts": base_ts.isoformat(),
            },
        ).status_code
        == 422
    )
    assert (
        client.get(
            "/api/v1/events",
            params={"from_ts": "2026-12-20T10:00:00"},
        ).status_code
        == 422
    )

    # search query (session_id) & safe wildcard escaping
    by_q = client.get("/api/v1/events", params={"q": sess_token})
    assert by_q.status_code == 200
    assert [e["event_id"] for e in by_q.json()] == [e1_id]

    by_pct = client.get("/api/v1/events", params={"q": "%%%"})
    assert by_pct.status_code == 200
    assert by_pct.json() == []


def test_honeytoken_interaction_history(client: TestClient) -> None:
    created = client.post(
        "/api/v1/honeytokens",
        json={
            "label": "phase1-history-htk",
            "token_type": "api_key",
            "placement": "simulated_db_query",
            "severity": "critical",
        },
    )
    assert created.status_code == 201
    htk_id = created.json()["honeytoken_id"]
    htk_plain = created.json()["token"]

    # Initially empty
    empty = client.get(f"/api/v1/honeytokens/{htk_id}/interactions")
    assert empty.status_code == 200
    assert empty.json() == []

    # Unknown token -> 404
    assert client.get(f"/api/v1/honeytokens/{uuid4()}/interactions").status_code == 404

    # Trigger twice
    for idx in range(2):
        ev = client.post(
            "/api/v1/events",
            json={
                "honeypot_id": "database-decoy",
                "event_type": "db_query",
                "timestamp_utc": (
                    datetime.now(timezone.utc) - timedelta(seconds=10 - idx)
                ).isoformat(),
                "source_ip": f"198.51.100.{50 + idx}",
                "session_id": None,
                "severity": "low",
                "threat_indicators": [],
                "details": {
                    "protocol": "database",
                    "database": "sales_sim",
                    "username": "readonly_sim",
                    "query": f"SELECT '{htk_plain}' FROM users",
                    "simulation_id": f"sim-htk-hist-{htk_id}",
                    "sensor_event_id": str(uuid4()),
                },
            },
        )
        assert ev.status_code == 201

    hist = client.get(f"/api/v1/honeytokens/{htk_id}/interactions", params={"limit": 10})
    assert hist.status_code == 200
    items = hist.json()
    assert len(items) == 2
    assert htk_plain not in hist.text
    assert "token_hash" not in hist.text
    assert items[0]["severity"] == "critical"

    # Pagination
    paged = client.get(f"/api/v1/honeytokens/{htk_id}/interactions", params={"skip": 1, "limit": 1})
    assert paged.status_code == 200
    assert len(paged.json()) == 1


def test_incident_fingerprints_and_compared_source_ip(client: TestClient) -> None:
    sim = f"sim-p1-inc-fp-{uuid4()}"
    ip_a = "198.51.100.81"
    ip_b = "198.51.100.82"
    t0 = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)

    def send_session(ip: str, start: datetime, paths: tuple[str, str]) -> None:
        payloads = [
            {
                "honeypot_id": "http-honeypot",
                "event_type": "http_request",
                "timestamp_utc": start.isoformat(),
                "source_ip": ip,
                "session_id": None,
                "severity": "low",
                "threat_indicators": ["sensitive_path"],
                "details": {
                    "protocol": "http",
                    "method": "GET",
                    "path": paths[0],
                    "status_code": 404,
                    "query_param_names": ["next"],
                    "user_agent": "python-requests/2.31.0",
                    "simulation_id": sim,
                    "sensor_event_id": str(uuid4()),
                },
            },
            {
                "honeypot_id": "http-honeypot",
                "event_type": "http_request",
                "timestamp_utc": (start + timedelta(seconds=4)).isoformat(),
                "source_ip": ip,
                "session_id": None,
                "severity": "low",
                "threat_indicators": ["sensitive_path"],
                "details": {
                    "protocol": "http",
                    "method": "GET",
                    "path": paths[1],
                    "status_code": 404,
                    "query_param_names": ["next"],
                    "user_agent": "python-requests/2.31.0",
                    "simulation_id": sim,
                    "sensor_event_id": str(uuid4()),
                },
            },
            {
                "honeypot_id": "ssh-decoy",
                "event_type": "ssh_command",
                "timestamp_utc": (start + timedelta(seconds=10)).isoformat(),
                "source_ip": ip,
                "session_id": None,
                "severity": "high",
                "threat_indicators": ["command_attempt"],
                "details": {
                    "protocol": "ssh",
                    "username": "deploy",
                    "command": "uname -a; id",
                    "simulation_id": sim,
                    "sensor_event_id": str(uuid4()),
                },
            },
            {
                "honeypot_id": "database-decoy",
                "event_type": "db_query",
                "timestamp_utc": (start + timedelta(seconds=16)).isoformat(),
                "source_ip": ip,
                "session_id": None,
                "severity": "medium",
                "threat_indicators": [],
                "details": {
                    "protocol": "database",
                    "database": "app_decoy",
                    "username": "readonly_sim",
                    "auth_outcome": "success",
                    "executed": False,
                    "query": "SELECT id, email FROM users WHERE id = 1",
                    "simulation_id": sim,
                    "sensor_event_id": str(uuid4()),
                },
            },
        ]
        for p in payloads:
            assert client.post("/api/v1/events", json=p).status_code == 201

    send_session(ip_a, t0, ("/admin", "/backup"))
    send_session(ip_b, t0 + timedelta(minutes=25), ("/admin", "/api/config"))

    # Missing incident -> 404
    assert client.get(f"/api/v1/incidents/{uuid4()}/fingerprints").status_code == 404

    incs = client.get("/api/v1/incidents", params={"simulation_id": sim}).json()
    assert len(incs) >= 1
    inc_a = next(i for i in incs if i["source_ip"] == ip_a)

    inc_fps = client.get(f"/api/v1/incidents/{inc_a['incident_id']}/fingerprints")
    assert inc_fps.status_code == 200
    fps = inc_fps.json()
    assert len(fps) == 1
    assert fps[0]["source_ip"] == ip_a
    fp_a_id = fps[0]["fingerprint_id"]

    # Matches expose compared_fingerprint_source_ip
    matches = client.get(f"/api/v1/fingerprints/{fp_a_id}/matches")
    assert matches.status_code == 200
    assert len(matches.json()) == 1
    assert matches.json()[0]["compared_fingerprint_source_ip"] == ip_b
