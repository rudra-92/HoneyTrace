"""Controlled end-to-end verification test for cross-IP behavioral fingerprinting and Threat Memory.

Uses the isolated rolled-back PostgreSQL transaction fixture so no synthetic test data
persists in the development database after the test completes.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.detection.fingerprinting import SIMILARITY_DISCLAIMER, _compute_signature_hash
from app.main import create_app
from app.models import BehavioralFingerprint, FingerprintLink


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


def _ingest_multi_protocol_session(
    client: TestClient,
    *,
    source_ip: str,
    simulation_id: str,
    start: datetime,
    http_paths: tuple[str, str],
) -> int:
    """Ingest 5 synthetic multi-protocol events through the normal POST /api/v1/events pipeline."""
    payloads: list[dict[str, object]] = [
        {
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": start.isoformat(),
            "source_ip": source_ip,
            "session_id": None,
            "severity": "low",
            "threat_indicators": ["sensitive_path"],
            "details": {
                "protocol": "http",
                "method": "GET",
                "path": http_paths[0],
                "status_code": 404,
                "query_param_names": ["next"],
                "user_agent": "python-requests/2.31.0",
                "simulation_id": simulation_id,
                "sensor_event_id": str(uuid4()),
            },
        },
        {
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": (start + timedelta(seconds=4)).isoformat(),
            "source_ip": source_ip,
            "session_id": None,
            "severity": "low",
            "threat_indicators": ["sensitive_path"],
            "details": {
                "protocol": "http",
                "method": "GET",
                "path": http_paths[1],
                "status_code": 404,
                "query_param_names": ["next"],
                "user_agent": "python-requests/2.31.0",
                "simulation_id": simulation_id,
                "sensor_event_id": str(uuid4()),
            },
        },
        {
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_auth_attempt",
            "timestamp_utc": (start + timedelta(seconds=10)).isoformat(),
            "source_ip": source_ip,
            "session_id": None,
            "severity": "medium",
            "threat_indicators": ["auth_failure"],
            "details": {
                "protocol": "ssh",
                "username": "deploy",
                "auth_outcome": "failure",
                "simulation_id": simulation_id,
                "sensor_event_id": str(uuid4()),
            },
        },
        {
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_command",
            "timestamp_utc": (start + timedelta(seconds=16)).isoformat(),
            "source_ip": source_ip,
            "session_id": None,
            "severity": "high",
            "threat_indicators": ["command_attempt"],
            "details": {
                "protocol": "ssh",
                "username": "deploy",
                "command": "uname -a; id",
                "simulation_id": simulation_id,
                "sensor_event_id": str(uuid4()),
            },
        },
        {
            "honeypot_id": "database-decoy",
            "event_type": "db_query",
            "timestamp_utc": (start + timedelta(seconds=24)).isoformat(),
            "source_ip": source_ip,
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
                "simulation_id": simulation_id,
                "sensor_event_id": str(uuid4()),
            },
        },
    ]

    for payload in payloads:
        resp = client.post("/api/v1/events", json=payload)
        assert resp.status_code == 201, resp.text
    return len(payloads)


def test_cross_ip_e2e_verification(client: TestClient, db_session: Session) -> None:
    sim_id = "sim-cross-ip-e2e-test"
    sim_isolated = "sim-cross-ip-e2e-isolated"
    ip_a = "198.51.100.10"
    ip_b = "198.51.100.20"
    ip_iso = "198.51.100.30"
    t0 = datetime(2026, 12, 21, 5, 0, 0, tzinfo=timezone.utc)

    count_a = _ingest_multi_protocol_session(
        client,
        source_ip=ip_a,
        simulation_id=sim_id,
        start=t0,
        http_paths=("/admin", "/backup"),
    )
    count_b = _ingest_multi_protocol_session(
        client,
        source_ip=ip_b,
        simulation_id=sim_id,
        start=t0 + timedelta(minutes=25),
        http_paths=("/admin", "/api/config"),
    )
    count_iso = _ingest_multi_protocol_session(
        client,
        source_ip=ip_iso,
        simulation_id=sim_isolated,
        start=t0 + timedelta(minutes=5),
        http_paths=("/admin", "/backup"),
    )
    assert (count_a, count_b, count_iso) == (5, 5, 5)

    # 1. Verify two distinct fingerprints were created for sim_id
    fp_resp = client.get("/api/v1/fingerprints", params={"simulation_id": sim_id})
    assert fp_resp.status_code == 200
    fps = fp_resp.json()
    assert len(fps) == 2

    fp_by_ip = {item["source_ip"]: item for item in fps}
    assert set(fp_by_ip.keys()) == {ip_a, ip_b}
    fp_a_id = fp_by_ip[ip_a]["fingerprint_id"]
    fp_b_id = fp_by_ip[ip_b]["fingerprint_id"]
    assert fp_a_id != fp_b_id
    assert fp_by_ip[ip_a]["simulation_id"] == sim_id
    assert fp_by_ip[ip_b]["simulation_id"] == sim_id
    assert "feature_vector" not in fp_by_ip[ip_a]
    assert "feature_vector" not in fp_by_ip[ip_b]

    # 2. Verify DB-level feature_vector & signature_hash exclude source_ip
    orm_a = db_session.get(BehavioralFingerprint, UUID(fp_a_id))
    orm_b = db_session.get(BehavioralFingerprint, UUID(fp_b_id))
    assert orm_a is not None and orm_b is not None
    orig_vec_a = orm_a.feature_vector
    orig_vec_b = orm_b.feature_vector
    assert ip_a not in str(orig_vec_a) and ip_b not in str(orig_vec_a)
    assert ip_a not in str(orig_vec_b) and ip_b not in str(orig_vec_b)
    assert orm_a.signature_hash == _compute_signature_hash(orig_vec_a)
    assert orm_b.signature_hash == _compute_signature_hash(orig_vec_b)

    # 3. Verify similarity link was generated between A and B
    matches_a_resp = client.get(f"/api/v1/fingerprints/{fp_a_id}/matches")
    assert matches_a_resp.status_code == 200
    matches_a = matches_a_resp.json()
    assert len(matches_a) == 1
    match = matches_a[0]
    link_id = match["link_id"]

    assert match["compared_fingerprint_id"] == fp_b_id
    assert {match["fingerprint_id_a"], match["fingerprint_id_b"]} == {fp_a_id, fp_b_id}
    assert match["similarity_score"] is not None
    assert len(match["matching_dimensions"]) >= 2
    assert len(match["match_reasons"]) >= 1
    assert isinstance(match["differences"], list)
    assert match["confidence"] in {"low", "medium", "high"}
    assert match["disclaimer"] == SIMILARITY_DISCLAIMER
    assert "does not prove" in match["disclaimer"].lower()
    assert match["feedback"] == "unreviewed"

    # 4. Verify cross-simulation isolation
    iso_resp = client.get("/api/v1/fingerprints", params={"simulation_id": sim_isolated})
    assert iso_resp.status_code == 200
    iso_fps = iso_resp.json()
    assert len(iso_fps) == 1
    iso_fp_id = iso_fps[0]["fingerprint_id"]
    iso_matches = client.get(f"/api/v1/fingerprints/{iso_fp_id}/matches")
    assert iso_matches.status_code == 200
    assert iso_matches.json() == []

    # 5. Verify analyst feedback persistence without altering evidence
    p1 = client.patch(
        f"/api/v1/fingerprint-links/{link_id}/feedback",
        json={"feedback": "confirmed_similar_activity"},
    )
    assert p1.status_code == 200
    g1 = client.get(f"/api/v1/fingerprint-links/{link_id}")
    assert g1.status_code == 200
    assert g1.json()["feedback"] == "confirmed_similar_activity"

    p2 = client.patch(
        f"/api/v1/fingerprint-links/{link_id}/feedback",
        json={"feedback": "false_positive"},
    )
    assert p2.status_code == 200
    g2 = client.get(f"/api/v1/fingerprint-links/{link_id}")
    assert g2.status_code == 200
    body2 = g2.json()
    assert body2["feedback"] == "false_positive"
    assert body2["similarity_score"] == match["similarity_score"]
    assert body2["confidence"] == match["confidence"]
    assert body2["matching_dimensions"] == match["matching_dimensions"]
    assert body2["match_reasons"] == match["match_reasons"]
    assert body2["differences"] == match["differences"]
    assert body2["disclaimer"] == SIMILARITY_DISCLAIMER

    # Verify DB feature vectors and fingerprint records remain untouched & unmerged
    db_session.refresh(orm_a)
    db_session.refresh(orm_b)
    assert orm_a.feature_vector == orig_vec_a
    assert orm_b.feature_vector == orig_vec_b
    links = db_session.execute(
        select(FingerprintLink).where(FingerprintLink.link_id == UUID(link_id))
    ).scalars().all()
    assert len(links) == 1

    print(
        f"\nE2E_RESULT sim={sim_id} events={count_a + count_b + count_iso} "
        f"fp_a={fp_a_id} ({ip_a}) fp_b={fp_b_id} ({ip_b}) "
        f"score={match['similarity_score']} confidence={match['confidence']} "
        f"dims={match['matching_dimensions']} "
        f"reasons={match['match_reasons']} "
        f"differences={match['differences']} "
        f"feedback_transitions=unreviewed->confirmed_similar_activity->false_positive "
        f"isolated_fp={iso_fp_id} isolated_matches=0"
    )
