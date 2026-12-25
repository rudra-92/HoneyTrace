"""Integration tests for Step 3B activity windows, Threat Memory comparison, and ingestion safety."""

from __future__ import annotations

import logging
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine, get_session_factory
from app.detection.fingerprinting import SIMILARITY_DISCLAIMER
from app.models import (
    Alert,
    BehavioralFingerprint,
    BehavioralFingerprintEvent,
    Event,
    FingerprintLink,
    Incident,
)
from app.main import create_app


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


def _http_payload(
    *,
    source_ip: str,
    timestamp_utc: datetime,
    path: str = "/admin",
    simulation_id: str | None = None,
    sensor_event_id: str | None = None,
    user_agent: str = "python-requests/2.31.0",
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "http",
        "method": "GET",
        "path": path,
        "status_code": 404,
        "query_param_names": ["next"],
        "user_agent": user_agent,
        "sensor_event_id": sensor_event_id or str(uuid4()),
    }
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": "http-honeypot",
        "event_type": "http_request",
        "timestamp_utc": timestamp_utc.isoformat(),
        "source_ip": source_ip,
        "session_id": None,
        "severity": "low",
        "threat_indicators": ["sensitive_path"],
        "details": details,
    }


def _ssh_payload(
    *,
    source_ip: str,
    timestamp_utc: datetime,
    event_type: str = "ssh_auth_attempt",
    username: str = "root",
    auth_outcome: str = "failure",
    command: str | None = None,
    simulation_id: str | None = None,
    session_id: str | None = None,
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "ssh",
        "username": username,
        "sensor_event_id": str(uuid4()),
    }
    if event_type == "ssh_auth_attempt":
        details["auth_outcome"] = auth_outcome
    if command is not None:
        details["command"] = command
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": "ssh-decoy",
        "event_type": event_type,
        "timestamp_utc": timestamp_utc.isoformat(),
        "source_ip": source_ip,
        "session_id": session_id,
        "severity": "low",
        "threat_indicators": [],
        "details": details,
    }


def _db_payload(
    *,
    source_ip: str,
    timestamp_utc: datetime,
    query: str = "SELECT * FROM users",
    simulation_id: str | None = None,
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "database",
        "database": "honey",
        "username": "dbadmin",
        "auth_outcome": "success",
        "executed": False,
        "query": query,
        "sensor_event_id": str(uuid4()),
    }
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": "database-decoy",
        "event_type": "db_query",
        "timestamp_utc": timestamp_utc.isoformat(),
        "source_ip": source_ip,
        "session_id": None,
        "severity": "low",
        "threat_indicators": [],
        "details": details,
    }


def test_single_protocol_and_cross_protocol_activity_windows(
    client: TestClient, db_session: Session
) -> None:
    t0 = datetime(2099, 12, 1, 10, 0, tzinfo=timezone.utc)

    # 1. HTTP-only window
    sim_http = f"sim-http-only-{uuid4()}"
    for idx, path in enumerate(("/admin", "/.env", "/backup")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip="192.0.2.10", timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_http)).status_code == 201
    fps_http = list(db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_http)).scalars().all())
    assert len(fps_http) == 1
    assert fps_http[0].protocols == ["http"]
    assert fps_http[0].event_count == 3

    # 2. SSH-only window (including missing/varying session_ids grouped by IP + simulation + window)
    sim_ssh = f"sim-ssh-only-{uuid4()}"
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip="192.0.2.11", timestamp_utc=t0, username="root", simulation_id=sim_ssh, session_id=None)).status_code == 201
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip="192.0.2.11", timestamp_utc=t0 + timedelta(seconds=2), username="admin", simulation_id=sim_ssh, session_id="ssh-s1")).status_code == 201
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip="192.0.2.11", timestamp_utc=t0 + timedelta(seconds=4), event_type="ssh_command", command="cat /etc/passwd; id", simulation_id=sim_ssh, session_id="ssh-s2")).status_code == 201
    fps_ssh = list(db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_ssh)).scalars().all())
    assert len(fps_ssh) == 1
    assert fps_ssh[0].protocols == ["ssh"]
    assert fps_ssh[0].event_count == 3

    # 3. Database-only window
    sim_db = f"sim-db-only-{uuid4()}"
    for idx, q in enumerate(("SELECT * FROM users", "SELECT * FROM pg_tables", "DELETE FROM orders")):
        assert client.post("/api/v1/events", json=_db_payload(source_ip="192.0.2.12", timestamp_utc=t0 + timedelta(seconds=idx), query=q, simulation_id=sim_db)).status_code == 201
    fps_db = list(db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_db)).scalars().all())
    assert len(fps_db) == 1
    assert fps_db[0].protocols == ["database"]
    assert fps_db[0].event_count == 3

    # 4. Cross-protocol window including an out-of-order event arrival
    sim_cross = f"sim-cross-{uuid4()}"
    ip_cross = "192.0.2.13"
    assert client.post("/api/v1/events", json=_http_payload(source_ip=ip_cross, timestamp_utc=t0 + timedelta(seconds=10), path="/admin", simulation_id=sim_cross)).status_code == 201
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip=ip_cross, timestamp_utc=t0 + timedelta(seconds=20), event_type="ssh_command", command="uname -a; id", simulation_id=sim_cross)).status_code == 201
    assert client.post("/api/v1/events", json=_db_payload(source_ip=ip_cross, timestamp_utc=t0 + timedelta(seconds=30), query="SELECT * FROM credentials", simulation_id=sim_cross)).status_code == 201
    # Out-of-order HTTP event 5s BEFORE first seen merges into same window!
    assert client.post("/api/v1/events", json=_http_payload(source_ip=ip_cross, timestamp_utc=t0 + timedelta(seconds=5), path="/.env", simulation_id=sim_cross)).status_code == 201

    fps_cross = list(db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_cross)).scalars().all())
    assert len(fps_cross) == 1
    fp = fps_cross[0]
    assert set(fp.protocols) == {"http", "ssh", "database"}
    assert fp.event_count == 4
    assert fp.first_seen == t0 + timedelta(seconds=5)
    assert fp.last_seen == t0 + timedelta(seconds=30)
    # Cross-protocol incident correlation also works untouched
    incidents = list(db_session.execute(select(Incident).where(Incident.simulation_id == sim_cross)).scalars().all())
    assert len(incidents) == 1


def test_different_ips_similar_behavior_linked_without_merging_incidents(
    client: TestClient, db_session: Session
) -> None:
    sim_id = f"sim-multi-ip-{uuid4()}"
    t0 = datetime(2099, 12, 2, 10, 0, tzinfo=timezone.utc)
    ip_a = "192.0.2.20"
    ip_b = "198.51.100.20"

    # Session A on ip_a: HTTP + SSH + DB triggers Incident A
    for idx, path in enumerate(("/admin", "/.env", "/backup", "/wp-admin")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip=ip_a, timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_id)).status_code == 201
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip=ip_a, timestamp_utc=t0 + timedelta(seconds=5), event_type="ssh_command", command="cat /etc/passwd; id", simulation_id=sim_id)).status_code == 201
    assert client.post("/api/v1/events", json=_db_payload(source_ip=ip_a, timestamp_utc=t0 + timedelta(seconds=6), query="SELECT * FROM users", simulation_id=sim_id)).status_code == 201

    # Session B on ip_b 45 minutes later: separate window & separate Incident B, similar behavior
    t1 = t0 + timedelta(minutes=45)
    for idx, path in enumerate(("/admin", "/.env", "/api/config", "/wp-admin")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip=ip_b, timestamp_utc=t1 + timedelta(seconds=idx), path=path, simulation_id=sim_id)).status_code == 201
    assert client.post("/api/v1/events", json=_ssh_payload(source_ip=ip_b, timestamp_utc=t1 + timedelta(seconds=5), event_type="ssh_command", command="cat /etc/shadow; id", simulation_id=sim_id)).status_code == 201
    assert client.post("/api/v1/events", json=_db_payload(source_ip=ip_b, timestamp_utc=t1 + timedelta(seconds=6), query="SELECT * FROM users", simulation_id=sim_id)).status_code == 201

    fps = list(
        db_session.execute(
            select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_id)
        )
        .scalars()
        .all()
    )
    assert len(fps) == 2
    assert {fp.source_ip for fp in fps} == {ip_a, ip_b}
    for fp in fps:
        assert fp.source_ip not in str(fp.feature_vector)

    links = list(
        db_session.execute(
            select(FingerprintLink).where(
                FingerprintLink.fingerprint_id_a.in_([f.fingerprint_id for f in fps])
            )
        )
        .scalars()
        .all()
    )
    assert len(links) == 1
    link = links[0]
    assert link.similarity_score >= 0.70
    assert link.confidence in {"medium", "high"}
    assert "http" in link.matching_dimensions
    assert "ssh" in link.matching_dimensions
    assert "database" in link.matching_dimensions
    assert any(SIMILARITY_DISCLAIMER in reason for reason in link.match_reasons)
    assert link.differences

    # Crucially: two separate IP-based incidents remain unmerged!
    incidents = list(
        db_session.execute(select(Incident).where(Incident.simulation_id == sim_id)).scalars().all()
    )
    assert len(incidents) == 2
    assert {inc.source_ip for inc in incidents} == {ip_a, ip_b}


def test_simulation_isolation_expired_and_insufficient_evidence_exclusions(
    client: TestClient, db_session: Session
) -> None:
    t0 = datetime(2099, 12, 3, 10, 0, tzinfo=timezone.utc)
    sim_a = f"sim-iso-a-{uuid4()}"
    sim_b = f"sim-iso-b-{uuid4()}"

    # Seed same behavior in sim_a and sim_b -> must NOT link across simulations!
    for idx, path in enumerate(("/admin", "/.env", "/backup")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip="192.0.2.30", timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_a)).status_code == 201
        assert client.post("/api/v1/events", json=_http_payload(source_ip="198.51.100.30", timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_b)).status_code == 201

    fp_a = db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_a)).scalar_one()
    fp_b = db_session.execute(select(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_b)).scalar_one()
    links_ab = list(
        db_session.execute(
            select(FingerprintLink).where(
                FingerprintLink.fingerprint_id_a.in_([fp_a.fingerprint_id, fp_b.fingerprint_id])
            )
        )
        .scalars()
        .all()
    )
    assert links_ab == []

    # Mark fp_a expired -> new IP in same simulation must ignore expired fp_a
    fp_a.expires_at = datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc)
    db_session.add(fp_a)
    db_session.commit()

    for idx, path in enumerate(("/admin", "/.env", "/backup")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip="203.0.113.31", timestamp_utc=t0 + timedelta(minutes=20, seconds=idx), path=path, simulation_id=sim_a)).status_code == 201
    assert list(db_session.execute(select(FingerprintLink).where(FingerprintLink.fingerprint_id_a == fp_a.fingerprint_id)).scalars().all()) == []
    assert list(db_session.execute(select(FingerprintLink).where(FingerprintLink.fingerprint_id_b == fp_a.fingerprint_id)).scalars().all()) == []

    # Insufficient evidence (< 3 events) in sim_c produces no links
    sim_c = f"sim-small-{uuid4()}"
    for idx, path in enumerate(("/admin", "/.env", "/backup")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip="192.0.2.35", timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_c)).status_code == 201
    assert client.post("/api/v1/events", json=_http_payload(source_ip="198.51.100.35", timestamp_utc=t0 + timedelta(seconds=10), path="/admin", simulation_id=sim_c)).status_code == 201
    fp_c_small = db_session.execute(
        select(BehavioralFingerprint).where(
            BehavioralFingerprint.simulation_id == sim_c,
            BehavioralFingerprint.source_ip == "198.51.100.35",
        )
    ).scalar_one()
    assert fp_c_small.event_count == 1
    assert list(
        db_session.execute(
            select(FingerprintLink).where(
                (FingerprintLink.fingerprint_id_a == fp_c_small.fingerprint_id)
                | (FingerprintLink.fingerprint_id_b == fp_c_small.fingerprint_id)
            )
        )
        .scalars()
        .all()
    ) == []


def test_duplicate_ingestion_repeated_updates_and_secret_free_features(
    client: TestClient, db_session: Session
) -> None:
    sim_id = f"sim-dup-{uuid4()}"
    t0 = datetime(2099, 12, 4, 10, 0, tzinfo=timezone.utc)
    fake_htk = "htk_sim_" + "e" * 40

    # Baseline IP A
    for idx, path in enumerate(("/admin", "/.env", "/backup")):
        assert client.post("/api/v1/events", json=_http_payload(source_ip="192.0.2.40", timestamp_utc=t0 + timedelta(seconds=idx), path=path, simulation_id=sim_id)).status_code == 201

    # Duplicate sensor_event_id ingestion on IP B + secret values inside inputs
    dup_sensor_id = f"dup-{uuid4()}"
    p1 = _http_payload(
        source_ip="198.51.100.40",
        timestamp_utc=t0 + timedelta(minutes=2),
        path=f"/admin?secret=MyQuerySecret999&htk={fake_htk}",
        simulation_id=sim_id,
        sensor_event_id=dup_sensor_id,
        user_agent="python-requests/2.31.0 Authorization: Bearer SecretBearerXYZ",
    )
    assert client.post("/api/v1/events", json=p1).status_code == 201
    assert client.post("/api/v1/events", json=p1).status_code == 200  # duplicate!

    fp_b = db_session.execute(
        select(BehavioralFingerprint).where(
            BehavioralFingerprint.simulation_id == sim_id,
            BehavioralFingerprint.source_ip == "198.51.100.40",
        )
    ).scalar_one()
    assert fp_b.event_count == 1
    dumped = str(fp_b.feature_vector)
    assert fake_htk not in dumped
    assert "MyQuerySecret999" not in dumped
    assert "SecretBearerXYZ" not in dumped

    # Add two more distinct events -> same fingerprint updates in place & creates 1 link (later updates same link)
    assert client.post("/api/v1/events", json=_http_payload(source_ip="198.51.100.40", timestamp_utc=t0 + timedelta(minutes=2, seconds=2), path="/.env", simulation_id=sim_id)).status_code == 201
    assert client.post("/api/v1/events", json=_http_payload(source_ip="198.51.100.40", timestamp_utc=t0 + timedelta(minutes=2, seconds=4), path="/backup", simulation_id=sim_id)).status_code == 201
    db_session.refresh(fp_b)
    assert fp_b.event_count == 3

    links_before = list(
        db_session.execute(
            select(FingerprintLink).where(
                (FingerprintLink.fingerprint_id_a == fp_b.fingerprint_id)
                | (FingerprintLink.fingerprint_id_b == fp_b.fingerprint_id)
            )
        )
        .scalars()
        .all()
    )
    assert len(links_before) == 1

    # Add a 4th event -> existing link updates cleanly without creating a duplicate row
    assert client.post("/api/v1/events", json=_http_payload(source_ip="198.51.100.40", timestamp_utc=t0 + timedelta(minutes=2, seconds=6), path="/wp-admin", simulation_id=sim_id)).status_code == 201
    links_after = list(
        db_session.execute(
            select(FingerprintLink).where(
                (FingerprintLink.fingerprint_id_a == fp_b.fingerprint_id)
                | (FingerprintLink.fingerprint_id_b == fp_b.fingerprint_id)
            )
        )
        .scalars()
        .all()
    )
    assert len(links_after) == 1
    assert links_after[0].link_id == links_before[0].link_id


def test_fingerprint_and_comparison_failure_isolation(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    t0 = datetime(2099, 12, 5, 10, 0, tzinfo=timezone.utc)
    sim_fail = f"sim-fail-{uuid4()}"

    # 1. Fingerprint persistence failure leaves event and alerts intact
    def boom_window(*args: object, **kwargs: object) -> object:
        raise SQLAlchemyError("simulated window write error secret_db_pw")

    monkeypatch.setattr("app.services.fingerprint_service.update_activity_window_fingerprint", boom_window)
    with caplog.at_level(logging.ERROR):
        resp = client.post(
            "/api/v1/events",
            json=_http_payload(source_ip="192.0.2.60", timestamp_utc=t0, path="/admin", simulation_id=sim_fail),
        )
    assert resp.status_code == 201
    event_id = UUID(resp.json()["event_id"])
    assert db_session.get(Event, event_id) is not None
    assert "secret_db_pw" not in caplog.text

    # 2. Similarity comparison failure leaves both Event AND BehavioralFingerprint intact!
    monkeypatch.undo()

    def boom_compare(*args: object, **kwargs: object) -> object:
        raise RuntimeError("simulated comparison crash secret_token_xyz")

    monkeypatch.setattr("app.services.fingerprint_service.compare_against_threat_memory", boom_compare)
    with caplog.at_level(logging.ERROR):
        resp2 = client.post(
            "/api/v1/events",
            json=_http_payload(source_ip="192.0.2.61", timestamp_utc=t0, path="/backup", simulation_id=sim_fail),
        )
    assert resp2.status_code == 201
    assert db_session.get(Event, UUID(resp2.json()["event_id"])) is not None
    fps_saved = list(
        db_session.execute(
            select(BehavioralFingerprint).where(
                BehavioralFingerprint.simulation_id == sim_fail,
                BehavioralFingerprint.source_ip == "192.0.2.61",
            )
        )
        .scalars()
        .all()
    )
    assert len(fps_saved) == 1
    assert "secret_token_xyz" not in caplog.text


def test_concurrent_event_ingestion_creates_single_activity_window() -> None:
    app = create_app()
    sim_id = f"sim-fp-concurrent-{uuid4()}"
    ip = "203.0.113.210"
    t0 = datetime(2099, 12, 6, 12, 0, tzinfo=timezone.utc)

    payloads = [
        _http_payload(source_ip=ip, timestamp_utc=t0 + timedelta(seconds=0), path="/admin", simulation_id=sim_id),
        _http_payload(source_ip=ip, timestamp_utc=t0 + timedelta(seconds=1), path="/.env", simulation_id=sim_id),
        _ssh_payload(source_ip=ip, timestamp_utc=t0 + timedelta(seconds=2), username="root", simulation_id=sim_id),
        _db_payload(source_ip=ip, timestamp_utc=t0 + timedelta(seconds=3), query="SELECT * FROM users", simulation_id=sim_id),
    ]

    def post_one(body: dict[str, object]) -> int:
        with TestClient(app) as local_client:
            return local_client.post("/api/v1/events", json=body).status_code

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            codes = list(pool.map(post_one, payloads))

        assert all(code == 201 for code in codes)

        with get_session_factory()() as verify_session:
            fps = list(
                verify_session.execute(
                    select(BehavioralFingerprint).where(
                        BehavioralFingerprint.simulation_id == sim_id
                    )
                )
                .scalars()
                .all()
            )
            assert len(fps) == 1
            assert fps[0].event_count == 4
            assert set(fps[0].protocols) == {"http", "ssh", "database"}
            assoc_count = verify_session.execute(
                select(BehavioralFingerprintEvent).where(
                    BehavioralFingerprintEvent.fingerprint_id == fps[0].fingerprint_id
                )
            ).scalars().all()
            assert len(assoc_count) == 4
    finally:
        with get_session_factory()() as cleanup_session:
            cleanup_session.execute(
                delete(BehavioralFingerprint).where(BehavioralFingerprint.simulation_id == sim_id)
            )
            cleanup_session.execute(delete(Incident).where(Incident.simulation_id == sim_id))
            cleanup_session.execute(delete(Alert).where(Alert.source_ip == ip))
            cleanup_session.execute(delete(Event).where(Event.source_ip == ip))
            cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()
