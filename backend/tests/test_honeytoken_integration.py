"""End-to-end tests for Step 3B honeytoken triggers, HTK001 alerts, correlation, and evidence."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_honeytoken
from app.database.connection import (
    dispose_engine,
    get_db,
    get_engine,
    get_session_factory,
)
from app.detection.detectors.honeytoken_detector import (
    REDACTED_HONEYTOKEN,
    HoneytokenDetectionResult,
    HoneytokenDetector,
    HoneytokenMatch,
)
from app.main import create_app
from app.models import Alert, Event, Honeytoken, Incident, alert_events
from app.repositories.honeytoken_repository import get_honeytoken_by_id
from app.schemas.honeytoken import HoneytokenCreate
from app.services.evidence_service import collect_incident_evidence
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


def test_first_repeated_and_multiple_honeytoken_triggers_and_critical_alerts(
    client: TestClient,
    db_session: Session,
) -> None:
    """First, repeated, and multi-sensor interactions update trigger_count and create HTK001 alerts."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="Decoy Prod API Token",
            token_type="api_key",
            placement="http-honeypot:/api/config",
            severity="high",
        ),
    )
    tok_hash = hash_honeytoken(tok.token)
    t0 = datetime(2026, 12, 16, 16, 0, tzinfo=timezone.utc)

    # 1. First trigger (active -> triggered, trigger_count=1)
    r1 = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": t0.isoformat(),
            "source_ip": "203.0.113.110",
            "severity": "low",
            "details": {
                "protocol": "http",
                "sensor_event_id": str(uuid4()),
                "method": "GET",
                "path": f"/api/v1/keys/{tok.token}",
            },
        },
    )
    assert r1.status_code == 201
    ev1_id = UUID(r1.json()["event_id"])

    row_after_1 = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert row_after_1 is not None
    assert row_after_1.status == "triggered"
    assert row_after_1.trigger_count == 1
    assert row_after_1.last_triggered_at == t0

    # Critical alert immediately visible via Alerts API without needing an Incident
    alerts_resp = client.get("/api/v1/alerts", params={"rule_id": "HTK001", "source_ip": "203.0.113.110"})
    assert alerts_resp.status_code == 200
    alerts_list = alerts_resp.json()
    assert len(alerts_list) == 1
    alert_item = alerts_list[0]
    assert alert_item["rule_id"] == "HTK001"
    assert alert_item["severity"] == "critical"
    assert "Honeytoken Interaction Detected" in alert_item["title"]
    assert str(tok.honeytoken_id) in alert_item["description"]
    assert tok.label in alert_item["description"]
    assert tok.token_type in alert_item["description"]
    assert tok.token_hint in alert_item["description"]
    assert "details.path" in alert_item["description"]
    assert tok.token not in alert_item["description"]
    assert tok_hash not in alert_item["description"]

    # Alert detail includes the triggering event (redacted)
    detail_resp = client.get(f"/api/v1/alerts/{alert_item['alert_id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["events"][0]["event_id"] == str(ev1_id)
    assert tok.token not in detail_resp.text
    assert tok_hash not in detail_resp.text

    # Single-honeypot honeytoken alert must NOT artificially create an Incident
    incidents_resp = client.get("/api/v1/incidents", params={"source_ip": "203.0.113.110"})
    assert incidents_resp.status_code == 200
    assert incidents_resp.json() == []

    # 2. Repeated interaction on same honeypot (status stays 'triggered', trigger_count=2)
    t1 = t0 + timedelta(seconds=20)
    r2 = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": t1.isoformat(),
            "source_ip": "203.0.113.111",
            "severity": "low",
            "details": {
                "protocol": "http",
                "sensor_event_id": str(uuid4()),
                "method": "GET",
                "path": "/home",
                "user_agent": f"Agent/{tok.token}",
            },
        },
    )
    assert r2.status_code == 201

    row_after_2 = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert row_after_2 is not None
    assert row_after_2.status == "triggered"
    assert row_after_2.trigger_count == 2
    assert row_after_2.last_triggered_at == t1

    # 3. Third interaction via SSH command (trigger_count=3)
    t2 = t0 + timedelta(seconds=40)
    r3 = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_command",
            "timestamp_utc": t2.isoformat(),
            "source_ip": "203.0.113.112",
            "severity": "low",
            "details": {
                "protocol": "ssh",
                "sensor_event_id": str(uuid4()),
                "username": "ops",
                "command": f"curl -u {tok.token}:x http://10.0.0.2",
            },
        },
    )
    assert r3.status_code == 201

    row_after_3 = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert row_after_3 is not None
    assert row_after_3.status == "triggered"
    assert row_after_3.trigger_count == 3
    assert row_after_3.last_triggered_at == t2


def test_revoked_token_interaction_never_reactivates_or_alerts(
    client: TestClient,
    db_session: Session,
) -> None:
    """Interacting with a revoked honeytoken redacts input without incrementing or alerting."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Revoked Token", token_type="jwt", placement="ssh"),
    )
    revoke_honeytoken(db_session, tok.honeytoken_id)

    resp = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_auth_attempt",
            "timestamp_utc": "2026-12-16T16:10:00Z",
            "source_ip": "203.0.113.115",
            "severity": "low",
            "details": {
                "protocol": "ssh",
                "sensor_event_id": str(uuid4()),
                "username": tok.token,
                "auth_outcome": "failure",
            },
        },
    )
    assert resp.status_code == 201
    event_id = UUID(resp.json()["event_id"])
    assert tok.token not in resp.text
    assert resp.json()["details"]["username"] == REDACTED_HONEYTOKEN

    row = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert row is not None
    assert row.status == "revoked"
    assert row.trigger_count == 0
    assert row.last_triggered_at is None

    htk_alerts = list(
        db_session.execute(
            select(Alert)
            .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
            .where(alert_events.c.event_id == event_id, Alert.rule_id == "HTK001")
        )
        .scalars()
        .all()
    )
    assert htk_alerts == []


def test_duplicate_sensor_event_idempotent_trigger_and_alert(
    client: TestClient,
    db_session: Session,
) -> None:
    """Re-ingesting the same sensor_event_id does not re-increment trigger_count or duplicate HTK001."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Idem Token", token_type="api_key", placement="database-decoy"),
    )
    payload = {
        "honeypot_id": "database-decoy",
        "event_type": "db_query",
        "timestamp_utc": "2026-12-16T16:20:00Z",
        "source_ip": "203.0.113.120",
        "severity": "low",
        "details": {
            "protocol": "database",
            "sensor_event_id": str(uuid4()),
            "database": "sales_sim",
            "username": "analyst",
            "query": f"SELECT * FROM orders WHERE token='{tok.token}';",
            "executed": False,
        },
    }

    r1 = client.post("/api/v1/events", json=payload)
    r2 = client.post("/api/v1/events", json=payload)
    assert r1.status_code == 201
    assert r2.status_code == 200
    assert r1.json()["event_id"] == r2.json()["event_id"]

    row = get_honeytoken_by_id(db_session, tok.honeytoken_id)
    assert row is not None
    assert row.trigger_count == 1
    assert row.status == "triggered"

    htk_alerts = list(
        db_session.execute(
            select(Alert).where(
                Alert.rule_id == "HTK001",
                Alert.source_ip == "203.0.113.120",
            )
        )
        .scalars()
        .all()
    )
    assert len(htk_alerts) == 1


def test_concurrent_duplicate_honeytoken_ingestion_has_single_trigger_and_alert() -> None:
    """Concurrent identical sensor events trigger the honeytoken and create HTK001 exactly once."""
    get_settings.cache_clear()
    dispose_engine()
    app = create_app()
    unique_hp = f"hp-htk-conc-{uuid4().hex[:8]}"
    sensor_event_id = str(uuid4())
    token_id: UUID | None = None
    plaintext_token = ""

    try:
        with get_session_factory()() as seed_session:
            created_tok = create_honeytoken(
                seed_session,
                HoneytokenCreate(
                    label="Concurrent HTK Token",
                    token_type="api_key",
                    placement=unique_hp,
                    severity="critical",
                ),
            )
            token_id = created_tok.honeytoken_id
            plaintext_token = created_tok.token

        payload = {
            "honeypot_id": unique_hp,
            "event_type": "http_request",
            "timestamp_utc": "2026-12-16T16:30:00Z",
            "source_ip": "198.51.100.130",
            "severity": "low",
            "details": {
                "protocol": "http",
                "sensor_event_id": sensor_event_id,
                "method": "GET",
                "path": f"/api/{plaintext_token}",
            },
        }

        def _send_once() -> tuple[int, str]:
            with TestClient(app) as local_client:
                res = local_client.post("/api/v1/events", json=payload)
                return res.status_code, res.json()["event_id"]

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(lambda _: _send_once(), range(5)))

        statuses = [code for code, _ in results]
        event_ids = {ev_id for _, ev_id in results}
        assert statuses.count(201) == 1
        assert statuses.count(200) == 4
        assert len(event_ids) == 1

        with get_session_factory()() as verify_session:
            tok_row = get_honeytoken_by_id(verify_session, token_id)
            assert tok_row is not None
            assert tok_row.trigger_count == 1
            assert tok_row.status == "triggered"

            alerts = list(
                verify_session.execute(
                    select(Alert).where(
                        Alert.honeypot_id == unique_hp,
                        Alert.rule_id == "HTK001",
                    )
                )
                .scalars()
                .all()
            )
            assert len(alerts) == 1
            assert alerts[0].severity == "critical"

            ev_row = verify_session.get(Event, UUID(next(iter(event_ids))))
            assert ev_row is not None
            assert plaintext_token not in str(ev_row.details)
            assert REDACTED_HONEYTOKEN in ev_row.details["path"]
    finally:
        with get_session_factory()() as cleanup_session:
            cleanup_session.execute(delete(Alert).where(Alert.honeypot_id == unique_hp))
            cleanup_session.execute(delete(Event).where(Event.honeypot_id == unique_hp))
            if token_id is not None:
                cleanup_session.execute(
                    delete(Honeytoken).where(Honeytoken.honeytoken_id == token_id)
                )
            cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()


def test_direct_concurrent_process_detection_on_same_event_id_is_idempotent() -> None:
    """Advisory lock in process_detection prevents double trigger/alert on identical event_id."""
    get_settings.cache_clear()
    dispose_engine()
    unique_hp = f"hp-htk-lock-{uuid4().hex[:8]}"
    token_id: UUID | None = None
    event_id: UUID | None = None

    try:
        with get_session_factory()() as seed_session:
            created_tok = create_honeytoken(
                seed_session,
                HoneytokenCreate(label="Lock Test", token_type="api_key", placement=unique_hp),
            )
            token_id = created_tok.honeytoken_id
            ev = Event(
                honeypot_id=unique_hp,
                event_type="http_request",
                timestamp_utc=datetime(2026, 12, 16, 16, 35, tzinfo=timezone.utc),
                source_ip="198.51.100.131",
                severity="low",
                details={"path": f"/api/{REDACTED_HONEYTOKEN}"},
            )
            seed_session.add(ev)
            seed_session.commit()
            event_id = ev.event_id
            det_result = HoneytokenDetectionResult(
                detected=True,
                matches=(
                    HoneytokenMatch(
                        honeytoken_id=created_tok.honeytoken_id,
                        label=created_tok.label,
                        token_type=created_tok.token_type,
                        token_hint=created_tok.token_hint,
                        placement=created_tok.placement,
                        status=created_tok.status,
                        severity=created_tok.severity,
                        source_field="details.path",
                    ),
                ),
            )

        def _run_process(_: int) -> UUID | None:
            detector = HoneytokenDetector()
            with get_session_factory()() as worker_session:
                ev_obj = worker_session.get(Event, event_id)
                assert ev_obj is not None
                created_alert = detector.process_detection(worker_session, ev_obj, det_result)
                return created_alert.alert_id if created_alert is not None else None

        with ThreadPoolExecutor(max_workers=4) as pool:
            created_ids = [aid for aid in pool.map(_run_process, range(4)) if aid is not None]

        assert len(created_ids) == 1
        with get_session_factory()() as verify_session:
            tok_row = get_honeytoken_by_id(verify_session, token_id)
            assert tok_row is not None
            assert tok_row.trigger_count == 1
    finally:
        with get_session_factory()() as cleanup_session:
            cleanup_session.execute(delete(Alert).where(Alert.honeypot_id == unique_hp))
            if event_id is not None:
                cleanup_session.execute(delete(Event).where(Event.event_id == event_id))
            if token_id is not None:
                cleanup_session.execute(
                    delete(Honeytoken).where(Honeytoken.honeytoken_id == token_id)
                )
            cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()


def test_multi_honeypot_correlation_and_evidence_collection_without_secrets(
    client: TestClient,
    db_session: Session,
) -> None:
    """Honeytoken alert correlates across honeypots into critical Incident with secret-free evidence."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(
            label="Correlated Canary Key",
            token_type="api_key",
            placement="http-honeypot:/api/config",
            severity="critical",
        ),
    )
    tok_hash = hash_honeytoken(tok.token)
    sim_id = f"sim-htk-corr-{uuid4().hex[:8]}"
    ip = "127.0.0.1"
    t0 = datetime(2026, 12, 16, 16, 40, tzinfo=timezone.utc)

    # 1. HTTP honeytoken interaction -> HTK001 critical alert, NO incident yet (1 honeypot)
    r_http = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "http-honeypot",
            "event_type": "http_request",
            "timestamp_utc": t0.isoformat(),
            "source_ip": ip,
            "severity": "low",
            "details": {
                "protocol": "http",
                "sensor_event_id": str(uuid4()),
                "simulation_id": sim_id,
                "method": "GET",
                "path": f"/api/keys/{tok.token}",
            },
        },
    )
    assert r_http.status_code == 201
    assert client.get("/api/v1/incidents", params={"simulation_id": sim_id}).json() == []

    # 2. SSH suspicious command on 2nd honeypot -> correlates into 1 critical Incident
    r_ssh = client.post(
        "/api/v1/events",
        json={
            "honeypot_id": "ssh-decoy",
            "event_type": "ssh_command",
            "timestamp_utc": (t0 + timedelta(minutes=2)).isoformat(),
            "source_ip": ip,
            "severity": "low",
            "details": {
                "protocol": "ssh",
                "sensor_event_id": str(uuid4()),
                "simulation_id": sim_id,
                "username": "analyst",
                "command": "cat /etc/passwd",
            },
        },
    )
    assert r_ssh.status_code == 201

    inc_list = client.get("/api/v1/incidents", params={"simulation_id": sim_id}).json()
    assert len(inc_list) == 1
    inc = inc_list[0]
    incident_id = UUID(inc["incident_id"])
    assert inc["severity"] == "critical"
    assert inc["honeypot_ids"] == ["http-honeypot", "ssh-decoy"]
    assert inc["alert_count"] == 2

    # 3. Collect evidence package and confirm HTK001 metadata is present without secrets/hashes
    evidence = collect_incident_evidence(db_session, incident_id)
    evidence_json = evidence.model_dump_json()

    assert tok.token not in evidence_json
    assert tok_hash not in evidence_json
    assert evidence.incident.severity == "critical"

    htk_evidence_alerts = [a for a in evidence.alerts if a.rule_id == "HTK001"]
    assert len(htk_evidence_alerts) == 1
    htk_ev_alert = htk_evidence_alerts[0]
    assert htk_ev_alert.severity == "critical"
    assert str(tok.honeytoken_id) in htk_ev_alert.description
    assert tok.label in htk_evidence_alerts[0].description
    assert tok.token_type in htk_ev_alert.description
    assert tok.token_hint in htk_ev_alert.description
    assert "details.path" in htk_ev_alert.description

    http_timeline = [ev for ev in evidence.timeline if ev.honeypot_id == "http-honeypot"]
    assert len(http_timeline) == 1
    assert REDACTED_HONEYTOKEN in http_timeline[0].observed_details["path"]
    assert "HTK001" in http_timeline[0].linked_rule_ids


def test_trigger_processing_failure_does_not_fail_event_ingestion(
    client: TestClient,
    db_session: Session,
) -> None:
    """If post-commit trigger/alert processing fails, the redacted Event remains stored."""
    tok = create_honeytoken(
        db_session,
        HoneytokenCreate(label="Err Isolation", token_type="api_key", placement="http"),
    )
    with patch.object(
        HoneytokenDetector,
        "process_detection",
        side_effect=SQLAlchemyError("trigger_failure_secret"),
    ):
        resp = client.post(
            "/api/v1/events",
            json={
                "honeypot_id": "http-honeypot",
                "event_type": "http_request",
                "timestamp_utc": "2026-12-16T16:50:00Z",
                "source_ip": "203.0.113.140",
                "severity": "low",
                "details": {
                    "protocol": "http",
                    "sensor_event_id": str(uuid4()),
                    "method": "GET",
                    "path": f"/api/{tok.token}",
                },
            },
        )

    assert resp.status_code == 201
    assert tok.token not in resp.text
    event_id = UUID(resp.json()["event_id"])
    persisted = db_session.get(Event, event_id)
    assert persisted is not None
    assert persisted.details["path"] == f"/api/{REDACTED_HONEYTOKEN}"
