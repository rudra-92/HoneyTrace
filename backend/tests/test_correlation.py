"""Tests for Phase 3 Step 2 cross-honeypot event and alert correlation."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import (
    dispose_engine,
    get_db,
    get_engine,
    get_session_factory,
)
from app.detection.correlator import CorrelationEngine, calculate_incident_severity
from app.main import create_app
from app.models import Alert, Event, Incident, incident_alerts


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


def _http_event_payload(
    *,
    source_ip: str = "203.0.113.10",
    timestamp_utc: str = "2026-12-12T21:00:00Z",
    path: str = "/admin",
    simulation_id: str | None = None,
    honeypot_id: str = "http-honeypot",
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "http",
        "sensor_event_id": str(uuid4()),
        "method": "GET",
        "path": path,
    }
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": honeypot_id,
        "event_type": "http_request",
        "timestamp_utc": timestamp_utc,
        "source_ip": source_ip,
        "severity": "low",
        "details": details,
    }


def _ssh_cmd_payload(
    *,
    source_ip: str = "203.0.113.10",
    timestamp_utc: str = "2026-12-12T21:02:00Z",
    command: str = "cat /etc/passwd",
    simulation_id: str | None = None,
    honeypot_id: str = "ssh-decoy",
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "ssh",
        "sensor_event_id": str(uuid4()),
        "username": "analyst",
        "auth_outcome": "success",
        "command": command,
    }
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": honeypot_id,
        "event_type": "ssh_command",
        "timestamp_utc": timestamp_utc,
        "source_ip": source_ip,
        "session_id": str(uuid4()),
        "severity": "low",
        "details": details,
    }


def _db_query_payload(
    *,
    source_ip: str = "203.0.113.10",
    timestamp_utc: str = "2026-12-12T21:04:00Z",
    query: str = "SELECT * FROM users;",
    simulation_id: str | None = None,
    honeypot_id: str = "database-decoy",
) -> dict[str, object]:
    details: dict[str, object] = {
        "protocol": "database",
        "sensor_event_id": str(uuid4()),
        "database": "sales_sim",
        "query": query,
        "executed": False,
    }
    if simulation_id is not None:
        details["simulation_id"] = simulation_id
    return {
        "honeypot_id": honeypot_id,
        "event_type": "db_query",
        "timestamp_utc": timestamp_utc,
        "source_ip": source_ip,
        "session_id": str(uuid4()),
        "severity": "low",
        "details": details,
    }


def _incidents_for_ip(db_session: Session, source_ip: str) -> list[Incident]:
    return list(
        db_session.execute(
            select(Incident)
            .where(Incident.source_ip == source_ip)
            .order_by(Incident.created_at.asc())
        )
        .scalars()
        .all()
    )


def test_http_plus_ssh_correlation(client: TestClient, db_session: Session) -> None:
    """HTTP + SSH alerts from the same IP within 10 minutes create one Incident."""
    ip = "203.0.113.11"
    assert client.post("/api/v1/events", json=_http_event_payload(source_ip=ip)).status_code == 201
    assert _incidents_for_ip(db_session, ip) == []

    assert client.post("/api/v1/events", json=_ssh_cmd_payload(source_ip=ip)).status_code == 201

    incidents = _incidents_for_ip(db_session, ip)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.honeypot_ids == ["http-honeypot", "ssh-decoy"]
    assert inc.alert_count == 2
    assert inc.severity == "medium"
    assert inc.status == "open"
    assert {a.rule_id for a in inc.alerts} == {"D001", "S002"}


def test_http_plus_database_correlation(client: TestClient, db_session: Session) -> None:
    """HTTP + Database alerts from the same IP within 10 minutes create one Incident."""
    ip = "203.0.113.12"
    assert client.post("/api/v1/events", json=_http_event_payload(source_ip=ip)).status_code == 201
    assert (
        client.post(
            "/api/v1/events",
            json=_db_query_payload(source_ip=ip, query="DROP TABLE mock_orders;"),
        ).status_code
        == 201
    )

    incidents = _incidents_for_ip(db_session, ip)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.honeypot_ids == ["database-decoy", "http-honeypot"]
    assert inc.alert_count == 2
    assert inc.severity == "high"  # medium (D001) + high (DB002) -> high


def test_ssh_plus_database_correlation(client: TestClient, db_session: Session) -> None:
    """SSH + Database alerts from the same IP within 10 minutes create one Incident."""
    ip = "203.0.113.13"
    assert client.post("/api/v1/events", json=_ssh_cmd_payload(source_ip=ip)).status_code == 201
    assert client.post("/api/v1/events", json=_db_query_payload(source_ip=ip)).status_code == 201

    incidents = _incidents_for_ip(db_session, ip)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.honeypot_ids == ["database-decoy", "ssh-decoy"]
    assert inc.alert_count == 2
    assert inc.severity == "medium"


def test_all_three_honeypots_correlate_and_update_existing_incident(
    client: TestClient, db_session: Session
) -> None:
    """A third honeypot alert updates the existing active incident rather than duplicating."""
    ip = "203.0.113.14"
    t0 = datetime(2026, 12, 12, 21, 0, tzinfo=timezone.utc)

    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip=ip, timestamp_utc=t0.isoformat()),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(
                source_ip=ip,
                timestamp_utc=(t0 + timedelta(minutes=2)).isoformat(),
            ),
        ).status_code
        == 201
    )

    incidents_mid = _incidents_for_ip(db_session, ip)
    assert len(incidents_mid) == 1
    first_incident_id = incidents_mid[0].incident_id
    assert incidents_mid[0].severity == "medium"

    # Third honeypot arrives 4 minutes later within window
    t3 = t0 + timedelta(minutes=4)
    assert (
        client.post(
            "/api/v1/events",
            json=_db_query_payload(source_ip=ip, timestamp_utc=t3.isoformat()),
        ).status_code
        == 201
    )

    incidents_after = _incidents_for_ip(db_session, ip)
    assert len(incidents_after) == 1
    inc = incidents_after[0]
    assert inc.incident_id == first_incident_id
    assert inc.honeypot_ids == ["database-decoy", "http-honeypot", "ssh-decoy"]
    assert inc.alert_count == 3
    assert inc.last_seen == t3
    assert inc.severity == "medium"


def test_same_honeypot_alone_does_not_create_incident(
    client: TestClient, db_session: Session
) -> None:
    """Multiple alerts on the same honeypot never create a cross-honeypot incident."""
    ip = "203.0.113.15"
    for path in ("/admin", "/backup", "/api/config"):
        assert (
            client.post(
                "/api/v1/events",
                json=_http_event_payload(source_ip=ip, path=path),
            ).status_code
            == 201
        )

    assert _incidents_for_ip(db_session, ip) == []


def test_loopback_without_simulation_id_excluded_and_simulations_isolated(
    client: TestClient, db_session: Session
) -> None:
    """127.0.0.1 without simulation_id is excluded; distinct simulation_ids stay separate."""
    # 1. Loopback without simulation_id -> no incident
    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip="127.0.0.1", simulation_id=None),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(source_ip="127.0.0.1", simulation_id=None),
        ).status_code
        == 201
    )
    assert (
        db_session.execute(
            select(Incident).where(
                Incident.source_ip == "127.0.0.1",
                Incident.simulation_id.is_(None),
            )
        )
        .scalars()
        .all()
        == []
    )

    # 2. Two distinct simulation_ids on 127.0.0.1 -> two isolated incidents
    sim_a = f"sim-iso-a-{uuid4()}"
    sim_b = f"sim-iso-b-{uuid4()}"
    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip="127.0.0.1", simulation_id=sim_a),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(source_ip="127.0.0.1", simulation_id=sim_a),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip="127.0.0.1", simulation_id=sim_b),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_db_query_payload(source_ip="127.0.0.1", simulation_id=sim_b),
        ).status_code
        == 201
    )

    inc_a = list(
        db_session.execute(select(Incident).where(Incident.simulation_id == sim_a))
        .scalars()
        .all()
    )
    inc_b = list(
        db_session.execute(select(Incident).where(Incident.simulation_id == sim_b))
        .scalars()
        .all()
    )
    assert len(inc_a) == 1
    assert len(inc_b) == 1
    assert inc_a[0].honeypot_ids == ["http-honeypot", "ssh-decoy"]
    assert inc_b[0].honeypot_ids == ["database-decoy", "http-honeypot"]


def test_events_outside_correlation_window_are_excluded(
    client: TestClient, db_session: Session
) -> None:
    """Alerts more than 10 minutes apart do not correlate into an Incident."""
    ip = "203.0.113.16"
    t0 = datetime(2026, 12, 12, 18, 0, tzinfo=timezone.utc)
    t_later = t0 + timedelta(minutes=11)

    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip=ip, timestamp_utc=t0.isoformat()),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(source_ip=ip, timestamp_utc=t_later.isoformat()),
        ).status_code
        == 201
    )

    assert _incidents_for_ip(db_session, ip) == []


def test_old_active_incident_does_not_block_new_incident(
    client: TestClient, db_session: Session
) -> None:
    """An old open incident outside the 10-minute window does not block a new incident."""
    ip = "203.0.113.17"
    t_old = datetime(2026, 12, 12, 16, 0, tzinfo=timezone.utc)
    t_new = t_old + timedelta(minutes=30)

    # Old incident left open
    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip=ip, timestamp_utc=t_old.isoformat()),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(
                source_ip=ip,
                timestamp_utc=(t_old + timedelta(minutes=1)).isoformat(),
            ),
        ).status_code
        == 201
    )

    # New unrelated cross-honeypot activity 30 minutes later
    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip=ip, timestamp_utc=t_new.isoformat()),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_db_query_payload(
                source_ip=ip,
                timestamp_utc=(t_new + timedelta(minutes=1)).isoformat(),
            ),
        ).status_code
        == 201
    )

    incidents = _incidents_for_ip(db_session, ip)
    assert len(incidents) == 2
    assert incidents[0].status == "open"
    assert incidents[1].status == "open"
    assert incidents[0].incident_id != incidents[1].incident_id


def test_resolved_incident_is_not_automatically_reopened(
    client: TestClient, db_session: Session
) -> None:
    """Resolved incidents remain resolved even if a new alert arrives within 10 minutes."""
    ip = "203.0.113.18"
    t0 = datetime(2026, 12, 12, 21, 10, tzinfo=timezone.utc)

    assert (
        client.post(
            "/api/v1/events",
            json=_http_event_payload(source_ip=ip, timestamp_utc=t0.isoformat()),
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/events",
            json=_ssh_cmd_payload(
                source_ip=ip,
                timestamp_utc=(t0 + timedelta(minutes=1)).isoformat(),
            ),
        ).status_code
        == 201
    )

    incidents = _incidents_for_ip(db_session, ip)
    assert len(incidents) == 1
    inc = incidents[0]

    resolve_resp = client.patch(
        f"/api/v1/incidents/{inc.incident_id}/status",
        json={"status": "resolved"},
    )
    assert resolve_resp.status_code == 200
    assert resolve_resp.json()["status"] == "resolved"

    # New alert from 3rd honeypot 2 minutes later must NOT reopen resolved incident
    assert (
        client.post(
            "/api/v1/events",
            json=_db_query_payload(
                source_ip=ip,
                timestamp_utc=(t0 + timedelta(minutes=2)).isoformat(),
            ),
        ).status_code
        == 201
    )

    db_session.refresh(inc)
    assert inc.status == "resolved"
    assert inc.alert_count == 2
    assert len(_incidents_for_ip(db_session, ip)) == 1


def _make_alert(
    *,
    rule_id: str,
    honeypot_id: str,
    source_ip: str,
    severity: str,
    ts: datetime,
) -> Alert:
    return Alert(
        rule_id=rule_id,
        title=f"{rule_id} Alert",
        description=f"{rule_id} on {honeypot_id}",
        honeypot_id=honeypot_id,
        source_ip=source_ip,
        severity=severity,
        first_seen=ts,
        last_seen=ts,
    )


def test_incident_severity_equals_highest_alert_and_never_decreases(
    db_session: Session,
) -> None:
    """Incident severity equals the highest alert severity and never downgrades."""
    ts = datetime(2026, 12, 12, 21, 20, tzinfo=timezone.utc)
    a_med = _make_alert(
        rule_id="D001",
        honeypot_id="http-honeypot",
        source_ip="203.0.113.19",
        severity="medium",
        ts=ts,
    )
    a_high = _make_alert(
        rule_id="DB002",
        honeypot_id="database-decoy",
        source_ip="203.0.113.19",
        severity="high",
        ts=ts + timedelta(seconds=10),
    )
    a_crit = _make_alert(
        rule_id="S001",
        honeypot_id="ssh-decoy",
        source_ip="203.0.113.19",
        severity="critical",
        ts=ts + timedelta(seconds=20),
    )
    a_low = _make_alert(
        rule_id="D001",
        honeypot_id="http-honeypot",
        source_ip="203.0.113.19",
        severity="low",
        ts=ts + timedelta(seconds=30),
    )
    db_session.add_all([a_med, a_high])
    db_session.commit()

    correlator = CorrelationEngine()
    # Medium + High across two honeypots -> High incident
    inc1 = correlator.correlate_alerts(db_session, [a_med, a_high])
    assert inc1 is not None
    assert inc1.severity == "high"

    # Adding a Critical alert escalates severity to Critical
    db_session.add(a_crit)
    db_session.commit()
    inc2 = correlator.correlate_alerts(db_session, [a_crit])
    assert inc2 is not None
    assert inc2.incident_id == inc1.incident_id
    assert inc2.severity == "critical"

    # Adding a Low alert does not downgrade existing Critical severity
    db_session.add(a_low)
    db_session.commit()
    inc3 = correlator.correlate_alerts(db_session, [a_low])
    assert inc3 is not None
    assert inc3.incident_id == inc1.incident_id
    assert inc3.severity == "critical"

    # Direct checks for no-downgrade invariant
    assert calculate_incident_severity([a_med], existing_severity="critical") == "critical"
    assert calculate_incident_severity([a_low], existing_severity="high") == "high"


def test_incident_severity_rules_across_multiple_honeypots(
    db_session: Session,
) -> None:
    """Multiple honeypots must not independently escalate incident severity."""
    ts = datetime(2026, 12, 12, 21, 25, tzinfo=timezone.utc)
    correlator = CorrelationEngine()

    # 1. Medium + High alerts across two honeypots -> High
    assert (
        calculate_incident_severity(
            [
                _make_alert(
                    rule_id="D001",
                    honeypot_id="http-honeypot",
                    source_ip="203.0.113.21",
                    severity="medium",
                    ts=ts,
                ),
                _make_alert(
                    rule_id="S001",
                    honeypot_id="ssh-decoy",
                    source_ip="203.0.113.21",
                    severity="high",
                    ts=ts + timedelta(seconds=5),
                ),
            ]
        )
        == "high"
    )

    # 2. High alerts across three honeypots -> High (not Critical)
    high_three = [
        _make_alert(
            rule_id="D002",
            honeypot_id="http-honeypot",
            source_ip="203.0.113.22",
            severity="high",
            ts=ts,
        ),
        _make_alert(
            rule_id="S001",
            honeypot_id="ssh-decoy",
            source_ip="203.0.113.22",
            severity="high",
            ts=ts + timedelta(seconds=5),
        ),
        _make_alert(
            rule_id="DB002",
            honeypot_id="database-decoy",
            source_ip="203.0.113.22",
            severity="high",
            ts=ts + timedelta(seconds=10),
        ),
    ]
    db_session.add_all(high_three)
    db_session.commit()
    inc_high = correlator.correlate_alerts(db_session, high_three)
    assert inc_high is not None
    assert inc_high.honeypot_ids == ["database-decoy", "http-honeypot", "ssh-decoy"]
    assert inc_high.severity == "high"

    # 3. Critical alert across two honeypots -> Critical
    crit_two = [
        _make_alert(
            rule_id="D001",
            honeypot_id="http-honeypot",
            source_ip="203.0.113.23",
            severity="critical",
            ts=ts,
        ),
        _make_alert(
            rule_id="S002",
            honeypot_id="ssh-decoy",
            source_ip="203.0.113.23",
            severity="low",
            ts=ts + timedelta(seconds=5),
        ),
    ]
    db_session.add_all(crit_two)
    db_session.commit()
    inc_crit = correlator.correlate_alerts(db_session, crit_two)
    assert inc_crit is not None
    assert inc_crit.severity == "critical"

    # 4. Existing Critical incident must not downgrade when a Medium alert arrives
    med_third = _make_alert(
        rule_id="DB001",
        honeypot_id="database-decoy",
        source_ip="203.0.113.23",
        severity="medium",
        ts=ts + timedelta(seconds=15),
    )
    db_session.add(med_third)
    db_session.commit()
    inc_crit_updated = correlator.correlate_alerts(db_session, [med_third])
    assert inc_crit_updated is not None
    assert inc_crit_updated.incident_id == inc_crit.incident_id
    assert inc_crit_updated.severity == "critical"

    # 5. Multiple honeypots with Low/Medium alerts must not escalate to High or Critical
    low_med_three = [
        _make_alert(
            rule_id="D001",
            honeypot_id="http-honeypot",
            source_ip="203.0.113.24",
            severity="low",
            ts=ts,
        ),
        _make_alert(
            rule_id="S002",
            honeypot_id="ssh-decoy",
            source_ip="203.0.113.24",
            severity="low",
            ts=ts + timedelta(seconds=5),
        ),
        _make_alert(
            rule_id="DB001",
            honeypot_id="database-decoy",
            source_ip="203.0.113.24",
            severity="medium",
            ts=ts + timedelta(seconds=10),
        ),
    ]
    assert calculate_incident_severity(low_med_three) == "medium"


def test_concurrent_correlation_does_not_create_duplicate_incidents() -> None:
    """Concurrent multi-honeypot ingestion produces exactly one Incident via advisory lock."""
    get_settings.cache_clear()
    dispose_engine()
    app = create_app()
    ip = f"198.51.100.{int(uuid4().int % 200) + 10}"
    sim_id = f"sim-conc-inc-{uuid4()}"
    t0 = datetime(2026, 12, 12, 21, 30, tzinfo=timezone.utc)

    payloads = [
        _http_event_payload(
            source_ip=ip,
            timestamp_utc=t0.isoformat(),
            simulation_id=sim_id,
        ),
        _ssh_cmd_payload(
            source_ip=ip,
            timestamp_utc=(t0 + timedelta(seconds=5)).isoformat(),
            simulation_id=sim_id,
        ),
        _db_query_payload(
            source_ip=ip,
            timestamp_utc=(t0 + timedelta(seconds=10)).isoformat(),
            simulation_id=sim_id,
        ),
    ]

    def post_payload(body: dict[str, object]) -> int:
        with TestClient(app) as local_client:
            return local_client.post("/api/v1/events", json=body).status_code

    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            statuses = list(pool.map(post_payload, payloads))

        assert all(code == 201 for code in statuses)

        with get_session_factory()() as verify_session:
            incidents = list(
                verify_session.execute(
                    select(Incident).where(Incident.simulation_id == sim_id)
                )
                .scalars()
                .all()
            )
            assert len(incidents) == 1
            assert incidents[0].honeypot_ids == [
                "database-decoy",
                "http-honeypot",
                "ssh-decoy",
            ]
            assert incidents[0].alert_count == 3
    finally:
        with get_session_factory()() as cleanup_session:
            cleanup_session.execute(
                delete(Incident).where(Incident.simulation_id == sim_id)
            )
            cleanup_session.execute(
                delete(Alert).where(
                    Alert.source_ip == ip,
                    Alert.first_seen == t0,
                )
            )
            cleanup_session.execute(
                delete(Alert).where(Alert.source_ip == ip)
            )
            cleanup_session.execute(
                delete(Event).where(Event.source_ip == ip)
            )
            cleanup_session.commit()
        dispose_engine()
        get_settings.cache_clear()
