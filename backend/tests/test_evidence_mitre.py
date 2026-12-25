"""Tests for Step 3 MITRE ATT&CK integration in Incident Evidence Collection."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.models import Alert, Event, Incident
from app.schemas import EvidenceAlert, EvidenceMitreSummaryEntry
from app.services.evidence_service import EvidenceCollectionLimits, collect_incident_evidence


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


def _make_event(
    *,
    honeypot_id: str,
    event_type: str,
    timestamp_utc: datetime,
    source_ip: str = "203.0.113.70",
    severity: str = "low",
    threat_indicators: list[str] | None = None,
    details: dict | None = None,
) -> Event:
    return Event(
        honeypot_id=honeypot_id,
        event_type=event_type,
        timestamp_utc=timestamp_utc,
        source_ip=source_ip,
        severity=severity,
        threat_indicators=threat_indicators or [],
        details=details or {},
    )


def _make_alert(
    *,
    rule_id: str,
    title: str,
    honeypot_id: str,
    severity: str,
    events: list[Event],
    source_ip: str = "203.0.113.70",
    created_at: datetime | None = None,
) -> Alert:
    first_seen = min(ev.timestamp_utc for ev in events)
    last_seen = max(ev.timestamp_utc for ev in events)
    alert = Alert(
        rule_id=rule_id,
        title=title,
        description=f"{title} observed on {honeypot_id}.",
        honeypot_id=honeypot_id,
        source_ip=source_ip,
        severity=severity,
        status="open",
        event_count=len(events),
        first_seen=first_seen,
        last_seen=last_seen,
        created_at=created_at or last_seen,
    )
    alert.events = events
    return alert


def _seed_incident(
    db_session: Session,
    *,
    alerts: list[Alert],
    source_ip: str = "203.0.113.70",
    severity: str = "critical",
    simulation_id: str = "sim-mitre-evidence",
) -> Incident:
    honeypot_ids = sorted({alert.honeypot_id for alert in alerts})
    incident = Incident(
        title=f"Cross-Honeypot Activity from {source_ip}",
        description="Correlated multi-honeypot security incident.",
        severity=severity,
        status="open",
        source_ip=source_ip,
        simulation_id=simulation_id,
        honeypot_ids=honeypot_ids,
        alert_count=len(alerts),
        first_seen=min(a.first_seen for a in alerts),
        last_seen=max(a.last_seen for a in alerts),
    )
    incident.alerts = alerts
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)
    return incident


def test_evidence_alert_includes_mitre_and_unmapped_and_tripwire_classifications(
    db_session: Session,
) -> None:
    """Mapped rules, unmapped rules, and HTK001 retain distinct, deterministic MITRE states."""
    t0 = datetime(2099, 8, 1, 10, 0, tzinfo=timezone.utc)
    ev_d001 = _make_event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0,
        details={"method": "GET", "path": "/admin"},
    )
    ev_d002 = _make_event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0 + timedelta(seconds=10),
        details={"method": "GET", "path": "/hidden"},
    )
    ev_s001 = _make_event(
        honeypot_id="ssh-decoy",
        event_type="ssh_login_failed",
        timestamp_utc=t0 + timedelta(seconds=20),
        details={"username": "admin", "auth_outcome": "failed"},
    )
    ev_s002 = _make_event(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        timestamp_utc=t0 + timedelta(seconds=30),
        details={"username": "root", "command": "cat /etc/passwd; id"},
    )
    ev_db001 = _make_event(
        honeypot_id="database-decoy",
        event_type="db_query",
        timestamp_utc=t0 + timedelta(seconds=40),
        details={"database": "honey", "query": "SELECT * FROM users"},
    )
    ev_db002 = _make_event(
        honeypot_id="database-decoy",
        event_type="db_query",
        timestamp_utc=t0 + timedelta(seconds=50),
        details={"database": "honey", "query": "DROP TABLE orders"},
    )
    ev_htk = _make_event(
        honeypot_id="database-decoy",
        event_type="db_query",
        timestamp_utc=t0 + timedelta(seconds=60),
        details={"username": "[REDACTED_HONEYTOKEN]", "query": "SELECT 1"},
    )

    alerts = [
        _make_alert(rule_id="D001", title="Sensitive Path", honeypot_id="http-honeypot", severity="medium", events=[ev_d001], created_at=t0),
        _make_alert(rule_id="D002", title="HTTP Scan", honeypot_id="http-honeypot", severity="high", events=[ev_d002], created_at=t0 + timedelta(seconds=10)),
        _make_alert(rule_id="S001", title="SSH Brute Force", honeypot_id="ssh-decoy", severity="medium", events=[ev_s001], created_at=t0 + timedelta(seconds=20)),
        _make_alert(rule_id="S002", title="SSH Command", honeypot_id="ssh-decoy", severity="high", events=[ev_s002], created_at=t0 + timedelta(seconds=30)),
        _make_alert(rule_id="DB001", title="Sensitive SQL", honeypot_id="database-decoy", severity="medium", events=[ev_db001], created_at=t0 + timedelta(seconds=40)),
        _make_alert(rule_id="DB002", title="Destructive SQL", honeypot_id="database-decoy", severity="high", events=[ev_db002], created_at=t0 + timedelta(seconds=50)),
        _make_alert(rule_id="HTK001", title="Honeytoken Interaction", honeypot_id="database-decoy", severity="critical", events=[ev_htk], created_at=t0 + timedelta(seconds=60)),
    ]
    incident = _seed_incident(db_session, alerts=alerts)

    package = collect_incident_evidence(db_session, incident.incident_id)
    by_rule = {alert.rule_id: alert for alert in package.alerts}

    assert set(by_rule.keys()) == {"D001", "D002", "S001", "S002", "DB001", "DB002", "HTK001"}

    assert by_rule["D002"].mitre_classification == "attack_behavior"
    assert by_rule["D002"].mitre_mappings[0].technique_id == "T1595.003"
    assert by_rule["D002"].mitre_mappings[0].mapping_status == "suspected"
    assert by_rule["D002"].unmapped_reason is None

    assert by_rule["S001"].mitre_classification == "attack_behavior"
    assert by_rule["S001"].mitre_mappings[0].technique_id == "T1110"
    assert by_rule["S001"].mitre_mappings[0].mapping_status == "suspected"

    assert by_rule["S002"].mitre_classification == "attack_behavior"
    assert by_rule["S002"].mitre_mappings[0].technique_id == "T1059.004"
    assert by_rule["S002"].mitre_mappings[0].mapping_status == "suspected"

    for unmapped_id in ("D001", "DB001", "DB002"):
        assert by_rule[unmapped_id].mitre_mappings == []
        assert by_rule[unmapped_id].mitre_classification == "unmapped_insufficient_evidence"
        assert by_rule[unmapped_id].unmapped_reason
        assert by_rule[unmapped_id].analytical_note is None

    assert by_rule["HTK001"].mitre_mappings == []
    assert by_rule["HTK001"].mitre_classification == "deception_tripwire"
    assert by_rule["HTK001"].unmapped_reason
    assert by_rule["HTK001"].analytical_note

    assert [entry.technique_id for entry in package.mitre_summary] == [
        "T1595.003",
        "T1110",
        "T1059.004",
    ]
    assert all(entry.mapping_status == "suspected" for entry in package.mitre_summary)


def test_mitre_summary_deduplicates_repeated_techniques_across_multiple_alerts(
    db_session: Session,
) -> None:
    """Multiple alerts mapping to the same technique produce one summary entry with both alert IDs."""
    t0 = datetime(2099, 8, 2, 10, 0, tzinfo=timezone.utc)
    ev1 = _make_event(
        honeypot_id="ssh-decoy-1",
        event_type="ssh_login_failed",
        timestamp_utc=t0,
        details={"username": "admin", "auth_outcome": "failed"},
    )
    ev2 = _make_event(
        honeypot_id="ssh-decoy-2",
        event_type="ssh_login_failed",
        timestamp_utc=t0 + timedelta(minutes=2),
        details={"username": "root", "auth_outcome": "failed"},
    )
    ev_http = _make_event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0 + timedelta(minutes=3),
        details={"method": "GET", "path": "/probe"},
    )

    alert_ssh_1 = _make_alert(
        rule_id="S001",
        title="SSH Brute Force 1",
        honeypot_id="ssh-decoy-1",
        severity="medium",
        events=[ev1],
        created_at=t0,
    )
    alert_ssh_2 = _make_alert(
        rule_id="S001",
        title="SSH Brute Force 2",
        honeypot_id="ssh-decoy-2",
        severity="medium",
        events=[ev2],
        created_at=t0 + timedelta(minutes=2),
    )
    alert_http = _make_alert(
        rule_id="D002",
        title="HTTP Scan",
        honeypot_id="http-honeypot",
        severity="high",
        events=[ev_http],
        created_at=t0 + timedelta(minutes=3),
    )
    incident = _seed_incident(
        db_session,
        alerts=[alert_ssh_1, alert_ssh_2, alert_http],
        severity="high",
    )

    package = collect_incident_evidence(db_session, incident.incident_id)
    assert len(package.mitre_summary) == 2

    summary_by_tech: dict[str, EvidenceMitreSummaryEntry] = {
        entry.technique_id: entry for entry in package.mitre_summary
    }
    t1110 = summary_by_tech["T1110"]
    assert t1110.technique_name == "Brute Force"
    assert t1110.tactic_id == "TA0006"
    assert t1110.tactic == "Credential Access"
    assert t1110.mapping_status == "suspected"
    assert t1110.supporting_alert_ids == [alert_ssh_1.alert_id, alert_ssh_2.alert_id]
    assert t1110.supporting_rule_ids == ["S001"]

    t1595 = summary_by_tech["T1595.003"]
    assert t1595.supporting_alert_ids == [alert_http.alert_id]
    assert t1595.supporting_rule_ids == ["D002"]


def test_mitre_summary_respects_evidence_truncation_limits(db_session: Session) -> None:
    """Alerts excluded by max_alerts must not contribute techniques to mitre_summary."""
    t0 = datetime(2099, 8, 3, 10, 0, tzinfo=timezone.utc)
    ev_older = _make_event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0,
        details={"method": "GET", "path": "/scan"},
    )
    ev_newer = _make_event(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        timestamp_utc=t0 + timedelta(minutes=5),
        details={"username": "root", "command": "uname -a; id"},
    )
    alert_older = _make_alert(
        rule_id="D002",
        title="Older HTTP Scan",
        honeypot_id="http-honeypot",
        severity="high",
        events=[ev_older],
        created_at=t0,
    )
    alert_newer = _make_alert(
        rule_id="S002",
        title="Newer SSH Command",
        honeypot_id="ssh-decoy",
        severity="high",
        events=[ev_newer],
        created_at=t0 + timedelta(minutes=5),
    )
    incident = _seed_incident(db_session, alerts=[alert_older, alert_newer], severity="high")

    limits = EvidenceCollectionLimits(max_alerts=1, max_events=50)
    package = collect_incident_evidence(db_session, incident.incident_id, limits=limits)

    assert package.metadata.alerts_truncated is True
    assert package.metadata.total_alerts == 2
    assert package.metadata.included_alerts == 1
    assert [alert.alert_id for alert in package.alerts] == [alert_newer.alert_id]

    assert len(package.mitre_summary) == 1
    only_entry = package.mitre_summary[0]
    assert only_entry.technique_id == "T1059.004"
    assert only_entry.supporting_alert_ids == [alert_newer.alert_id]
    assert only_entry.supporting_rule_ids == ["S002"]


def test_timeline_contains_no_mitre_metadata_and_sensor_cannot_inject_mitre(
    db_session: Session,
) -> None:
    """Timeline events contain no MITRE fields and sensor details cannot inject MITRE data."""
    t0 = datetime(2099, 8, 4, 10, 0, tzinfo=timezone.utc)
    fake_token = "htk_sim_" + "b" * 40
    ev_http = _make_event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0,
        threat_indicators=[
            "Authorization: Bearer super_secret_token",
            "mitre_override_T1485",
        ],
        details={
            "method": "GET",
            "path": f"/admin?token={fake_token}",
            "user_agent": "curl/8.0 password=hunter2",
            "mitre_mappings": [{"technique_id": "T1485", "mapping_status": "confirmed"}],
            "mitre_classification": "confirmed",
            "technique_id": "T1485",
        },
    )
    ev_ssh = _make_event(
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        timestamp_utc=t0 + timedelta(seconds=15),
        details={
            "username": "ops",
            "command": f"export API_KEY=sk-live-secret1234567890abcd; echo {fake_token}",
            "mitre_mappings": [{"technique_id": "T9999"}],
        },
    )
    alert_d001 = _make_alert(
        rule_id="D001",
        title="Sensitive Path Access",
        honeypot_id="http-honeypot",
        severity="medium",
        events=[ev_http],
        created_at=t0,
    )
    alert_s002 = _make_alert(
        rule_id="S002",
        title="SSH Command",
        honeypot_id="ssh-decoy",
        severity="high",
        events=[ev_ssh],
        created_at=t0 + timedelta(seconds=15),
    )
    incident = _seed_incident(db_session, alerts=[alert_d001, alert_s002], severity="high")

    package = collect_incident_evidence(db_session, incident.incident_id)
    serialized = package.model_dump_json()

    assert fake_token not in serialized
    assert "super_secret_token" not in serialized
    assert "hunter2" not in serialized
    assert "sk-live-secret1234567890abcd" not in serialized
    assert "[REDACTED_HONEYTOKEN]" in serialized

    for timeline_ev in package.timeline:
        ev_dict = timeline_ev.model_dump()
        assert "mitre_mappings" not in ev_dict
        assert "mitre_classification" not in ev_dict
        assert "unmapped_reason" not in ev_dict
        assert "analytical_note" not in ev_dict
        assert "technique_id" not in ev_dict
        assert "mitre_mappings" not in timeline_ev.observed_details
        assert "mitre_classification" not in timeline_ev.observed_details
        assert "technique_id" not in timeline_ev.observed_details

    by_rule = {alert.rule_id: alert for alert in package.alerts}
    assert by_rule["D001"].mitre_mappings == []
    assert by_rule["D001"].mitre_classification == "unmapped_insufficient_evidence"
    assert [entry.technique_id for entry in package.mitre_summary] == ["T1059.004"]

    spoofed = EvidenceAlert(
        alert_id=alert_s002.alert_id,
        rule_id="D001",
        title="Spoof Attempt",
        description="Should normalize from rule_id",
        honeypot_id="http-honeypot",
        severity="medium",
        status="open",
        event_count=1,
        first_seen=t0,
        last_seen=t0,
        supporting_event_ids=[ev_http.event_id],
        mitre_classification="attack_behavior",
        mitre_mappings=[
            {
                "technique_id": "T1059.004",
                "technique_name": "Command and Scripting Interpreter: Unix Shell",
                "tactic_id": "TA0002",
                "tactic": "Execution",
                "mapping_status": "suspected",
                "rationale": "injected",
                "caveat": "injected",
            }
        ],
    )
    assert spoofed.mitre_mappings == []
    assert spoofed.mitre_classification == "unmapped_insufficient_evidence"
