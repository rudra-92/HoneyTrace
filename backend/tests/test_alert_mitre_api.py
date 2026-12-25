"""Integration and schema tests for MITRE ATT&CK mappings and filters in Alert APIs."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app
from app.models import Alert, Event
from app.schemas import AlertResponse, MitreMappingResponse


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
    rule_id: str,
    title: str,
    honeypot_id: str,
    source_ip: str = "203.0.113.50",
    severity: str = "medium",
    status: str = "open",
    created_at: datetime | None = None,
    events: list[Event] | None = None,
) -> Alert:
    ts = created_at or datetime(2099, 7, 1, 12, 0, tzinfo=timezone.utc)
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


@pytest.mark.parametrize(
    ("rule_id", "honeypot_id", "expected_technique_id", "expected_name", "expected_tactic_id", "expected_tactic"),
    [
        ("D002", "http-honeypot", "T1595.003", "Active Scanning: Wordlist Scanning", "TA0043", "Reconnaissance"),
        ("S001", "ssh-decoy", "T1110", "Brute Force", "TA0006", "Credential Access"),
        ("S002", "ssh-decoy", "T1059.004", "Command and Scripting Interpreter: Unix Shell", "TA0002", "Execution"),
    ],
)
def test_alert_list_and_detail_expose_mapped_mitre_metadata(
    client: TestClient,
    db_session: Session,
    rule_id: str,
    honeypot_id: str,
    expected_technique_id: str,
    expected_name: str,
    expected_tactic_id: str,
    expected_tactic: str,
) -> None:
    ts = datetime(2099, 7, 1, 12, 0, tzinfo=timezone.utc)
    event = Event(
        honeypot_id=honeypot_id,
        event_type="sensor_event",
        timestamp_utc=ts,
        source_ip="203.0.113.55",
        severity="medium",
        threat_indicators=["probe"],
        details={"protocol": "ssh" if honeypot_id == "ssh-decoy" else "http"},
    )
    alert = _seed_alert(
        db_session,
        rule_id=rule_id,
        title=f"Alert {rule_id}",
        honeypot_id=honeypot_id,
        source_ip="203.0.113.55",
        severity="high",
        created_at=ts,
        events=[event],
    )

    list_resp = client.get("/api/v1/alerts", params={"honeypot_id": honeypot_id, "rule_id": rule_id})
    assert list_resp.status_code == 200
    items = [item for item in list_resp.json() if UUID(item["alert_id"]) == alert.alert_id]
    assert len(items) == 1

    detail_resp = client.get(f"/api/v1/alerts/{alert.alert_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()

    for payload in (items[0], detail):
        assert payload["mitre_classification"] == "attack_behavior"
        assert payload["unmapped_reason"] is None
        assert payload["analytical_note"] is None
        assert len(payload["mitre_mappings"]) == 1
        mapping = payload["mitre_mappings"][0]
        assert mapping["technique_id"] == expected_technique_id
        assert mapping["technique_name"] == expected_name
        assert mapping["tactic_id"] == expected_tactic_id
        assert mapping["tactic"] == expected_tactic
        assert mapping["mapping_status"] == "suspected"
        assert mapping["rationale"].strip()
        assert mapping["caveat"].strip()
        assert mapping["reference_url"].startswith("https://attack.mitre.org/")

    assert len(detail["events"]) == 1
    assert UUID(detail["events"][0]["event_id"]) == event.event_id


@pytest.mark.parametrize("rule_id", ["D001", "DB001", "DB002"])
def test_alert_api_handles_unmapped_rules_without_inventing_mappings(
    client: TestClient, db_session: Session, rule_id: str
) -> None:
    alert = _seed_alert(
        db_session,
        rule_id=rule_id,
        title=f"Unmapped {rule_id}",
        honeypot_id=f"hp-unmapped-{rule_id.lower()}",
        severity="medium",
    )

    list_resp = client.get("/api/v1/alerts", params={"honeypot_id": alert.honeypot_id})
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    detail_resp = client.get(f"/api/v1/alerts/{alert.alert_id}")
    assert detail_resp.status_code == 200

    for payload in (list_resp.json()[0], detail_resp.json()):
        assert payload["rule_id"] == rule_id
        assert payload["mitre_mappings"] == []
        assert payload["mitre_classification"] == "unmapped_insufficient_evidence"
        assert isinstance(payload["unmapped_reason"], str) and payload["unmapped_reason"].strip()
        assert payload["analytical_note"] is None


def test_alert_api_exposes_htk001_deception_tripwire_metadata(
    client: TestClient, db_session: Session
) -> None:
    alert = _seed_alert(
        db_session,
        rule_id="HTK001",
        title="Honeytoken Interaction",
        honeypot_id="hp-htk-mitre",
        severity="critical",
    )

    list_resp = client.get("/api/v1/alerts", params={"honeypot_id": "hp-htk-mitre"})
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    detail_resp = client.get(f"/api/v1/alerts/{alert.alert_id}")
    assert detail_resp.status_code == 200

    for payload in (list_resp.json()[0], detail_resp.json()):
        assert payload["rule_id"] == "HTK001"
        assert payload["mitre_mappings"] == []
        assert payload["mitre_classification"] == "deception_tripwire"
        assert isinstance(payload["unmapped_reason"], str) and payload["unmapped_reason"].strip()
        assert isinstance(payload["analytical_note"], str) and payload["analytical_note"].strip()


def test_alert_list_filters_by_technique_id_and_tactic(
    client: TestClient, db_session: Session
) -> None:
    base_ts = datetime(2099, 7, 2, 10, 0, tzinfo=timezone.utc)
    sim_hp_prefix = "hp-mitre-filter"
    a_d002 = _seed_alert(
        db_session,
        rule_id="D002",
        title="HTTP Scan",
        honeypot_id=f"{sim_hp_prefix}-http",
        source_ip="198.51.100.60",
        created_at=base_ts,
    )
    a_s001 = _seed_alert(
        db_session,
        rule_id="S001",
        title="SSH Brute Force",
        honeypot_id=f"{sim_hp_prefix}-ssh",
        source_ip="198.51.100.60",
        created_at=base_ts + timedelta(minutes=1),
    )
    a_s002 = _seed_alert(
        db_session,
        rule_id="S002",
        title="SSH Command",
        honeypot_id=f"{sim_hp_prefix}-ssh",
        source_ip="198.51.100.60",
        created_at=base_ts + timedelta(minutes=2),
    )
    _seed_alert(
        db_session,
        rule_id="D001",
        title="Sensitive Path",
        honeypot_id=f"{sim_hp_prefix}-http",
        source_ip="198.51.100.60",
        created_at=base_ts + timedelta(minutes=3),
    )
    _seed_alert(
        db_session,
        rule_id="HTK001",
        title="Honeytoken",
        honeypot_id=f"{sim_hp_prefix}-db",
        source_ip="198.51.100.60",
        severity="critical",
        created_at=base_ts + timedelta(minutes=4),
    )

    resp_t1110 = client.get(
        "/api/v1/alerts",
        params={"source_ip": "198.51.100.60", "technique_id": "t1110"},
    )
    assert resp_t1110.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp_t1110.json()] == [a_s001.alert_id]

    resp_t1595 = client.get(
        "/api/v1/alerts",
        params={"source_ip": "198.51.100.60", "technique_id": "T1595.003"},
    )
    assert resp_t1595.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp_t1595.json()] == [a_d002.alert_id]

    resp_tactic_name = client.get(
        "/api/v1/alerts",
        params={"source_ip": "198.51.100.60", "tactic": "credential access"},
    )
    assert resp_tactic_name.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp_tactic_name.json()] == [a_s001.alert_id]

    resp_tactic_id = client.get(
        "/api/v1/alerts",
        params={"source_ip": "198.51.100.60", "tactic": "ta0002"},
    )
    assert resp_tactic_id.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp_tactic_id.json()] == [a_s002.alert_id]

    resp_combined_match = client.get(
        "/api/v1/alerts",
        params={
            "source_ip": "198.51.100.60",
            "technique_id": "T1595.003",
            "tactic": "Reconnaissance",
        },
    )
    assert resp_combined_match.status_code == 200
    assert [UUID(item["alert_id"]) for item in resp_combined_match.json()] == [a_d002.alert_id]


def test_alert_list_mitre_empty_and_invalid_filters(
    client: TestClient, db_session: Session
) -> None:
    _seed_alert(
        db_session,
        rule_id="S001",
        title="SSH Brute Force",
        honeypot_id="hp-mitre-empty",
        source_ip="198.51.100.61",
    )

    for empty_params in [
        {"source_ip": "198.51.100.61", "technique_id": "T9999"},
        {"source_ip": "198.51.100.61", "tactic": "Impact"},
        {"source_ip": "198.51.100.61", "tactic": "TA0040"},
        {"source_ip": "198.51.100.61", "technique_id": "T1110", "tactic": "Execution"},
        {"source_ip": "198.51.100.61", "technique_id": "T1110", "rule_id": "D002"},
    ]:
        resp = client.get("/api/v1/alerts", params=empty_params)
        assert resp.status_code == 200
        assert resp.json() == []

    for bad_params in [
        {"technique_id": "INVALID"},
        {"technique_id": "TA0006"},
        {"technique_id": "T111"},
        {"technique_id": "   "},
        {"technique_id": ""},
        {"tactic": "   "},
        {"tactic": ""},
    ]:
        bad_resp = client.get("/api/v1/alerts", params=bad_params)
        assert bad_resp.status_code == 422


def test_alert_response_unknown_rule_and_no_confirmed_automation(
    client: TestClient, db_session: Session
) -> None:
    with pytest.raises(ValidationError):
        MitreMappingResponse(
            technique_id="T1110",
            technique_name="Brute Force",
            tactic_id="TA0006",
            tactic="Credential Access",
            mapping_status="confirmed",  # type: ignore[arg-type]
            rationale="Attempted override",
            caveat="Must not be allowed",
        )

    custom_alert = _seed_alert(
        db_session,
        rule_id="CUSTOM_LEGACY",
        title="Custom Alert",
        honeypot_id="hp-custom-legacy",
        source_ip="198.51.100.62",
    )
    validated = AlertResponse.model_validate(
        {
            "alert_id": custom_alert.alert_id,
            "rule_id": "S001",
            "title": custom_alert.title,
            "description": custom_alert.description,
            "honeypot_id": custom_alert.honeypot_id,
            "source_ip": custom_alert.source_ip,
            "severity": custom_alert.severity,
            "status": custom_alert.status,
            "event_count": custom_alert.event_count,
            "first_seen": custom_alert.first_seen,
            "last_seen": custom_alert.last_seen,
            "created_at": custom_alert.created_at,
            "mitre_mappings": [
                {
                    "technique_id": "T1110",
                    "technique_name": "Brute Force",
                    "tactic_id": "TA0006",
                    "tactic": "Credential Access",
                    "mapping_status": "suspected",
                    "rationale": "injected",
                    "caveat": "injected",
                }
            ],
        }
    )
    assert len(validated.mitre_mappings) == 1
    assert validated.mitre_mappings[0].mapping_status == "suspected"
    assert validated.mitre_mappings[0].rationale != "injected"

    detail_resp = client.get(f"/api/v1/alerts/{custom_alert.alert_id}")
    assert detail_resp.status_code == 200
    body = detail_resp.json()
    assert body["mitre_mappings"] == []
    assert body["mitre_classification"] is None
    assert body["unmapped_reason"] is None
    assert body["analytical_note"] is None

    patch_resp = client.patch(
        f"/api/v1/alerts/{custom_alert.alert_id}/status",
        json={"status": "investigating"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"
    assert patch_resp.json()["mitre_mappings"] == []
