"""Unit and PostgreSQL constraint tests for Alert model, alert_events table, and schemas."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, PrimaryKeyConstraint, insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.models import Alert, Base, Event, alert_events
from app.schemas import AlertCreate, AlertResponse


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


def _valid_alert_payload() -> dict[str, object]:
    """Return a minimal valid alert dictionary for schema and model tests."""
    seen_at = datetime(2026, 12, 12, 15, 0, tzinfo=timezone.utc)
    return {
        "rule_id": "rule_ssh_bruteforce",
        "title": "SSH Brute Force Detected",
        "description": "Multiple failed SSH login attempts from a single IP.",
        "honeypot_id": "hp-ssh-01",
        "source_ip": "203.0.113.55",
        "severity": "high",
        "first_seen": seen_at,
        "last_seen": seen_at + timedelta(minutes=2),
    }


def test_alert_model_creation_and_defaults() -> None:
    """Alert ORM model populates UUID, default status, event_count, and UTC created_at."""
    seen_at = datetime(2026, 12, 12, 15, 0, tzinfo=timezone.utc)
    alert = Alert(
        rule_id="rule_http_scan",
        title="HTTP Directory Scan",
        description="Automated directory enumeration detected.",
        honeypot_id="hp-http-01",
        severity="medium",
        first_seen=seen_at,
        last_seen=seen_at,
    )

    assert isinstance(alert.alert_id, UUID)
    assert alert.alert_id.version == 4
    assert alert.status == "open"
    assert alert.event_count == 1
    assert alert.source_ip is None
    assert isinstance(alert.created_at, datetime)
    assert alert.created_at.tzinfo is not None


def test_alert_uuid_generation_unique_and_explicit() -> None:
    """Alert generates unique UUIDv4 identifiers and preserves an explicit alert_id."""
    payload = _valid_alert_payload()
    alert_one = Alert(**payload)
    alert_two = Alert(**payload)

    assert isinstance(alert_one.alert_id, UUID)
    assert isinstance(alert_two.alert_id, UUID)
    assert alert_one.alert_id != alert_two.alert_id

    explicit_id = uuid4()
    alert_explicit = Alert(alert_id=explicit_id, **payload)
    assert alert_explicit.alert_id == explicit_id


def test_alert_event_relationship_and_persistence(db_session: Session) -> None:
    """Alert and Event associate cleanly through alert_events in PostgreSQL."""
    ts1 = datetime(2026, 12, 12, 16, 0, tzinfo=timezone.utc)
    ts2 = ts1 + timedelta(seconds=30)

    event_one = Event(
        honeypot_id="hp-ssh-01",
        event_type="ssh_login_failed",
        timestamp_utc=ts1,
        source_ip="198.51.100.42",
        severity="medium",
    )
    event_two = Event(
        honeypot_id="hp-ssh-01",
        event_type="ssh_login_failed",
        timestamp_utc=ts2,
        source_ip="198.51.100.42",
        severity="high",
    )
    alert = Alert(
        rule_id="rule_ssh_bruteforce",
        title="SSH Brute Force",
        description="Two failed logins within 1 minute.",
        honeypot_id="hp-ssh-01",
        source_ip="198.51.100.42",
        severity="high",
        event_count=2,
        first_seen=ts1,
        last_seen=ts2,
    )
    alert.events.extend([event_one, event_two])

    db_session.add(alert)
    db_session.commit()
    db_session.expire_all()

    loaded_alert = db_session.get(Alert, alert.alert_id)
    assert loaded_alert is not None
    assert {e.event_id for e in loaded_alert.events} == {
        event_one.event_id,
        event_two.event_id,
    }
    loaded_event = db_session.get(Event, event_one.event_id)
    assert loaded_event is not None
    assert [a.alert_id for a in loaded_event.alerts] == [alert.alert_id]


@pytest.mark.parametrize("severity", ["low", "medium", "high", "critical"])
def test_alert_schema_valid_severities(severity: str) -> None:
    """AlertCreate accepts all allowed severity levels."""
    payload = _valid_alert_payload()
    payload["severity"] = severity

    alert_in = AlertCreate(**payload)
    assert alert_in.severity == severity


@pytest.mark.parametrize("bad_severity", ["info", "urgent", "HIGH", "", "warning"])
def test_alert_schema_invalid_severity_rejected(bad_severity: str) -> None:
    """AlertCreate rejects invalid severity values."""
    payload = _valid_alert_payload()
    payload["severity"] = bad_severity

    with pytest.raises(ValidationError) as exc_info:
        AlertCreate(**payload)

    assert "severity" in {err["loc"][0] for err in exc_info.value.errors()}


@pytest.mark.parametrize("status_val", ["open", "investigating", "resolved"])
def test_alert_schema_valid_statuses(status_val: str) -> None:
    """AlertCreate accepts all allowed alert status values."""
    payload = _valid_alert_payload()
    payload["status"] = status_val

    alert_in = AlertCreate(**payload)
    assert alert_in.status == status_val


@pytest.mark.parametrize("bad_status", ["closed", "pending", "OPEN", "", "ignored"])
def test_alert_schema_invalid_status_rejected(bad_status: str) -> None:
    """AlertCreate rejects invalid status values."""
    payload = _valid_alert_payload()
    payload["status"] = bad_status

    with pytest.raises(ValidationError) as exc_info:
        AlertCreate(**payload)

    assert "status" in {err["loc"][0] for err in exc_info.value.errors()}


def test_alert_response_orm_conversion() -> None:
    """AlertResponse.model_validate converts an Alert ORM object accurately."""
    orm_alert = Alert(**_valid_alert_payload())

    response = AlertResponse.model_validate(orm_alert)

    assert response.alert_id == orm_alert.alert_id
    assert response.rule_id == "rule_ssh_bruteforce"
    assert response.status == "open"
    assert response.event_count == 1
    assert response.created_at == orm_alert.created_at


def test_alert_metadata_and_association_table_definition() -> None:
    """Base.metadata registers alerts and alert_events with expected keys and constraints."""
    assert "alerts" in Base.metadata.tables
    assert "alert_events" in Base.metadata.tables

    alert_checks = {
        c.name for c in Alert.__table__.constraints if isinstance(c, CheckConstraint)
    }
    assert {
        "ck_alerts_severity",
        "ck_alerts_status",
        "ck_alerts_event_count_positive",
    }.issubset(alert_checks)

    pk_cols = [c.name for c in alert_events.primary_key.columns]
    assert pk_cols == ["alert_id", "event_id"]
    assert isinstance(alert_events.primary_key, PrimaryKeyConstraint)

    fk_targets = {
        fk.target_fullname
        for c in alert_events.constraints
        if isinstance(c, ForeignKeyConstraint)
        for fk in c.elements
    }
    assert fk_targets == {"alerts.alert_id", "events.event_id"}


def test_database_prevents_duplicate_alert_event_associations(
    db_session: Session,
) -> None:
    """PostgreSQL composite PK on alert_events rejects duplicate (alert_id, event_id) pairs."""
    ts = datetime(2026, 12, 12, 17, 0, tzinfo=timezone.utc)
    event = Event(
        honeypot_id="hp-ssh-01",
        event_type="ssh_login_failed",
        timestamp_utc=ts,
        source_ip="203.0.113.99",
        severity="high",
    )
    alert = Alert(
        rule_id="rule_ssh_bruteforce",
        title="Duplicate Association Test",
        description="Testing composite PK uniqueness.",
        honeypot_id="hp-ssh-01",
        source_ip="203.0.113.99",
        severity="high",
        first_seen=ts,
        last_seen=ts,
    )
    alert.events.append(event)
    db_session.add(alert)
    db_session.commit()

    savepoint = db_session.begin_nested()
    with pytest.raises(IntegrityError):
        db_session.execute(
            insert(alert_events).values(alert_id=alert.alert_id, event_id=event.event_id)
        )
    savepoint.rollback()


@pytest.mark.parametrize(
    "bad_overrides",
    [
        {"severity": "urgent"},
        {"status": "closed"},
        {"event_count": 0},
    ],
)
def test_database_check_constraints_enforced_in_postgresql(
    db_session: Session, bad_overrides: dict[str, object]
) -> None:
    """PostgreSQL check constraints reject invalid severity, status, and non-positive event_count."""
    payload = _valid_alert_payload()
    payload.update(bad_overrides)
    bad_alert = Alert(**payload)

    savepoint = db_session.begin_nested()
    db_session.add(bad_alert)
    with pytest.raises(IntegrityError):
        db_session.flush()
    savepoint.rollback()
