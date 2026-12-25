"""Unit tests for the unified Event SQLAlchemy model and Pydantic schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import CheckConstraint

from app.models import Base, Event
from app.schemas import EventCreate, EventResponse


def _valid_event_payload() -> dict[str, object]:
    """Return a minimal valid event payload for reuse across tests."""
    return {
        "honeypot_id": "hp-ssh-01",
        "event_type": "ssh_login_attempt",
        "timestamp_utc": "2026-12-12T12:30:00Z",
        "source_ip": "203.0.113.42",
        "severity": "medium",
    }


def test_valid_event_creation() -> None:
    """EventCreate validates a complete valid payload and parses timezone-aware UTC."""
    payload = _valid_event_payload()
    payload.update(
        {
            "session_id": "sess-abc-123",
            "threat_indicators": ["brute_force", "credential_stuffing"],
            "details": {"username": "root", "port": 22},
        }
    )

    event_in = EventCreate(**payload)

    assert event_in.honeypot_id == "hp-ssh-01"
    assert event_in.event_type == "ssh_login_attempt"
    assert event_in.timestamp_utc == datetime(2026, 12, 12, 12, 30, tzinfo=timezone.utc)
    assert event_in.timestamp_utc.tzinfo is not None
    assert event_in.source_ip == "203.0.113.42"
    assert event_in.session_id == "sess-abc-123"
    assert event_in.severity == "medium"
    assert event_in.threat_indicators == ["brute_force", "credential_stuffing"]
    assert event_in.details == {"username": "root", "port": 22}


@pytest.mark.parametrize(
    "missing_field",
    ["honeypot_id", "event_type", "timestamp_utc", "source_ip", "severity"],
)
def test_missing_required_fields_rejected(missing_field: str) -> None:
    """EventCreate raises ValidationError when any required field is missing."""
    payload = _valid_event_payload()
    del payload[missing_field]

    with pytest.raises(ValidationError) as exc_info:
        EventCreate(**payload)

    error_fields = {err["loc"][0] for err in exc_info.value.errors()}
    assert missing_field in error_fields


def test_blank_required_string_and_naive_timestamp_rejected() -> None:
    """EventCreate rejects whitespace-only required strings and naive datetimes."""
    blank_payload = _valid_event_payload()
    blank_payload["honeypot_id"] = "   "

    with pytest.raises(ValidationError):
        EventCreate(**blank_payload)

    naive_payload = _valid_event_payload()
    naive_payload["timestamp_utc"] = "2026-12-12T12:30:00"

    with pytest.raises(ValidationError, match="timezone-aware"):
        EventCreate(**naive_payload)


@pytest.mark.parametrize("severity", ["low", "medium", "high", "critical"])
def test_valid_severities_accepted(severity: str) -> None:
    """EventCreate accepts all four allowed severity levels."""
    payload = _valid_event_payload()
    payload["severity"] = severity

    event_in = EventCreate(**payload)
    assert event_in.severity == severity


@pytest.mark.parametrize("bad_severity", ["info", "urgent", "HIGH", "", "warning"])
def test_invalid_severity_rejected(bad_severity: str) -> None:
    """EventCreate rejects any severity outside low, medium, high, critical."""
    payload = _valid_event_payload()
    payload["severity"] = bad_severity

    with pytest.raises(ValidationError) as exc_info:
        EventCreate(**payload)

    error_fields = {err["loc"][0] for err in exc_info.value.errors()}
    assert "severity" in error_fields


def test_optional_session_id() -> None:
    """session_id defaults to None when omitted and accepts a valid string."""
    event_without_session = EventCreate(**_valid_event_payload())
    assert event_without_session.session_id is None

    payload_with_session = _valid_event_payload()
    payload_with_session["session_id"] = "sess-999"
    event_with_session = EventCreate(**payload_with_session)
    assert event_with_session.session_id == "sess-999"


def test_json_threat_indicators_and_details_defaults_and_values() -> None:
    """threat_indicators defaults to [] and details defaults to {} independently."""
    first = EventCreate(**_valid_event_payload())
    second = EventCreate(**_valid_event_payload())

    assert first.threat_indicators == []
    assert first.details == {}
    assert first.threat_indicators is not second.threat_indicators
    assert first.details is not second.details

    rich_payload = _valid_event_payload()
    rich_payload["threat_indicators"] = [
        "known_scanner",
        {"type": "asn", "value": "AS64512", "confidence": 0.92},
    ]
    rich_payload["details"] = {
        "command": "uname -a",
        "headers": {"User-Agent": "curl/8.0"},
        "attempts": 5,
    }

    rich_event = EventCreate(**rich_payload)
    assert len(rich_event.threat_indicators) == 2
    assert rich_event.threat_indicators[1]["confidence"] == 0.92
    assert rich_event.details["headers"]["User-Agent"] == "curl/8.0"


def test_event_orm_uuid_and_defaults_generation() -> None:
    """Event ORM model generates unique UUIDs, timestamps, and JSON defaults."""
    event_one = Event(
        honeypot_id="hp-http-01",
        event_type="http_probe",
        timestamp_utc=datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc),
        source_ip="198.51.100.10",
        severity="low",
    )
    event_two = Event(
        honeypot_id="hp-http-01",
        event_type="http_probe",
        timestamp_utc=datetime(2026, 12, 12, 12, 1, tzinfo=timezone.utc),
        source_ip="198.51.100.11",
        severity="low",
    )

    assert isinstance(event_one.event_id, UUID)
    assert event_one.event_id.version == 4
    assert isinstance(event_two.event_id, UUID)
    assert event_one.event_id != event_two.event_id

    assert isinstance(event_one.created_at, datetime)
    assert event_one.created_at.tzinfo is not None
    assert event_one.threat_indicators == []
    assert event_one.details == {}
    assert event_one.threat_indicators is not event_two.threat_indicators
    assert event_one.details is not event_two.details

    explicit_id = uuid4()
    event_explicit = Event(
        event_id=explicit_id,
        honeypot_id="hp-http-01",
        event_type="http_probe",
        timestamp_utc=datetime(2026, 12, 12, 12, 2, tzinfo=timezone.utc),
        source_ip="198.51.100.12",
        severity="high",
    )
    assert event_explicit.event_id == explicit_id


def test_event_orm_metadata_indexes_and_constraints() -> None:
    """Event table defines expected columns, indexes, and severity constraint."""
    assert "events" in Base.metadata.tables
    table = Event.__table__

    assert list(table.primary_key.columns.keys()) == ["event_id"]

    indexed_columns = {
        col.name
        for idx in table.indexes
        for col in idx.columns
    }
    assert {"honeypot_id", "event_type", "timestamp_utc", "source_ip", "severity"}.issubset(
        indexed_columns
    )

    check_constraints = [
        c for c in table.constraints if isinstance(c, CheckConstraint)
    ]
    assert any(c.name == "ck_events_severity" for c in check_constraints)


def test_orm_to_pydantic_event_response_conversion() -> None:
    """EventResponse.model_validate converts an Event ORM object accurately."""
    ts = datetime(2026, 12, 12, 14, 45, tzinfo=timezone.utc)
    orm_event = Event(
        honeypot_id="hp-db-02",
        event_type="sql_injection_probe",
        timestamp_utc=ts,
        source_ip="192.0.2.77",
        session_id="sess-sql-42",
        severity="critical",
        threat_indicators=["sqli_union_select"],
        details={"query": "SELECT * FROM users WHERE id = 1 OR 1=1"},
    )

    response = EventResponse.model_validate(orm_event)

    assert response.event_id == orm_event.event_id
    assert response.honeypot_id == "hp-db-02"
    assert response.event_type == "sql_injection_probe"
    assert response.timestamp_utc == ts
    assert response.source_ip == "192.0.2.77"
    assert response.session_id == "sess-sql-42"
    assert response.severity == "critical"
    assert response.threat_indicators == ["sqli_union_select"]
    assert response.details == {"query": "SELECT * FROM users WHERE id = 1 OR 1=1"}
    assert response.created_at == orm_event.created_at

    dumped = response.model_dump()
    assert dumped["event_id"] == orm_event.event_id
    assert dumped["created_at"] == orm_event.created_at
