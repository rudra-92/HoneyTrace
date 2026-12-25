"""Tests for HoneyTrace Phase 2 HTTP Rule-Based Detection Engine (D001, D002)."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.detection import DetectionDatabaseError, DetectionEngine
from app.models import Alert, Event, alert_events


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


def _store_http_event(
    db_session: Session,
    *,
    honeypot_id: str = "hp-http-detect-01",
    event_type: str = "http_request",
    source_ip: str = "203.0.113.50",
    severity: str = "low",
    timestamp_utc: datetime | None = None,
    details: dict[str, object] | None = None,
) -> Event:
    """Create and persist an Event in the isolated PostgreSQL test session."""
    ts = timestamp_utc or datetime(2026, 12, 12, 18, 0, tzinfo=timezone.utc)
    event = Event(
        honeypot_id=honeypot_id,
        event_type=event_type,
        timestamp_utc=ts,
        source_ip=source_ip,
        severity=severity,
        threat_indicators=[],
        details={} if details is None else details,
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)
    return event


@pytest.mark.parametrize(
    "sensitive_path",
    ["/admin", "/backup", "/api/config", "/admin/users?tab=1", "/BACKUP/"],
)
def test_d001_sensitive_path_detection_and_severity_override(
    db_session: Session, sensitive_path: str
) -> None:
    """D001 detects sensitive paths and uses rule severity 'medium', not client severity."""
    event = _store_http_event(
        db_session,
        severity="low",
        details={"method": "GET", "path": sensitive_path},
    )
    engine = DetectionEngine()

    results = engine.evaluate_event(db_session, event)

    assert len(results) == 1
    result = results[0]
    assert result.rule_id == "D001"
    assert result.title == "Sensitive Path Access"
    assert result.severity == "medium"
    assert result.supporting_event_ids == (event.event_id,)
    assert isinstance(result.alert_id, UUID)

    stored_alert = db_session.get(Alert, result.alert_id)
    assert stored_alert is not None
    assert stored_alert.rule_id == "D001"
    assert stored_alert.severity == "medium"
    assert stored_alert.status == "open"
    assert stored_alert.event_count == 1
    assert [e.event_id for e in stored_alert.events] == [event.event_id]

    # Original event remains untouched
    db_session.refresh(event)
    assert event.severity == "low"
    assert event.details == {"method": "GET", "path": sensitive_path}


@pytest.mark.parametrize(
    "normal_path",
    ["/", "/index.html", "/home", "/about", "/health", "/api/health", "/static/app.js"],
)
def test_normal_path_produces_no_alert(db_session: Session, normal_path: str) -> None:
    """Normal HTTP paths do not trigger D001 or D002 alerts."""
    event = _store_http_event(
        db_session,
        details={"method": "GET", "path": normal_path, "status_code": 200},
    )
    engine = DetectionEngine()

    results = engine.evaluate_event(db_session, event)

    assert results == []


def test_d002_path_scanning_threshold(db_session: Session) -> None:
    """D002 triggers only once 10 or more unusual-path events occur within 60 seconds."""
    base_ts = datetime(2026, 12, 12, 18, 10, tzinfo=timezone.utc)
    engine = DetectionEngine()
    stored_events: list[Event] = []

    for i in range(9):
        ev = _store_http_event(
            db_session,
            source_ip="198.51.100.77",
            severity="low",
            timestamp_utc=base_ts + timedelta(seconds=i * 5),
            details={"path": f"/probe-{i}"},
        )
        stored_events.append(ev)
        assert engine.evaluate_event(db_session, ev) == []

    tenth = _store_http_event(
        db_session,
        source_ip="198.51.100.77",
        severity="low",
        timestamp_utc=base_ts + timedelta(seconds=45),
        details={"path": "/probe-9"},
    )
    stored_events.append(tenth)

    results = engine.evaluate_event(db_session, tenth)

    assert len(results) == 1
    result = results[0]
    assert result.rule_id == "D002"
    assert result.title == "HTTP Path Scanning"
    assert result.severity == "high"
    assert result.supporting_event_ids == tuple(e.event_id for e in stored_events)
    assert isinstance(result.alert_id, UUID)

    stored_alert = db_session.get(Alert, result.alert_id)
    assert stored_alert is not None
    assert stored_alert.event_count == 10
    assert stored_alert.severity == "high"
    assert stored_alert.first_seen == stored_events[0].timestamp_utc
    assert stored_alert.last_seen == tenth.timestamp_utc


def test_d002_events_from_different_ips_are_not_combined(db_session: Session) -> None:
    """Unusual-path events from distinct source IPs are counted separately."""
    base_ts = datetime(2026, 12, 12, 18, 20, tzinfo=timezone.utc)
    engine = DetectionEngine()

    last_event: Event | None = None
    for i in range(6):
        last_event = _store_http_event(
            db_session,
            source_ip="198.51.100.1",
            timestamp_utc=base_ts + timedelta(seconds=i),
            details={"path": f"/scan-a-{i}"},
        )
    for i in range(6):
        last_event = _store_http_event(
            db_session,
            source_ip="198.51.100.2",
            timestamp_utc=base_ts + timedelta(seconds=10 + i),
            details={"path": f"/scan-b-{i}"},
        )

    assert last_event is not None
    assert engine.evaluate_event(db_session, last_event) == []


def test_d002_events_outside_time_window_are_excluded(db_session: Session) -> None:
    """Events older than 60 seconds before the current event are excluded from D002."""
    base_ts = datetime(2026, 12, 12, 18, 30, tzinfo=timezone.utc)
    engine = DetectionEngine()

    # Outside window (75s before the 10th event)
    old_event = _store_http_event(
        db_session,
        source_ip="198.51.100.88",
        timestamp_utc=base_ts - timedelta(seconds=75),
        details={"path": "/old-probe"},
    )

    # Only 9 events inside the 60s window
    recent: list[Event] = []
    for i in range(9):
        ev = _store_http_event(
            db_session,
            source_ip="198.51.100.88",
            timestamp_utc=base_ts - timedelta(seconds=40 - i * 4),
            details={"path": f"/recent-probe-{i}"},
        )
        recent.append(ev)

    assert engine.evaluate_event(db_session, recent[-1]) == []

    # 10th event inside the 60s window -> triggers D002 with ONLY the 10 in-window events
    tenth_in_window = _store_http_event(
        db_session,
        source_ip="198.51.100.88",
        timestamp_utc=base_ts,
        details={"path": "/recent-probe-9"},
    )
    results = engine.evaluate_event(db_session, tenth_in_window)

    assert len(results) == 1
    assert results[0].rule_id == "D002"
    assert old_event.event_id not in results[0].supporting_event_ids
    assert len(results[0].supporting_event_ids) == 10


def test_d002_does_not_correlate_across_honeypots(db_session: Session) -> None:
    """Events from the same IP on different honeypots are not correlated together."""
    base_ts = datetime(2026, 12, 12, 18, 40, tzinfo=timezone.utc)
    engine = DetectionEngine()

    last_event: Event | None = None
    for i in range(5):
        _store_http_event(
            db_session,
            honeypot_id="hp-http-a",
            source_ip="203.0.113.200",
            timestamp_utc=base_ts + timedelta(seconds=i),
            details={"path": f"/p-{i}"},
        )
    for i in range(5):
        last_event = _store_http_event(
            db_session,
            honeypot_id="hp-http-b",
            source_ip="203.0.113.200",
            timestamp_utc=base_ts + timedelta(seconds=10 + i),
            details={"path": f"/q-{i}"},
        )

    assert last_event is not None
    assert engine.evaluate_event(db_session, last_event) == []


def test_duplicate_alert_prevention(db_session: Session) -> None:
    """Re-evaluating the same event does not create duplicate alerts in PostgreSQL."""
    base_ts = datetime(2026, 12, 12, 18, 50, tzinfo=timezone.utc)
    engine = DetectionEngine()

    # D001 duplicate prevention
    sensitive_event = _store_http_event(
        db_session,
        honeypot_id="hp-dup-01",
        source_ip="203.0.113.123",
        timestamp_utc=base_ts,
        details={"path": "/admin"},
    )
    first_run = engine.evaluate_event(db_session, sensitive_event)
    second_run = engine.evaluate_event(db_session, sensitive_event)

    assert len(first_run) == 1
    assert second_run == []

    # D002 duplicate prevention
    scan_events = [
        _store_http_event(
            db_session,
            honeypot_id="hp-dup-02",
            source_ip="203.0.113.124",
            timestamp_utc=base_ts + timedelta(seconds=i),
            details={"path": f"/scan-{i}"},
        )
        for i in range(10)
    ]
    scan_first = engine.evaluate_event_by_id(db_session, scan_events[-1].event_id)
    scan_second = engine.evaluate_event_by_id(db_session, scan_events[-1].event_id)

    assert len(scan_first) == 1
    assert scan_first[0].rule_id == "D002"
    assert scan_second == []

    alerts_for_dup_hp = list(
        db_session.execute(
            select(Alert).where(Alert.honeypot_id.in_(["hp-dup-01", "hp-dup-02"]))
        )
        .scalars()
        .all()
    )
    assert len(alerts_for_dup_hp) == 2


@pytest.mark.parametrize(
    "bad_details",
    [
        {},
        {"path": None},
        {"path": ""},
        {"path": "   "},
        {"path": 12345},
        {"path": ["/admin"]},
        {"unexpected": {"nested": "value"}},
    ],
)
def test_missing_or_malformed_details_handled_safely(
    db_session: Session, bad_details: dict[str, object]
) -> None:
    """Missing or malformed event details never crash detection and yield no alert."""
    event = _store_http_event(db_session, details=bad_details)
    engine = DetectionEngine()

    assert engine.evaluate_event(db_session, event) == []


def test_non_http_event_ignored_and_unknown_event_id_returns_empty(
    db_session: Session,
) -> None:
    """Non-HTTP events and missing event UUIDs produce no HTTP alerts."""
    ssh_event = _store_http_event(
        db_session,
        event_type="ssh_login_attempt",
        details={"path": "/admin"},
    )
    engine = DetectionEngine()

    assert engine.evaluate_event(db_session, ssh_event) == []
    assert engine.evaluate_event_by_id(db_session, uuid4()) == []


def test_detection_handles_database_failures_safely() -> None:
    """SQLAlchemy failures roll back the session and raise sanitized DetectionDatabaseError."""
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = OperationalError(
        "SELECT * FROM events ...", {}, Exception("connection failed secret_db_pw")
    )
    engine = DetectionEngine()

    with pytest.raises(DetectionDatabaseError) as exc_info:
        engine.evaluate_event_by_id(mock_session, uuid4())

    assert "secret_db_pw" not in str(exc_info.value)
    mock_session.rollback.assert_called_once()

    # Also test SQLAlchemyError during alert persistence inside evaluate_event
    mock_write_session = MagicMock(spec=Session)
    mock_write_session.execute.return_value.scalars.return_value.all.return_value = []
    mock_write_session.commit.side_effect = SQLAlchemyError("insert failed secret_pw")
    event = Event(
        honeypot_id="hp-http-err",
        event_type="http_request",
        timestamp_utc=datetime(2026, 12, 12, 19, 0, tzinfo=timezone.utc),
        source_ip="203.0.113.9",
        severity="low",
        details={"path": "/admin"},
    )

    with pytest.raises(DetectionDatabaseError) as write_exc:
        engine.evaluate_event(mock_write_session, event)

    assert "secret_pw" not in str(write_exc.value)
    mock_write_session.rollback.assert_called_once()


def test_d001_detects_sensitive_path_access_from_http_honeypot(
    db_session: Session,
) -> None:
    """sensitive_path_access from http-honeypot targeting /admin with GET triggers D001."""
    event = _store_http_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="sensitive_path_access",
        severity="low",
        details={"path": "/admin", "method": "GET"},
    )
    engine = DetectionEngine()

    results = engine.evaluate_event(db_session, event)

    assert len(results) == 1
    result = results[0]
    assert result.rule_id == "D001"
    assert result.severity == "medium"
    assert result.supporting_event_ids == (event.event_id,)
    assert result.alert_id is not None

    linked_rows = db_session.execute(
        select(alert_events).where(
            alert_events.c.alert_id == result.alert_id,
            alert_events.c.event_id == event.event_id,
        )
    ).all()
    assert len(linked_rows) == 1


def test_d001_detects_http_details_even_with_generic_honeypot_id(
    db_session: Session,
) -> None:
    """Events with HTTP path and metadata (method/status_code) trigger D001."""
    event = _store_http_event(
        db_session,
        honeypot_id="sensor-edge-01",
        event_type="sensitive_path_access",
        severity="low",
        details={"path": "/admin", "method": "GET"},
    )
    results = DetectionEngine().evaluate_event(db_session, event)

    assert len(results) == 1
    assert results[0].rule_id == "D001"
    assert results[0].severity == "medium"


@pytest.mark.parametrize(
    ("honeypot_id", "event_type"),
    [
        ("ssh-honeypot", "ssh_login_attempt"),
        ("hp-http-detect-01", "ssh_command"),
        ("ftp-honeypot", "ftp_retr"),
        ("smtp-honeypot", "smtp_rcpt"),
        ("rdp-honeypot", "rdp_auth"),
        ("postgres-honeypot", "database_query"),
        ("mysql-honeypot", "sql_query"),
        ("mysql-honeypot", "query_executed"),
    ],
)
def test_non_http_protocol_events_not_classified_as_http(
    db_session: Session, honeypot_id: str, event_type: str
) -> None:
    """SSH, FTP, SMTP, RDP, and database events are excluded from HTTP detection."""
    event = _store_http_event(
        db_session,
        honeypot_id=honeypot_id,
        event_type=event_type,
        details={"path": "/admin", "method": "GET"},
    )

    assert DetectionEngine().evaluate_event(db_session, event) == []
