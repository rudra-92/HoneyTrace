"""Unit tests for Phase B expanded HTTP (D003-D010), SSH (S003-S005), and DB (DB003-DB005) rules."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.detection.engine import DetectionEngine
from app.detection.mitre import get_rule_assessment
from app.models.event import Event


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


def _add_event(
    db: Session,
    *,
    honeypot_id: str,
    event_type: str,
    source_ip: str = "203.0.113.50",
    details: dict,
    offset_seconds: int = 0,
) -> Event:
    base = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
    ev = Event(
        honeypot_id=honeypot_id,
        event_type=event_type,
        timestamp_utc=base + timedelta(seconds=offset_seconds),
        source_ip=source_ip,
        severity="low",
        details=details,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def _rule_ids(db: Session, event: Event) -> set[str]:
    engine = DetectionEngine()
    return {r.rule_id for r in engine.evaluate_event(db, event, persist_alerts=False)}


def test_http_d003_auth_probing(db_session: Session) -> None:
    for i in range(2):
        _add_event(
            db_session,
            honeypot_id="http-honeypot",
            event_type="http_request",
            details={"method": "POST", "path": "/login", "simulation_id": "sim-d003"},
            offset_seconds=i * 5,
        )
    ev3 = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "POST", "path": "/login", "simulation_id": "sim-d003"},
        offset_seconds=10,
    )
    assert "D003" in _rule_ids(db_session, ev3)


def test_http_d004_api_enumeration(db_session: Session) -> None:
    for i, path in enumerate(("/api/v1/a", "/api/v1/b", "/api/v1/c")):
        ev = _add_event(
            db_session,
            honeypot_id="http-honeypot",
            event_type="http_request",
            details={"method": "GET", "path": path, "simulation_id": "sim-d004"},
            offset_seconds=i * 2,
        )
    assert "D004" in _rule_ids(db_session, ev)


def test_http_d005_to_d010_rules(db_session: Session) -> None:
    ev_cfg = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/config.bak"},
    )
    assert "D005" in _rule_ids(db_session, ev_cfg)

    ev_trav = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/files/../../etc/passwd"},
    )
    assert "D006" in _rule_ids(db_session, ev_trav)

    ev_method = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "TRACE", "path": "/"},
    )
    assert "D007" in _rule_ids(db_session, ev_method)

    ev_ua = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/", "user_agent": "Nikto/2.5.0"},
    )
    assert "D008" in _rule_ids(db_session, ev_ua)

    ev_sqli = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/search?q=1' OR 1=1--"},
    )
    assert "D009" in _rule_ids(db_session, ev_sqli)

    ev_xss = _add_event(
        db_session,
        honeypot_id="http-honeypot",
        event_type="http_request",
        details={"method": "GET", "path": "/search?q=<script>alert(1)</script>"},
    )
    assert "D010" in _rule_ids(db_session, ev_xss)


def test_ssh_s003_to_s005_rules(db_session: Session) -> None:
    for i, user in enumerate(("root", "admin", "oracle")):
        ev_u = _add_event(
            db_session,
            honeypot_id="ssh-decoy",
            event_type="ssh_auth_attempt",
            details={"username": user, "auth_outcome": "failure", "simulation_id": "sim-s003"},
            offset_seconds=i * 3,
        )
    assert "S003" in _rule_ids(db_session, ev_u)

    ev_priv = _add_event(
        db_session,
        honeypot_id="ssh-decoy",
        event_type="ssh_command",
        details={"command": "sudo cat /etc/sudoers"},
    )
    assert "S004" in _rule_ids(db_session, ev_priv)

    for i, cmd in enumerate(("whoami", "id", "uname -a")):
        ev_r = _add_event(
            db_session,
            honeypot_id="ssh-decoy",
            event_type="ssh_command",
            details={"command": cmd, "simulation_id": "sim-s005"},
            offset_seconds=i * 4,
        )
    assert "S005" in _rule_ids(db_session, ev_r)


def test_db_db003_to_db005_rules(db_session: Session) -> None:
    ev_enum = _add_event(
        db_session,
        honeypot_id="database-decoy",
        event_type="db_query",
        details={"query": "SHOW TABLES;", "executed": False},
    )
    assert "DB003" in _rule_ids(db_session, ev_enum)

    ev_priv = _add_event(
        db_session,
        honeypot_id="database-decoy",
        event_type="db_query",
        details={"query": "GRANT ALL PRIVILEGES ON sales_sim.* TO 'sim_user';", "executed": False},
    )
    assert "DB004" in _rule_ids(db_session, ev_priv)

    ev_bulk = _add_event(
        db_session,
        honeypot_id="database-decoy",
        event_type="db_query",
        details={"query": "SELECT id, sku FROM products LIMIT 5000;", "executed": False},
    )
    assert "DB005" in _rule_ids(db_session, ev_bulk)


def test_phase_b_rules_have_mitre_assessments() -> None:
    expected = (
        "D003", "D004", "D005", "D006", "D007", "D008", "D009", "D010",
        "S003", "S004", "S005",
        "DB003", "DB004", "DB005",
    )
    for rid in expected:
        assessment = get_rule_assessment(rid)
        assert assessment is not None, f"Missing MITRE assessment for {rid}"
        for mapping in assessment.mappings:
            assert mapping.mapping_status == "suspected"
