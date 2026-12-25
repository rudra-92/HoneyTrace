"""Integration and security tests for Behavioral Fingerprint service layer."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.detection.fingerprinting import (
    SIMILARITY_DISCLAIMER,
    extract_behavioral_fingerprint,
)
from app.models import Alert, BehavioralFingerprint, Event
from app.schemas import BehavioralFingerprintCreate, FingerprintFeedbackUpdate
from app.services.fingerprint_service import (
    FingerprintLinkNotFoundError,
    FingerprintNotFoundError,
    FingerprintValidationError,
    compare_stored_fingerprints,
    create_fingerprint_from_events,
    get_comparison_between_fingerprints,
    get_fingerprint,
    get_fingerprint_supporting_events,
    link_events_to_stored_fingerprint,
    list_fingerprint_comparisons,
    list_stored_fingerprints,
    persist_fingerprint,
    update_comparison_feedback,
)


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


def _persist_http_ssh_events(
    db_session: Session,
    *,
    source_ip: str,
    t0: datetime,
    paths: tuple[str, ...] = ("/admin", "/.env", "/backup", "/wp-admin"),
    ssh_users: tuple[str, ...] = ("root", "admin", "postgres"),
) -> tuple[list[Event], list[Alert]]:
    events: list[Event] = []
    for idx, path in enumerate(paths):
        events.append(
            Event(
                honeypot_id="http-honeypot",
                event_type="http_request",
                timestamp_utc=t0 + timedelta(seconds=idx),
                source_ip=source_ip,
                severity="low",
                details={
                    "method": "GET",
                    "path": path,
                    "status_code": 404,
                    "user_agent": "python-requests/2.31.0",
                },
            )
        )
    for idx, user in enumerate(ssh_users):
        events.append(
            Event(
                honeypot_id="ssh-decoy",
                event_type="ssh_auth_attempt",
                timestamp_utc=t0 + timedelta(seconds=10 + idx),
                source_ip=source_ip,
                session_id=f"ssh-{source_ip}",
                severity="low",
                details={"username": user, "auth_outcome": "failure"},
            )
        )
    events.append(
        Event(
            honeypot_id="ssh-decoy",
            event_type="ssh_command",
            timestamp_utc=t0 + timedelta(seconds=15),
            source_ip=source_ip,
            session_id=f"ssh-{source_ip}",
            severity="medium",
            details={"username": "admin", "command": "cat /etc/passwd; id"},
        )
    )
    db_session.add_all(events)
    db_session.flush()

    a_http = Alert(
        rule_id="D002",
        title="HTTP Path Scanning",
        description="HTTP scan",
        honeypot_id="http-honeypot",
        source_ip=source_ip,
        severity="high",
        event_count=len(paths),
        first_seen=events[0].timestamp_utc,
        last_seen=events[len(paths) - 1].timestamp_utc,
        events=events[: len(paths)],
    )
    a_ssh = Alert(
        rule_id="S001",
        title="SSH Brute Force",
        description="SSH failures",
        honeypot_id="ssh-decoy",
        source_ip=source_ip,
        severity="high",
        event_count=len(ssh_users),
        first_seen=events[len(paths)].timestamp_utc,
        last_seen=events[-1].timestamp_utc,
        events=events[len(paths) :],
    )
    db_session.add_all([a_http, a_ssh])
    db_session.commit()
    for ev in events:
        db_session.refresh(ev)
    return events, [a_http, a_ssh]


def test_create_retrieve_and_compare_stored_fingerprints_idempotently(
    db_session: Session,
) -> None:
    t0 = datetime(2099, 11, 5, 10, 0, tzinfo=timezone.utc)
    sim_id = f"sim-svc-{uuid4()}"
    events_a, alerts_a = _persist_http_ssh_events(db_session, source_ip="192.0.2.80", t0=t0)
    events_b, alerts_b = _persist_http_ssh_events(
        db_session,
        source_ip="198.51.100.80",
        t0=t0 + timedelta(hours=2),
        paths=("/admin", "/.env", "/api/config", "/wp-admin"),
        ssh_users=("root", "admin", "ubuntu"),
    )

    fp_a = create_fingerprint_from_events(
        db_session,
        source_ip="192.0.2.80",
        events=events_a,
        alerts=alerts_a,
        simulation_id=sim_id,
    )
    fp_b = create_fingerprint_from_events(
        db_session,
        source_ip="198.51.100.80",
        events=events_b,
        alerts=alerts_b,
        simulation_id=sim_id,
    )

    assert "192.0.2.80" not in str(fp_a.feature_vector)
    assert fp_a.event_count == len(events_a)
    fetched = get_fingerprint(db_session, fp_a.fingerprint_id, include_events=True)
    assert len(fetched.events) == len(events_a)
    assert len(get_fingerprint_supporting_events(db_session, fp_a.fingerprint_id)) == len(events_a)

    assert len(list_stored_fingerprints(db_session, simulation_id=sim_id, protocol="ssh")) == 2

    # First comparison creates link using compare_fingerprints()
    outcome_1 = compare_stored_fingerprints(db_session, fp_a.fingerprint_id, fp_b.fingerprint_id)
    assert outcome_1.created is True
    assert outcome_1.link is not None
    assert outcome_1.similarity.comparable is True
    assert outcome_1.link.similarity_score == outcome_1.similarity.similarity_score
    assert outcome_1.disclaimer == SIMILARITY_DISCLAIMER
    assert any(SIMILARITY_DISCLAIMER in reason for reason in outcome_1.link.match_reasons)

    # Reversed order comparison returns existing link idempotently without duplicate row
    outcome_2 = compare_stored_fingerprints(db_session, fp_b.fingerprint_id, fp_a.fingerprint_id)
    assert outcome_2.created is False
    assert outcome_2.link is not None
    assert outcome_2.link.link_id == outcome_1.link.link_id

    lookup = get_comparison_between_fingerprints(db_session, fp_b.fingerprint_id, fp_a.fingerprint_id)
    assert lookup is not None and lookup.link_id == outcome_1.link.link_id
    assert len(list_fingerprint_comparisons(db_session, fp_a.fingerprint_id)) == 1

    # Feedback lifecycle
    for valid_fb in ("confirmed_similar_activity", "false_positive", "dismissed", "unreviewed"):
        updated = update_comparison_feedback(
            db_session,
            outcome_1.link.link_id,
            FingerprintFeedbackUpdate(feedback=valid_fb),  # type: ignore[arg-type]
        )
        assert updated.feedback == valid_fb


def test_insufficient_evidence_comparison_does_not_persist_link(
    db_session: Session,
) -> None:
    t0 = datetime(2099, 11, 6, 10, 0, tzinfo=timezone.utc)
    small_event = Event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=t0,
        source_ip="192.0.2.90",
        severity="low",
        details={"method": "GET", "path": "/admin"},
    )
    db_session.add(small_event)
    db_session.commit()
    db_session.refresh(small_event)

    events_rich, alerts_rich = _persist_http_ssh_events(
        db_session, source_ip="198.51.100.90", t0=t0 + timedelta(minutes=5)
    )
    fp_small = create_fingerprint_from_events(
        db_session, source_ip="192.0.2.90", events=[small_event]
    )
    fp_rich = create_fingerprint_from_events(
        db_session, source_ip="198.51.100.90", events=events_rich, alerts=alerts_rich
    )

    outcome = compare_stored_fingerprints(db_session, fp_small.fingerprint_id, fp_rich.fingerprint_id)
    assert outcome.link is None
    assert outcome.created is False
    assert outcome.similarity.comparable is False
    assert outcome.similarity.confidence == "insufficient_evidence"
    assert list_fingerprint_comparisons(db_session, fp_small.fingerprint_id) == []


def test_service_rejects_invalid_or_sensitive_fingerprint_data(
    db_session: Session,
) -> None:
    t0 = datetime(2099, 11, 7, 10, 0, tzinfo=timezone.utc)

    with pytest.raises(FingerprintValidationError):
        create_fingerprint_from_events(db_session, source_ip="192.0.2.10", events=[])

    with pytest.raises(FingerprintValidationError):
        list_stored_fingerprints(db_session, protocol="telnet")

    # Tampered signature_hash on domain BehavioralFingerprint
    extracted = extract_behavioral_fingerprint(
        [
            Event(
                honeypot_id="http-honeypot",
                event_type="http_request",
                timestamp_utc=t0,
                source_ip="192.0.2.10",
                severity="low",
                details={"method": "GET", "path": "/admin"},
            )
        ]
    )
    tampered = BehavioralFingerprint  # keep import check clean
    from dataclasses import replace

    tampered_domain = replace(extracted, signature_hash="f" * 64)
    with pytest.raises(FingerprintValidationError):
        persist_fingerprint(db_session, fingerprint=tampered_domain, source_ip="192.0.2.10")

    # Untrusted extra dimension keys
    with pytest.raises(FingerprintValidationError):
        persist_fingerprint(
            db_session,
            fingerprint=BehavioralFingerprintCreate(
                source_ip="192.0.2.10",
                signature_hash="a" * 64,
                feature_vector={"raw_headers": ["Cookie: session=abc"]},
                protocols=["http"],
                event_count=1,
                first_seen=t0,
                last_seen=t0,
            ),
        )

    # Embedded source_ip inside feature token
    with pytest.raises(FingerprintValidationError):
        persist_fingerprint(
            db_session,
            fingerprint=BehavioralFingerprintCreate(
                source_ip="192.0.2.77",
                signature_hash="a" * 64,
                feature_vector={"http": ["http:ua:client-192.0.2.77"]},
                protocols=["http"],
                event_count=1,
                first_seen=t0,
                last_seen=t0,
            ),
        )

    # Secrets or token_hash references in feature tokens rejected at schema or service validation
    secret_tokens = [
        "http:ua:Bearer super_secret_token_value",
        "ssh:user:password=hunter2",
        "http:path:/admin/sk-live-secret1234567890abcdef",
        "ssh:cmd_verb:token_hash:abcdef1234",
        f"ssh:user:htk_sim_{'d' * 40}",
    ]
    for bad_token in secret_tokens:
        with pytest.raises((FingerprintValidationError, ValidationError)):
            payload = BehavioralFingerprintCreate(
                source_ip="192.0.2.10",
                signature_hash="a" * 64,
                feature_vector={"http": [bad_token]},
                protocols=["http"],
                event_count=1,
                first_seen=t0,
                last_seen=t0,
            )
            persist_fingerprint(db_session, fingerprint=payload)


def test_missing_entities_self_compare_and_db_errors(db_session: Session) -> None:
    missing_id = uuid4()
    with pytest.raises(FingerprintNotFoundError):
        get_fingerprint(db_session, missing_id)

    with pytest.raises(FingerprintNotFoundError):
        get_fingerprint_supporting_events(db_session, missing_id)

    with pytest.raises(FingerprintNotFoundError):
        list_fingerprint_comparisons(db_session, missing_id)

    with pytest.raises(FingerprintNotFoundError):
        link_events_to_stored_fingerprint(db_session, missing_id, [uuid4()])

    with pytest.raises(FingerprintValidationError):
        compare_stored_fingerprints(db_session, missing_id, missing_id)

    with pytest.raises(FingerprintValidationError):
        get_comparison_between_fingerprints(db_session, missing_id, missing_id)

    with pytest.raises(FingerprintLinkNotFoundError):
        update_comparison_feedback(db_session, uuid4(), "dismissed")

    mock_db = MagicMock(spec=Session)
    mock_db.commit.side_effect = SQLAlchemyError("connection error secret_password")
    with pytest.raises(SQLAlchemyError):
        persist_fingerprint(
            mock_db,
            fingerprint=BehavioralFingerprintCreate(
                source_ip="192.0.2.10",
                signature_hash="a" * 64,
                feature_vector={"http": ["http:path:/admin"]},
                protocols=["http"],
                event_count=1,
                first_seen=datetime(2099, 11, 7, 10, 0, tzinfo=timezone.utc),
                last_seen=datetime(2099, 11, 7, 10, 0, tzinfo=timezone.utc),
            ),
        )
    mock_db.rollback.assert_called_once()
