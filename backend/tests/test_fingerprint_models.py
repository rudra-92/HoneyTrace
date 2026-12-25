"""Model, schema, and PostgreSQL constraint tests for Behavioral Fingerprinting (Step 2)."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import CheckConstraint, UniqueConstraint, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.detection.fingerprinting import SIMILARITY_DISCLAIMER
from app.models import (
    Base,
    BehavioralFingerprint,
    BehavioralFingerprintEvent,
    Event,
    FingerprintLink,
    normalize_fingerprint_pair,
)
from app.schemas import (
    BehavioralFingerprintCreate,
    BehavioralFingerprintEventCreate,
    BehavioralFingerprintEventResponse,
    BehavioralFingerprintResponse,
    FingerprintFeedbackUpdate,
    FingerprintLinkCreate,
    FingerprintLinkResponse,
)

SAMPLE_HASH = "a" * 64
SAMPLE_HASH_B = "b" * 64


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


def _create_fingerprint(
    db_session: Session,
    *,
    source_ip: str = "192.0.2.10",
    simulation_id: str | None = "sim-fp-test",
    signature_hash: str = SAMPLE_HASH,
    event_count: int = 3,
) -> BehavioralFingerprint:
    ts = datetime(2099, 10, 1, 10, 0, tzinfo=timezone.utc)
    fp = BehavioralFingerprint(
        source_ip=source_ip,
        simulation_id=simulation_id,
        signature_hash=signature_hash,
        feature_vector={"protocols": ["http", "ssh"], "http": ["http:path:/admin"]},
        protocols=["http", "ssh"],
        event_count=event_count,
        first_seen=ts,
        last_seen=ts + timedelta(seconds=10),
        expires_at=ts + timedelta(days=90),
    )
    db_session.add(fp)
    db_session.commit()
    db_session.refresh(fp)
    return fp


def test_fingerprint_metadata_and_constraints_registered() -> None:
    """SQLAlchemy metadata registers all three tables and expected constraints."""
    assert "behavioral_fingerprints" in Base.metadata.tables
    assert "behavioral_fingerprint_events" in Base.metadata.tables
    assert "fingerprint_links" in Base.metadata.tables

    fp_checks = {
        c.name for c in BehavioralFingerprint.__table__.constraints if isinstance(c, CheckConstraint)
    }
    assert "ck_behavioral_fingerprints_event_count_non_negative" in fp_checks

    link_checks = {
        c.name for c in FingerprintLink.__table__.constraints if isinstance(c, CheckConstraint)
    }
    assert {
        "ck_fingerprint_links_no_self_link",
        "ck_fingerprint_links_canonical_pair_order",
        "ck_fingerprint_links_similarity_score_range",
        "ck_fingerprint_links_confidence",
        "ck_fingerprint_links_feedback",
    }.issubset(link_checks)

    link_uniques = {
        c.name for c in FingerprintLink.__table__.constraints if isinstance(c, UniqueConstraint)
    }
    assert "uq_fingerprint_links_pair" in link_uniques


def test_fingerprint_model_creation_defaults_and_negative_event_count(
    db_session: Session,
) -> None:
    """BehavioralFingerprint sets UUID/defaults and enforces event_count >= 0 in PostgreSQL."""
    ts = datetime(2099, 10, 1, 10, 0, tzinfo=timezone.utc)
    fp = BehavioralFingerprint(
        source_ip="192.0.2.15",
        signature_hash=SAMPLE_HASH,
        first_seen=ts,
        last_seen=ts,
    )
    assert isinstance(fp.fingerprint_id, UUID)
    assert fp.fingerprint_id.version == 4
    assert fp.feature_vector == {}
    assert fp.protocols == []
    assert fp.event_count == 0
    assert fp.expires_at is None
    assert fp.created_at.tzinfo is not None

    db_session.add(fp)
    db_session.commit()
    db_session.refresh(fp)
    assert fp.source_ip == "192.0.2.15"

    bad_fp = BehavioralFingerprint(
        source_ip="192.0.2.16",
        signature_hash=SAMPLE_HASH,
        event_count=-1,
        first_seen=ts,
        last_seen=ts,
    )
    db_session.add(bad_fp)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_fingerprint_event_relationship_and_duplicate_rejection(
    db_session: Session,
) -> None:
    """Association links events cleanly and composite PK prevents duplicate links."""
    ts = datetime(2099, 10, 1, 11, 0, tzinfo=timezone.utc)
    event = Event(
        honeypot_id="http-honeypot",
        event_type="http_request",
        timestamp_utc=ts,
        source_ip="192.0.2.20",
        severity="low",
        details={"method": "GET", "path": "/admin"},
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    fp = _create_fingerprint(db_session, source_ip="192.0.2.20", event_count=1)
    assoc = BehavioralFingerprintEvent(fingerprint_id=fp.fingerprint_id, event_id=event.event_id)
    db_session.add(assoc)
    db_session.commit()
    db_session.refresh(fp)
    db_session.refresh(assoc)

    assert [e.event_id for e in fp.events] == [event.event_id]
    assert assoc.created_at.tzinfo is not None

    # Serialization of association schema
    assoc_in = BehavioralFingerprintEventCreate(
        fingerprint_id=fp.fingerprint_id, event_id=event.event_id
    )
    assert assoc_in.event_id == event.event_id
    assoc_out = BehavioralFingerprintEventResponse.model_validate(assoc)
    assert assoc_out.fingerprint_id == fp.fingerprint_id

    db_session.expunge(assoc)
    dup_assoc = BehavioralFingerprintEvent(fingerprint_id=fp.fingerprint_id, event_id=event.event_id)
    db_session.add(dup_assoc)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_symmetric_fingerprint_link_normalization_and_duplicate_prevention(
    db_session: Session,
) -> None:
    """FingerprintLink normalizes symmetric UUID pairs and rejects reversed/duplicate pairs."""
    fp_1 = _create_fingerprint(db_session, source_ip="192.0.2.10", signature_hash=SAMPLE_HASH)
    fp_2 = _create_fingerprint(db_session, source_ip="198.51.100.20", signature_hash=SAMPLE_HASH_B)
    smaller, larger = normalize_fingerprint_pair(fp_1.fingerprint_id, fp_2.fingerprint_id)

    # Instantiate in reverse (larger, smaller) order -> auto-normalized to (smaller, larger)
    link = FingerprintLink(
        fingerprint_id_a=larger,
        fingerprint_id_b=smaller,
        similarity_score=0.82,
        confidence="medium",
        matching_dimensions=["protocols", "http"],
        match_reasons=["Shared HTTP path scan pattern"],
        differences=["ssh: present in second session only"],
    )
    assert link.fingerprint_id_a == smaller
    assert link.fingerprint_id_b == larger
    assert link.feedback == "unreviewed"

    db_session.add(link)
    db_session.commit()
    db_session.refresh(link)

    assert link.fingerprint_a.fingerprint_id == smaller
    assert link.fingerprint_b.fingerprint_id == larger

    # Duplicate comparison in either direction is rejected by unique constraint
    dup_link = FingerprintLink(
        fingerprint_id_a=smaller,
        fingerprint_id_b=larger,
        similarity_score=0.82,
        confidence="medium",
    )
    db_session.add(dup_link)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Raw SQL inserting reversed (larger, smaller) order violates canonical order CheckConstraint
    with pytest.raises(IntegrityError):
        db_session.execute(
            text(
                "INSERT INTO fingerprint_links "
                "(link_id, fingerprint_id_a, fingerprint_id_b, similarity_score, confidence, "
                "matching_dimensions, match_reasons, differences) "
                "VALUES (:link_id, :a, :b, 0.5, 'low', '[]'::json, '[]'::json, '[]'::json)"
            ),
            {"link_id": uuid4(), "a": larger, "b": smaller},
        )
    db_session.rollback()


def test_self_link_invalid_scores_confidences_and_feedback_rejected_in_db(
    db_session: Session,
) -> None:
    """PostgreSQL check constraints reject self-links, out-of-range scores, bad confidence, bad feedback."""
    fp_1 = _create_fingerprint(db_session, source_ip="192.0.2.30", signature_hash=SAMPLE_HASH)
    fp_2 = _create_fingerprint(db_session, source_ip="198.51.100.30", signature_hash=SAMPLE_HASH_B)

    self_link = FingerprintLink(
        fingerprint_id_a=fp_1.fingerprint_id,
        fingerprint_id_b=fp_1.fingerprint_id,
        similarity_score=1.0,
        confidence="high",
    )
    db_session.add(self_link)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    for bad_score in (-0.01, 1.01):
        db_session.add(
            FingerprintLink(
                fingerprint_id_a=fp_1.fingerprint_id,
                fingerprint_id_b=fp_2.fingerprint_id,
                similarity_score=bad_score,
                confidence="medium",
            )
        )
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    db_session.add(
        FingerprintLink(
            fingerprint_id_a=fp_1.fingerprint_id,
            fingerprint_id_b=fp_2.fingerprint_id,
            similarity_score=0.75,
            confidence="critical",
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    db_session.add(
        FingerprintLink(
            fingerprint_id_a=fp_1.fingerprint_id,
            fingerprint_id_b=fp_2.fingerprint_id,
            similarity_score=0.75,
            confidence="medium",
            feedback="confirmed_same_hacker",
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_pydantic_schemas_validation_and_secret_free_enforcement(
    db_session: Session,
) -> None:
    """Pydantic v2 schemas validate bounds, normalize pairs, serialize ORM objects, and block secrets."""
    ts = datetime(2099, 10, 2, 10, 0, tzinfo=timezone.utc)
    fp_in = BehavioralFingerprintCreate(
        source_ip="192.0.2.40",
        simulation_id="sim-schema",
        signature_hash=SAMPLE_HASH.upper(),
        feature_vector={"http": ["http:path:/admin"], "ssh": ["ssh:cmd_verb:cat"]},
        protocols=["http", "ssh"],
        event_count=5,
        first_seen=ts,
        last_seen=ts + timedelta(seconds=30),
        expires_at=ts + timedelta(days=30),
    )
    assert fp_in.signature_hash == SAMPLE_HASH

    # Reject synthetic honeytoken or secret inside feature_vector
    with pytest.raises(ValidationError):
        BehavioralFingerprintCreate(
            source_ip="192.0.2.40",
            signature_hash=SAMPLE_HASH,
            feature_vector={"ssh": [f"ssh:user:htk_sim_{'c' * 40}"]},
            protocols=["ssh"],
            event_count=1,
            first_seen=ts,
            last_seen=ts,
        )

    # Reject source_ip inside feature_vector
    with pytest.raises(ValidationError):
        BehavioralFingerprintCreate(
            source_ip="192.0.2.40",
            signature_hash=SAMPLE_HASH,
            feature_vector={"source_ip": ["192.0.2.40"]},
            protocols=["http"],
            event_count=1,
            first_seen=ts,
            last_seen=ts,
        )

    # Reject naive timestamps or inverted window
    with pytest.raises(ValidationError):
        BehavioralFingerprintCreate(
            source_ip="192.0.2.40",
            signature_hash=SAMPLE_HASH,
            first_seen=datetime(2099, 10, 2, 10, 0),
            last_seen=ts,
        )
    with pytest.raises(ValidationError):
        BehavioralFingerprintCreate(
            source_ip="192.0.2.40",
            signature_hash=SAMPLE_HASH,
            first_seen=ts + timedelta(minutes=1),
            last_seen=ts,
        )

    # FingerprintLinkCreate validates confidence, score bounds, self-links, and pair ordering
    id_a, id_b = uuid4(), uuid4()
    smaller, larger = normalize_fingerprint_pair(id_a, id_b)
    link_in = FingerprintLinkCreate(
        fingerprint_id_a=larger,
        fingerprint_id_b=smaller,
        similarity_score=0.88,
        confidence="high",
        matching_dimensions=["protocols", "http", "ssh"],
        match_reasons=["Shared scanning and SSH command verb sequence"],
        differences=["temporal_cadence: +1 left-only"],
    )
    assert link_in.fingerprint_id_a == smaller
    assert link_in.fingerprint_id_b == larger

    with pytest.raises(ValidationError):
        FingerprintLinkCreate(
            fingerprint_id_a=id_a,
            fingerprint_id_b=id_a,
            similarity_score=1.0,
            confidence="high",
        )

    for bad_score in (-0.1, 1.2, float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            FingerprintLinkCreate(
                fingerprint_id_a=id_a,
                fingerprint_id_b=id_b,
                similarity_score=bad_score,
                confidence="medium",
            )

    for valid_fb in ("confirmed_similar_activity", "false_positive", "dismissed", "unreviewed"):
        assert FingerprintFeedbackUpdate(feedback=valid_fb).feedback == valid_fb  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        FingerprintFeedbackUpdate(feedback="same_attacker")  # type: ignore[arg-type]

    # ORM -> Response schema conversion
    fp_1 = _create_fingerprint(db_session, source_ip="192.0.2.41", signature_hash=SAMPLE_HASH)
    fp_2 = _create_fingerprint(db_session, source_ip="198.51.100.41", signature_hash=SAMPLE_HASH_B)
    link_orm = FingerprintLink(
        fingerprint_id_a=fp_1.fingerprint_id,
        fingerprint_id_b=fp_2.fingerprint_id,
        similarity_score=0.76,
        confidence="medium",
        matching_dimensions=["protocols", "http"],
        match_reasons=["Shared /admin probe pattern"],
        differences=[],
        feedback="confirmed_similar_activity",
    )
    db_session.add(link_orm)
    db_session.commit()
    db_session.refresh(link_orm)

    fp_resp = BehavioralFingerprintResponse.model_validate(fp_1)
    assert fp_resp.fingerprint_id == fp_1.fingerprint_id
    assert not hasattr(fp_resp, "feature_vector")
    assert "source_ip" not in fp_resp.feature_summary.dimensions_present
    assert fp_resp.feature_summary.total_tokens >= 2

    link_resp = FingerprintLinkResponse.model_validate(link_orm)
    assert link_resp.link_id == link_orm.link_id
    assert link_resp.feedback == "confirmed_similar_activity"
    assert link_resp.disclaimer == SIMILARITY_DISCLAIMER
