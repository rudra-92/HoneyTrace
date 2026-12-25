"""Integration and error-handling tests for Behavioral Fingerprint repository."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_engine
from app.models import BehavioralFingerprint, Event, FingerprintLink, normalize_fingerprint_pair
from app.repositories.fingerprint_repository import (
    create_fingerprint,
    create_or_get_fingerprint_link,
    get_fingerprint_by_id,
    get_fingerprint_events,
    get_fingerprint_link_by_id,
    get_fingerprint_link_by_pair,
    link_events_to_fingerprint,
    list_fingerprints,
    list_links_for_fingerprint,
    update_link_feedback,
)
from app.schemas import BehavioralFingerprintCreate, FingerprintLinkCreate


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


def _seed_event(
    db_session: Session,
    *,
    honeypot_id: str = "http-honeypot",
    timestamp_utc: datetime,
    source_ip: str = "192.0.2.10",
    path: str = "/admin",
) -> Event:
    ev = Event(
        honeypot_id=honeypot_id,
        event_type="http_request",
        timestamp_utc=timestamp_utc,
        source_ip=source_ip,
        severity="low",
        details={"method": "GET", "path": path},
    )
    db_session.add(ev)
    db_session.commit()
    db_session.refresh(ev)
    return ev


def _fp_create_payload(
    *,
    source_ip: str = "192.0.2.10",
    simulation_id: str | None = "sim-repo",
    sig_char: str = "a",
    protocols: list[str] | None = None,
    last_seen: datetime | None = None,
    expires_at: datetime | None = None,
    event_count: int = 4,
) -> BehavioralFingerprintCreate:
    ts = last_seen or datetime(2099, 11, 1, 12, 0, tzinfo=timezone.utc)
    protos = protocols if protocols is not None else ["http", "ssh"]
    return BehavioralFingerprintCreate(
        source_ip=source_ip,
        simulation_id=simulation_id,
        signature_hash=sig_char * 64,
        feature_vector={"protocols": protos, "http": ["http:path:/admin"]},
        protocols=protos,
        event_count=event_count,
        first_seen=ts - timedelta(minutes=2),
        last_seen=ts,
        expires_at=expires_at,
    )


def test_create_retrieve_events_and_duplicate_association_prevention(
    db_session: Session,
) -> None:
    t0 = datetime(2099, 11, 1, 10, 0, tzinfo=timezone.utc)
    ev1 = _seed_event(db_session, timestamp_utc=t0, path="/admin")
    ev2 = _seed_event(db_session, timestamp_utc=t0 + timedelta(seconds=5), path="/backup")
    ev3 = _seed_event(db_session, timestamp_utc=t0 + timedelta(seconds=10), path="/.env")

    fp = create_fingerprint(
        db_session,
        data=_fp_create_payload(last_seen=t0 + timedelta(seconds=10), event_count=3),
        event_ids=[ev2.event_id, ev1.event_id, ev2.event_id],
    )
    assert fp.fingerprint_id is not None

    loaded = get_fingerprint_by_id(db_session, fp.fingerprint_id, include_events=True)
    assert loaded is not None
    assert [e.event_id for e in loaded.events] == [ev1.event_id, ev2.event_id]

    # Duplicate linking of existing + duplicate in-batch IDs skips existing safely
    added = link_events_to_fingerprint(
        db_session,
        fp.fingerprint_id,
        [ev1.event_id, ev3.event_id, ev3.event_id, ev2.event_id],
    )
    assert added == 1

    # Re-linking exact same IDs adds 0 rows without error
    assert link_events_to_fingerprint(db_session, fp.fingerprint_id, [ev1.event_id, ev3.event_id]) == 0

    events_asc = get_fingerprint_events(db_session, fp.fingerprint_id)
    assert [e.event_id for e in events_asc] == [ev1.event_id, ev2.event_id, ev3.event_id]
    assert [e.event_id for e in get_fingerprint_events(db_session, fp.fingerprint_id, skip=1, limit=1)] == [
        ev2.event_id
    ]


def test_list_fingerprints_filters_expiry_and_pagination(db_session: Session) -> None:
    sim = f"sim-fp-list-{uuid4()}"
    base_ts = datetime(2099, 11, 2, 10, 0, tzinfo=timezone.utc)
    past_expiry = datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc)
    future_expiry = datetime(2099, 12, 31, 0, 0, tzinfo=timezone.utc)

    fp_oldest = create_fingerprint(
        db_session,
        data=_fp_create_payload(
            source_ip="192.0.2.11",
            simulation_id=sim,
            sig_char="1",
            protocols=["http"],
            last_seen=base_ts,
            expires_at=past_expiry,
        ),
    )
    fp_middle = create_fingerprint(
        db_session,
        data=_fp_create_payload(
            source_ip="198.51.100.11",
            simulation_id=sim,
            sig_char="2",
            protocols=["http", "ssh"],
            last_seen=base_ts + timedelta(minutes=5),
            expires_at=future_expiry,
        ),
    )
    fp_newest = create_fingerprint(
        db_session,
        data=_fp_create_payload(
            source_ip="198.51.100.12",
            simulation_id=sim,
            sig_char="3",
            protocols=["database", "ssh"],
            last_seen=base_ts + timedelta(minutes=10),
            expires_at=None,
        ),
    )

    all_rows = list_fingerprints(db_session, simulation_id=sim)
    assert [r.fingerprint_id for r in all_rows] == [
        fp_newest.fingerprint_id,
        fp_middle.fingerprint_id,
        fp_oldest.fingerprint_id,
    ]

    assert [r.fingerprint_id for r in list_fingerprints(db_session, simulation_id=sim, source_ip="198.51.100.11")] == [
        fp_middle.fingerprint_id
    ]
    assert [r.fingerprint_id for r in list_fingerprints(db_session, simulation_id=sim, signature_hash="3" * 64)] == [
        fp_newest.fingerprint_id
    ]
    assert [r.fingerprint_id for r in list_fingerprints(db_session, simulation_id=sim, protocol="ssh")] == [
        fp_newest.fingerprint_id,
        fp_middle.fingerprint_id,
    ]
    assert [r.fingerprint_id for r in list_fingerprints(db_session, simulation_id=sim, protocol="database")] == [
        fp_newest.fingerprint_id
    ]
    assert [
        r.fingerprint_id
        for r in list_fingerprints(db_session, simulation_id=sim, include_expired=False)
    ] == [fp_newest.fingerprint_id, fp_middle.fingerprint_id]

    page = list_fingerprints(db_session, simulation_id=sim, skip=1, limit=1)
    assert [r.fingerprint_id for r in page] == [fp_middle.fingerprint_id]


def test_symmetric_links_idempotency_race_recovery_and_feedback(
    db_session: Session,
) -> None:
    fp_a = create_fingerprint(db_session, data=_fp_create_payload(source_ip="192.0.2.50", sig_char="a"))
    fp_b = create_fingerprint(db_session, data=_fp_create_payload(source_ip="198.51.100.50", sig_char="b"))
    fp_c = create_fingerprint(db_session, data=_fp_create_payload(source_ip="203.0.113.50", sig_char="c"))
    smaller, larger = normalize_fingerprint_pair(fp_a.fingerprint_id, fp_b.fingerprint_id)

    link_in = FingerprintLinkCreate(
        fingerprint_id_a=larger,
        fingerprint_id_b=smaller,
        similarity_score=0.84,
        confidence="medium",
        matching_dimensions=["protocols", "http"],
        match_reasons=["Shared path scan"],
        differences=["ssh: one_sided"],
    )
    link, created = create_or_get_fingerprint_link(db_session, data=link_in)
    assert created is True
    assert link.fingerprint_id_a == smaller
    assert link.fingerprint_id_b == larger

    # Repeated symmetric lookup/create returns existing link without creating a duplicate
    same_link, created_again = create_or_get_fingerprint_link(
        db_session,
        data=FingerprintLinkCreate(
            fingerprint_id_a=smaller,
            fingerprint_id_b=larger,
            similarity_score=0.99,
            confidence="high",
        ),
    )
    assert created_again is False
    assert same_link.link_id == link.link_id

    assert get_fingerprint_link_by_pair(db_session, fp_b.fingerprint_id, fp_a.fingerprint_id) == link
    assert get_fingerprint_link_by_id(db_session, link.link_id) == link

    link_ac, _ = create_or_get_fingerprint_link(
        db_session,
        data=FingerprintLinkCreate(
            fingerprint_id_a=fp_a.fingerprint_id,
            fingerprint_id_b=fp_c.fingerprint_id,
            similarity_score=0.61,
            confidence="low",
        ),
    )

    links_for_a = list_links_for_fingerprint(db_session, fp_a.fingerprint_id)
    assert [l.link_id for l in links_for_a] == [link.link_id, link_ac.link_id]
    assert [l.link_id for l in list_links_for_fingerprint(db_session, fp_a.fingerprint_id, confidence="medium")] == [
        link.link_id
    ]

    updated = update_link_feedback(db_session, link, "confirmed_similar_activity")
    assert updated.feedback == "confirmed_similar_activity"
    assert [
        l.link_id
        for l in list_links_for_fingerprint(
            db_session, fp_b.fingerprint_id, feedback="confirmed_similar_activity"
        )
    ] == [link.link_id]


def test_repository_handles_race_integrity_error_and_sql_failures() -> None:
    mock_db = MagicMock(spec=Session)
    id_1, id_2 = uuid4(), uuid4()
    smaller, larger = normalize_fingerprint_pair(id_1, id_2)
    existing = FingerprintLink(
        fingerprint_id_a=smaller,
        fingerprint_id_b=larger,
        similarity_score=0.75,
        confidence="medium",
    )

    # First lookup returns None, commit raises IntegrityError (simulating race), second returns existing
    mock_db.execute.return_value.scalar_one_or_none.side_effect = [None, existing]
    mock_db.commit.side_effect = IntegrityError("INSERT", {}, Exception("uq_fingerprint_links_pair"))

    returned, created = create_or_get_fingerprint_link(
        mock_db,
        data=FingerprintLinkCreate(
            fingerprint_id_a=id_1,
            fingerprint_id_b=id_2,
            similarity_score=0.75,
            confidence="medium",
        ),
    )
    assert created is False
    assert returned.link_id == existing.link_id
    mock_db.rollback.assert_called_once()

    # General SQLAlchemy failure rolls back on create_fingerprint
    mock_db.reset_mock()
    mock_db.commit.side_effect = SQLAlchemyError("db write failed secret_pw")
    with pytest.raises(SQLAlchemyError):
        create_fingerprint(mock_db, data=_fp_create_payload())
    mock_db.rollback.assert_called_once()
