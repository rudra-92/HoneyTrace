"""Repository layer for persistent behavioral fingerprints and similarity links."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import cast, func, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.models.fingerprint import (
    BehavioralFingerprint,
    BehavioralFingerprintEvent,
    FingerprintLink,
    normalize_fingerprint_pair,
)
from app.schemas.fingerprint import BehavioralFingerprintCreate, FingerprintLinkCreate


def _deduplicate_uuids(values: Sequence[UUID]) -> list[UUID]:
    seen: set[UUID] = set()
    ordered: list[UUID] = []
    for item in values:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _is_postgresql(db: Session) -> bool:
    try:
        bind = db.get_bind()
    except Exception:
        return False
    return getattr(getattr(bind, "dialect", None), "name", None) == "postgresql"


def create_fingerprint(
    db: Session,
    *,
    data: BehavioralFingerprintCreate,
    event_ids: Sequence[UUID] = (),
) -> BehavioralFingerprint:
    """Persist a sanitized BehavioralFingerprint and optional supporting event links."""
    unique_event_ids = _deduplicate_uuids(event_ids)
    fingerprint = BehavioralFingerprint(
        source_ip=data.source_ip,
        simulation_id=data.simulation_id,
        signature_hash=data.signature_hash,
        feature_vector=data.feature_vector,
        protocols=data.protocols,
        event_count=data.event_count,
        first_seen=data.first_seen,
        last_seen=data.last_seen,
        expires_at=data.expires_at,
    )
    try:
        db.add(fingerprint)
        if unique_event_ids:
            db.flush()
            now_utc = datetime.now(timezone.utc)
            if _is_postgresql(db):
                rows = [
                    {
                        "fingerprint_id": fingerprint.fingerprint_id,
                        "event_id": event_id,
                        "created_at": now_utc,
                    }
                    for event_id in unique_event_ids
                ]
                db.execute(
                    pg_insert(BehavioralFingerprintEvent)
                    .values(rows)
                    .on_conflict_do_nothing(index_elements=["fingerprint_id", "event_id"])
                )
            else:
                for event_id in unique_event_ids:
                    db.add(
                        BehavioralFingerprintEvent(
                            fingerprint_id=fingerprint.fingerprint_id,
                            event_id=event_id,
                            created_at=now_utc,
                        )
                    )
        db.commit()
        db.refresh(fingerprint)
        return fingerprint
    except SQLAlchemyError:
        db.rollback()
        raise


def get_fingerprint_by_id(
    db: Session,
    fingerprint_id: UUID,
    *,
    include_events: bool = False,
) -> BehavioralFingerprint | None:
    """Fetch a single BehavioralFingerprint by UUID, optionally eager-loading events."""
    stmt = select(BehavioralFingerprint).where(
        BehavioralFingerprint.fingerprint_id == fingerprint_id
    )
    if include_events:
        stmt = stmt.options(selectinload(BehavioralFingerprint.events))
    return db.execute(stmt).scalar_one_or_none()


def list_fingerprints(
    db: Session,
    *,
    source_ip: str | None = None,
    simulation_id: str | None = None,
    protocol: str | None = None,
    signature_hash: str | None = None,
    include_expired: bool = True,
    skip: int = 0,
    limit: int = 20,
) -> list[BehavioralFingerprint]:
    """Query behavioral fingerprints with SQL filters, pagination, and newest-first order."""
    stmt = select(BehavioralFingerprint)

    if source_ip is not None:
        stmt = stmt.where(BehavioralFingerprint.source_ip == source_ip)
    if simulation_id is not None:
        stmt = stmt.where(BehavioralFingerprint.simulation_id == simulation_id)
    if protocol is not None:
        stmt = stmt.where(cast(BehavioralFingerprint.protocols, JSONB).contains([protocol]))
    if signature_hash is not None:
        stmt = stmt.where(BehavioralFingerprint.signature_hash == signature_hash)
    if not include_expired:
        now_utc = datetime.now(timezone.utc)
        stmt = stmt.where(
            (BehavioralFingerprint.expires_at.is_(None))
            | (BehavioralFingerprint.expires_at > now_utc)
        )

    stmt = (
        stmt.order_by(
            BehavioralFingerprint.last_seen.desc(),
            BehavioralFingerprint.created_at.desc(),
            BehavioralFingerprint.fingerprint_id.desc(),
        )
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def link_events_to_fingerprint(
    db: Session,
    fingerprint_id: UUID,
    event_ids: Sequence[UUID],
) -> int:
    """Associate supporting Events with a BehavioralFingerprint, skipping duplicates."""
    unique_event_ids = _deduplicate_uuids(event_ids)
    if not unique_event_ids:
        return 0

    try:
        existing_ids = set(
            db.execute(
                select(BehavioralFingerprintEvent.event_id).where(
                    BehavioralFingerprintEvent.fingerprint_id == fingerprint_id,
                    BehavioralFingerprintEvent.event_id.in_(unique_event_ids),
                )
            )
            .scalars()
            .all()
        )
        missing_ids = [eid for eid in unique_event_ids if eid not in existing_ids]
        if not missing_ids:
            return 0

        now_utc = datetime.now(timezone.utc)
        if _is_postgresql(db):
            rows = [
                {
                    "fingerprint_id": fingerprint_id,
                    "event_id": event_id,
                    "created_at": now_utc,
                }
                for event_id in missing_ids
            ]
            result = db.execute(
                pg_insert(BehavioralFingerprintEvent)
                .values(rows)
                .on_conflict_do_nothing(index_elements=["fingerprint_id", "event_id"])
            )
            db.commit()
            rowcount = getattr(result, "rowcount", None)
            return int(rowcount) if isinstance(rowcount, int) and rowcount >= 0 else len(missing_ids)

        for event_id in missing_ids:
            db.add(
                BehavioralFingerprintEvent(
                    fingerprint_id=fingerprint_id,
                    event_id=event_id,
                    created_at=now_utc,
                )
            )
        db.commit()
        return len(missing_ids)
    except SQLAlchemyError:
        db.rollback()
        raise


def get_fingerprint_events(
    db: Session,
    fingerprint_id: UUID,
    *,
    skip: int = 0,
    limit: int = 100,
) -> list[Event]:
    """Retrieve Events linked to a BehavioralFingerprint in chronological order."""
    stmt = (
        select(Event)
        .join(
            BehavioralFingerprintEvent,
            Event.event_id == BehavioralFingerprintEvent.event_id,
        )
        .where(BehavioralFingerprintEvent.fingerprint_id == fingerprint_id)
        .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def get_fingerprint_link_by_id(
    db: Session,
    link_id: UUID,
) -> FingerprintLink | None:
    """Fetch a single FingerprintLink by UUID."""
    stmt = select(FingerprintLink).where(FingerprintLink.link_id == link_id)
    return db.execute(stmt).scalar_one_or_none()


def get_fingerprint_link_by_pair(
    db: Session,
    fingerprint_id_a: UUID,
    fingerprint_id_b: UUID,
) -> FingerprintLink | None:
    """Fetch an existing symmetric FingerprintLink for two fingerprint UUIDs."""
    norm_a, norm_b = normalize_fingerprint_pair(fingerprint_id_a, fingerprint_id_b)
    stmt = select(FingerprintLink).where(
        FingerprintLink.fingerprint_id_a == norm_a,
        FingerprintLink.fingerprint_id_b == norm_b,
    )
    return db.execute(stmt).scalar_one_or_none()


def create_or_get_fingerprint_link(
    db: Session,
    *,
    data: FingerprintLinkCreate,
) -> tuple[FingerprintLink, bool]:
    """Persist a symmetric FingerprintLink idempotently for (fingerprint_id_a, fingerprint_id_b).

    Returns ``(link, created)`` where ``created`` is False if a comparison for the pair
    already existed.
    """
    norm_a, norm_b = normalize_fingerprint_pair(data.fingerprint_id_a, data.fingerprint_id_b)
    existing = get_fingerprint_link_by_pair(db, norm_a, norm_b)
    if existing is not None:
        return existing, False

    link = FingerprintLink(
        fingerprint_id_a=norm_a,
        fingerprint_id_b=norm_b,
        similarity_score=data.similarity_score,
        confidence=data.confidence,
        matching_dimensions=data.matching_dimensions,
        match_reasons=data.match_reasons,
        differences=data.differences,
        feedback=data.feedback,
    )
    try:
        db.add(link)
        db.commit()
        db.refresh(link)
        return link, True
    except IntegrityError:
        db.rollback()
        existing_after_conflict = get_fingerprint_link_by_pair(db, norm_a, norm_b)
        if existing_after_conflict is not None:
            return existing_after_conflict, False
        raise
    except SQLAlchemyError:
        db.rollback()
        raise


def list_links_for_fingerprint(
    db: Session,
    fingerprint_id: UUID,
    *,
    confidence: str | None = None,
    feedback: str | None = None,
    min_score: float | None = None,
    skip: int = 0,
    limit: int = 50,
) -> list[FingerprintLink]:
    """List similarity links involving the given fingerprint, ordered by score descending."""
    stmt = select(FingerprintLink).where(
        or_(
            FingerprintLink.fingerprint_id_a == fingerprint_id,
            FingerprintLink.fingerprint_id_b == fingerprint_id,
        )
    )
    if confidence is not None:
        stmt = stmt.where(FingerprintLink.confidence == confidence)
    if feedback is not None:
        stmt = stmt.where(FingerprintLink.feedback == feedback)
    if min_score is not None:
        stmt = stmt.where(FingerprintLink.similarity_score >= min_score)

    stmt = (
        stmt.order_by(
            FingerprintLink.similarity_score.desc(),
            FingerprintLink.created_at.desc(),
            FingerprintLink.link_id.desc(),
        )
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def update_link_feedback(
    db: Session,
    link: FingerprintLink,
    feedback: str,
) -> FingerprintLink:
    """Persist updated analyst feedback on an existing FingerprintLink."""
    try:
        link.feedback = feedback
        link.updated_at = datetime.now(timezone.utc)
        db.add(link)
        db.commit()
        db.refresh(link)
        return link
    except SQLAlchemyError:
        db.rollback()
        raise


def find_active_window_fingerprint(
    db: Session,
    *,
    source_ip: str,
    simulation_id: str | None,
    event_ts: datetime,
    window_minutes: int,
    now_utc: datetime | None = None,
) -> BehavioralFingerprint | None:
    """Find the most recent non-expired active-window fingerprint matching IP, simulation, and time."""
    window = timedelta(minutes=window_minutes)
    lower_bound = event_ts - window
    upper_bound = event_ts + window
    check_now = now_utc or datetime.now(timezone.utc)

    stmt = select(BehavioralFingerprint).where(
        BehavioralFingerprint.source_ip == source_ip,
        BehavioralFingerprint.last_seen >= lower_bound,
        BehavioralFingerprint.first_seen <= upper_bound,
        or_(
            BehavioralFingerprint.expires_at.is_(None),
            BehavioralFingerprint.expires_at > check_now,
        ),
    )
    if simulation_id is None:
        stmt = stmt.where(BehavioralFingerprint.simulation_id.is_(None))
    else:
        stmt = stmt.where(BehavioralFingerprint.simulation_id == simulation_id)

    stmt = stmt.order_by(
        BehavioralFingerprint.last_seen.desc(),
        BehavioralFingerprint.created_at.desc(),
        BehavioralFingerprint.fingerprint_id.desc(),
    )
    return db.execute(stmt).scalars().first()


def list_recent_events_in_window(
    db: Session,
    *,
    source_ip: str,
    simulation_id: str | None,
    window_start: datetime,
    window_end: datetime,
    limit: int = 100,
) -> list[Event]:
    """Fetch bounded recent Events for (source_ip, simulation_id) within a time window."""
    sim_expr = Event.details.op("->>")("simulation_id")
    stmt = select(Event).where(
        Event.source_ip == source_ip,
        Event.timestamp_utc >= window_start,
        Event.timestamp_utc <= window_end,
    )
    if simulation_id is None:
        stmt = stmt.where(
            or_(sim_expr.is_(None), func.length(func.btrim(sim_expr)) == 0)
        )
    else:
        stmt = stmt.where(func.btrim(sim_expr) == simulation_id)

    stmt = stmt.order_by(Event.timestamp_utc.desc(), Event.event_id.desc()).limit(limit)
    rows = list(db.execute(stmt).scalars().all())
    rows.reverse()
    return rows


def list_alerts_for_events(
    db: Session,
    event_ids: Sequence[UUID],
) -> list[Alert]:
    """Fetch distinct Alert rows associated with any of the given supporting event IDs."""
    unique_ids = _deduplicate_uuids(event_ids)
    if not unique_ids:
        return []
    stmt = (
        select(Alert)
        .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
        .where(alert_events.c.event_id.in_(unique_ids))
        .distinct()
        .order_by(Alert.first_seen.asc(), Alert.alert_id.asc())
    )
    return list(db.execute(stmt).scalars().all())


def count_fingerprint_events(
    db: Session,
    fingerprint_id: UUID,
) -> int:
    """Return the exact number of supporting events associated with a fingerprint."""
    stmt = select(func.count()).select_from(BehavioralFingerprintEvent).where(
        BehavioralFingerprintEvent.fingerprint_id == fingerprint_id
    )
    return int(db.execute(stmt).scalar_one())


def update_window_fingerprint(
    db: Session,
    fingerprint: BehavioralFingerprint,
    *,
    data: BehavioralFingerprintCreate,
    event_ids: Sequence[UUID],
) -> BehavioralFingerprint:
    """Update an existing activity-window fingerprint and attach new supporting events atomically."""
    unique_event_ids = _deduplicate_uuids(event_ids)
    try:
        if unique_event_ids:
            existing_ids = set(
                db.execute(
                    select(BehavioralFingerprintEvent.event_id).where(
                        BehavioralFingerprintEvent.fingerprint_id == fingerprint.fingerprint_id,
                        BehavioralFingerprintEvent.event_id.in_(unique_event_ids),
                    )
                )
                .scalars()
                .all()
            )
            missing_ids = [eid for eid in unique_event_ids if eid not in existing_ids]
            if missing_ids:
                now_utc = datetime.now(timezone.utc)
                if _is_postgresql(db):
                    rows = [
                        {
                            "fingerprint_id": fingerprint.fingerprint_id,
                            "event_id": event_id,
                            "created_at": now_utc,
                        }
                        for event_id in missing_ids
                    ]
                    db.execute(
                        pg_insert(BehavioralFingerprintEvent)
                        .values(rows)
                        .on_conflict_do_nothing(index_elements=["fingerprint_id", "event_id"])
                    )
                else:
                    for event_id in missing_ids:
                        db.add(
                            BehavioralFingerprintEvent(
                                fingerprint_id=fingerprint.fingerprint_id,
                                event_id=event_id,
                                created_at=now_utc,
                            )
                        )
                db.flush()

        exact_count = count_fingerprint_events(db, fingerprint.fingerprint_id)
        fingerprint.signature_hash = data.signature_hash
        fingerprint.feature_vector = data.feature_vector
        fingerprint.protocols = data.protocols
        fingerprint.event_count = max(data.event_count, exact_count)
        fingerprint.first_seen = (
            min(fingerprint.first_seen, data.first_seen)
            if fingerprint.first_seen is not None
            else data.first_seen
        )
        fingerprint.last_seen = (
            max(fingerprint.last_seen, data.last_seen)
            if fingerprint.last_seen is not None
            else data.last_seen
        )
        fingerprint.expires_at = data.expires_at
        db.add(fingerprint)
        db.commit()
        db.refresh(fingerprint)
        return fingerprint
    except SQLAlchemyError:
        db.rollback()
        raise


def list_eligible_comparison_candidates(
    db: Session,
    *,
    exclude_fingerprint_id: UUID,
    simulation_id: str | None,
    min_event_count: int = 1,
    limit: int = 25,
    now_utc: datetime | None = None,
) -> list[BehavioralFingerprint]:
    """Fetch bounded non-expired Threat Memory candidates eligible for comparison."""
    check_now = now_utc or datetime.now(timezone.utc)
    stmt = select(BehavioralFingerprint).where(
        BehavioralFingerprint.fingerprint_id != exclude_fingerprint_id,
        BehavioralFingerprint.event_count >= min_event_count,
        or_(
            BehavioralFingerprint.expires_at.is_(None),
            BehavioralFingerprint.expires_at > check_now,
        ),
    )
    if simulation_id is None:
        stmt = stmt.where(BehavioralFingerprint.simulation_id.is_(None))
    else:
        stmt = stmt.where(BehavioralFingerprint.simulation_id == simulation_id)

    stmt = (
        stmt.order_by(
            BehavioralFingerprint.last_seen.desc(),
            BehavioralFingerprint.created_at.desc(),
            BehavioralFingerprint.fingerprint_id.desc(),
        )
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def update_unreviewed_fingerprint_link(
    db: Session,
    link: FingerprintLink,
    *,
    data: FingerprintLinkCreate,
) -> FingerprintLink:
    """Refresh score/explanation on an unreviewed link without overwriting analyst feedback."""
    if link.feedback not in (None, "unreviewed"):
        return link
    try:
        link.similarity_score = data.similarity_score
        link.confidence = data.confidence
        link.matching_dimensions = data.matching_dimensions
        link.match_reasons = data.match_reasons
        link.differences = data.differences
        link.updated_at = datetime.now(timezone.utc)
        db.add(link)
        db.commit()
        db.refresh(link)
        return link
    except SQLAlchemyError:
        db.rollback()
        raise
