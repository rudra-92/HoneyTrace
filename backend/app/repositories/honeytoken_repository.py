"""Repository layer for persisting and querying HoneyTrace honeytokens in PostgreSQL."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import case, select, update
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.models.honeytoken import Honeytoken

_DETECTABLE_STATUSES: tuple[str, str] = ("active", "triggered")


class DuplicateHoneytokenError(RuntimeError):
    """Raised when inserting a honeytoken violates token_hash uniqueness."""


def create_honeytoken(
    db: Session,
    *,
    label: str,
    token_type: str,
    token_hash: str,
    token_hint: str,
    placement: str,
    severity: str = "high",
) -> Honeytoken:
    """Persist a new synthetic honeytoken (hash and safe metadata only)."""
    honeytoken = Honeytoken(
        label=label,
        token_type=token_type,
        token_hash=token_hash,
        token_hint=token_hint,
        placement=placement,
        status="active",
        trigger_count=0,
        last_triggered_at=None,
        severity=severity,
    )
    try:
        db.add(honeytoken)
        db.commit()
        db.refresh(honeytoken)
        return honeytoken
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateHoneytokenError(
            "A honeytoken with a conflicting token hash already exists."
        ) from exc
    except SQLAlchemyError:
        db.rollback()
        raise


def get_honeytoken_by_id(
    db: Session,
    honeytoken_id: UUID,
) -> Honeytoken | None:
    """Fetch a single Honeytoken record by UUID."""
    stmt = select(Honeytoken).where(Honeytoken.honeytoken_id == honeytoken_id)
    return db.execute(stmt).scalar_one_or_none()


def list_honeytokens(
    db: Session,
    *,
    status: str | None = None,
    token_type: str | None = None,
    severity: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Honeytoken]:
    """Query honeytokens with SQL filters, pagination, and newest-first order."""
    stmt = select(Honeytoken)

    if status is not None:
        stmt = stmt.where(Honeytoken.status == status)
    if token_type is not None:
        stmt = stmt.where(Honeytoken.token_type == token_type)
    if severity is not None:
        stmt = stmt.where(Honeytoken.severity == severity)

    stmt = (
        stmt.order_by(Honeytoken.created_at.desc(), Honeytoken.honeytoken_id.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def list_honeytoken_interactions(
    db: Session,
    honeytoken_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[tuple[Event, Alert]]:
    """Return deduplicated (Event, Alert) pairs linked to HTK001 alerts for a honeytoken."""
    marker = f"honeytoken_id={honeytoken_id}"
    stmt = (
        select(Event, Alert)
        .join(alert_events, alert_events.c.event_id == Event.event_id)
        .join(Alert, Alert.alert_id == alert_events.c.alert_id)
        .where(
            Alert.rule_id == "HTK001",
            Alert.description.contains(marker),
        )
        .ext(distinct_on(Event.timestamp_utc, Event.event_id))
        .order_by(Event.timestamp_utc.desc(), Event.event_id.desc(), Alert.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).all())


def find_matching_active_tokens(
    db: Session,
    candidate_hashes: Sequence[str],
) -> list[Honeytoken]:
    """Return non-revoked Honeytoken rows matching any candidate HMAC hash."""
    unique_hashes = sorted(
        {
            item.strip().lower()
            for item in candidate_hashes
            if isinstance(item, str) and item.strip()
        }
    )
    if not unique_hashes:
        return []

    stmt = (
        select(Honeytoken)
        .where(
            Honeytoken.token_hash.in_(unique_hashes),
            Honeytoken.status.in_(_DETECTABLE_STATUSES),
        )
        .order_by(Honeytoken.created_at.asc(), Honeytoken.honeytoken_id.asc())
    )
    return list(db.execute(stmt).scalars().all())


def list_honeytoken_interactions(
    db: Session,
    honeytoken_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[tuple[Event, Alert]]:
    """Return deduplicated (Event, Alert) pairs linked to HTK001 alerts for a honeytoken."""
    marker = f"honeytoken_id={honeytoken_id}"
    stmt = (
        select(Event, Alert)
        .join(alert_events, alert_events.c.event_id == Event.event_id)
        .join(Alert, Alert.alert_id == alert_events.c.alert_id)
        .where(
            Alert.rule_id == "HTK001",
            Alert.description.contains(marker),
        )
        .ext(distinct_on(Event.timestamp_utc, Event.event_id))
        .order_by(Event.timestamp_utc.desc(), Event.event_id.desc(), Alert.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).all())


def record_honeytoken_trigger(
    db: Session,
    honeytoken_id: UUID,
    *,
    triggered_at: datetime | None = None,
    commit: bool = True,
) -> Honeytoken | None:
    """Atomically increment trigger_count for an active/triggered honeytoken.

    Revoked honeytokens are excluded in SQL so they can never be reactivated.
    """
    trigger_ts = (triggered_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_utc = datetime.now(timezone.utc)

    stmt = (
        update(Honeytoken)
        .where(
            Honeytoken.honeytoken_id == honeytoken_id,
            Honeytoken.status.in_(_DETECTABLE_STATUSES),
        )
        .values(
            trigger_count=Honeytoken.trigger_count + 1,
            status="triggered",
            last_triggered_at=case(
                (Honeytoken.last_triggered_at.is_(None), trigger_ts),
                (Honeytoken.last_triggered_at < trigger_ts, trigger_ts),
                else_=Honeytoken.last_triggered_at,
            ),
            updated_at=now_utc,
        )
        .returning(Honeytoken)
    )
    try:
        updated = db.execute(stmt).scalar_one_or_none()
        if updated is None:
            return None
        if commit:
            db.commit()
            db.refresh(updated)
        return updated
    except SQLAlchemyError:
        db.rollback()
        raise


def revoke_honeytoken(
    db: Session,
    honeytoken_id: UUID,
) -> Honeytoken | None:
    """Atomically revoke an active or triggered honeytoken.

    Returns None if the honeytoken does not exist or is already revoked.
    """
    now_utc = datetime.now(timezone.utc)
    stmt = (
        update(Honeytoken)
        .where(
            Honeytoken.honeytoken_id == honeytoken_id,
            Honeytoken.status.in_(_DETECTABLE_STATUSES),
        )
        .values(
            status="revoked",
            updated_at=now_utc,
        )
        .returning(Honeytoken)
    )
    try:
        updated = db.execute(stmt).scalar_one_or_none()
        if updated is None:
            return None
        db.commit()
        db.refresh(updated)
        return updated
    except SQLAlchemyError:
        db.rollback()
        raise
