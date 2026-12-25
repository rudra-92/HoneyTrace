"""Repository layer for persisting HoneyTrace events in PostgreSQL."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.event import Event
from app.schemas.event import EventCreate


def _extract_sensor_event_id(details: object) -> str | None:
    """Safely extract a non-empty sensor_event_id string from event details."""
    if not isinstance(details, dict):
        return None
    raw_value = details.get("sensor_event_id")
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        return cleaned or None
    return None


def get_event_by_sensor_id(
    db: Session,
    honeypot_id: str,
    sensor_event_id: str,
) -> Event | None:
    """Return an existing Event matching (honeypot_id, details.sensor_event_id)."""
    stmt = select(Event).where(
        Event.honeypot_id == honeypot_id,
        Event.details.op("->>")("sensor_event_id") == sensor_event_id,
    )
    return db.execute(stmt).scalar_one_or_none()


def create_or_get_event(db: Session, event_data: EventCreate) -> tuple[Event, bool]:
    """Persist an event idempotently by (honeypot_id, details.sensor_event_id).

    Returns (event, created) where created is False if a matching sensor event already existed.
    """
    payload_dict = event_data.model_dump()
    sensor_event_id = _extract_sensor_event_id(payload_dict.get("details"))

    if sensor_event_id is not None:
        existing = get_event_by_sensor_id(db, event_data.honeypot_id, sensor_event_id)
        if existing is not None:
            return existing, False
        payload_dict["details"] = {
            **payload_dict["details"],
            "sensor_event_id": sensor_event_id,
        }

    event = Event(**payload_dict)
    try:
        db.add(event)
        db.commit()
        db.refresh(event)
        return event, True
    except IntegrityError:
        db.rollback()
        if sensor_event_id is not None:
            existing = get_event_by_sensor_id(db, event_data.honeypot_id, sensor_event_id)
            if existing is not None:
                return existing, False
        raise
    except SQLAlchemyError:
        db.rollback()
        raise


def create_event(db: Session, event_data: EventCreate) -> Event:
    """Persist a validated event payload into the events table and return it."""
    saved_event, _ = create_or_get_event(db, event_data)
    return saved_event


def get_event_by_id(db: Session, event_id: UUID) -> Event | None:
    """Return a single Event by its UUID primary key, or None if not found."""
    stmt = select(Event).where(Event.event_id == event_id)
    return db.execute(stmt).scalar_one_or_none()


def _escape_like_pattern(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_events(
    db: Session,
    *,
    honeypot_id: str | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    source_ip: str | None = None,
    from_ts: datetime | None = None,
    to_ts: datetime | None = None,
    q: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Event]:
    """Query events from PostgreSQL with optional filters, pagination, and descending created_at order."""
    stmt = select(Event)

    if honeypot_id is not None:
        stmt = stmt.where(Event.honeypot_id == honeypot_id)
    if severity is not None:
        stmt = stmt.where(Event.severity == severity)
    if event_type is not None:
        stmt = stmt.where(Event.event_type == event_type)
    if source_ip is not None:
        stmt = stmt.where(Event.source_ip == source_ip)
    if from_ts is not None:
        stmt = stmt.where(Event.timestamp_utc >= from_ts.astimezone(timezone.utc))
    if to_ts is not None:
        stmt = stmt.where(Event.timestamp_utc <= to_ts.astimezone(timezone.utc))
    if q is not None:
        pattern = f"%{_escape_like_pattern(q)}%"
        stmt = stmt.where(
            or_(
                Event.event_type.ilike(pattern, escape="\\"),
                Event.honeypot_id.ilike(pattern, escape="\\"),
                Event.source_ip.ilike(pattern, escape="\\"),
                Event.session_id.ilike(pattern, escape="\\"),
            )
        )

    stmt = stmt.order_by(Event.created_at.desc(), Event.event_id.desc()).offset(skip).limit(limit)
    return list(db.execute(stmt).scalars().all())
