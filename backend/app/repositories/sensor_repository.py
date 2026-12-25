"""Database repository layer for HoneyTrace sensor health records."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.sensor_health import SensorHealth


def get_sensor_by_id(db: Session, sensor_id: str) -> SensorHealth | None:
    """Return a registered SensorHealth row by sensor_id, or None if not registered."""
    stmt = select(SensorHealth).where(SensorHealth.sensor_id == sensor_id)
    return db.execute(stmt).scalar_one_or_none()


def list_sensors(db: Session) -> list[SensorHealth]:
    """Return all registered sensors ordered deterministically by sensor_id."""
    stmt = select(SensorHealth).order_by(SensorHealth.sensor_id.asc())
    return list(db.execute(stmt).scalars().all())


def record_sensor_heartbeat(
    db: Session,
    sensor: SensorHealth,
    *,
    heartbeat_at: datetime,
    consecutive_forwarding_failures: int | None = None,
    last_successful_forward_at: datetime | None = None,
    pending_event_count: int | None = None,
) -> SensorHealth:
    """Update a registered sensor's server-side UTC heartbeat timestamp and optional telemetry.

    Omitted forwarding/pending telemetry fields are never overwritten or reset to zero.
    """
    utc_ts = heartbeat_at.astimezone(timezone.utc)
    values: dict[str, object] = {
        "last_heartbeat_at": utc_ts,
        "updated_at": utc_ts,
    }
    if consecutive_forwarding_failures is not None:
        values["consecutive_forwarding_failures"] = consecutive_forwarding_failures
    if last_successful_forward_at is not None:
        values["last_successful_forward_at"] = last_successful_forward_at.astimezone(timezone.utc)
    if pending_event_count is not None:
        values["pending_event_count"] = pending_event_count

    stmt = (
        update(SensorHealth)
        .where(SensorHealth.sensor_id == sensor.sensor_id)
        .values(**values)
    )
    db.execute(stmt)
    db.commit()
    db.refresh(sensor)
    return sensor


def record_sensor_event_received(
    db: Session,
    sensor_id: str,
    *,
    received_at: datetime,
) -> bool:
    """Atomically increment event counters for a registered sensor on newly ingested events.

    Does NOT modify last_heartbeat_at or sensor-reported forwarding telemetry fields
    (last_successful_forward_at, consecutive_forwarding_failures) so event activity,
    process liveness, and forwarding health remain strictly independent.
    Returns True if a registered sensor row was updated, False otherwise.
    """
    utc_ts = received_at.astimezone(timezone.utc)
    stmt = (
        update(SensorHealth)
        .where(SensorHealth.sensor_id == sensor_id)
        .values(
            total_events_received=SensorHealth.total_events_received + 1,
            last_event_at=utc_ts,
            updated_at=utc_ts,
        )
    )
    result = db.execute(stmt)
    updated = (result.rowcount or 0) > 0
    if updated:
        db.commit()
    return updated
