"""SQLAlchemy 2.x model for persistent HoneyTrace sensor health tracking."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base

ALLOWED_SENSOR_PROTOCOLS: tuple[str, ...] = ("http", "ssh", "database")
ALLOWED_SENSOR_STATUSES: tuple[str, ...] = ("online", "offline", "unknown")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SensorHealth(Base):
    """Persistent health and forwarding telemetry metadata for a registered honeypot sensor."""

    __tablename__ = "sensor_health"
    __table_args__ = (
        CheckConstraint(
            "protocol IN ('http', 'ssh', 'database')",
            name="ck_sensor_health_protocol",
        ),
        CheckConstraint(
            "port >= 1 AND port <= 65535",
            name="ck_sensor_health_port_range",
        ),
        CheckConstraint(
            "total_events_received >= 0",
            name="ck_sensor_health_total_events_non_negative",
        ),
        CheckConstraint(
            "consecutive_forwarding_failures IS NULL OR consecutive_forwarding_failures >= 0",
            name="ck_sensor_health_failures_non_negative",
        ),
        CheckConstraint(
            "pending_event_count IS NULL OR pending_event_count >= 0",
            name="ck_sensor_health_pending_events_non_negative",
        ),
        Index("ix_sensor_health_protocol", "protocol"),
        Index("ix_sensor_health_last_heartbeat_at", "last_heartbeat_at"),
        Index("ix_sensor_health_last_event_at", "last_event_at"),
    )

    sensor_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sensor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False)
    host: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="127.0.0.1",
        server_default=text("'127.0.0.1'"),
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_event_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    total_events_received: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    last_successful_forward_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    consecutive_forwarding_failures: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    pending_event_count: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        server_default=text("CURRENT_TIMESTAMP"),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
        server_default=text("CURRENT_TIMESTAMP"),
    )
