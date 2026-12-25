"""SQLAlchemy 2.x model for unified HoneyTrace security events."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, CheckConstraint, DateTime, Index, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base

ALLOWED_EVENT_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")


class Event(Base):
    """Unified security event captured from any HoneyTrace honeypot sensor."""

    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_events_severity",
        ),
        Index(
            "uq_events_honeypot_sensor_event_id",
            "honeypot_id",
            text("(details->>'sensor_event_id')"),
            unique=True,
            postgresql_where=text(
                "details->>'sensor_event_id' IS NOT NULL AND length(trim(details->>'sensor_event_id')) > 0"
            ),
        ),
    )

    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    honeypot_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    source_ip: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    session_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        index=True,
    )
    threat_indicators: Mapped[list[Any]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when an Event is instantiated."""
        if kwargs.get("event_id") is None:
            kwargs["event_id"] = uuid.uuid4()
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = datetime.now(timezone.utc)
        if kwargs.get("threat_indicators") is None:
            kwargs["threat_indicators"] = []
        if kwargs.get("details") is None:
            kwargs["details"] = {}
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a concise developer-friendly representation of the event."""
        return (
            f"Event(event_id={self.event_id!r}, honeypot_id={self.honeypot_id!r}, "
            f"event_type={self.event_type!r}, severity={self.severity!r})"
        )
