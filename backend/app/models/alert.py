"""SQLAlchemy 2.x Alert model and alert_events association table."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base

if TYPE_CHECKING:
    from app.models.event import Event

ALLOWED_ALERT_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
ALLOWED_ALERT_STATUSES: tuple[str, ...] = ("open", "investigating", "resolved")


alert_events = Table(
    "alert_events",
    Base.metadata,
    Column(
        "alert_id",
        Uuid(as_uuid=True),
        ForeignKey("alerts.alert_id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "event_id",
        Uuid(as_uuid=True),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    ),
)


class Alert(Base):
    """Security alert generated from correlated or suspicious honeypot events."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_alerts_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved')",
            name="ck_alerts_status",
        ),
        CheckConstraint(
            "event_count >= 1",
            name="ck_alerts_event_count_positive",
        ),
    )

    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    rule_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    honeypot_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )
    source_ip: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
    )
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="open",
        server_default=text("'open'"),
        index=True,
    )
    event_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    events: Mapped[list[Event]] = relationship(
        "Event",
        secondary=alert_events,
        backref="alerts",
    )

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when an Alert is instantiated."""
        if kwargs.get("alert_id") is None:
            kwargs["alert_id"] = uuid.uuid4()
        if kwargs.get("status") is None:
            kwargs["status"] = "open"
        if kwargs.get("event_count") is None:
            kwargs["event_count"] = 1
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = datetime.now(timezone.utc)
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a concise developer-friendly representation of the alert."""
        return (
            f"Alert(alert_id={self.alert_id!r}, rule_id={self.rule_id!r}, "
            f"severity={self.severity!r}, status={self.status!r})"
        )
