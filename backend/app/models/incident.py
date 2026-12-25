"""SQLAlchemy 2.x Incident model and incident_alerts association table."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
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
    from app.models.alert import Alert

ALLOWED_INCIDENT_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
ALLOWED_INCIDENT_STATUSES: tuple[str, ...] = ("open", "investigating", "resolved")


incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column(
        "incident_id",
        Uuid(as_uuid=True),
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "alert_id",
        Uuid(as_uuid=True),
        ForeignKey("alerts.alert_id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    ),
)


class Incident(Base):
    """Cross-honeypot security incident correlating related alerts from the same source IP."""

    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_incidents_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved')",
            name="ck_incidents_status",
        ),
        CheckConstraint(
            "alert_count >= 1",
            name="ck_incidents_alert_count_positive",
        ),
        Index(
            "ix_incidents_lookup",
            "source_ip",
            "simulation_id",
            "status",
            "last_seen",
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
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
    source_ip: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    simulation_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
    )
    honeypot_ids: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    alert_count: Mapped[int] = mapped_column(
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
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    alerts: Mapped[list[Alert]] = relationship(
        "Alert",
        secondary=incident_alerts,
        backref="incidents",
    )

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when an Incident is instantiated."""
        now_utc = datetime.now(timezone.utc)
        if kwargs.get("incident_id") is None:
            kwargs["incident_id"] = uuid.uuid4()
        if kwargs.get("status") is None:
            kwargs["status"] = "open"
        if kwargs.get("honeypot_ids") is None:
            kwargs["honeypot_ids"] = []
        if kwargs.get("alert_count") is None:
            kwargs["alert_count"] = 1
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = now_utc
        if kwargs.get("updated_at") is None:
            kwargs["updated_at"] = now_utc
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a concise developer-friendly representation of the incident."""
        return (
            f"Incident(incident_id={self.incident_id!r}, source_ip={self.source_ip!r}, "
            f"severity={self.severity!r}, status={self.status!r})"
        )
