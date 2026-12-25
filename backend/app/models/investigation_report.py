"""SQLAlchemy 2.x model for persistent AI investigation reports."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base

if TYPE_CHECKING:
    from app.models.incident import Incident

ALLOWED_AI_REPORT_STATUSES: tuple[str, ...] = ("completed", "failed")
ALLOWED_AI_RISK_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")
ALLOWED_AI_CONFIDENCES: tuple[str, ...] = ("low", "medium", "high")

# Use PostgreSQL JSONB in production while staying compatible with SQLite-backed tests.
_JSONB_VARIANT = JSON().with_variant(JSONB(), "postgresql")


class AIInvestigationReportRecord(Base):
    """Persisted, validated AI investigation report linked to a HoneyTrace incident."""

    __tablename__ = "ai_investigation_reports"
    __table_args__ = (
        CheckConstraint(
            "status IN ('completed', 'failed')",
            name="ck_ai_reports_status",
        ),
        CheckConstraint(
            "risk_level IS NULL OR risk_level IN ('low', 'medium', 'high', 'critical')",
            name="ck_ai_reports_risk_level",
        ),
        CheckConstraint(
            "confidence IS NULL OR confidence IN ('low', 'medium', 'high')",
            name="ck_ai_reports_confidence",
        ),
        Index(
            "ix_ai_reports_incident_created",
            "incident_id",
            "created_at",
        ),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    model: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )
    is_mock: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="completed",
        server_default=text("'completed'"),
    )
    risk_level: Mapped[str | None] = mapped_column(
        String(16),
        nullable=True,
    )
    confidence: Mapped[str | None] = mapped_column(
        String(16),
        nullable=True,
    )
    report_content: Mapped[dict[str, Any] | None] = mapped_column(
        _JSONB_VARIANT,
        nullable=True,
    )
    evidence_references: Mapped[dict[str, Any]] = mapped_column(
        _JSONB_VARIANT,
        nullable=False,
        default=lambda: {"event_ids": [], "alert_ids": []},
    )
    token_usage: Mapped[dict[str, Any] | None] = mapped_column(
        _JSONB_VARIANT,
        nullable=True,
    )
    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    untrusted_data_notice: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        index=True,
    )

    incident: Mapped[Incident] = relationship(
        "Incident",
        backref="investigation_reports",
    )

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when instantiated."""
        if kwargs.get("report_id") is None:
            kwargs["report_id"] = uuid.uuid4()
        if kwargs.get("is_mock") is None:
            kwargs["is_mock"] = False
        if kwargs.get("status") is None:
            kwargs["status"] = "completed"
        if kwargs.get("evidence_references") is None:
            kwargs["evidence_references"] = {"event_ids": [], "alert_ids": []}
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = datetime.now(timezone.utc)
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a concise developer-friendly representation without report secrets."""
        return (
            f"AIInvestigationReportRecord(report_id={self.report_id!r}, "
            f"incident_id={self.incident_id!r}, provider={self.provider!r}, "
            f"status={self.status!r})"
        )
