"""SQLAlchemy 2.x Honeytoken model for synthetic decoy credential tracking."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Integer, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base

ALLOWED_HONEYTOKEN_STATUSES: tuple[str, ...] = ("active", "triggered", "revoked")
ALLOWED_HONEYTOKEN_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")


class Honeytoken(Base):
    """Registered synthetic decoy token stored exclusively as an HMAC hash and safe metadata."""

    __tablename__ = "honeytokens"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'triggered', 'revoked')",
            name="ck_honeytokens_status",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_honeytokens_severity",
        ),
        CheckConstraint(
            "trigger_count >= 0",
            name="ck_honeytokens_trigger_count_non_negative",
        ),
    )

    honeytoken_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    label: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    token_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        unique=True,
        index=True,
    )
    token_hint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    placement: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="active",
        server_default=text("'active'"),
        index=True,
    )
    trigger_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    last_triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="high",
        server_default=text("'high'"),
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

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when a Honeytoken is instantiated."""
        now_utc = datetime.now(timezone.utc)
        if kwargs.get("honeytoken_id") is None:
            kwargs["honeytoken_id"] = uuid.uuid4()
        if kwargs.get("status") is None:
            kwargs["status"] = "active"
        if kwargs.get("trigger_count") is None:
            kwargs["trigger_count"] = 0
        if kwargs.get("severity") is None:
            kwargs["severity"] = "high"
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = now_utc
        if kwargs.get("updated_at") is None:
            kwargs["updated_at"] = now_utc
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a safe representation without exposing token_hash or secret values."""
        return (
            f"Honeytoken(honeytoken_id={self.honeytoken_id!r}, label={self.label!r}, "
            f"token_type={self.token_type!r}, status={self.status!r}, severity={self.severity!r})"
        )
