"""SQLAlchemy 2.x models for persistent Behavioral Fingerprinting and Threat Memory."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base

if TYPE_CHECKING:
    from app.models.event import Event

ALLOWED_FINGERPRINT_CONFIDENCES: tuple[str, ...] = ("low", "medium", "high")
ALLOWED_FINGERPRINT_FEEDBACK: tuple[str, ...] = (
    "confirmed_similar_activity",
    "false_positive",
    "dismissed",
    "unreviewed",
)


def normalize_fingerprint_pair(
    fingerprint_id_a: uuid.UUID,
    fingerprint_id_b: uuid.UUID,
) -> tuple[uuid.UUID, uuid.UUID]:
    """Return a canonical (smaller, larger) UUID pair for symmetric link storage."""
    if fingerprint_id_a.bytes <= fingerprint_id_b.bytes:
        return fingerprint_id_a, fingerprint_id_b
    return fingerprint_id_b, fingerprint_id_a


class BehavioralFingerprint(Base):
    """Persistent sanitized behavioral signature extracted from an activity window.

    Note: ``source_ip`` is stored strictly as session context metadata and must never be
    included inside ``feature_vector`` or ``signature_hash``.
    """

    __tablename__ = "behavioral_fingerprints"
    __table_args__ = (
        CheckConstraint(
            "event_count >= 0",
            name="ck_behavioral_fingerprints_event_count_non_negative",
        ),
        Index(
            "ix_behavioral_fingerprints_sim_last_seen",
            "simulation_id",
            "last_seen",
        ),
        Index(
            "ix_behavioral_fingerprints_sig_expires",
            "signature_hash",
            "expires_at",
        ),
    )

    fingerprint_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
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
    signature_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    feature_vector: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    protocols: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    event_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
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
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    event_associations: Mapped[list[BehavioralFingerprintEvent]] = relationship(
        "BehavioralFingerprintEvent",
        back_populates="fingerprint",
        cascade="all, delete-orphan",
    )
    events: Mapped[list[Event]] = relationship(
        "Event",
        secondary="behavioral_fingerprint_events",
        viewonly=True,
        order_by="Event.timestamp_utc.asc(), Event.event_id.asc()",
    )

    def __init__(self, **kwargs: Any) -> None:
        """Populate Python-side defaults immediately when BehavioralFingerprint is instantiated."""
        if kwargs.get("fingerprint_id") is None:
            kwargs["fingerprint_id"] = uuid.uuid4()
        if kwargs.get("feature_vector") is None:
            kwargs["feature_vector"] = {}
        if kwargs.get("protocols") is None:
            kwargs["protocols"] = []
        if kwargs.get("event_count") is None:
            kwargs["event_count"] = 0
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = datetime.now(timezone.utc)
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        """Return a safe representation without exposing full feature vectors or secrets."""
        sig_prefix = self.signature_hash[:12] if isinstance(self.signature_hash, str) else ""
        return (
            f"BehavioralFingerprint(fingerprint_id={self.fingerprint_id!r}, "
            f"sig_prefix={sig_prefix!r}, protocols={self.protocols!r}, "
            f"event_count={self.event_count!r})"
        )


class BehavioralFingerprintEvent(Base):
    """Composite-key association model linking a behavioral fingerprint to supporting Events."""

    __tablename__ = "behavioral_fingerprint_events"

    fingerprint_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("behavioral_fingerprints.fingerprint_id", ondelete="CASCADE"),
        primary_key=True,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        index=True,
    )

    fingerprint: Mapped[BehavioralFingerprint] = relationship(
        "BehavioralFingerprint",
        back_populates="event_associations",
    )
    event: Mapped[Event] = relationship("Event")

    def __init__(self, **kwargs: Any) -> None:
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = datetime.now(timezone.utc)
        super().__init__(**kwargs)


class FingerprintLink(Base):
    """Symmetric behavioral similarity link between two distinct BehavioralFingerprints.

    Links represent heuristic behavioral or tooling overlap and never establish proof
    that two sessions belong to the same attacker or person.
    """

    __tablename__ = "fingerprint_links"
    __table_args__ = (
        CheckConstraint(
            "fingerprint_id_a <> fingerprint_id_b",
            name="ck_fingerprint_links_no_self_link",
        ),
        CheckConstraint(
            "fingerprint_id_a < fingerprint_id_b",
            name="ck_fingerprint_links_canonical_pair_order",
        ),
        CheckConstraint(
            "similarity_score >= 0.0 AND similarity_score <= 1.0",
            name="ck_fingerprint_links_similarity_score_range",
        ),
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_fingerprint_links_confidence",
        ),
        CheckConstraint(
            "feedback IS NULL OR feedback IN "
            "('confirmed_similar_activity', 'false_positive', 'dismissed', 'unreviewed')",
            name="ck_fingerprint_links_feedback",
        ),
        UniqueConstraint(
            "fingerprint_id_a",
            "fingerprint_id_b",
            name="uq_fingerprint_links_pair",
        ),
        Index(
            "ix_fingerprint_links_confidence_feedback",
            "confidence",
            "feedback",
        ),
    )

    link_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    fingerprint_id_a: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("behavioral_fingerprints.fingerprint_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    fingerprint_id_b: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("behavioral_fingerprints.fingerprint_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    similarity_score: Mapped[float] = mapped_column(
        Float,
        nullable=False,
    )
    confidence: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        index=True,
    )
    matching_dimensions: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    match_reasons: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    differences: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    feedback: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
        default="unreviewed",
        server_default=text("'unreviewed'"),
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

    fingerprint_a: Mapped[BehavioralFingerprint] = relationship(
        "BehavioralFingerprint",
        foreign_keys=[fingerprint_id_a],
    )
    fingerprint_b: Mapped[BehavioralFingerprint] = relationship(
        "BehavioralFingerprint",
        foreign_keys=[fingerprint_id_b],
    )

    def __init__(self, **kwargs: Any) -> None:
        """Normalize symmetric fingerprint pairs and populate defaults on instantiation."""
        now_utc = datetime.now(timezone.utc)
        fp_a = kwargs.get("fingerprint_id_a")
        fp_b = kwargs.get("fingerprint_id_b")
        if isinstance(fp_a, uuid.UUID) and isinstance(fp_b, uuid.UUID) and fp_a != fp_b:
            norm_a, norm_b = normalize_fingerprint_pair(fp_a, fp_b)
            kwargs["fingerprint_id_a"] = norm_a
            kwargs["fingerprint_id_b"] = norm_b

        if kwargs.get("link_id") is None:
            kwargs["link_id"] = uuid.uuid4()
        if kwargs.get("matching_dimensions") is None:
            kwargs["matching_dimensions"] = []
        if kwargs.get("match_reasons") is None:
            kwargs["match_reasons"] = []
        if kwargs.get("differences") is None:
            kwargs["differences"] = []
        if "feedback" not in kwargs:
            kwargs["feedback"] = "unreviewed"
        if kwargs.get("created_at") is None:
            kwargs["created_at"] = now_utc
        if kwargs.get("updated_at") is None:
            kwargs["updated_at"] = now_utc
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return (
            f"FingerprintLink(link_id={self.link_id!r}, "
            f"fingerprint_id_a={self.fingerprint_id_a!r}, "
            f"fingerprint_id_b={self.fingerprint_id_b!r}, "
            f"similarity_score={self.similarity_score!r}, confidence={self.confidence!r}, "
            f"feedback={self.feedback!r})"
        )
