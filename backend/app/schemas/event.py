"""Pydantic v2 schemas for HoneyTrace event ingestion and serialization."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

EventSeverity = Literal["low", "medium", "high", "critical"]


class EventBase(BaseModel):
    """Shared fields and validation rules for HoneyTrace event schemas."""

    model_config = ConfigDict(str_strip_whitespace=True)

    honeypot_id: str = Field(..., min_length=1, max_length=255)
    event_type: str = Field(..., min_length=1, max_length=255)
    timestamp_utc: datetime
    source_ip: str = Field(..., min_length=1, max_length=64)
    session_id: str | None = Field(default=None, min_length=1, max_length=255)
    severity: EventSeverity
    threat_indicators: list[Any] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp_utc")
    @classmethod
    def validate_timezone_aware(cls, value: datetime) -> datetime:
        """Ensure timestamp_utc includes timezone information."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp_utc must be timezone-aware.")
        return value


class EventCreate(EventBase):
    """Schema for validating incoming honeypot event payloads."""


class EventResponse(EventBase):
    """Schema representing a stored event returned from the API."""

    model_config = ConfigDict(from_attributes=True)

    event_id: UUID
    created_at: datetime
