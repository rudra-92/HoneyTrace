"""Pydantic v2 schemas for HoneyTrace synthetic honeytoken management."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

HoneytokenStatus = Literal["active", "triggered", "revoked"]
HoneytokenSeverity = Literal["low", "medium", "high", "critical"]


class HoneytokenCreate(BaseModel):
    """Schema for requesting server-side generation of a synthetic honeytoken.

    Rejects extra fields so callers cannot submit arbitrary plaintext credentials or hashes.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    label: str = Field(..., min_length=1, max_length=255)
    token_type: str = Field(..., min_length=1, max_length=64)
    placement: str = Field(..., min_length=1, max_length=255)
    severity: HoneytokenSeverity = "high"


class HoneytokenResponse(BaseModel):
    """Ordinary honeytoken metadata response that never exposes plaintext tokens or hashes."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)

    honeytoken_id: UUID
    label: str
    token_type: str
    token_hint: str
    placement: str
    status: HoneytokenStatus
    trigger_count: int = Field(..., ge=0)
    last_triggered_at: datetime | None = None
    severity: HoneytokenSeverity
    created_at: datetime
    updated_at: datetime


class HoneytokenCreatedResponse(HoneytokenResponse):
    """Creation-only response exposing the server-generated synthetic token exactly once."""

    token: str = Field(..., min_length=1)


class HoneytokenInteractionResponse(BaseModel):
    """Sanitized interaction record derived from HTK001 alerts and linked events.

    Never exposes plaintext honeytokens, token hashes, or raw extracted secrets.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    event_id: UUID
    alert_id: UUID
    honeypot_id: str
    event_type: str
    source_ip: str
    timestamp_utc: datetime
    severity: HoneytokenSeverity
    alert_title: str
    alert_status: str
    created_at: datetime
