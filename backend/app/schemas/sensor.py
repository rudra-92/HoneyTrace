"""Pydantic v2 schemas for HoneyTrace sensor health monitoring and heartbeat APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SensorProtocol = Literal["http", "ssh", "database"]
SensorStatus = Literal["online", "offline", "unknown"]


class SensorHeartbeatRequest(BaseModel):
    """Authenticated heartbeat submission from a registered honeypot sensor.

    Clients cannot supply status, server heartbeat/event timestamps, or cumulative event counters.
    Optional forwarding telemetry fields may be omitted by older clients without resetting
    previously reported values.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    sensor_id: str = Field(..., min_length=1, max_length=64)
    protocol: SensorProtocol
    consecutive_forwarding_failures: int | None = Field(
        default=None,
        ge=0,
        le=100000,
        description=(
            "Optional sensor-reported consecutive forwarding failure count. "
            "Must be non-negative and bounded. Omitted values leave existing telemetry unchanged."
        ),
    )
    last_successful_forward_at: datetime | None = Field(
        default=None,
        description=(
            "Optional timezone-aware timestamp of the sensor's last confirmed successful "
            "event forward. Future timestamps beyond small clock skew are rejected."
        ),
    )
    pending_event_count: int | None = Field(
        default=None,
        ge=0,
        le=1000000,
        description=(
            "Optional sensor-reported count of queued/pending events awaiting forwarding. "
            "Must be non-negative. Omitted values leave existing telemetry unchanged."
        ),
    )

    @field_validator("sensor_id")
    @classmethod
    def validate_sensor_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("sensor_id cannot be empty.")
        return cleaned

    @field_validator("last_successful_forward_at")
    @classmethod
    def validate_forward_timestamp_tz(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("last_successful_forward_at must be timezone-aware.")
        return value


class SensorHealthResponse(BaseModel):
    """Server-computed sensor health representation returned by health endpoints."""

    model_config = ConfigDict(from_attributes=True)

    sensor_id: str
    sensor_name: str
    protocol: SensorProtocol
    host: str
    port: int
    status: SensorStatus
    heartbeat_timeout_seconds: int
    seconds_since_heartbeat: float | None = None
    last_heartbeat_at: datetime | None = None
    last_event_at: datetime | None = None
    total_events_received: int
    last_successful_forward_at: datetime | None = None
    consecutive_forwarding_failures: int | None = None
    pending_event_count: int | None = None
    created_at: datetime
    updated_at: datetime
