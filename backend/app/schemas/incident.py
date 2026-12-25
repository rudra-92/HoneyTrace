"""Pydantic v2 schemas for HoneyTrace cross-honeypot incidents."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.alert import AlertResponse

IncidentSeverity = Literal["low", "medium", "high", "critical"]
IncidentStatus = Literal["open", "investigating", "resolved"]


class IncidentResponse(BaseModel):
    """Schema representing a stored cross-honeypot incident."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)

    incident_id: UUID
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    source_ip: str
    simulation_id: str | None = None
    honeypot_ids: list[str] = Field(default_factory=list)
    alert_count: int = Field(..., ge=1)
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentResponse):
    """Schema representing an incident with its associated alerts."""

    alerts: list[AlertResponse] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    """Schema for validating incident status transition requests."""

    status: IncidentStatus
