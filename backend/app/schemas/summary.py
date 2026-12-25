"""Pydantic v2 schema for exact HoneyTrace overview summary counts."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AlertSeverityCounts(BaseModel):
    """Exact alert counts grouped by severity."""

    critical: int = Field(..., ge=0)
    high: int = Field(..., ge=0)
    medium: int = Field(..., ge=0)
    low: int = Field(..., ge=0)


class SystemSummaryResponse(BaseModel):
    """Exact PostgreSQL-backed totals for the HoneyTrace SOC overview dashboard."""

    total_events: int = Field(..., ge=0)
    total_alerts: int = Field(..., ge=0)
    total_incidents: int = Field(..., ge=0)
    total_honeytokens: int = Field(..., ge=0)
    total_fingerprints: int = Field(..., ge=0)
    total_fingerprint_links: int = Field(..., ge=0)
    total_ai_reports: int = Field(..., ge=0)
    alerts_by_severity: AlertSeverityCounts
