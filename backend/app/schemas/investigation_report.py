"""Pydantic v2 schemas for persistent AI investigation reports."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.ai.base import AIInvestigationReport, AIUsageMetadata, EvidenceReference

InvestigationReportStatus = Literal["completed", "failed"]
InvestigationRiskLevel = Literal["low", "medium", "high", "critical"]
InvestigationConfidence = Literal["low", "medium", "high"]


class InvestigationReportResponse(BaseModel):
    """API response schema for a persisted AI investigation report."""

    model_config = ConfigDict(from_attributes=True)

    report_id: UUID
    incident_id: UUID
    provider: str
    model: str
    status: InvestigationReportStatus
    risk_level: InvestigationRiskLevel | None = None
    confidence: InvestigationConfidence | None = None
    report_content: AIInvestigationReport | None = None
    evidence_references: EvidenceReference = Field(default_factory=EvidenceReference)
    token_usage: AIUsageMetadata | None = None
    error_message: str | None = None
    untrusted_data_notice: str
    created_at: datetime
