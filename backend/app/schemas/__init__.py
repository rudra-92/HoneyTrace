"""Pydantic schemas for HoneyTrace API responses."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.ai_provider import (
    AIProviderId,
    AIProviderModelInfo,
    AIProviderStatusResponse,
    AIProviderTestRequest,
    AIProviderTestResponse,
    AnalyzeIncidentRequest,
)
from app.schemas.alert import (
    AlertCreate,
    AlertDetailResponse,
    AlertResponse,
    AlertSeverity,
    AlertStatus,
    AlertStatusUpdate,
    MitreClassification,
    MitreMappingResponse,
)
from app.schemas.demo import (
    ExecutionStatus,
    RunSimulationsRequest,
    ScenarioActionOutcome,
    ScenarioExecutionResult,
    ScenarioProtocol,
    ScenarioSeverity,
    SimulationRunSummary,
    SimulationScenarioDefinition,
)
from app.schemas.event import EventCreate, EventResponse, EventSeverity
from app.schemas.evidence import (
    EvidenceAlert,
    EvidenceIncidentSummary,
    EvidenceMetadata,
    EvidenceMitreSummaryEntry,
    EvidenceProtocol,
    EvidenceTimelineEvent,
    IncidentEvidencePackage,
)
from app.schemas.fingerprint import (
    BehavioralFingerprintCreate,
    BehavioralFingerprintEventCreate,
    BehavioralFingerprintEventResponse,
    BehavioralFingerprintResponse,
    FingerprintConfidence,
    FingerprintEventSummaryResponse,
    FingerprintFeatureSummary,
    FingerprintFeedback,
    FingerprintFeedbackUpdate,
    FingerprintLinkCreate,
    FingerprintLinkResponse,
    FingerprintMatchResponse,
)
from app.schemas.honeytoken import (
    HoneytokenCreate,
    HoneytokenCreatedResponse,
    HoneytokenInteractionResponse,
    HoneytokenResponse,
    HoneytokenSeverity,
    HoneytokenStatus,
)
from app.schemas.incident import (
    IncidentDetailResponse,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentStatusUpdate,
)
from app.schemas.investigation_report import (
    InvestigationConfidence,
    InvestigationReportResponse,
    InvestigationReportStatus,
    InvestigationRiskLevel,
)
from app.schemas.sensor import (
    SensorHealthResponse,
    SensorHeartbeatRequest,
    SensorProtocol,
    SensorStatus,
)
from app.schemas.summary import AlertSeverityCounts, SystemSummaryResponse


class DatabaseHealth(BaseModel):
    """Database connectivity status included in health responses."""

    status: Literal["connected", "disconnected"]
    detail: str | None = Field(default=None)


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: Literal["ok", "degraded"]
    service: str
    version: str
    environment: str
    database: DatabaseHealth


class ErrorResponse(BaseModel):
    """Standardized error response payload."""

    detail: str
    error_code: str


__all__ = [
    "AIProviderId",
    "AIProviderModelInfo",
    "AIProviderStatusResponse",
    "AIProviderTestRequest",
    "AIProviderTestResponse",
    "AlertCreate",
    "AlertDetailResponse",
    "AlertResponse",
    "AlertSeverity",
    "AlertSeverityCounts",
    "AlertStatus",
    "AlertStatusUpdate",
    "AnalyzeIncidentRequest",
    "BehavioralFingerprintCreate",
    "BehavioralFingerprintEventCreate",
    "BehavioralFingerprintEventResponse",
    "BehavioralFingerprintResponse",
    "DatabaseHealth",
    "ErrorResponse",
    "EventCreate",
    "ExecutionStatus",
    "RunSimulationsRequest",
    "ScenarioActionOutcome",
    "ScenarioExecutionResult",
    "ScenarioProtocol",
    "ScenarioSeverity",
    "SimulationRunSummary",
    "SimulationScenarioDefinition",
    "EventResponse",
    "EventSeverity",
    "EvidenceAlert",
    "EvidenceIncidentSummary",
    "EvidenceMetadata",
    "EvidenceMitreSummaryEntry",
    "EvidenceProtocol",
    "EvidenceTimelineEvent",
    "FingerprintConfidence",
    "FingerprintEventSummaryResponse",
    "FingerprintFeatureSummary",
    "FingerprintFeedback",
    "FingerprintFeedbackUpdate",
    "FingerprintLinkCreate",
    "FingerprintLinkResponse",
    "FingerprintMatchResponse",
    "HealthResponse",
    "HoneytokenCreate",
    "HoneytokenCreatedResponse",
    "HoneytokenInteractionResponse",
    "HoneytokenResponse",
    "HoneytokenSeverity",
    "HoneytokenStatus",
    "IncidentDetailResponse",
    "IncidentEvidencePackage",
    "IncidentResponse",
    "IncidentSeverity",
    "IncidentStatus",
    "IncidentStatusUpdate",
    "InvestigationConfidence",
    "InvestigationReportResponse",
    "InvestigationReportStatus",
    "InvestigationRiskLevel",
    "MitreClassification",
    "MitreMappingResponse",
    "SensorHealthResponse",
    "SensorHeartbeatRequest",
    "SensorProtocol",
    "SensorStatus",
    "SystemSummaryResponse",
]
