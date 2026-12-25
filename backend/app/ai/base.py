"""Base interfaces, structured output schemas, and exceptions for HoneyTrace AI providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AIError(RuntimeError):
    """Base exception for all AI provider and validation errors."""


class AIConfigurationError(AIError):
    """Raised when AI provider configuration is invalid or missing required credentials."""


class AIProviderAuthError(AIError):
    """Raised when an AI provider rejects authentication credentials (HTTP 401/403)."""


class AIRateLimitError(AIError):
    """Raised when an AI provider returns HTTP 429 Too Many Requests."""

    def __init__(self, message: str, *, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class AITimeoutError(AIError):
    """Raised when an AI provider request times out."""


class AIProviderHTTPError(AIError):
    """Raised when an AI provider returns an unexpected HTTP error or transport failure."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AIResponseValidationError(AIError):
    """Raised when AI output is malformed, fails schema validation, or cites invalid evidence."""


@dataclass(frozen=True)
class AIRequest:
    """Provider-independent request built strictly from sanitized incident evidence."""

    system_prompt: str
    user_prompt: str
    max_output_tokens: int
    temperature: float = 0.1


@dataclass(frozen=True)
class RawAIResult:
    """Unvalidated text response and token metadata returned by a provider adapter."""

    provider: str
    model: str
    content: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    finish_reason: str | None = None


class EvidenceReference(BaseModel):
    """IDs of incident evidence records referenced by the investigation report."""

    model_config = ConfigDict(extra="forbid")

    event_ids: list[UUID] = Field(default_factory=list)
    alert_ids: list[UUID] = Field(default_factory=list)


class ObservedFactItem(BaseModel):
    """Observed telemetry fact grounded in an actual incident timeline event."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    timestamp_utc: str
    honeypot_id: str
    protocol: str
    event_type: str
    summary: str = Field(..., min_length=1, max_length=500)


class AnalyticalInferenceItem(BaseModel):
    """AI or rule-engine interpretation explicitly separated from observed facts."""

    model_config = ConfigDict(extra="forbid")

    statement: str = Field(..., min_length=1, max_length=1000)
    confidence: Literal["low", "medium", "high"]
    supporting_alert_ids: list[UUID] = Field(default_factory=list)
    supporting_event_ids: list[UUID] = Field(default_factory=list)


class MitreContextItem(BaseModel):
    """Suspected MITRE ATT&CK technique context grounded in the supplied MITRE summary."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(..., min_length=1, max_length=32)
    technique_name: str = Field(..., min_length=1, max_length=200)
    tactic_id: str = Field(..., min_length=1, max_length=32)
    tactic: str = Field(..., min_length=1, max_length=100)
    mapping_status: Literal["suspected"] = "suspected"
    rationale: str = Field(..., min_length=1, max_length=1000)
    supporting_alert_ids: list[UUID] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """Structured risk assessment for the incident."""

    model_config = ConfigDict(extra="forbid")

    level: Literal["low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    rationale: str = Field(..., min_length=1, max_length=1500)


class DefensiveRecommendation(BaseModel):
    """Actionable defensive recommendation for analysts."""

    model_config = ConfigDict(extra="forbid")

    priority: Literal["low", "medium", "high", "critical"]
    action: str = Field(..., min_length=1, max_length=500)
    rationale: str = Field(..., min_length=1, max_length=1000)


class AIInvestigationReport(BaseModel):
    """Strict structured JSON schema required from every AI investigation provider."""

    model_config = ConfigDict(extra="forbid")

    incident_summary: str = Field(..., min_length=1, max_length=2000)
    threat_assessment: str = Field(..., min_length=1, max_length=2000)
    attack_progression_narrative: str = Field(..., min_length=1, max_length=3000)
    observed_facts: list[ObservedFactItem] = Field(default_factory=list)
    analytical_inferences: list[AnalyticalInferenceItem] = Field(default_factory=list)
    behavioral_correlation_explanation: str = Field(..., min_length=1, max_length=2000)
    mitre_attack_context: list[MitreContextItem] = Field(default_factory=list)
    risk_assessment: RiskAssessment
    defensive_recommendations: list[DefensiveRecommendation] = Field(default_factory=list)
    investigation_conclusion: str = Field(..., min_length=1, max_length=2000)
    evidence_references: EvidenceReference


def build_strict_investigation_json_schema() -> dict[str, object]:
    """Derive a Groq/OpenAI strict-mode JSON Schema from AIInvestigationReport.

    Strict structured-output mode requires every object schema to set
    ``additionalProperties: false`` and list every property key in ``required``.
    """
    raw_schema = AIInvestigationReport.model_json_schema()

    def _normalize_node(node: object) -> object:
        if isinstance(node, list):
            return [_normalize_node(item) for item in node]
        if not isinstance(node, dict):
            return node
        normalized: dict[str, object] = {}
        for key, value in node.items():
            if key in {"default", "title", "minLength", "maxLength", "format"}:
                continue
            if key == "const":
                normalized["enum"] = [value]
                continue
            normalized[key] = _normalize_node(value)
        if normalized.get("type") == "object":
            normalized["additionalProperties"] = False
            props = normalized.get("properties")
            if isinstance(props, dict):
                normalized["required"] = list(props.keys())
        return normalized

    return _normalize_node(raw_schema)  # type: ignore[return-value]


class AIUsageMetadata(BaseModel):
    """Token usage metadata reported by the provider (if available)."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)
    finish_reason: str | None = None


class ValidatedAIInvestigation(BaseModel):
    """Validated, sanitized AI investigation result bound to its source incident."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    model: str
    incident_id: UUID
    generated_at: datetime
    untrusted_data_notice: str
    report: AIInvestigationReport
    usage: AIUsageMetadata = Field(default_factory=AIUsageMetadata)


class AIProvider(ABC):
    """Common interface implemented by all HoneyTrace AI providers."""

    provider_name: str
    model: str

    @abstractmethod
    def generate_investigation(self, request: AIRequest) -> RawAIResult:
        """Execute a single structured investigation request against the provider."""
