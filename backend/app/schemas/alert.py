"""Pydantic v2 schemas for HoneyTrace detection alerts."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.event import EventResponse

AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "investigating", "resolved"]
MitreClassification = Literal[
    "attack_behavior",
    "unmapped_insufficient_evidence",
    "deception_tripwire",
]


class MitreMappingResponse(BaseModel):
    """Schema representing a deterministic rule-to-MITRE ATT&CK mapping."""

    model_config = ConfigDict(frozen=True)

    technique_id: str
    technique_name: str
    tactic_id: str
    tactic: str
    mapping_status: Literal["suspected"] = "suspected"
    rationale: str
    caveat: str
    reference_url: str | None = None


class AlertBase(BaseModel):
    """Shared fields and validation rules for HoneyTrace alert schemas."""

    model_config = ConfigDict(str_strip_whitespace=True)

    rule_id: str = Field(..., min_length=1, max_length=255)
    title: str = Field(..., min_length=1, max_length=255)
    description: str = Field(..., min_length=1)
    honeypot_id: str = Field(..., min_length=1, max_length=255)
    source_ip: str | None = Field(default=None, min_length=1, max_length=64)
    severity: AlertSeverity
    status: AlertStatus = "open"
    event_count: int = Field(default=1, ge=1)
    first_seen: datetime
    last_seen: datetime

    @field_validator("first_seen", "last_seen")
    @classmethod
    def validate_timezone_aware(cls, value: datetime) -> datetime:
        """Ensure alert timestamps include timezone information."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware.")
        return value


class AlertCreate(AlertBase):
    """Schema for validating newly generated alert payloads."""


def resolve_alert_mitre_metadata(
    rule_id: str,
) -> tuple[
    list[MitreMappingResponse],
    MitreClassification | None,
    str | None,
    str | None,
]:
    """Deterministically resolve MITRE ATT&CK fields for a rule_id from the local registry."""
    from app.detection.mitre import get_mitre_technique, get_rule_assessment

    assessment = get_rule_assessment(rule_id)
    if assessment is None:
        return [], None, None, None

    resolved_mappings: list[MitreMappingResponse] = []
    for mapping in assessment.mappings:
        if mapping.mapping_status != "suspected":
            raise ValueError(
                "Automated alert responses must never expose confirmed MITRE mappings."
            )
        technique = get_mitre_technique(mapping.technique_id)
        resolved_mappings.append(
            MitreMappingResponse(
                technique_id=mapping.technique_id,
                technique_name=mapping.technique_name,
                tactic_id=mapping.tactic_id,
                tactic=mapping.tactic,
                mapping_status="suspected",
                rationale=mapping.rationale,
                caveat=mapping.caveat,
                reference_url=technique.reference_url if technique is not None else None,
            )
        )

    return (
        resolved_mappings,
        assessment.classification,
        assessment.unmapped_reason,
        assessment.analytical_note,
    )


class AlertResponse(AlertBase):
    """Schema representing a stored alert returned from the API."""

    model_config = ConfigDict(from_attributes=True)

    alert_id: UUID
    created_at: datetime
    mitre_mappings: list[MitreMappingResponse] = Field(default_factory=list)
    mitre_classification: MitreClassification | None = None
    unmapped_reason: str | None = None
    analytical_note: str | None = None

    @model_validator(mode="after")
    def populate_mitre_metadata(self) -> AlertResponse:
        """Deterministically resolve MITRE ATT&CK metadata from the local rule registry."""
        (
            self.mitre_mappings,
            self.mitre_classification,
            self.unmapped_reason,
            self.analytical_note,
        ) = resolve_alert_mitre_metadata(self.rule_id)
        return self


class AlertDetailResponse(AlertResponse):
    """Schema representing an alert with its associated stored events."""

    events: list[EventResponse] = Field(default_factory=list)


class AlertStatusUpdate(BaseModel):
    """Schema for validating alert status transition requests."""

    status: AlertStatus
