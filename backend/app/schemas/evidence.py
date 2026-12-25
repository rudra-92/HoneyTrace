"""Pydantic v2 schemas for structured, sanitized incident evidence packages."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas.alert import (
    AlertSeverity,
    AlertStatus,
    MitreClassification,
    MitreMappingResponse,
    resolve_alert_mitre_metadata,
)
from app.schemas.event import EventSeverity
from app.schemas.incident import IncidentSeverity, IncidentStatus

EvidenceProtocol = Literal["http", "ssh", "database", "unknown"]


class EvidenceIncidentSummary(BaseModel):
    """Sanitized incident-level metadata separated from raw event observations."""

    model_config = ConfigDict(str_strip_whitespace=True)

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


class EvidenceAlert(BaseModel):
    """Detection-engine inference (rule match) associated with an incident."""

    model_config = ConfigDict(str_strip_whitespace=True)

    alert_id: UUID
    rule_id: str
    title: str
    description: str
    honeypot_id: str
    source_ip: str | None = None
    severity: AlertSeverity
    status: AlertStatus
    event_count: int = Field(..., ge=1)
    first_seen: datetime
    last_seen: datetime
    supporting_event_ids: list[UUID] = Field(default_factory=list)
    mitre_mappings: list[MitreMappingResponse] = Field(default_factory=list)
    mitre_classification: MitreClassification | None = None
    unmapped_reason: str | None = None
    analytical_note: str | None = None

    @model_validator(mode="after")
    def populate_mitre_metadata(self) -> EvidenceAlert:
        """Deterministically resolve MITRE ATT&CK metadata from the local rule registry."""
        (
            self.mitre_mappings,
            self.mitre_classification,
            self.unmapped_reason,
            self.analytical_note,
        ) = resolve_alert_mitre_metadata(self.rule_id)
        return self


class EvidenceMitreSummaryEntry(BaseModel):
    """Deduplicated MITRE ATT&CK technique summary across included incident alerts."""

    model_config = ConfigDict(str_strip_whitespace=True)

    technique_id: str
    technique_name: str
    tactic_id: str
    tactic: str
    mapping_status: Literal["suspected"] = "suspected"
    reference_url: str | None = None
    supporting_alert_ids: list[UUID] = Field(default_factory=list)
    supporting_rule_ids: list[str] = Field(default_factory=list)


class EvidenceTimelineEvent(BaseModel):
    """Observed honeypot event telemetry in chronological order with redacted details."""

    model_config = ConfigDict(str_strip_whitespace=True)

    event_id: UUID
    timestamp_utc: datetime
    honeypot_id: str
    protocol: EvidenceProtocol
    event_type: str
    source_ip: str
    session_id: str | None = None
    sensor_severity: EventSeverity
    threat_indicators: list[str] = Field(default_factory=list)
    linked_alert_ids: list[UUID] = Field(default_factory=list)
    linked_rule_ids: list[str] = Field(default_factory=list)
    observed_details: dict[str, Any] = Field(default_factory=dict)


class EvidenceMetadata(BaseModel):
    """Collection limits, truncation counters, and untrusted-data handling metadata.

    Notes:
        - ``honeypot_count`` is the total number of distinct honeypots associated with the
          entire incident, while ``included_honeypot_count`` reflects only honeypots
          present in the retained alerts/timeline.
        - ``events_truncated`` is True whenever ``included_events < total_events``,
          meaning some incident events were omitted due to either ``max_alerts`` or
          ``max_events`` limits.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    schema_version: str = "1.0"
    collected_at: datetime
    total_alerts: int = Field(..., ge=0)
    included_alerts: int = Field(..., ge=0)
    total_events: int = Field(..., ge=0)
    included_events: int = Field(..., ge=0)
    honeypot_count: int = Field(..., ge=0)
    included_honeypot_count: int = Field(..., ge=0)
    truncated: bool = False
    alerts_truncated: bool = False
    events_truncated: bool = Field(
        default=False,
        description=(
            "True when some incident events were omitted due to either alert limits "
            "or event limits."
        ),
    )
    max_alerts: int = Field(..., ge=1)
    max_events: int = Field(..., ge=1)
    max_string_length: int = Field(..., ge=16)
    max_threat_indicators: int = Field(..., ge=1)
    untrusted_data_notice: str


class IncidentEvidencePackage(BaseModel):
    """Complete, sanitized evidence package separating inferences from observed facts."""

    model_config = ConfigDict(str_strip_whitespace=True)

    incident: EvidenceIncidentSummary
    alerts: list[EvidenceAlert] = Field(default_factory=list)
    mitre_summary: list[EvidenceMitreSummaryEntry] = Field(default_factory=list)
    timeline: list[EvidenceTimelineEvent] = Field(default_factory=list)
    metadata: EvidenceMetadata
