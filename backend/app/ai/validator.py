"""Strict Pydantic validation, evidence-reference checking, and output sanitization."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone

from pydantic import ValidationError

logger = logging.getLogger(__name__)

from app.ai.base import (
    AIInvestigationReport,
    AIResponseValidationError,
    AIUsageMetadata,
    AnalyticalInferenceItem,
    DefensiveRecommendation,
    EvidenceReference,
    MitreContextItem,
    ObservedFactItem,
    RawAIResult,
    RiskAssessment,
    ValidatedAIInvestigation,
)
from app.ai.prompt_builder import redact_sensitive_ai_text
from app.schemas.evidence import IncidentEvidencePackage

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


def _extract_json_object(raw_content: str) -> dict[str, object]:
    text = raw_content.strip()
    if not text:
        raise AIResponseValidationError("AI provider returned an empty response.")

    fence_match = _CODE_FENCE_RE.match(text)
    if fence_match:
        text = fence_match.group(1).strip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AIResponseValidationError("AI provider returned invalid JSON.") from exc

    if not isinstance(parsed, dict):
        raise AIResponseValidationError("AI provider JSON output must be an object.")
    return parsed


def _sanitize_report_fields(
    report: AIInvestigationReport,
    package: IncidentEvidencePackage,
) -> AIInvestigationReport:
    """Apply defense-in-depth secret/honeytoken redaction and ground observed facts."""
    event_map = {event.event_id: event for event in package.timeline}

    sanitized_facts: list[ObservedFactItem] = []
    for fact in report.observed_facts:
        source_event = event_map[fact.event_id]
        sanitized_facts.append(
            ObservedFactItem(
                event_id=source_event.event_id,
                timestamp_utc=source_event.timestamp_utc.isoformat(),
                honeypot_id=source_event.honeypot_id,
                protocol=source_event.protocol,
                event_type=source_event.event_type,
                summary=redact_sensitive_ai_text(fact.summary),
            )
        )

    sanitized_inferences = [
        AnalyticalInferenceItem(
            statement=redact_sensitive_ai_text(item.statement),
            confidence=item.confidence,
            supporting_alert_ids=list(dict.fromkeys(item.supporting_alert_ids)),
            supporting_event_ids=list(dict.fromkeys(item.supporting_event_ids)),
        )
        for item in report.analytical_inferences
    ]

    sanitized_mitre = [
        MitreContextItem(
            technique_id=redact_sensitive_ai_text(item.technique_id),
            technique_name=redact_sensitive_ai_text(item.technique_name),
            tactic_id=redact_sensitive_ai_text(item.tactic_id),
            tactic=redact_sensitive_ai_text(item.tactic),
            mapping_status="suspected",
            rationale=redact_sensitive_ai_text(item.rationale),
            supporting_alert_ids=list(dict.fromkeys(item.supporting_alert_ids)),
        )
        for item in report.mitre_attack_context
    ]

    sanitized_recommendations = [
        DefensiveRecommendation(
            priority=rec.priority,
            action=redact_sensitive_ai_text(rec.action),
            rationale=redact_sensitive_ai_text(rec.rationale),
        )
        for rec in report.defensive_recommendations
    ]

    return AIInvestigationReport(
        incident_summary=redact_sensitive_ai_text(report.incident_summary),
        threat_assessment=redact_sensitive_ai_text(report.threat_assessment),
        attack_progression_narrative=redact_sensitive_ai_text(report.attack_progression_narrative),
        observed_facts=sanitized_facts,
        analytical_inferences=sanitized_inferences,
        behavioral_correlation_explanation=redact_sensitive_ai_text(
            report.behavioral_correlation_explanation
        ),
        mitre_attack_context=sanitized_mitre,
        risk_assessment=RiskAssessment(
            level=report.risk_assessment.level,
            confidence=report.risk_assessment.confidence,
            rationale=redact_sensitive_ai_text(report.risk_assessment.rationale),
        ),
        defensive_recommendations=sanitized_recommendations,
        investigation_conclusion=redact_sensitive_ai_text(report.investigation_conclusion),
        evidence_references=EvidenceReference(
            event_ids=list(dict.fromkeys(report.evidence_references.event_ids)),
            alert_ids=list(dict.fromkeys(report.evidence_references.alert_ids)),
        ),
    )


def _verify_evidence_references(
    report: AIInvestigationReport,
    package: IncidentEvidencePackage,
) -> None:
    allowed_event_ids = {event.event_id for event in package.timeline}
    allowed_alert_ids = {alert.alert_id for alert in package.alerts}
    allowed_mitre_ids = {entry.technique_id for entry in package.mitre_summary}

    referenced_events = set(report.evidence_references.event_ids)
    referenced_alerts = set(report.evidence_references.alert_ids)

    for fact in report.observed_facts:
        referenced_events.add(fact.event_id)

    for inference in report.analytical_inferences:
        referenced_events.update(inference.supporting_event_ids)
        referenced_alerts.update(inference.supporting_alert_ids)

    for mitre_item in report.mitre_attack_context:
        if mitre_item.mapping_status != "suspected":
            raise AIResponseValidationError(
                f"MITRE technique {mitre_item.technique_id!r} must have mapping_status='suspected'."
            )
        if mitre_item.technique_id not in allowed_mitre_ids:
            raise AIResponseValidationError(
                f"AI output referenced unsupported MITRE technique: {mitre_item.technique_id!r}."
            )
        referenced_alerts.update(mitre_item.supporting_alert_ids)

    invalid_events = sorted(str(eid) for eid in referenced_events if eid not in allowed_event_ids)
    if invalid_events:
        raise AIResponseValidationError(
            f"AI output referenced event_id(s) not present in the evidence package: {invalid_events}."
        )

    invalid_alerts = sorted(str(aid) for aid in referenced_alerts if aid not in allowed_alert_ids)
    if invalid_alerts:
        raise AIResponseValidationError(
            f"AI output referenced alert_id(s) not present in the evidence package: {invalid_alerts}."
        )


def _format_safe_validation_diagnostics(exc: ValidationError) -> list[dict[str, str]]:
    """Return ONLY safe field location and error type metadata (never raw values or secrets)."""
    diagnostics: list[dict[str, str]] = []
    for err in exc.errors(include_url=False, include_input=False):
        loc_parts = [str(part) for part in err.get("loc", ())]
        diagnostics.append(
            {
                "loc": ".".join(loc_parts) if loc_parts else "<root>",
                "type": str(err.get("type", "unknown")),
            }
        )
    return diagnostics


def parse_and_validate_report(
    raw: RawAIResult,
    package: IncidentEvidencePackage,
) -> ValidatedAIInvestigation:
    """Validate raw provider output against schema, evidence IDs, and redaction rules."""
    from app.services.evidence_service import UNTRUSTED_DATA_NOTICE

    payload = _extract_json_object(raw.content)
    try:
        report = AIInvestigationReport.model_validate(payload)
    except ValidationError as exc:
        diagnostics = _format_safe_validation_diagnostics(exc)
        summary = ", ".join(f"{item['loc']} ({item['type']})" for item in diagnostics[:8])
        logger.warning(
            "AI response schema validation failed: provider=%s model=%s error_count=%d details=[%s]",
            raw.provider,
            raw.model,
            exc.error_count(),
            summary,
        )
        raise AIResponseValidationError(
            f"AI provider output failed schema validation: {exc.error_count()} error(s) [{summary}]."
        ) from exc

    _verify_evidence_references(report, package)
    sanitized_report = _sanitize_report_fields(report, package)

    return ValidatedAIInvestigation(
        provider=raw.provider,
        model=raw.model,
        incident_id=package.incident.incident_id,
        generated_at=datetime.now(timezone.utc),
        untrusted_data_notice=package.metadata.untrusted_data_notice or UNTRUSTED_DATA_NOTICE,
        report=sanitized_report,
        usage=AIUsageMetadata(
            prompt_tokens=raw.prompt_tokens,
            completion_tokens=raw.completion_tokens,
            total_tokens=raw.total_tokens,
            finish_reason=raw.finish_reason,
        ),
    )
