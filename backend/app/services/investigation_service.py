"""Service layer orchestrating manual AI-assisted incident investigations."""

from __future__ import annotations

import logging
import time
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import (
    AIError,
    AIProvider,
    AIRequest,
    build_investigation_request,
    get_ai_provider,
    parse_and_validate_report,
)
from app.core.config import Settings, get_settings
from app.models.incident import Incident
from app.models.investigation_report import AIInvestigationReportRecord
from app.repositories.investigation_report_repository import (
    create_investigation_report,
    get_investigation_report_by_id,
    list_investigation_reports_for_incident,
)
from app.services.evidence_service import (
    EvidenceCollectionLimits,
    collect_incident_evidence,
)
from app.services.incident_service import IncidentNotFoundError

logger = logging.getLogger(__name__)


class InvestigationReportNotFoundError(LookupError):
    """Raised when a requested AI investigation report does not exist."""


def analyze_incident(
    db: Session,
    incident_id: UUID,
    *,
    settings: Settings | None = None,
    provider: AIProvider | None = None,
    provider_override: str | None = None,
    model_override: str | None = None,
    limits: EvidenceCollectionLimits | None = None,
) -> AIInvestigationReportRecord:
    """Manually execute a validated AI investigation and persist the report.

    Reuses the existing evidence collection, prompt builder, provider registry,
    and response validator. Never silently falls back to mock and never
    overwrites previous reports when an analysis fails.
    """
    cfg = settings or get_settings()

    # 1. Verify incident exists and collect strictly sanitized evidence.
    package = collect_incident_evidence(db, incident_id, limits=limits)

    # 2. Resolve provider strictly from explicit selection or configuration.
    if provider is not None:
        active_provider = provider
    elif provider_override is not None or model_override is not None:
        active_provider = get_ai_provider(
            cfg,
            provider_override=provider_override,
            model_override=model_override,
        )
    else:
        active_provider = get_ai_provider(cfg)

    # 3. Build bounded, injection-resistant prompt from sanitized evidence only.
    ai_request = build_investigation_request(
        package,
        max_output_tokens=cfg.ai_max_output_tokens,
    )

    # 4. Invoke provider and validate output strictly against schema and evidence IDs.
    try:
        raw_result = active_provider.generate_investigation(ai_request)
        validated = parse_and_validate_report(raw_result, package)
    except AIError as exc:
        logger.warning(
            "AI investigation failed: incident_id=%s provider=%s model=%s error=%s",
            incident_id,
            active_provider.provider_name,
            active_provider.model,
            type(exc).__name__,
        )
        raise

    # 5. Persist completed report without mutating incident, alerts, events, or older reports.
    record = AIInvestigationReportRecord(
        incident_id=incident_id,
        provider=validated.provider,
        model=validated.model,
        is_mock=False,
        status="completed",
        risk_level=validated.report.risk_assessment.level,
        confidence=validated.report.risk_assessment.confidence,
        report_content=validated.report.model_dump(mode="json"),
        evidence_references=validated.report.evidence_references.model_dump(mode="json"),
        token_usage=validated.usage.model_dump(mode="json"),
        error_message=None,
        untrusted_data_notice=validated.untrusted_data_notice,
        created_at=validated.generated_at,
    )
    return create_investigation_report(db, record)


def get_incident_reports(
    db: Session,
    incident_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[AIInvestigationReportRecord]:
    """Return persisted AI investigation report history for an existing incident."""
    incident = db.execute(
        select(Incident.incident_id).where(Incident.incident_id == incident_id)
    ).scalar_one_or_none()
    if incident is None:
        raise IncidentNotFoundError(f"Incident '{incident_id}' was not found.")
    return list_investigation_reports_for_incident(db, incident_id, skip=skip, limit=limit)


def get_investigation_report(
    db: Session,
    report_id: UUID,
    *,
    incident_id: UUID | None = None,
) -> AIInvestigationReportRecord:
    """Retrieve a single persisted report, optionally scoped to an incident_id."""
    record = get_investigation_report_by_id(db, report_id, incident_id=incident_id)
    if record is None:
        raise InvestigationReportNotFoundError(
            f"Investigation report '{report_id}' was not found."
        )
    return record


def probe_ai_provider_connection(
    provider_id: str,
    *,
    model_override: str | None = None,
    settings: Settings | None = None,
    provider: AIProvider | None = None,
) -> tuple[str, str, float, str]:
    """Perform a genuine minimal live connectivity test against the specified AI provider.

    Never returns API keys and never fakes success. Returns (provider_name, model, latency_ms, detail).
    """
    cfg = settings or get_settings()
    active_provider = (
        provider
        if provider is not None
        else get_ai_provider(
            cfg,
            provider_override=provider_id,
            model_override=model_override,
        )
    )
    probe_request = AIRequest(
        system_prompt="You are a connectivity check endpoint. Respond with JSON only.",
        user_prompt='Return exactly: {"status": "ok"}',
        max_output_tokens=64,
        temperature=0.0,
    )
    t0 = time.monotonic()
    result = active_provider.generate_investigation(probe_request)
    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return (
        result.provider,
        result.model,
        latency_ms,
        (
            f"Provider responded successfully in {latency_ms:.0f}ms "
            f"(requested={active_provider.model}, returned={result.model})."
        ),
    )
