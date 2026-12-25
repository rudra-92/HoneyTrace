"""API route definitions for manual AI incident investigations and persisted reports."""

from __future__ import annotations

import logging
from typing import Annotated, NoReturn
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.ai import (
    AIConfigurationError,
    AIProviderAuthError,
    AIProviderHTTPError,
    AIRateLimitError,
    AIResponseValidationError,
    AITimeoutError,
    list_provider_statuses,
)
from app.ai.registry import set_default_provider_preference
from app.database.connection import get_db
from app.schemas import (
    AIProviderId,
    AIProviderStatusResponse,
    AIProviderTestRequest,
    AIProviderTestResponse,
    AnalyzeIncidentRequest,
    ErrorResponse,
    InvestigationReportResponse,
)
from app.schemas.ai_provider import DefaultAIProviderResponse, SetDefaultAIProviderRequest
from app.services.evidence_service import EvidenceCollectionLimits, EvidenceDatabaseError
from app.services.incident_service import IncidentNotFoundError
from app.services.investigation_service import (
    InvestigationReportNotFoundError,
    analyze_incident,
    get_incident_reports,
    get_investigation_report,
    probe_ai_provider_connection,
)

logger = logging.getLogger(__name__)

ai_provider_router = APIRouter(prefix="/api/v1/ai", tags=["ai-providers"])
incident_ai_router = APIRouter(prefix="/api/v1/incidents", tags=["investigation-reports"])
investigation_report_router = APIRouter(
    prefix="/api/v1/investigation-reports",
    tags=["investigation-reports"],
)


def _raise_database_http_error(
    action: str,
    generic_detail: str,
    exc: SQLAlchemyError,
) -> NoReturn:
    if isinstance(exc, OperationalError):
        logger.error("Database unavailable during %s: %s", action, type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is currently unavailable.",
        ) from exc

    logger.error("Database error during %s: %s", action, type(exc).__name__)
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=generic_detail,
    ) from exc


@incident_ai_router.post(
    "/{incident_id}/analyze",
    response_model=InvestigationReportResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse, "description": "Incident not found."},
        status.HTTP_429_TOO_MANY_REQUESTS: {
            "model": ErrorResponse,
            "description": "AI provider rate limit exceeded.",
        },
        status.HTTP_502_BAD_GATEWAY: {
            "model": ErrorResponse,
            "description": "AI provider error or invalid response.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "AI provider not configured or database unavailable.",
        },
        status.HTTP_504_GATEWAY_TIMEOUT: {
            "model": ErrorResponse,
            "description": "AI provider request timed out.",
        },
    },
    summary="Manually trigger an AI investigation for an incident",
)
def analyze_incident_endpoint(
    incident_id: UUID,
    payload: Annotated[AnalyzeIncidentRequest | None, Body()] = None,
    max_alerts: Annotated[
        int,
        Query(ge=1, le=25, description="Maximum number of most recent alerts to include (1-25)."),
    ] = 25,
    max_events: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of most recent events to include (1-100)."),
    ] = 100,
    db: Session = Depends(get_db),
) -> InvestigationReportResponse:
    """Trigger a manual AI investigation, validate output, and persist the report."""
    limits = EvidenceCollectionLimits(max_alerts=max_alerts, max_events=max_events)
    try:
        record = analyze_incident(
            db,
            incident_id,
            provider_override=payload.provider if payload else None,
            model_override=payload.model if payload else None,
            limits=limits,
        )
        return InvestigationReportResponse.model_validate(record)
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AIConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except AIRateLimitError as exc:
        headers: dict[str, str] = {}
        if exc.retry_after_seconds is not None:
            headers["Retry-After"] = str(int(exc.retry_after_seconds))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers=headers or None,
        ) from exc
    except AITimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except (AIProviderAuthError, AIProviderHTTPError, AIResponseValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
    except EvidenceDatabaseError as exc:
        cause = exc.__cause__
        if isinstance(cause, SQLAlchemyError):
            _raise_database_http_error(
                "AI incident evidence collection",
                "Failed to collect incident evidence due to a database error.",
                cause,
            )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to collect incident evidence due to a database error.",
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "AI investigation report persistence",
            "Failed to persist AI investigation report due to a database error.",
            exc,
        )


@incident_ai_router.get(
    "/{incident_id}/reports",
    response_model=list[InvestigationReportResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse, "description": "Incident not found."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving investigation reports.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Retrieve AI investigation report history for an incident",
)
def list_incident_reports_endpoint(
    incident_id: UUID,
    skip: Annotated[int, Query(ge=0, description="Number of reports to skip.")] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of reports to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[InvestigationReportResponse]:
    """Return all persisted AI investigation reports for an incident, newest first."""
    try:
        records = get_incident_reports(db, incident_id, skip=skip, limit=limit)
        return [InvestigationReportResponse.model_validate(record) for record in records]
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident investigation report listing",
            "Failed to retrieve investigation reports due to a database error.",
            exc,
        )


@investigation_report_router.get(
    "/{report_id}",
    response_model=InvestigationReportResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Investigation report not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving investigation report.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Retrieve a specific AI investigation report by ID",
)
def get_investigation_report_endpoint(
    report_id: UUID,
    incident_id: Annotated[
        UUID | None,
        Query(
            description=(
                "Optional incident ID ownership filter to prevent cross-incident report access."
            ),
        ),
    ] = None,
    db: Session = Depends(get_db),
) -> InvestigationReportResponse:
    """Retrieve a single persisted AI investigation report by its UUID."""
    try:
        record = get_investigation_report(db, report_id, incident_id=incident_id)
        return InvestigationReportResponse.model_validate(record)
    except InvestigationReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "investigation report retrieval",
            "Failed to retrieve investigation report due to a database error.",
            exc,
        )


@ai_provider_router.get(
    "/providers",
    response_model=list[AIProviderStatusResponse],
    status_code=status.HTTP_200_OK,
    summary="List supported AI providers and safe configuration status",
)
def list_ai_providers_endpoint() -> list[AIProviderStatusResponse]:
    """Return safe, non-secret status metadata for all supported AI providers."""
    return [AIProviderStatusResponse.model_validate(item) for item in list_provider_statuses()]


@ai_provider_router.put(
    "/providers/default",
    response_model=DefaultAIProviderResponse,
    status_code=status.HTTP_200_OK,
    summary="Persist default AI provider and model (never stores API keys or modifies .env)",
)
def set_default_ai_provider_endpoint(
    payload: SetDefaultAIProviderRequest,
) -> DefaultAIProviderResponse:
    """Persist the user's selected default provider and model without touching .env or keys."""
    try:
        provider_id, model = set_default_provider_preference(
            payload.provider_id,
            payload.model,
        )
        return DefaultAIProviderResponse(provider_id=provider_id, model=model)  # type: ignore[arg-type]
    except AIConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@ai_provider_router.post(
    "/providers/{provider_id}/test",
    response_model=AIProviderTestResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_429_TOO_MANY_REQUESTS: {"model": ErrorResponse, "description": "Rate limit exceeded."},
        status.HTTP_502_BAD_GATEWAY: {"model": ErrorResponse, "description": "Provider error."},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ErrorResponse, "description": "Provider not configured."},
        status.HTTP_504_GATEWAY_TIMEOUT: {"model": ErrorResponse, "description": "Provider timed out."},
    },
    summary="Run a genuine live connectivity test for an AI provider",
)
def test_ai_provider_endpoint(
    provider_id: AIProviderId,
    payload: Annotated[AIProviderTestRequest | None, Body()] = None,
) -> AIProviderTestResponse:
    """Send a minimal real request to verify connectivity and authentication for a provider."""
    try:
        requested_model = payload.model if payload else None
        provider_name, returned_model, latency_ms, detail = probe_ai_provider_connection(
            provider_id,
            model_override=requested_model,
        )
        effective_requested = (requested_model or "").strip() or returned_model
        return AIProviderTestResponse(
            provider=provider_name,  # type: ignore[arg-type]
            model=returned_model,
            requested_model=effective_requested,
            returned_model=returned_model,
            status="ok",
            latency_ms=latency_ms,
            detail=detail,
        )
    except AIConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except AIRateLimitError as exc:
        headers: dict[str, str] = {}
        if exc.retry_after_seconds is not None:
            headers["Retry-After"] = str(int(exc.retry_after_seconds))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers=headers or None,
        ) from exc
    except AITimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except (AIProviderAuthError, AIProviderHTTPError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc


__all__ = ["ai_provider_router", "incident_ai_router", "investigation_report_router"]
