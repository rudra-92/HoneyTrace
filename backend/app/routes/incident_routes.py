"""API route definitions for HoneyTrace cross-honeypot incident management."""

from __future__ import annotations

import logging
from typing import Annotated, NoReturn
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import StringConstraints
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.alert import alert_events
from app.models.fingerprint import BehavioralFingerprint, BehavioralFingerprintEvent
from app.models.incident import Incident, incident_alerts
from app.schemas import (
    BehavioralFingerprintResponse,
    ErrorResponse,
    IncidentDetailResponse,
    IncidentEvidencePackage,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentStatusUpdate,
)
from sqlalchemy import select
from app.services.evidence_service import (
    EvidenceCollectionLimits,
    EvidenceDatabaseError,
    collect_incident_evidence,
)
from app.services.incident_service import (
    IncidentNotFoundError,
    InvalidIncidentTransitionError,
    get_incident_details,
    get_incidents,
    transition_incident_status,
)

logger = logging.getLogger(__name__)

incident_router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

NonEmptyFilterStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
]
NonEmptyIpStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=64),
]


def _raise_database_http_error(
    action: str,
    generic_detail: str,
    exc: SQLAlchemyError,
) -> NoReturn:
    """Translate SQLAlchemy errors into sanitized HTTP responses without leaking secrets."""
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


@incident_router.get(
    "",
    response_model=list[IncidentResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving incidents.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List cross-honeypot security incidents",
)
def list_incidents_endpoint(
    severity: Annotated[
        IncidentSeverity | None,
        Query(description="Filter incidents by severity (low, medium, high, critical)."),
    ] = None,
    incident_status: Annotated[
        IncidentStatus | None,
        Query(
            alias="status",
            description="Filter incidents by status (open, investigating, resolved).",
        ),
    ] = None,
    source_ip: Annotated[
        NonEmptyIpStr | None,
        Query(description="Filter incidents by source IP address."),
    ] = None,
    simulation_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter incidents by simulation ID."),
    ] = None,
    honeypot_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter incidents involving a specific honeypot ID."),
    ] = None,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of incidents to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of incidents to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[IncidentResponse]:
    """Retrieve stored incidents with optional filtering, pagination, and newest-first order."""
    try:
        incidents = get_incidents(
            db,
            severity=severity,
            status=incident_status,
            source_ip=source_ip,
            simulation_id=simulation_id,
            honeypot_id=honeypot_id,
            skip=skip,
            limit=limit,
        )
        return [IncidentResponse.model_validate(incident) for incident in incidents]
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident retrieval",
            "Failed to retrieve incidents due to a database error.",
            exc,
        )


@incident_router.get(
    "/{incident_id}",
    response_model=IncidentDetailResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Incident not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving incident details.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get incident details with associated alerts",
)
def get_incident_details_endpoint(
    incident_id: UUID,
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Retrieve a single incident and its associated alerts."""
    try:
        incident = get_incident_details(db, incident_id)
        detail = IncidentDetailResponse.model_validate(incident)
        detail.alerts.sort(key=lambda alert: (alert.first_seen, alert.alert_id))
        return detail
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident detail retrieval",
            "Failed to retrieve incident details due to a database error.",
            exc,
        )


@incident_router.get(
    "/{incident_id}/evidence",
    response_model=IncidentEvidencePackage,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Incident not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while collecting incident evidence.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get sanitized chronological evidence package for an incident",
)
def get_incident_evidence_endpoint(
    incident_id: UUID,
    max_alerts: Annotated[
        int,
        Query(
            ge=1,
            le=25,
            description="Maximum number of most recent alerts to include (1-25).",
        ),
    ] = 25,
    max_events: Annotated[
        int,
        Query(
            ge=1,
            le=100,
            description="Maximum number of most recent events to include (1-100).",
        ),
    ] = 100,
    db: Session = Depends(get_db),
) -> IncidentEvidencePackage:
    """Retrieve a bounded, redacted, chronological IncidentEvidencePackage for an incident."""
    limits = EvidenceCollectionLimits(max_alerts=max_alerts, max_events=max_events)
    try:
        return collect_incident_evidence(db, incident_id, limits=limits)
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except EvidenceDatabaseError as exc:
        cause = exc.__cause__
        if isinstance(cause, SQLAlchemyError):
            _raise_database_http_error(
                "incident evidence retrieval",
                "Failed to retrieve incident evidence due to a database error.",
                cause,
            )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve incident evidence due to a database error.",
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident evidence retrieval",
            "Failed to retrieve incident evidence due to a database error.",
            exc,
        )


@incident_router.get(
    "/{incident_id}/fingerprints",
    response_model=list[BehavioralFingerprintResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Incident not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving associated fingerprints.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List behavioral fingerprints linked to an incident via shared events",
)
def list_incident_fingerprints_endpoint(
    incident_id: UUID,
    db: Session = Depends(get_db),
) -> list[BehavioralFingerprintResponse]:
    """Derive associated fingerprints strictly through shared incident alert events."""
    try:
        incident = db.execute(
            select(Incident).where(Incident.incident_id == incident_id)
        ).scalar_one_or_none()
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' was not found.",
            )

        fp_ids_subq = (
            select(BehavioralFingerprintEvent.fingerprint_id)
            .join(alert_events, alert_events.c.event_id == BehavioralFingerprintEvent.event_id)
            .join(incident_alerts, incident_alerts.c.alert_id == alert_events.c.alert_id)
            .where(incident_alerts.c.incident_id == incident_id)
        )
        stmt = select(BehavioralFingerprint).where(
            BehavioralFingerprint.fingerprint_id.in_(fp_ids_subq)
        )
        if incident.simulation_id is not None:
            stmt = stmt.where(BehavioralFingerprint.simulation_id == incident.simulation_id)

        stmt = stmt.order_by(
            BehavioralFingerprint.last_seen.desc(),
            BehavioralFingerprint.fingerprint_id.desc(),
        )
        fps = list(db.execute(stmt).scalars().all())
        return [BehavioralFingerprintResponse.model_validate(item) for item in fps]
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident fingerprint retrieval",
            "Failed to retrieve incident fingerprints due to a database error.",
            exc,
        )


@incident_router.patch(
    "/{incident_id}/status",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Incident not found.",
        },
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "Invalid incident status transition.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Invalid incident status payload.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while updating incident status.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Update incident investigation status",
)
def update_incident_status_endpoint(
    incident_id: UUID,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Validate and apply an incident status transition."""
    try:
        updated_incident = transition_incident_status(db, incident_id, payload.status)
        return IncidentResponse.model_validate(updated_incident)
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidIncidentTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "incident status update",
            "Failed to update incident status due to a database error.",
            exc,
        )


__all__ = ["incident_router"]
