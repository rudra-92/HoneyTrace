"""API route definitions for HoneyTrace alert listing, details, and status updates."""

from __future__ import annotations

import logging
from typing import Annotated, NoReturn
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import StringConstraints
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas import (
    AlertDetailResponse,
    AlertResponse,
    AlertSeverity,
    AlertStatus,
    AlertStatusUpdate,
    ErrorResponse,
)
from app.services.alert_service import (
    AlertNotFoundError,
    InvalidAlertTransitionError,
    get_alert_details,
    get_alerts,
    transition_alert_status,
)

logger = logging.getLogger(__name__)

alert_router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

NonEmptyFilterStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
]
NonEmptyIpStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=64),
]
MitreTechniqueIdStr = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=32,
        pattern=r"^[Tt]\d{4}(?:\.\d{3})?$",
    ),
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


@alert_router.get(
    "",
    response_model=list[AlertResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving alerts.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List detection alerts",
)
def list_alerts_endpoint(
    severity: Annotated[
        AlertSeverity | None,
        Query(description="Filter alerts by severity (low, medium, high, critical)."),
    ] = None,
    alert_status: Annotated[
        AlertStatus | None,
        Query(alias="status", description="Filter alerts by status (open, investigating, resolved)."),
    ] = None,
    rule_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter alerts by detection rule ID."),
    ] = None,
    technique_id: Annotated[
        MitreTechniqueIdStr | None,
        Query(description="Filter alerts by MITRE ATT&CK technique ID (e.g., T1110, T1595.003)."),
    ] = None,
    tactic: Annotated[
        NonEmptyFilterStr | None,
        Query(
            description="Filter alerts by MITRE ATT&CK tactic name or tactic ID (e.g., Reconnaissance, TA0043)."
        ),
    ] = None,
    honeypot_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter alerts by honeypot identifier."),
    ] = None,
    source_ip: Annotated[
        NonEmptyIpStr | None,
        Query(description="Filter alerts by source IP address."),
    ] = None,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of alerts to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of alerts to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[AlertResponse]:
    """Retrieve stored alerts with optional filters, pagination, and newest-first ordering."""
    try:
        alerts = get_alerts(
            db,
            severity=severity,
            status=alert_status,
            rule_id=rule_id,
            technique_id=technique_id,
            tactic=tactic,
            honeypot_id=honeypot_id,
            source_ip=source_ip,
            skip=skip,
            limit=limit,
        )
        return [AlertResponse.model_validate(alert) for alert in alerts]
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "alert retrieval",
            "Failed to retrieve alerts due to a database error.",
            exc,
        )


@alert_router.get(
    "/{alert_id}",
    response_model=AlertDetailResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Alert not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving alert details.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get alert details with associated events",
)
def get_alert_details_endpoint(
    alert_id: UUID,
    db: Session = Depends(get_db),
) -> AlertDetailResponse:
    """Retrieve a single alert and its associated events."""
    try:
        alert = get_alert_details(db, alert_id)
        detail = AlertDetailResponse.model_validate(alert)
        detail.events.sort(key=lambda ev: (ev.timestamp_utc, ev.event_id))
        return detail
    except AlertNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "alert detail retrieval",
            "Failed to retrieve alert details due to a database error.",
            exc,
        )


@alert_router.patch(
    "/{alert_id}/status",
    response_model=AlertResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Alert not found.",
        },
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "Invalid alert status transition.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Invalid alert status payload.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while updating alert status.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Update alert investigation status",
)
def update_alert_status_endpoint(
    alert_id: UUID,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
) -> AlertResponse:
    """Validate and apply an alert status transition."""
    try:
        updated_alert = transition_alert_status(db, alert_id, payload.status)
        return AlertResponse.model_validate(updated_alert)
    except AlertNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidAlertTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "alert status update",
            "Failed to update alert status due to a database error.",
            exc,
        )


__all__ = ["alert_router"]
