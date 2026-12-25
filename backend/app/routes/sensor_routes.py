"""API route definitions for HoneyTrace sensor heartbeat and health monitoring."""

from __future__ import annotations

import logging
from typing import Annotated, NoReturn

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas import ErrorResponse, SensorHealthResponse, SensorHeartbeatRequest
from app.services.sensor_service import (
    SensorAuthError,
    SensorNotFoundError,
    SensorProtocolMismatchError,
    SensorTelemetryValidationError,
    ensure_token_present,
    get_sensor_health,
    list_sensor_health,
    process_sensor_heartbeat,
    verify_sensor_heartbeat_token,
)

logger = logging.getLogger(__name__)

sensor_router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])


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


@sensor_router.post(
    "/heartbeat",
    response_model=SensorHealthResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: {
            "model": ErrorResponse,
            "description": "Missing or invalid sensor heartbeat token.",
        },
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Sensor ID is not registered.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Payload validation failed or protocol mismatched registered sensor.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while recording heartbeat.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Record an authenticated heartbeat from a registered sensor",
)
def submit_sensor_heartbeat(
    payload: SensorHeartbeatRequest,
    x_sensor_token: Annotated[str | None, Header(alias="X-Sensor-Token")] = None,
    db: Session = Depends(get_db),
) -> SensorHealthResponse:
    """Authenticate a registered sensor and update its server-side UTC heartbeat timestamp."""
    try:
        token = ensure_token_present(x_sensor_token)
    except SensorAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    try:
        # Ensure sensor exists before matching sensor-specific credential; return 404 if unknown.
        get_sensor_health(db, payload.sensor_id)
        verify_sensor_heartbeat_token(payload.sensor_id, token)
        return process_sensor_heartbeat(db, payload)
    except SensorAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    except SensorNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except (SensorProtocolMismatchError, SensorTelemetryValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        _raise_database_http_error(
            "sensor heartbeat update",
            "Failed to record sensor heartbeat due to a database error.",
            exc,
        )


@sensor_router.get(
    "/health",
    response_model=list[SensorHealthResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving sensor health.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List health status for all registered sensors",
)
def list_sensors_health_endpoint(
    db: Session = Depends(get_db),
) -> list[SensorHealthResponse]:
    """Return all registered honeypot sensors and dynamically computed online/offline/unknown status."""
    try:
        return list_sensor_health(db)
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "sensor health listing",
            "Failed to retrieve sensor health due to a database error.",
            exc,
        )


@sensor_router.get(
    "/{sensor_id}/health",
    response_model=SensorHealthResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Sensor ID is not registered.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving sensor health.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get health status for an individual registered sensor",
)
def get_sensor_health_endpoint(
    sensor_id: str,
    db: Session = Depends(get_db),
) -> SensorHealthResponse:
    """Return dynamically computed health information for a single registered sensor."""
    try:
        return get_sensor_health(db, sensor_id)
    except SensorNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "sensor health lookup",
            "Failed to retrieve sensor health due to a database error.",
            exc,
        )
