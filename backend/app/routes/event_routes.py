"""API route definitions for HoneyTrace event ingestion and retrieval."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Annotated, NoReturn
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import StringConstraints
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas import ErrorResponse, EventCreate, EventResponse, EventSeverity
from app.services.event_service import (
    EventNotFoundError,
    EventQueryValidationError,
    get_event_details,
    get_events,
    ingest_event_with_status,
)

logger = logging.getLogger(__name__)

event_router = APIRouter(prefix="/api/v1/events", tags=["events"])

NonEmptyFilterStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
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


@event_router.post(
    "",
    response_model=EventResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_200_OK: {
            "model": EventResponse,
            "description": "Duplicate sensor event already persisted (idempotent replay).",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Event payload failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while storing the event.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Ingest a honeypot security event",
)
def create_event(
    payload: EventCreate,
    response: Response,
    db: Session = Depends(get_db),
) -> EventResponse:
    """Validate and idempotently persist an incoming honeypot security event."""
    try:
        saved_event, created = ingest_event_with_status(db, payload)
        response.status_code = (
            status.HTTP_201_CREATED if created else status.HTTP_200_OK
        )
        return EventResponse.model_validate(saved_event)
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "event ingestion",
            "Failed to store event due to a database error.",
            exc,
        )


@event_router.get(
    "",
    response_model=list[EventResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving events.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Retrieve stored honeypot security events",
)
def list_events_endpoint(
    honeypot_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter events by honeypot identifier."),
    ] = None,
    severity: Annotated[
        EventSeverity | None,
        Query(description="Filter events by severity (low, medium, high, critical)."),
    ] = None,
    event_type: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter events by event type."),
    ] = None,
    source_ip: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter events by observed source IP."),
    ] = None,
    from_ts: Annotated[
        datetime | None,
        Query(description="Filter events occurring at or after this timezone-aware UTC timestamp."),
    ] = None,
    to_ts: Annotated[
        datetime | None,
        Query(description="Filter events occurring at or before this timezone-aware UTC timestamp."),
    ] = None,
    q: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Case-insensitive search across event_type, honeypot_id, source_ip, and session_id."),
    ] = None,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of events to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of events to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[EventResponse]:
    """Retrieve stored events with optional filtering, pagination, and newest-first ordering."""
    try:
        events = get_events(
            db,
            honeypot_id=honeypot_id,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
            from_ts=from_ts,
            to_ts=to_ts,
            q=q,
            skip=skip,
            limit=limit,
        )
        return [EventResponse.model_validate(event) for event in events]
    except EventQueryValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "event retrieval",
            "Failed to retrieve events due to a database error.",
            exc,
        )


@event_router.get(
    "/{event_id}",
    response_model=EventResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Event not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Invalid event UUID.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving event details.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Retrieve a single stored honeypot security event by ID",
)
def get_event_endpoint(
    event_id: UUID,
    db: Session = Depends(get_db),
) -> EventResponse:
    """Retrieve a single stored event by its UUID primary key."""
    try:
        event = get_event_details(db, event_id)
        return EventResponse.model_validate(event)
    except EventNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "event detail retrieval",
            "Failed to retrieve event details due to a database error.",
            exc,
        )


__all__ = ["event_router"]
