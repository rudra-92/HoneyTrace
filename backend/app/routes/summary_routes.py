"""API route exposing exact PostgreSQL summary totals for the overview dashboard."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas import ErrorResponse, SystemSummaryResponse
from app.services.summary_service import get_system_summary

logger = logging.getLogger(__name__)

summary_router = APIRouter(prefix="/api/v1", tags=["summary"])


@summary_router.get(
    "/summary",
    response_model=SystemSummaryResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while computing summary metrics.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get exact database summary counts for HoneyTrace overview",
)
def get_summary_endpoint(db: Session = Depends(get_db)) -> SystemSummaryResponse:
    """Return exact SQL COUNT(*) aggregates across HoneyTrace tables."""
    try:
        return get_system_summary(db)
    except OperationalError as exc:
        logger.error("Database unavailable during summary retrieval: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is currently unavailable.",
        ) from exc
    except SQLAlchemyError as exc:
        logger.error("Database error during summary retrieval: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to compute summary counts due to a database error.",
        ) from exc
