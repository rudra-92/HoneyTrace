"""API route definitions for HoneyTrace synthetic honeytoken management."""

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
    ErrorResponse,
    HoneytokenCreate,
    HoneytokenCreatedResponse,
    HoneytokenInteractionResponse,
    HoneytokenResponse,
    HoneytokenSeverity,
    HoneytokenStatus,
)
from app.services.honeytoken_service import (
    HoneytokenAlreadyRevokedError,
    HoneytokenConflictError,
    HoneytokenNotFoundError,
    create_honeytoken,
    get_honeytoken_details,
    get_honeytoken_interactions,
    get_honeytokens,
    revoke_honeytoken,
)

logger = logging.getLogger(__name__)

honeytoken_router = APIRouter(prefix="/api/v1/honeytokens", tags=["honeytokens"])

NonEmptyFilterStr = Annotated[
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


@honeytoken_router.post(
    "",
    response_model=HoneytokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "Conflicting honeytoken hash occurred during generation.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Honeytoken creation payload failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while creating the honeytoken.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Create a server-generated synthetic honeytoken",
)
def create_honeytoken_endpoint(
    payload: HoneytokenCreate,
    db: Session = Depends(get_db),
) -> HoneytokenCreatedResponse:
    """Generate a synthetic honeytoken, persist its HMAC hash, and return the token once."""
    try:
        return create_honeytoken(db, payload)
    except HoneytokenConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "honeytoken creation",
            "Failed to create honeytoken due to a database error.",
            exc,
        )


@honeytoken_router.get(
    "",
    response_model=list[HoneytokenResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving honeytokens.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List registered honeytokens",
)
def list_honeytokens_endpoint(
    honeytoken_status: Annotated[
        HoneytokenStatus | None,
        Query(
            alias="status",
            description="Filter honeytokens by status (active, triggered, revoked).",
        ),
    ] = None,
    token_type: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter honeytokens by token type."),
    ] = None,
    severity: Annotated[
        HoneytokenSeverity | None,
        Query(description="Filter honeytokens by configured severity."),
    ] = None,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of honeytokens to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of honeytokens to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[HoneytokenResponse]:
    """Retrieve stored honeytoken metadata (never plaintext tokens or hashes)."""
    try:
        tokens = get_honeytokens(
            db,
            status=honeytoken_status,
            token_type=token_type,
            severity=severity,
            skip=skip,
            limit=limit,
        )
        return [HoneytokenResponse.model_validate(item) for item in tokens]
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "honeytoken retrieval",
            "Failed to retrieve honeytokens due to a database error.",
            exc,
        )


@honeytoken_router.get(
    "/{honeytoken_id}",
    response_model=HoneytokenResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Honeytoken not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving honeytoken metadata.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get honeytoken metadata by ID",
)
def get_honeytoken_details_endpoint(
    honeytoken_id: UUID,
    db: Session = Depends(get_db),
) -> HoneytokenResponse:
    """Retrieve metadata for a single honeytoken without exposing secrets or hashes."""
    try:
        honeytoken = get_honeytoken_details(db, honeytoken_id)
        return HoneytokenResponse.model_validate(honeytoken)
    except HoneytokenNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "honeytoken detail retrieval",
            "Failed to retrieve honeytoken details due to a database error.",
            exc,
        )


@honeytoken_router.get(
    "/{honeytoken_id}/interactions",
    response_model=list[HoneytokenInteractionResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Honeytoken not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving honeytoken interactions.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List sanitized trigger interaction history for a honeytoken",
)
def list_honeytoken_interactions_endpoint(
    honeytoken_id: UUID,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of interaction records to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of interaction records to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[HoneytokenInteractionResponse]:
    """Retrieve deduplicated HTK001 trigger history without exposing tokens or hashes."""
    try:
        return get_honeytoken_interactions(db, honeytoken_id, skip=skip, limit=limit)
    except HoneytokenNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "honeytoken interaction retrieval",
            "Failed to retrieve honeytoken interaction history due to a database error.",
            exc,
        )


@honeytoken_router.patch(
    "/{honeytoken_id}/revoke",
    response_model=HoneytokenResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Honeytoken not found.",
        },
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "Honeytoken is already revoked.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while revoking honeytoken.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Revoke an active or triggered honeytoken",
)
def revoke_honeytoken_endpoint(
    honeytoken_id: UUID,
    db: Session = Depends(get_db),
) -> HoneytokenResponse:
    """Revoke an existing honeytoken so future interactions will not re-activate it."""
    try:
        revoked = revoke_honeytoken(db, honeytoken_id)
        return HoneytokenResponse.model_validate(revoked)
    except HoneytokenNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except HoneytokenAlreadyRevokedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "honeytoken revocation",
            "Failed to revoke honeytoken due to a database error.",
            exc,
        )


__all__ = ["honeytoken_router"]
