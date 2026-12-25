"""API route definitions for HoneyTrace Behavioral Fingerprinting and Threat Memory.

Security note: Management read/feedback endpoints do not yet enforce authentication or RBAC
in this MVP and are intended to run bound to localhost or behind a trusted private network.
"""

from __future__ import annotations

import logging
import math
from typing import Annotated, Literal, NoReturn
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import StringConstraints
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.fingerprint import BehavioralFingerprint
from app.schemas import (
    BehavioralFingerprintResponse,
    ErrorResponse,
    FingerprintConfidence,
    FingerprintEventSummaryResponse,
    FingerprintFeedback,
    FingerprintFeedbackUpdate,
    FingerprintLinkResponse,
    FingerprintMatchResponse,
)
from app.services.fingerprint_service import (
    FingerprintLinkNotFoundError,
    FingerprintNotFoundError,
    FingerprintValidationError,
    get_comparison_link,
    get_fingerprint,
    get_safe_fingerprint_supporting_events,
    list_fingerprint_comparisons,
    list_stored_fingerprints,
    update_comparison_feedback,
)

logger = logging.getLogger(__name__)

fingerprint_router = APIRouter(prefix="/api/v1", tags=["fingerprints"])

NonEmptyFilterStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
]
NonEmptyIpStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=64),
]
Sha256HexFilterStr = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-fA-F]{64}$",
    ),
]
ProtocolFilter = Literal["http", "ssh", "database", "unknown"]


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


@fingerprint_router.get(
    "/fingerprints",
    response_model=list[BehavioralFingerprintResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving behavioral fingerprints.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List behavioral fingerprints",
)
def list_fingerprints_endpoint(
    source_ip: Annotated[
        NonEmptyIpStr | None,
        Query(description="Filter fingerprints by observed session source IP metadata."),
    ] = None,
    simulation_id: Annotated[
        NonEmptyFilterStr | None,
        Query(description="Filter fingerprints by simulation identifier."),
    ] = None,
    protocol: Annotated[
        ProtocolFilter | None,
        Query(description="Filter fingerprints observing a given protocol (http, ssh, database, unknown)."),
    ] = None,
    signature_hash: Annotated[
        Sha256HexFilterStr | None,
        Query(description="Filter fingerprints by exact SHA-256 behavioral signature hash."),
    ] = None,
    include_expired: Annotated[
        bool,
        Query(description="Include expired retention records when true."),
    ] = False,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of fingerprints to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of fingerprints to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[BehavioralFingerprintResponse]:
    """Retrieve sanitized behavioral fingerprint metadata with filtering and pagination."""
    try:
        fingerprints = list_stored_fingerprints(
            db,
            source_ip=source_ip,
            simulation_id=simulation_id,
            protocol=protocol,
            signature_hash=signature_hash,
            include_expired=include_expired,
            skip=skip,
            limit=limit,
        )
        return [BehavioralFingerprintResponse.model_validate(item) for item in fingerprints]
    except FingerprintValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint retrieval",
            "Failed to retrieve behavioral fingerprints due to a database error.",
            exc,
        )


@fingerprint_router.get(
    "/fingerprints/{fingerprint_id}",
    response_model=BehavioralFingerprintResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Behavioral fingerprint not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving fingerprint details.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get behavioral fingerprint metadata by ID",
)
def get_fingerprint_endpoint(
    fingerprint_id: UUID,
    db: Session = Depends(get_db),
) -> BehavioralFingerprintResponse:
    """Retrieve sanitized metadata and feature summary for a behavioral fingerprint."""
    try:
        fingerprint = get_fingerprint(db, fingerprint_id)
        return BehavioralFingerprintResponse.model_validate(fingerprint)
    except FingerprintNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint detail retrieval",
            "Failed to retrieve behavioral fingerprint details due to a database error.",
            exc,
        )


@fingerprint_router.get(
    "/fingerprints/{fingerprint_id}/events",
    response_model=list[FingerprintEventSummaryResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Behavioral fingerprint not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving supporting events.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List sanitized supporting events for a behavioral fingerprint",
)
def list_fingerprint_events_endpoint(
    fingerprint_id: UUID,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of supporting events to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of supporting events to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[FingerprintEventSummaryResponse]:
    """Retrieve bounded, secret-redacted supporting event summaries for a fingerprint."""
    try:
        return get_safe_fingerprint_supporting_events(
            db,
            fingerprint_id,
            skip=skip,
            limit=limit,
        )
    except FingerprintNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint event retrieval",
            "Failed to retrieve supporting fingerprint events due to a database error.",
            exc,
        )


@fingerprint_router.get(
    "/fingerprints/{fingerprint_id}/matches",
    response_model=list[FingerprintMatchResponse],
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Behavioral fingerprint not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Query parameters failed validation.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving similarity matches.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="List stored Threat Memory similarity matches for a fingerprint",
)
def list_fingerprint_matches_endpoint(
    fingerprint_id: UUID,
    confidence: Annotated[
        FingerprintConfidence | None,
        Query(description="Filter similarity links by confidence level (low, medium, high)."),
    ] = None,
    feedback: Annotated[
        FingerprintFeedback | None,
        Query(
            description=(
                "Filter similarity links by analyst feedback "
                "(confirmed_similar_activity, false_positive, dismissed, unreviewed)."
            )
        ),
    ] = None,
    min_score: Annotated[
        float | None,
        Query(ge=0.0, le=1.0, description="Minimum behavioral similarity score in [0.0, 1.0]."),
    ] = None,
    skip: Annotated[
        int,
        Query(ge=0, description="Number of matches to skip."),
    ] = 0,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Maximum number of matches to return."),
    ] = 20,
    db: Session = Depends(get_db),
) -> list[FingerprintMatchResponse]:
    """Retrieve stored similarity links for a fingerprint without generating new comparisons."""
    if min_score is not None and not math.isfinite(min_score):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="min_score must be a finite number between 0.0 and 1.0.",
        )

    try:
        links = list_fingerprint_comparisons(
            db,
            fingerprint_id,
            confidence=confidence,
            feedback=feedback,
            min_score=min_score,
            skip=skip,
            limit=limit,
        )
        compared_ids = [
            link.fingerprint_id_b
            if link.fingerprint_id_a == fingerprint_id
            else link.fingerprint_id_a
            for link in links
        ]
        source_ip_by_id: dict[UUID, str] = {}
        if compared_ids:
            rows = db.execute(
                select(
                    BehavioralFingerprint.fingerprint_id,
                    BehavioralFingerprint.source_ip,
                ).where(BehavioralFingerprint.fingerprint_id.in_(set(compared_ids)))
            ).all()
            source_ip_by_id = {fp_id: ip for fp_id, ip in rows}

        results: list[FingerprintMatchResponse] = []
        for link, compared_id in zip(links, compared_ids):
            base = FingerprintLinkResponse.model_validate(link)
            results.append(
                FingerprintMatchResponse(
                    **base.model_dump(),
                    compared_fingerprint_id=compared_id,
                    compared_fingerprint_source_ip=source_ip_by_id.get(compared_id),
                )
            )
        return results
    except FingerprintNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint matches retrieval",
            "Failed to retrieve fingerprint similarity matches due to a database error.",
            exc,
        )


@fingerprint_router.get(
    "/fingerprint-links/{link_id}",
    response_model=FingerprintLinkResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Fingerprint comparison link not found.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while retrieving comparison details.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Get stored behavioral similarity comparison details",
)
def get_fingerprint_link_endpoint(
    link_id: UUID,
    db: Session = Depends(get_db),
) -> FingerprintLinkResponse:
    """Retrieve details of a stored behavioral comparison without creating new comparisons."""
    try:
        link = get_comparison_link(db, link_id)
        return FingerprintLinkResponse.model_validate(link)
    except FingerprintLinkNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint link retrieval",
            "Failed to retrieve comparison details due to a database error.",
            exc,
        )


@fingerprint_router.patch(
    "/fingerprint-links/{link_id}/feedback",
    response_model=FingerprintLinkResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "model": ErrorResponse,
            "description": "Fingerprint comparison link not found.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": ErrorResponse,
            "description": "Invalid analyst feedback payload.",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Database error occurred while updating analyst feedback.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Database service is currently unavailable.",
        },
    },
    summary="Update analyst similarity feedback on a comparison link",
)
def update_fingerprint_link_feedback_endpoint(
    link_id: UUID,
    payload: FingerprintFeedbackUpdate,
    db: Session = Depends(get_db),
) -> FingerprintLinkResponse:
    """Record analyst similarity feedback without modifying stored comparison evidence."""
    try:
        updated = update_comparison_feedback(db, link_id, payload)
        return FingerprintLinkResponse.model_validate(updated)
    except FingerprintLinkNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SQLAlchemyError as exc:
        _raise_database_http_error(
            "fingerprint feedback update",
            "Failed to update comparison feedback due to a database error.",
            exc,
        )


__all__ = ["fingerprint_router"]
