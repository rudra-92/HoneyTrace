"""Business logic services for HoneyTrace synthetic honeytoken management."""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.security import generate_synthetic_honeytoken
from app.models.honeytoken import Honeytoken
from app.repositories.honeytoken_repository import (
    DuplicateHoneytokenError,
    create_honeytoken as repo_create_honeytoken,
    get_honeytoken_by_id,
    list_honeytoken_interactions as repo_list_honeytoken_interactions,
    list_honeytokens,
    revoke_honeytoken as repo_revoke_honeytoken,
)
from app.schemas.honeytoken import (
    HoneytokenCreate,
    HoneytokenCreatedResponse,
    HoneytokenInteractionResponse,
    HoneytokenResponse,
    HoneytokenSeverity,
    HoneytokenStatus,
)

logger = logging.getLogger(__name__)


class HoneytokenNotFoundError(LookupError):
    """Raised when a honeytoken with the requested honeytoken_id does not exist."""


class HoneytokenAlreadyRevokedError(ValueError):
    """Raised when attempting to revoke a honeytoken that is already revoked."""


class HoneytokenConflictError(RuntimeError):
    """Raised when honeytoken creation conflicts with an existing token hash."""


def _clean_optional_filter(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def create_honeytoken(
    db: Session,
    payload: HoneytokenCreate,
) -> HoneytokenCreatedResponse:
    """Generate a synthetic honeytoken server-side, store its HMAC hash, and return token once."""
    generated = generate_synthetic_honeytoken()
    try:
        saved = repo_create_honeytoken(
            db,
            label=payload.label,
            token_type=payload.token_type,
            token_hash=generated.token_hash,
            token_hint=generated.token_hint,
            placement=payload.placement,
            severity=payload.severity,
        )
    except DuplicateHoneytokenError as exc:
        logger.warning("Duplicate honeytoken hash conflict during creation.")
        raise HoneytokenConflictError("Could not allocate a unique synthetic honeytoken.") from exc

    logger.info(
        "Created synthetic honeytoken %s (type=%s, severity=%s).",
        saved.honeytoken_id,
        saved.token_type,
        saved.severity,
    )
    base = HoneytokenResponse.model_validate(saved)
    return HoneytokenCreatedResponse(**base.model_dump(), token=generated.token)


def get_honeytokens(
    db: Session,
    *,
    status: HoneytokenStatus | None = None,
    token_type: str | None = None,
    severity: HoneytokenSeverity | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Honeytoken]:
    """Retrieve stored honeytoken metadata using SQL filters and pagination."""
    return list_honeytokens(
        db,
        status=status,
        token_type=_clean_optional_filter(token_type),
        severity=severity,
        skip=skip,
        limit=limit,
    )


def get_honeytoken_details(db: Session, honeytoken_id: UUID) -> Honeytoken:
    """Retrieve a single honeytoken's metadata, or raise HoneytokenNotFoundError."""
    honeytoken = get_honeytoken_by_id(db, honeytoken_id)
    if honeytoken is None:
        raise HoneytokenNotFoundError(f"Honeytoken '{honeytoken_id}' was not found.")
    return honeytoken


def revoke_honeytoken(db: Session, honeytoken_id: UUID) -> Honeytoken:
    """Revoke an active or triggered honeytoken; reject missing or already-revoked tokens."""
    existing = get_honeytoken_by_id(db, honeytoken_id)
    if existing is None:
        raise HoneytokenNotFoundError(f"Honeytoken '{honeytoken_id}' was not found.")
    if existing.status == "revoked":
        raise HoneytokenAlreadyRevokedError(
            f"Honeytoken '{honeytoken_id}' is already revoked."
        )

    revoked = repo_revoke_honeytoken(db, honeytoken_id)
    if revoked is None:
        raise HoneytokenAlreadyRevokedError(
            f"Honeytoken '{honeytoken_id}' is already revoked."
        )

    logger.info("Revoked honeytoken %s.", revoked.honeytoken_id)
    return revoked


def get_honeytoken_interactions(
    db: Session,
    honeytoken_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[HoneytokenInteractionResponse]:
    """Retrieve sanitized interaction history for a registered honeytoken."""
    get_honeytoken_details(db, honeytoken_id)
    rows = repo_list_honeytoken_interactions(db, honeytoken_id, skip=skip, limit=limit)
    return [
        HoneytokenInteractionResponse(
            event_id=event.event_id,
            alert_id=alert.alert_id,
            honeypot_id=event.honeypot_id,
            event_type=event.event_type,
            source_ip=event.source_ip,
            timestamp_utc=event.timestamp_utc,
            severity=alert.severity,  # type: ignore[arg-type]
            alert_title=alert.title,
            alert_status=alert.status,
            created_at=alert.created_at,
        )
        for event, alert in rows
    ]
