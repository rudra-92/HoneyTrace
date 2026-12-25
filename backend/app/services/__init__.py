"""Business logic services for HoneyTrace backend."""

from __future__ import annotations

import os

from fastapi import status

from app.core.config import ConfigurationError, get_settings
from app.database.connection import check_database_connection
from app.schemas import DatabaseHealth, HealthResponse
from app.services.alert_service import (
    AlertNotFoundError,
    InvalidAlertTransitionError,
    get_alert_details,
    get_alerts,
    transition_alert_status,
)
from app.services.event_service import get_events, ingest_event, ingest_event_with_status
from app.services.evidence_service import (
    DEFAULT_EVIDENCE_LIMITS,
    EvidenceCollectionError,
    EvidenceCollectionLimits,
    EvidenceDatabaseError,
    collect_incident_evidence,
    redact_secrets,
    sanitize_untrusted_text,
)
from app.services.honeytoken_service import (
    HoneytokenAlreadyRevokedError,
    HoneytokenConflictError,
    HoneytokenNotFoundError,
    create_honeytoken,
    get_honeytoken_details,
    get_honeytokens,
    revoke_honeytoken,
)
from app.services.incident_service import (
    IncidentNotFoundError,
    InvalidIncidentTransitionError,
    get_incident_details,
    get_incidents,
    transition_incident_status,
)


def get_health_status() -> tuple[int, HealthResponse]:
    """Evaluate service configuration and PostgreSQL connectivity for /health."""
    try:
        settings = get_settings()
    except ConfigurationError as exc:
        payload = HealthResponse(
            status="degraded",
            service=os.getenv("APP_NAME", "HoneyTrace API"),
            version=os.getenv("APP_VERSION", "0.1.0"),
            environment=os.getenv("ENVIRONMENT", "development"),
            database=DatabaseHealth(status="disconnected", detail=str(exc)),
        )
        return status.HTTP_503_SERVICE_UNAVAILABLE, payload

    connected, error_detail = check_database_connection()
    if connected:
        payload = HealthResponse(
            status="ok",
            service=settings.app_name,
            version=settings.app_version,
            environment=settings.environment,
            database=DatabaseHealth(status="connected", detail=None),
        )
        return status.HTTP_200_OK, payload

    payload = HealthResponse(
        status="degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database=DatabaseHealth(
            status="disconnected",
            detail=error_detail or "Database connectivity check failed.",
        ),
    )
    return status.HTTP_503_SERVICE_UNAVAILABLE, payload


__all__ = [
    "AlertNotFoundError",
    "DEFAULT_EVIDENCE_LIMITS",
    "EvidenceCollectionError",
    "EvidenceCollectionLimits",
    "EvidenceDatabaseError",
    "HoneytokenAlreadyRevokedError",
    "HoneytokenConflictError",
    "HoneytokenNotFoundError",
    "IncidentNotFoundError",
    "InvalidAlertTransitionError",
    "InvalidIncidentTransitionError",
    "collect_incident_evidence",
    "create_honeytoken",
    "get_alert_details",
    "get_alerts",
    "get_events",
    "get_health_status",
    "get_honeytoken_details",
    "get_honeytokens",
    "get_incident_details",
    "get_incidents",
    "ingest_event",
    "ingest_event_with_status",
    "redact_secrets",
    "revoke_honeytoken",
    "sanitize_untrusted_text",
    "transition_alert_status",
    "transition_incident_status",
]
