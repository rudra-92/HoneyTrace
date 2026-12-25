"""Business logic services for HoneyTrace cross-honeypot incident management."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.repositories.incident_repository import (
    get_incident_by_id,
    list_incidents,
    update_incident_status,
)
from app.schemas.incident import IncidentSeverity, IncidentStatus

ALLOWED_INCIDENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "resolved"}),
    "investigating": frozenset({"resolved", "open"}),
    "resolved": frozenset(),
}


class IncidentNotFoundError(LookupError):
    """Raised when an incident with the requested incident_id does not exist."""


class InvalidIncidentTransitionError(ValueError):
    """Raised when an incident status transition violates lifecycle rules."""


def _clean_optional_filter(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def get_incidents(
    db: Session,
    *,
    severity: IncidentSeverity | None = None,
    status: IncidentStatus | None = None,
    source_ip: str | None = None,
    simulation_id: str | None = None,
    honeypot_id: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Incident]:
    """Retrieve incidents using optional SQL filters and pagination."""
    return list_incidents(
        db,
        severity=severity,
        status=status,
        source_ip=_clean_optional_filter(source_ip),
        simulation_id=_clean_optional_filter(simulation_id),
        honeypot_id=_clean_optional_filter(honeypot_id),
        skip=skip,
        limit=limit,
    )


def get_incident_details(db: Session, incident_id: UUID) -> Incident:
    """Retrieve a single incident with its associated alerts, or raise IncidentNotFoundError."""
    incident = get_incident_by_id(db, incident_id, include_alerts=True)
    if incident is None:
        raise IncidentNotFoundError(f"Incident '{incident_id}' was not found.")
    return incident


def transition_incident_status(
    db: Session,
    incident_id: UUID,
    new_status: IncidentStatus,
) -> Incident:
    """Validate and apply an incident status transition."""
    incident = get_incident_by_id(db, incident_id)
    if incident is None:
        raise IncidentNotFoundError(f"Incident '{incident_id}' was not found.")

    allowed_targets = ALLOWED_INCIDENT_TRANSITIONS.get(incident.status, frozenset())
    if new_status not in allowed_targets:
        raise InvalidIncidentTransitionError(
            f"Invalid status transition from '{incident.status}' to '{new_status}'."
        )

    return update_incident_status(db, incident, new_status)
