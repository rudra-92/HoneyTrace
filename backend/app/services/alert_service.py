"""Business logic services for HoneyTrace alert querying and status management."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy.orm import Session

from app.detection.mitre import get_rule_ids_for_tactic, get_rule_ids_for_technique
from app.models.alert import Alert
from app.repositories.alert_repository import (
    get_alert_by_id,
    list_alerts,
    update_alert_status,
)
from app.schemas.alert import AlertSeverity, AlertStatus

ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "resolved"}),
    "investigating": frozenset({"resolved", "open"}),
    "resolved": frozenset(),
}


class AlertNotFoundError(LookupError):
    """Raised when an alert with the requested alert_id does not exist."""


class InvalidAlertTransitionError(ValueError):
    """Raised when an alert status transition violates lifecycle rules."""


def _clean_optional_filter(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def get_alerts(
    db: Session,
    *,
    severity: AlertSeverity | None = None,
    status: AlertStatus | None = None,
    rule_id: str | None = None,
    technique_id: str | None = None,
    tactic: str | None = None,
    honeypot_id: str | None = None,
    source_ip: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Alert]:
    """Retrieve alerts using optional SQL and MITRE registry filters with pagination."""
    cleaned_technique_id = _clean_optional_filter(technique_id)
    cleaned_tactic = _clean_optional_filter(tactic)

    matched_rule_sets: list[set[str]] = []
    if cleaned_technique_id is not None:
        matched_rule_sets.append(set(get_rule_ids_for_technique(cleaned_technique_id)))
    if cleaned_tactic is not None:
        matched_rule_sets.append(set(get_rule_ids_for_tactic(cleaned_tactic)))

    rule_ids: tuple[str, ...] | None = None
    if matched_rule_sets:
        intersected = set.intersection(*matched_rule_sets)
        rule_ids = tuple(sorted(intersected))

    return list_alerts(
        db,
        severity=severity,
        status=status,
        rule_id=_clean_optional_filter(rule_id),
        rule_ids=rule_ids,
        honeypot_id=_clean_optional_filter(honeypot_id),
        source_ip=_clean_optional_filter(source_ip),
        skip=skip,
        limit=limit,
    )


def get_alert_details(db: Session, alert_id: UUID) -> Alert:
    """Retrieve a single alert with its associated events, or raise AlertNotFoundError."""
    alert = get_alert_by_id(db, alert_id, include_events=True)
    if alert is None:
        raise AlertNotFoundError(f"Alert '{alert_id}' was not found.")
    return alert


def transition_alert_status(
    db: Session,
    alert_id: UUID,
    new_status: AlertStatus,
) -> Alert:
    """Validate and apply an alert status transition."""
    alert = get_alert_by_id(db, alert_id)
    if alert is None:
        raise AlertNotFoundError(f"Alert '{alert_id}' was not found.")

    allowed_targets = ALLOWED_STATUS_TRANSITIONS.get(alert.status, frozenset())
    if new_status not in allowed_targets:
        raise InvalidAlertTransitionError(
            f"Invalid status transition from '{alert.status}' to '{new_status}'."
        )

    return update_alert_status(db, alert, new_status)
