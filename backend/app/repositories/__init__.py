"""Database repository package for HoneyTrace backend."""

from app.repositories.alert_repository import (
    get_alert_by_id,
    list_alerts,
    update_alert_status,
)
from app.repositories.event_repository import (
    create_event,
    create_or_get_event,
    get_event_by_sensor_id,
    list_events,
)
from app.repositories.honeytoken_repository import (
    DuplicateHoneytokenError,
    create_honeytoken,
    find_matching_active_tokens,
    get_honeytoken_by_id,
    list_honeytokens,
    record_honeytoken_trigger,
    revoke_honeytoken,
)
from app.repositories.incident_repository import (
    IncidentEvidenceData,
    get_incident_by_id,
    get_incident_with_evidence,
    list_incidents,
    update_incident_status,
)

__all__ = [
    "DuplicateHoneytokenError",
    "IncidentEvidenceData",
    "create_event",
    "create_honeytoken",
    "create_or_get_event",
    "find_matching_active_tokens",
    "get_alert_by_id",
    "get_event_by_sensor_id",
    "get_honeytoken_by_id",
    "get_incident_by_id",
    "get_incident_with_evidence",
    "list_alerts",
    "list_events",
    "list_honeytokens",
    "list_incidents",
    "record_honeytoken_trigger",
    "revoke_honeytoken",
    "update_alert_status",
    "update_incident_status",
]
