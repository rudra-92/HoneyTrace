"""SQLAlchemy ORM models package for HoneyTrace."""

from app.database.connection import Base
from app.models.alert import (
    ALLOWED_ALERT_SEVERITIES,
    ALLOWED_ALERT_STATUSES,
    Alert,
    alert_events,
)
from app.models.event import ALLOWED_EVENT_SEVERITIES, Event
from app.models.fingerprint import (
    ALLOWED_FINGERPRINT_CONFIDENCES,
    ALLOWED_FINGERPRINT_FEEDBACK,
    BehavioralFingerprint,
    BehavioralFingerprintEvent,
    FingerprintLink,
    normalize_fingerprint_pair,
)
from app.models.honeytoken import (
    ALLOWED_HONEYTOKEN_SEVERITIES,
    ALLOWED_HONEYTOKEN_STATUSES,
    Honeytoken,
)
from app.models.incident import (
    ALLOWED_INCIDENT_SEVERITIES,
    ALLOWED_INCIDENT_STATUSES,
    Incident,
    incident_alerts,
)
from app.models.investigation_report import (
    ALLOWED_AI_CONFIDENCES,
    ALLOWED_AI_REPORT_STATUSES,
    ALLOWED_AI_RISK_LEVELS,
    AIInvestigationReportRecord,
)
from app.models.sensor_health import (
    ALLOWED_SENSOR_PROTOCOLS,
    ALLOWED_SENSOR_STATUSES,
    SensorHealth,
)

__all__ = [
    "ALLOWED_AI_CONFIDENCES",
    "ALLOWED_AI_REPORT_STATUSES",
    "ALLOWED_AI_RISK_LEVELS",
    "ALLOWED_ALERT_SEVERITIES",
    "ALLOWED_ALERT_STATUSES",
    "ALLOWED_EVENT_SEVERITIES",
    "ALLOWED_FINGERPRINT_CONFIDENCES",
    "ALLOWED_FINGERPRINT_FEEDBACK",
    "ALLOWED_HONEYTOKEN_SEVERITIES",
    "ALLOWED_HONEYTOKEN_STATUSES",
    "ALLOWED_INCIDENT_SEVERITIES",
    "ALLOWED_INCIDENT_STATUSES",
    "ALLOWED_SENSOR_PROTOCOLS",
    "ALLOWED_SENSOR_STATUSES",
    "AIInvestigationReportRecord",
    "Alert",
    "Base",
    "BehavioralFingerprint",
    "BehavioralFingerprintEvent",
    "Event",
    "FingerprintLink",
    "Honeytoken",
    "Incident",
    "SensorHealth",
    "alert_events",
    "incident_alerts",
    "normalize_fingerprint_pair",
]
