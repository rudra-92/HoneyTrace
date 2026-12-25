"""Business logic services for HoneyTrace event ingestion and retrieval."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.orm import Session

from app.detection.correlator import CorrelationEngine
from app.detection.detectors.honeytoken_detector import (
    HoneytokenDetectionDatabaseError,
    HoneytokenDetector,
)
from app.detection.engine import DetectionEngine
from app.models.event import Event
from app.repositories.event_repository import (
    create_or_get_event,
    get_event_by_id,
    list_events,
)
from app.schemas.event import EventCreate, EventSeverity
from app.services.fingerprint_service import process_event_fingerprinting
from app.services.sensor_service import record_event_sensor_health

logger = logging.getLogger(__name__)


class EventNotFoundError(LookupError):
    """Raised when an Event with the requested event_id does not exist."""


class EventQueryValidationError(ValueError):
    """Raised when Event Explorer query parameters are logically invalid."""

_default_honeytoken_detector = HoneytokenDetector()
_default_detection_engine = DetectionEngine()
_default_correlation_engine = CorrelationEngine()


def _extract_simulation_id(details: object) -> str | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("simulation_id")
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned or None
    return None


def ingest_event_with_status(
    db: Session,
    event_data: EventCreate,
    *,
    detection_engine: DetectionEngine | None = None,
    correlation_engine: CorrelationEngine | None = None,
    honeytoken_detector: HoneytokenDetector | None = None,
) -> tuple[Event, bool]:
    """Normalize event timestamp to UTC, inspect honeytokens, persist, and run detection."""
    normalized_event = event_data.model_copy(
        update={"timestamp_utc": event_data.timestamp_utc.astimezone(timezone.utc)}
    )
    ht_detector = honeytoken_detector or _default_honeytoken_detector
    try:
        honeytoken_result, sanitized_event = ht_detector.inspect_and_sanitize(db, normalized_event)
    except HoneytokenDetectionDatabaseError as exc:
        if exc.__cause__ is not None:
            raise exc.__cause__ from exc
        raise

    saved_event, created = create_or_get_event(db, sanitized_event)

    # Detach saved_event before detection so a subsequent detection rollback
    # cannot expire its already-committed attributes needed for EventResponse.
    if saved_event in db:
        db.expunge(saved_event)

    if created:
        try:
            record_event_sensor_health(db, saved_event.honeypot_id)
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(
                "Sensor health update failed after event %s was ingested: %s",
                saved_event.event_id,
                type(exc).__name__,
            )

        engine = detection_engine or _default_detection_engine
        correlator = correlation_engine or _default_correlation_engine
        detection_results = []
        try:
            detection_results = engine.evaluate_event(db, saved_event)
        except Exception as exc:
            logger.error(
                "Detection failed after event %s was ingested: %s",
                saved_event.event_id,
                type(exc).__name__,
            )

        alert_ids = [
            result.alert_id
            for result in detection_results
            if result.alert_id is not None
        ]

        if honeytoken_result.detected:
            try:
                ht_alert = ht_detector.process_detection(db, saved_event, honeytoken_result)
                if ht_alert is not None:
                    alert_ids.append(ht_alert.alert_id)
            except Exception as exc:
                logger.error(
                    "Honeytoken trigger processing failed after event %s was ingested: %s",
                    saved_event.event_id,
                    type(exc).__name__,
                )

        resolved_simulation_id = _extract_simulation_id(saved_event.details)
        if alert_ids:
            try:
                correlator.correlate_alert_ids(
                    db,
                    alert_ids,
                    simulation_id=resolved_simulation_id,
                )
            except Exception as exc:
                logger.error(
                    "Correlation failed after event %s was ingested: %s",
                    saved_event.event_id,
                    type(exc).__name__,
                )

        try:
            process_event_fingerprinting(
                db,
                saved_event,
                simulation_id=resolved_simulation_id,
            )
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.error(
                "Behavioral fingerprinting failed after event %s was ingested: %s",
                saved_event.event_id,
                type(exc).__name__,
            )

    return saved_event, created


def ingest_event(
    db: Session,
    event_data: EventCreate,
    *,
    detection_engine: DetectionEngine | None = None,
    correlation_engine: CorrelationEngine | None = None,
    honeytoken_detector: HoneytokenDetector | None = None,
) -> Event:
    """Normalize event timestamp to UTC, persist the event, and run detection."""
    saved_event, _ = ingest_event_with_status(
        db,
        event_data,
        detection_engine=detection_engine,
        correlation_engine=correlation_engine,
        honeytoken_detector=honeytoken_detector,
    )
    return saved_event


def get_event_details(db: Session, event_id: UUID) -> Event:
    """Retrieve a single stored event by UUID, or raise EventNotFoundError."""
    event = get_event_by_id(db, event_id)
    if event is None:
        raise EventNotFoundError(f"Event '{event_id}' was not found.")
    return event


def get_events(
    db: Session,
    *,
    honeypot_id: str | None = None,
    severity: EventSeverity | None = None,
    event_type: str | None = None,
    source_ip: str | None = None,
    from_ts: datetime | None = None,
    to_ts: datetime | None = None,
    q: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Event]:
    """Retrieve events using optional filters and pagination via the repository."""
    if from_ts is not None and (from_ts.tzinfo is None or from_ts.utcoffset() is None):
        raise EventQueryValidationError("from_ts must be timezone-aware.")
    if to_ts is not None and (to_ts.tzinfo is None or to_ts.utcoffset() is None):
        raise EventQueryValidationError("to_ts must be timezone-aware.")
    if from_ts is not None and to_ts is not None and from_ts > to_ts:
        raise EventQueryValidationError("from_ts must be less than or equal to to_ts.")

    cleaned_honeypot_id = honeypot_id.strip() if honeypot_id is not None else None
    cleaned_event_type = event_type.strip() if event_type is not None else None
    cleaned_source_ip = source_ip.strip() if source_ip is not None else None
    cleaned_q = q.strip() if q is not None else None
    return list_events(
        db,
        honeypot_id=cleaned_honeypot_id or None,
        severity=severity,
        event_type=cleaned_event_type or None,
        source_ip=cleaned_source_ip or None,
        from_ts=from_ts,
        to_ts=to_ts,
        q=cleaned_q or None,
        skip=skip,
        limit=limit,
    )
