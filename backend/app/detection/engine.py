"""Detection engine orchestrating rule-based detectors and alert persistence."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import replace
from typing import Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.detection.detectors.db_detector import DatabaseDetector
from app.detection.detectors.http_detector import HttpDetector
from app.detection.detectors.ssh_detector import SshDetector
from app.detection.rules import DetectionResult
from app.models.alert import Alert, alert_events
from app.models.event import Event

logger = logging.getLogger(__name__)


class DetectionError(RuntimeError):
    """Base exception for errors inside the HoneyTrace detection engine."""


class DetectionDatabaseError(DetectionError):
    """Raised when a database failure interrupts detection or alert creation."""


class EventDetector(Protocol):
    """Protocol implemented by all HoneyTrace rule-based detectors."""

    def detect(self, db: Session, event: Event) -> list[DetectionResult]:
        """Evaluate detection rules for a single stored Event."""


class DetectionEngine:
    """Coordinates rule-based detectors and prevents duplicate alert generation."""

    def __init__(self, detectors: Sequence[EventDetector] | None = None) -> None:
        self._detectors: tuple[EventDetector, ...] = (
            tuple(detectors)
            if detectors is not None
            else (HttpDetector(), SshDetector(), DatabaseDetector())
        )

    def evaluate_event_by_id(
        self,
        db: Session,
        event_id: UUID,
        *,
        persist_alerts: bool = True,
    ) -> list[DetectionResult]:
        """Fetch a stored Event by UUID and run all registered detectors against it."""
        try:
            stored_event = db.execute(
                select(Event).where(Event.event_id == event_id)
            ).scalar_one_or_none()
        except SQLAlchemyError as exc:
            db.rollback()
            logger.error("Database failure loading event for detection: %s", type(exc).__name__)
            raise DetectionDatabaseError(
                "Failed to load event for detection due to a database error."
            ) from exc

        if stored_event is None:
            return []

        return self.evaluate_event(db, stored_event, persist_alerts=persist_alerts)

    def evaluate_event(
        self,
        db: Session,
        event: Event,
        *,
        persist_alerts: bool = True,
    ) -> list[DetectionResult]:
        """Run registered detectors on a stored Event, deduplicating and persisting alerts."""
        try:
            raw_results: list[DetectionResult] = []
            for detector in self._detectors:
                raw_results.extend(detector.detect(db, event))

            final_results: list[DetectionResult] = []
            for result in raw_results:
                if self._has_existing_alert(db, result):
                    continue

                if persist_alerts:
                    persisted_alert = self._create_alert(db, result)
                    final_results.append(replace(result, alert_id=persisted_alert.alert_id))
                else:
                    final_results.append(result)

            return final_results
        except DetectionError:
            raise
        except SQLAlchemyError as exc:
            db.rollback()
            logger.error("Database failure during detection evaluation: %s", type(exc).__name__)
            raise DetectionDatabaseError(
                "Failed to evaluate detection rules due to a database error."
            ) from exc

    def _has_existing_alert(self, db: Session, result: DetectionResult) -> bool:
        """Return True if an alert already exists for the same rule and supporting events."""
        evidence_ids = set(result.supporting_event_ids)
        if not evidence_ids:
            return False

        candidate_alert_ids = list(
            db.execute(
                select(alert_events.c.alert_id)
                .join(Alert, Alert.alert_id == alert_events.c.alert_id)
                .where(
                    Alert.rule_id == result.rule_id,
                    alert_events.c.event_id.in_(evidence_ids),
                )
                .distinct()
            )
            .scalars()
            .all()
        )

        for alert_id in candidate_alert_ids:
            linked_event_ids = set(
                db.execute(
                    select(alert_events.c.event_id).where(
                        alert_events.c.alert_id == alert_id
                    )
                )
                .scalars()
                .all()
            )
            if evidence_ids.issubset(linked_event_ids):
                return True

        return False

    def _create_alert(self, db: Session, result: DetectionResult) -> Alert:
        """Persist a new Alert and associate its supporting Event records."""
        supporting_events = list(
            db.execute(
                select(Event).where(Event.event_id.in_(result.supporting_event_ids))
            )
            .scalars()
            .all()
        )
        alert = Alert(
            rule_id=result.rule_id,
            title=result.title,
            description=result.description,
            honeypot_id=result.honeypot_id,
            source_ip=result.source_ip,
            severity=result.severity,
            status="open",
            event_count=len(supporting_events) or len(result.supporting_event_ids),
            first_seen=result.first_seen,
            last_seen=result.last_seen,
        )
        alert.events = supporting_events

        db.add(alert)
        db.commit()
        db.refresh(alert)
        return alert
