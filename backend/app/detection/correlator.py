"""Cross-honeypot alert correlation engine creating and updating Incidents."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.core.config import ConfigurationError, get_settings
from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.models.incident import Incident, incident_alerts

logger = logging.getLogger(__name__)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
RANK_TO_SEVERITY: dict[int, str] = {v: k for k, v in SEVERITY_RANK.items()}
ACTIVE_INCIDENT_STATUSES: tuple[str, str] = ("open", "investigating")


class CorrelationError(RuntimeError):
    """Base exception for errors inside the HoneyTrace correlation engine."""


class CorrelationDatabaseError(CorrelationError):
    """Raised when a database failure interrupts incident correlation."""


def is_loopback_ip(source_ip: str | None) -> bool:
    """Return True if source_ip is a loopback address such as 127.0.0.1 or ::1."""
    if not isinstance(source_ip, str) or not source_ip.strip():
        return False
    cleaned = source_ip.strip()
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _clean_simulation_id(value: object) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned or None
    return None


def _advisory_lock_key(source_ip: str, simulation_id: str | None) -> int:
    """Derive a deterministic signed 64-bit PostgreSQL advisory lock key."""
    raw = f"incident-corr:{source_ip}|{simulation_id or ''}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=True)


def calculate_incident_severity(
    alerts: Sequence[Alert],
    *,
    existing_severity: str | None = None,
) -> str:
    """Deterministically compute incident severity from associated alert severities.

    Equals the highest severity among associated alerts and never downgrades below
    existing_severity.
    """
    max_alert_rank = max(
        (SEVERITY_RANK.get(alert.severity, 1) for alert in alerts),
        default=1,
    )

    if existing_severity is not None:
        existing_rank = SEVERITY_RANK.get(existing_severity, 1)
        max_alert_rank = max(existing_rank, max_alert_rank)

    return RANK_TO_SEVERITY[max_alert_rank]


def _default_window_minutes() -> int:
    try:
        return get_settings().correlation_window_minutes
    except ConfigurationError:
        return 10


class CorrelationEngine:
    """Correlates alerts across distinct honeypots for the same source IP and time window."""

    def __init__(self, window_minutes: int | None = None) -> None:
        self._window_minutes = window_minutes

    @property
    def window_minutes(self) -> int:
        if self._window_minutes is not None:
            return self._window_minutes
        return _default_window_minutes()

    def correlate_alert(
        self,
        db: Session,
        alert: Alert,
        *,
        simulation_id: str | None = None,
    ) -> Incident | None:
        """Correlate a single stored Alert into a new or existing Incident."""
        return self.correlate_alerts(db, [alert], simulation_id=simulation_id)

    def correlate_alert_ids(
        self,
        db: Session,
        alert_ids: Sequence[UUID],
        *,
        simulation_id: str | None = None,
    ) -> Incident | None:
        """Load stored Alerts by UUID and run cross-honeypot correlation."""
        if not alert_ids:
            return None
        try:
            alerts = list(
                db.execute(select(Alert).where(Alert.alert_id.in_(alert_ids)))
                .scalars()
                .all()
            )
        except SQLAlchemyError as exc:
            db.rollback()
            logger.error("Database failure loading alerts for correlation: %s", type(exc).__name__)
            raise CorrelationDatabaseError(
                "Failed to load alerts for correlation due to a database error."
            ) from exc

        return self.correlate_alerts(db, alerts, simulation_id=simulation_id)

    def correlate_alerts(
        self,
        db: Session,
        alerts: Sequence[Alert],
        *,
        simulation_id: str | None = None,
    ) -> Incident | None:
        """Correlate triggering alerts across >= 2 distinct honeypots within the time window."""
        if not alerts:
            return None

        source_ip = alerts[0].source_ip
        if not isinstance(source_ip, str) or not source_ip.strip():
            return None
        source_ip = source_ip.strip()

        resolved_sim_id = (
            _clean_simulation_id(simulation_id)
            if simulation_id is not None
            else self._get_alert_simulation_id(db, alerts[0])
        )

        # Avoid grouping unrelated localhost traffic unless explicitly tagged with simulation_id.
        if is_loopback_ip(source_ip) and resolved_sim_id is None:
            return None

        window = timedelta(minutes=self.window_minutes)
        anchor_time = max(alert.last_seen for alert in alerts)
        window_start = anchor_time - window
        window_end = anchor_time + window

        try:
            self._acquire_lock(db, source_ip, resolved_sim_id)

            active_incident = self._find_active_incident_in_window(
                db,
                source_ip=source_ip,
                simulation_id=resolved_sim_id,
                window_start=window_start,
                window_end=window_end,
            )

            unlinked_alerts = self._find_unlinked_alerts_in_window(
                db,
                source_ip=source_ip,
                simulation_id=resolved_sim_id,
                window_start=window_start,
                window_end=window_end,
            )

            if active_incident is not None:
                return self._update_existing_incident(
                    db,
                    active_incident,
                    new_alerts=unlinked_alerts or list(alerts),
                )

            distinct_honeypots = sorted({alert.honeypot_id for alert in unlinked_alerts})
            if len(distinct_honeypots) < 2:
                return None

            return self._create_new_incident(
                db,
                source_ip=source_ip,
                simulation_id=resolved_sim_id,
                alerts=unlinked_alerts,
                honeypot_ids=distinct_honeypots,
            )
        except CorrelationError:
            raise
        except SQLAlchemyError as exc:
            db.rollback()
            logger.error("Database failure during correlation: %s", type(exc).__name__)
            raise CorrelationDatabaseError(
                "Failed to correlate alerts due to a database error."
            ) from exc

    def _acquire_lock(
        self,
        db: Session,
        source_ip: str,
        simulation_id: str | None,
    ) -> None:
        """Acquire a transaction-scoped advisory lock in PostgreSQL to prevent duplicates."""
        try:
            bind = db.get_bind()
        except Exception:
            return
        if bind is not None and bind.dialect.name == "postgresql":
            lock_key = _advisory_lock_key(source_ip, simulation_id)
            db.execute(
                text("SELECT pg_advisory_xact_lock(:lock_key)"),
                {"lock_key": lock_key},
            )

    def _get_alert_simulation_id(self, db: Session, alert: Alert) -> str | None:
        """Read optional simulation_id from the alert's linked Event details."""
        events = list(
            db.execute(
                select(Event)
                .join(alert_events, Event.event_id == alert_events.c.event_id)
                .where(alert_events.c.alert_id == alert.alert_id)
                .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
            )
            .scalars()
            .all()
        )
        for ev in events:
            if isinstance(ev.details, dict):
                sim_id = _clean_simulation_id(ev.details.get("simulation_id"))
                if sim_id is not None:
                    return sim_id
        return None

    def _find_active_incident_in_window(
        self,
        db: Session,
        *,
        source_ip: str,
        simulation_id: str | None,
        window_start: datetime,
        window_end: datetime,
    ) -> Incident | None:
        """Find an active (open/investigating) incident whose activity falls in the window."""
        stmt = (
            select(Incident)
            .options(selectinload(Incident.alerts))
            .where(
                Incident.source_ip == source_ip,
                Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
                Incident.last_seen >= window_start,
                Incident.first_seen <= window_end,
            )
        )
        if simulation_id is None:
            stmt = stmt.where(Incident.simulation_id.is_(None))
        else:
            stmt = stmt.where(Incident.simulation_id == simulation_id)

        stmt = stmt.order_by(Incident.last_seen.desc(), Incident.created_at.desc())
        return db.execute(stmt).scalars().first()

    def _find_unlinked_alerts_in_window(
        self,
        db: Session,
        *,
        source_ip: str,
        simulation_id: str | None,
        window_start: datetime,
        window_end: datetime,
    ) -> list[Alert]:
        """Fetch stored alerts in the correlation window not yet linked to any incident."""
        linked_subquery = select(incident_alerts.c.alert_id)
        stmt = (
            select(Alert)
            .where(
                Alert.source_ip == source_ip,
                Alert.last_seen >= window_start,
                Alert.last_seen <= window_end,
                ~Alert.alert_id.in_(linked_subquery),
            )
            .order_by(Alert.first_seen.asc(), Alert.alert_id.asc())
        )
        candidates = list(db.execute(stmt).scalars().all())
        return [
            candidate
            for candidate in candidates
            if self._get_alert_simulation_id(db, candidate) == simulation_id
        ]

    def _build_description(
        self,
        *,
        source_ip: str,
        honeypot_ids: list[str],
        alerts: Sequence[Alert],
    ) -> str:
        rule_ids = ", ".join(sorted({alert.rule_id for alert in alerts}))
        sensors = ", ".join(honeypot_ids)
        return (
            f"Correlated {len(alerts)} alerts ({rule_ids}) across "
            f"{len(honeypot_ids)} honeypots ({sensors}) from source IP {source_ip}."
        )

    def _update_existing_incident(
        self,
        db: Session,
        incident: Incident,
        *,
        new_alerts: Sequence[Alert],
    ) -> Incident:
        """Attach new alerts to an active incident and update its timestamps and severity."""
        existing_ids = {alert.alert_id for alert in incident.alerts}
        added_any = False
        for alert in new_alerts:
            if alert.alert_id not in existing_ids:
                incident.alerts.append(alert)
                existing_ids.add(alert.alert_id)
                added_any = True

        if not added_any:
            return incident

        all_alerts = list(incident.alerts)
        honeypot_ids = sorted({alert.honeypot_id for alert in all_alerts})
        incident.honeypot_ids = honeypot_ids
        incident.alert_count = len(all_alerts)
        incident.first_seen = min(
            incident.first_seen, *(alert.first_seen for alert in all_alerts)
        )
        incident.last_seen = max(
            incident.last_seen, *(alert.last_seen for alert in all_alerts)
        )
        incident.severity = calculate_incident_severity(
            all_alerts,
            existing_severity=incident.severity,
        )
        incident.description = self._build_description(
            source_ip=incident.source_ip,
            honeypot_ids=honeypot_ids,
            alerts=all_alerts,
        )
        incident.updated_at = datetime.now(timezone.utc)

        db.add(incident)
        db.commit()
        db.refresh(incident)
        return incident

    def _create_new_incident(
        self,
        db: Session,
        *,
        source_ip: str,
        simulation_id: str | None,
        alerts: list[Alert],
        honeypot_ids: list[str],
    ) -> Incident:
        """Persist a new cross-honeypot Incident linked to its supporting alerts."""
        incident = Incident(
            title=f"Cross-Honeypot Activity from {source_ip}",
            description=self._build_description(
                source_ip=source_ip,
                honeypot_ids=honeypot_ids,
                alerts=alerts,
            ),
            severity=calculate_incident_severity(alerts),
            status="open",
            source_ip=source_ip,
            simulation_id=simulation_id,
            honeypot_ids=honeypot_ids,
            alert_count=len(alerts),
            first_seen=min(alert.first_seen for alert in alerts),
            last_seen=max(alert.last_seen for alert in alerts),
        )
        incident.alerts = alerts

        db.add(incident)
        db.commit()
        db.refresh(incident)
        return incident
