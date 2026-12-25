"""Repository layer for querying and updating HoneyTrace incidents in PostgreSQL."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, select, text, true
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.models.incident import Incident, incident_alerts


@dataclass(frozen=True)
class IncidentEvidenceData:
    """Bounded query result containing an Incident, retained Alerts/Events, and exact counts."""

    incident: Incident
    alerts: list[Alert]
    events: list[Event]
    alert_event_pairs: list[tuple[UUID, UUID]] = field(default_factory=list)
    total_alerts: int = 0
    total_events: int = 0


def list_incidents(
    db: Session,
    *,
    severity: str | None = None,
    status: str | None = None,
    source_ip: str | None = None,
    simulation_id: str | None = None,
    honeypot_id: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Incident]:
    """Query incidents from PostgreSQL with SQL filters, pagination, and newest-first order."""
    stmt = select(Incident)

    if severity is not None:
        stmt = stmt.where(Incident.severity == severity)
    if status is not None:
        stmt = stmt.where(Incident.status == status)
    if source_ip is not None:
        stmt = stmt.where(Incident.source_ip == source_ip)
    if simulation_id is not None:
        stmt = stmt.where(Incident.simulation_id == simulation_id)
    if honeypot_id is not None:
        stmt = stmt.where(Incident.alerts.any(Alert.honeypot_id == honeypot_id))

    stmt = (
        stmt.order_by(
            Incident.last_seen.desc(),
            Incident.created_at.desc(),
            Incident.incident_id.desc(),
        )
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def get_incident_by_id(
    db: Session,
    incident_id: UUID,
    *,
    include_alerts: bool = False,
    include_events: bool = False,
) -> Incident | None:
    """Fetch a single Incident by UUID, optionally eager-loading alerts and events."""
    stmt = select(Incident).where(Incident.incident_id == incident_id)
    if include_events:
        stmt = stmt.options(selectinload(Incident.alerts).selectinload(Alert.events))
    elif include_alerts:
        stmt = stmt.options(selectinload(Incident.alerts))
    return db.execute(stmt).scalar_one_or_none()


def _query_evidence_snapshot(
    db: Session,
    incident_id: UUID,
    *,
    max_alerts: int,
    max_events: int,
) -> IncidentEvidenceData | None:
    """Load Incident, exact counts, and bounded alerts/events using a single atomic CTE snapshot."""
    incident = db.execute(
        select(Incident).where(Incident.incident_id == incident_id)
    ).scalar_one_or_none()
    if incident is None:
        return None

    all_inc_alerts = (
        select(
            Alert.alert_id.label("alert_id"),
            Alert.last_seen.label("last_seen"),
            Alert.created_at.label("created_at"),
        )
        .join(incident_alerts, Alert.alert_id == incident_alerts.c.alert_id)
        .where(incident_alerts.c.incident_id == incident_id)
        .cte("all_inc_alerts")
    )
    selected_alerts_cte = (
        select(all_inc_alerts.c.alert_id)
        .order_by(
            all_inc_alerts.c.last_seen.desc(),
            all_inc_alerts.c.created_at.desc(),
            all_inc_alerts.c.alert_id.desc(),
        )
        .limit(max_alerts)
        .cte("selected_alerts")
    )
    all_inc_events = (
        select(alert_events.c.event_id)
        .select_from(
            alert_events.join(
                all_inc_alerts,
                alert_events.c.alert_id == all_inc_alerts.c.alert_id,
            )
        )
        .distinct()
        .cte("all_inc_events")
    )
    selected_events_cte = (
        select(Event.event_id)
        .where(
            Event.event_id.in_(
                select(alert_events.c.event_id).where(
                    alert_events.c.alert_id.in_(select(selected_alerts_cte.c.alert_id))
                )
            )
        )
        .order_by(Event.timestamp_utc.desc(), Event.event_id.desc())
        .limit(max_events)
        .cte("selected_events")
    )
    retained_pairs_cte = (
        select(
            alert_events.c.alert_id.label("alert_id"),
            alert_events.c.event_id.label("event_id"),
        )
        .where(
            alert_events.c.alert_id.in_(select(selected_alerts_cte.c.alert_id)),
            alert_events.c.event_id.in_(select(selected_events_cte.c.event_id)),
        )
        .cte("retained_pairs")
    )
    totals_cte = select(
        select(func.count()).select_from(all_inc_alerts).scalar_subquery().label("total_alerts"),
        select(func.count()).select_from(all_inc_events).scalar_subquery().label("total_events"),
    ).cte("totals")

    snapshot_stmt = select(
        totals_cte.c.total_alerts,
        totals_cte.c.total_events,
        selected_alerts_cte.c.alert_id,
        retained_pairs_cte.c.event_id,
    ).select_from(
        totals_cte.outerjoin(selected_alerts_cte, true()).outerjoin(
            retained_pairs_cte,
            retained_pairs_cte.c.alert_id == selected_alerts_cte.c.alert_id,
        )
    )
    snapshot_rows = db.execute(snapshot_stmt).all()

    total_alerts = int(snapshot_rows[0][0]) if snapshot_rows else 0
    total_events = int(snapshot_rows[0][1]) if snapshot_rows else 0

    selected_alert_ids: list[UUID] = []
    seen_alerts: set[UUID] = set()
    selected_event_ids: list[UUID] = []
    seen_events: set[UUID] = set()
    alert_event_pairs: list[tuple[UUID, UUID]] = []
    seen_pairs: set[tuple[UUID, UUID]] = set()

    for _, _, alert_id, event_id in snapshot_rows:
        if alert_id is not None and alert_id not in seen_alerts:
            seen_alerts.add(alert_id)
            selected_alert_ids.append(alert_id)
        if event_id is not None and event_id not in seen_events:
            seen_events.add(event_id)
            selected_event_ids.append(event_id)
        if alert_id is not None and event_id is not None:
            pair = (alert_id, event_id)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                alert_event_pairs.append(pair)

    selected_alerts = (
        list(
            db.execute(
                select(Alert)
                .where(Alert.alert_id.in_(selected_alert_ids))
                .order_by(
                    Alert.first_seen.asc(),
                    Alert.created_at.asc(),
                    Alert.alert_id.asc(),
                )
            )
            .scalars()
            .all()
        )
        if selected_alert_ids
        else []
    )
    selected_events = (
        list(
            db.execute(
                select(Event)
                .where(Event.event_id.in_(selected_event_ids))
                .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
            )
            .scalars()
            .all()
        )
        if selected_event_ids
        else []
    )

    return IncidentEvidenceData(
        incident=incident,
        alerts=selected_alerts,
        events=selected_events,
        alert_event_pairs=alert_event_pairs,
        total_alerts=total_alerts,
        total_events=total_events,
    )


def get_incident_with_evidence(
    db: Session,
    incident_id: UUID,
    *,
    max_alerts: int = 25,
    max_events: int = 100,
) -> IncidentEvidenceData | None:
    """Fetch an Incident with SQL-bounded most-recent Alerts/Events under a consistent snapshot."""
    if max_alerts < 1:
        raise ValueError("max_alerts must be >= 1.")
    if max_events < 1:
        raise ValueError("max_events must be >= 1.")

    try:
        bind = db.get_bind()
    except Exception:
        bind = None
    dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
    is_postgres = isinstance(dialect_name, str) and dialect_name == "postgresql"

    # When starting from a clean PostgreSQL session, wrap all reads in a REPEATABLE READ
    # READ ONLY snapshot so incident metadata, totals, alerts, events, and links align.
    if is_postgres and not db.in_transaction():
        with db.begin():
            conn = db.connection()
            is_nested = conn.in_nested_transaction()
            if not is_nested:
                db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
            data = _query_evidence_snapshot(
                db,
                incident_id,
                max_alerts=max_alerts,
                max_events=max_events,
            )
            if data is not None and not is_nested and getattr(db, "expire_on_commit", False):
                db.expunge(data.incident)
                for alert in data.alerts:
                    db.expunge(alert)
                for ev in data.events:
                    db.expunge(ev)
            return data

    return _query_evidence_snapshot(
        db,
        incident_id,
        max_alerts=max_alerts,
        max_events=max_events,
    )


def update_incident_status(
    db: Session,
    incident: Incident,
    new_status: str,
) -> Incident:
    """Persist an updated status for an existing Incident and return it."""
    try:
        incident.status = new_status
        incident.updated_at = datetime.now(timezone.utc)
        db.add(incident)
        db.commit()
        db.refresh(incident)
        return incident
    except SQLAlchemyError:
        db.rollback()
        raise
