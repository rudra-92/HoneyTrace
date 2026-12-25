"""Repository layer for querying and updating HoneyTrace alerts in PostgreSQL."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.models.alert import Alert


def list_alerts(
    db: Session,
    *,
    severity: str | None = None,
    status: str | None = None,
    rule_id: str | None = None,
    rule_ids: Sequence[str] | None = None,
    honeypot_id: str | None = None,
    source_ip: str | None = None,
    skip: int = 0,
    limit: int = 20,
) -> list[Alert]:
    """Query alerts from PostgreSQL with optional filters, pagination, and newest-first order."""
    if rule_ids is not None and not rule_ids:
        return []

    stmt = select(Alert)

    if severity is not None:
        stmt = stmt.where(Alert.severity == severity)
    if status is not None:
        stmt = stmt.where(Alert.status == status)
    if rule_id is not None:
        stmt = stmt.where(Alert.rule_id == rule_id)
    if rule_ids is not None:
        stmt = stmt.where(Alert.rule_id.in_(tuple(rule_ids)))
    if honeypot_id is not None:
        stmt = stmt.where(Alert.honeypot_id == honeypot_id)
    if source_ip is not None:
        stmt = stmt.where(Alert.source_ip == source_ip)

    stmt = stmt.order_by(Alert.created_at.desc(), Alert.alert_id.desc()).offset(skip).limit(limit)
    return list(db.execute(stmt).scalars().all())


def get_alert_by_id(
    db: Session,
    alert_id: UUID,
    *,
    include_events: bool = False,
) -> Alert | None:
    """Fetch a single Alert by UUID, optionally eager-loading associated Event rows."""
    stmt = select(Alert).where(Alert.alert_id == alert_id)
    if include_events:
        stmt = stmt.options(selectinload(Alert.events))
    return db.execute(stmt).scalar_one_or_none()


def update_alert_status(db: Session, alert: Alert, new_status: str) -> Alert:
    """Persist an updated status for an existing Alert and return the refreshed instance."""
    try:
        alert.status = new_status
        db.add(alert)
        db.commit()
        db.refresh(alert)
        return alert
    except SQLAlchemyError:
        db.rollback()
        raise
