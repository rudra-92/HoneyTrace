"""Repository layer for persistent AI investigation reports."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.investigation_report import AIInvestigationReportRecord


def create_investigation_report(
    db: Session,
    report: AIInvestigationReportRecord,
) -> AIInvestigationReportRecord:
    """Persist a new AI investigation report record without overwriting existing history."""
    try:
        db.add(report)
        db.commit()
        db.refresh(report)
        return report
    except SQLAlchemyError:
        db.rollback()
        raise


def get_investigation_report_by_id(
    db: Session,
    report_id: UUID,
    *,
    incident_id: UUID | None = None,
) -> AIInvestigationReportRecord | None:
    """Retrieve a single report by ID, optionally enforcing incident ownership."""
    stmt = select(AIInvestigationReportRecord).where(
        AIInvestigationReportRecord.report_id == report_id
    )
    if incident_id is not None:
        stmt = stmt.where(AIInvestigationReportRecord.incident_id == incident_id)
    return db.execute(stmt).scalar_one_or_none()


def list_investigation_reports_for_incident(
    db: Session,
    incident_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[AIInvestigationReportRecord]:
    """List persisted investigation reports for an incident, newest first."""
    stmt = (
        select(AIInvestigationReportRecord)
        .where(AIInvestigationReportRecord.incident_id == incident_id)
        .order_by(
            AIInvestigationReportRecord.created_at.desc(),
            AIInvestigationReportRecord.report_id.desc(),
        )
        .offset(skip)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())
