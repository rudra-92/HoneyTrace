"""Repository layer querying exact SQL aggregate counts for HoneyTrace overview."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.fingerprint import BehavioralFingerprint, FingerprintLink
from app.models.honeytoken import Honeytoken
from app.models.incident import Incident
from app.models.investigation_report import AIInvestigationReportRecord


def get_system_summary_counts(db: Session) -> dict[str, object]:
    """Compute exact SQL COUNT(*) aggregates without loading rows into memory."""
    total_events = int(db.execute(select(func.count()).select_from(Event)).scalar_one())
    total_alerts = int(db.execute(select(func.count()).select_from(Alert)).scalar_one())
    total_incidents = int(db.execute(select(func.count()).select_from(Incident)).scalar_one())
    total_honeytokens = int(db.execute(select(func.count()).select_from(Honeytoken)).scalar_one())
    total_fingerprints = int(
        db.execute(select(func.count()).select_from(BehavioralFingerprint)).scalar_one()
    )
    total_fingerprint_links = int(
        db.execute(select(func.count()).select_from(FingerprintLink)).scalar_one()
    )
    total_ai_reports = int(
        db.execute(select(func.count()).select_from(AIInvestigationReportRecord)).scalar_one()
    )

    sev_rows = db.execute(
        select(Alert.severity, func.count()).group_by(Alert.severity)
    ).all()
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, count in sev_rows:
        if sev in severity_counts:
            severity_counts[sev] = int(count)

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "total_honeytokens": total_honeytokens,
        "total_fingerprints": total_fingerprints,
        "total_fingerprint_links": total_fingerprint_links,
        "total_ai_reports": total_ai_reports,
        "alerts_by_severity": severity_counts,
    }
