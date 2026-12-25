"""Service layer returning exact overview summary metrics."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.repositories.summary_repository import get_system_summary_counts
from app.schemas.summary import AlertSeverityCounts, SystemSummaryResponse


def get_system_summary(db: Session) -> SystemSummaryResponse:
    """Return validated exact system totals from PostgreSQL."""
    counts = get_system_summary_counts(db)
    sev = counts["alerts_by_severity"]
    assert isinstance(sev, dict)
    return SystemSummaryResponse(
        total_events=int(counts["total_events"]),  # type: ignore[arg-type]
        total_alerts=int(counts["total_alerts"]),  # type: ignore[arg-type]
        total_incidents=int(counts["total_incidents"]),  # type: ignore[arg-type]
        total_honeytokens=int(counts["total_honeytokens"]),  # type: ignore[arg-type]
        total_fingerprints=int(counts["total_fingerprints"]),  # type: ignore[arg-type]
        total_fingerprint_links=int(counts["total_fingerprint_links"]),  # type: ignore[arg-type]
        total_ai_reports=int(counts["total_ai_reports"]),  # type: ignore[arg-type]
        alerts_by_severity=AlertSeverityCounts(**sev),
    )
