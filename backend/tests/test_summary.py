"""Tests for exact PostgreSQL-backed GET /api/v1/summary endpoint."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import app
from app.models.alert import Alert
from app.models.event import Event
from app.models.incident import Incident


def test_summary_returns_exact_counts() -> None:
    get_settings.cache_clear()
    engine = get_engine()
    connection = engine.connect()
    session = Session(bind=connection)

    def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        expected_events = int(session.execute(select(func.count()).select_from(Event)).scalar_one())
        expected_alerts = int(session.execute(select(func.count()).select_from(Alert)).scalar_one())
        expected_incidents = int(
            session.execute(select(func.count()).select_from(Incident)).scalar_one()
        )
        with TestClient(app) as client:
            resp = client.get("/api/v1/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_events"] == expected_events
        assert data["total_alerts"] == expected_alerts
        assert data["total_incidents"] == expected_incidents
        sev = data["alerts_by_severity"]
        assert sev["critical"] + sev["high"] + sev["medium"] + sev["low"] == expected_alerts
        assert data["total_ai_reports"] >= 0
    finally:
        app.dependency_overrides.clear()
        session.close()
        connection.close()
        dispose_engine()
        get_settings.cache_clear()
