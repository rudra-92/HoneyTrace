"""API route definitions for HoneyTrace backend."""

from __future__ import annotations

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.routes.alert_routes import alert_router
from app.routes.demo_routes import demo_router
from app.routes.event_routes import event_router
from app.routes.fingerprint_routes import fingerprint_router
from app.routes.honeytoken_routes import honeytoken_router
from app.routes.incident_routes import incident_router
from app.routes.investigation_routes import (
    ai_provider_router,
    incident_ai_router,
    investigation_report_router,
)
from app.routes.sensor_routes import sensor_router
from app.routes.summary_routes import summary_router
from app.schemas import HealthResponse
from app.services import get_health_status

health_router = APIRouter(tags=["health"])


@health_router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": HealthResponse,
            "description": "Service is degraded because the database is unreachable or misconfigured.",
        }
    },
    summary="Check service and database health",
)
def health_check() -> JSONResponse:
    """Return service status and PostgreSQL connectivity status."""
    http_status, payload = get_health_status()
    return JSONResponse(status_code=http_status, content=payload.model_dump())


__all__ = [
    "ai_provider_router",
    "alert_router",
    "demo_router",
    "event_router",
    "fingerprint_router",
    "health_router",
    "honeytoken_router",
    "incident_ai_router",
    "incident_router",
    "investigation_report_router",
    "sensor_router",
    "summary_router",
]
