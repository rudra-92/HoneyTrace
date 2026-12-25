"""FastAPI application entry point for the HoneyTrace HTTP honeypot."""

from contextlib import asynccontextmanager
import os
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
import uvicorn

from app.detector import ThreatDetector
from app.forwarder import HoneyTraceForwarder
from app.heartbeat import SensorHeartbeatClient
from app.logger import JSONLEventLogger
from app.middleware import HoneypotMonitoringMiddleware
from app.routes import router as decoy_router


def create_app(
    events_path: Path | str | None = None,
    repeat_threshold: int = 5,
    window_seconds: int = 60,
    forwarder: HoneyTraceForwarder | None = None,
    pending_path: Path | str | None = None,
    simulation_id: str | None = None,
    heartbeat_client: SensorHeartbeatClient | None = None,
) -> FastAPI:
    """Create and configure an isolated HTTP honeypot FastAPI application."""
    resolved_pending = pending_path
    if resolved_pending is None and events_path is not None:
        resolved_pending = Path(events_path).with_name("pending_events.jsonl")

    active_forwarder = forwarder or HoneyTraceForwarder(pending_path=resolved_pending)
    active_heartbeat = heartbeat_client or SensorHeartbeatClient(
        telemetry_provider=active_forwarder.get_heartbeat_telemetry
    )
    active_sim_id = simulation_id or (os.getenv("HONEYTRACE_SIMULATION_ID", "").strip() or None)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        active_heartbeat.start()
        try:
            yield
        finally:
            if heartbeat_client is None:
                active_heartbeat.stop()
            if forwarder is None:
                active_forwarder.close()

    application = FastAPI(
        title="HoneyTrace HTTP Honeypot",
        description="Low-interaction decoy HTTP service for local cybersecurity testing.",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    event_logger = JSONLEventLogger(log_path=events_path)
    detector = ThreatDetector(
        repeat_threshold=repeat_threshold,
        window_seconds=window_seconds,
    )

    # Register request monitoring middleware before route handlers execute.
    application.add_middleware(
        HoneypotMonitoringMiddleware,
        event_logger=event_logger,
        detector=detector,
        forwarder=active_forwarder,
        simulation_id=active_sim_id,
    )

    application.include_router(decoy_router)

    @application.exception_handler(StarletteHTTPException)
    async def handle_http_errors(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        """Return safe, minimal error responses for unknown or invalid routes."""
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail or "Resource not found"},
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_errors(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """Prevent internal stack traces from ever being exposed."""
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal service error"},
        )

    return application


app = create_app()


if __name__ == "__main__":
    # Bind strictly to localhost (127.0.0.1) for safe local-only operation.
    uvicorn.run("app.main:app", host="127.0.0.1", port=8001, reload=False)
