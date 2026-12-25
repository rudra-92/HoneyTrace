"""FastAPI application entry point for the HoneyTrace database decoy."""

from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Mapping

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
import uvicorn

from app.detector import DatabaseThreatDetector
from app.forwarder import HoneyTraceForwarder
from app.heartbeat import SensorHeartbeatClient
from app.logger import JSONLEventLogger
from app.routes import create_router

HOST = "127.0.0.1"
PORT = 8002


def create_app(
    events_path: Path | str | None = None,
    credentials: Mapping[str, str] | None = None,
    connection_threshold: int = 4,
    auth_failure_threshold: int = 3,
    username_threshold: int = 3,
    query_threshold: int = 5,
    window_seconds: int = 60,
    forwarder: HoneyTraceForwarder | None = None,
    pending_path: Path | str | None = None,
    simulation_id: str | None = None,
    heartbeat_client: SensorHeartbeatClient | None = None,
) -> FastAPI:
    """Create a configured, localhost-only simulated database decoy FastAPI app."""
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
        title="HoneyTrace Database Decoy",
        description="Simulated database honeypot (no PostgreSQL or SQL execution).",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    event_logger = JSONLEventLogger(log_path=events_path)
    detector = DatabaseThreatDetector(
        connection_threshold=connection_threshold,
        auth_failure_threshold=auth_failure_threshold,
        username_threshold=username_threshold,
        query_threshold=query_threshold,
        window_seconds=window_seconds,
    )

    application.include_router(
        create_router(
            event_logger=event_logger,
            detector=detector,
            credentials=credentials,
            forwarder=active_forwarder,
            simulation_id=active_sim_id,
        )
    )

    @application.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Return safe validation errors without echoing sensitive request fields."""
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Invalid request payload"},
        )

    @application.exception_handler(StarletteHTTPException)
    async def handle_http_error(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        """Return minimal HTTP errors without leaking internals."""
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail or "Request error"},
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """Catch unexpected exceptions safely without exposing tracebacks."""
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal decoy service error"},
        )

    return application


app = create_app()


if __name__ == "__main__":
    # Bind strictly to 127.0.0.1 on port 8002 for local-only operation.
    uvicorn.run("app.main:app", host=HOST, port=PORT, reload=False)
