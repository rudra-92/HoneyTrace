"""FastAPI application entrypoint for the HoneyTrace backend."""

from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import ConfigurationError, get_settings
from app.database.connection import (
    DatabaseConnectionError,
    DatabaseError,
    check_database_connection,
    dispose_engine,
)
from app.routes import (
    ai_provider_router,
    alert_router,
    demo_router,
    event_router,
    fingerprint_router,
    health_router,
    honeytoken_router,
    incident_ai_router,
    incident_router,
    investigation_report_router,
    sensor_router,
    summary_router,
)
from app.schemas import ErrorResponse

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    """Manage startup diagnostics and clean database engine disposal on shutdown."""
    try:
        settings = get_settings()
        connected, error_detail = check_database_connection()
        if connected:
            logger.info("HoneyTrace started (%s); PostgreSQL connection verified.", settings.environment)
        else:
            logger.warning("HoneyTrace started with degraded database connectivity: %s", error_detail)
    except ConfigurationError as exc:
        logger.warning("HoneyTrace started with incomplete configuration: %s", exc)

    try:
        yield
    finally:
        dispose_engine()
        logger.info("HoneyTrace database engine disposed.")


def _error_response(
    status_code: int,
    detail: str,
    error_code: str,
) -> JSONResponse:
    payload = ErrorResponse(detail=detail, error_code=error_code)
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ConfigurationError)
    async def configuration_error_handler(
        _: Request, exc: ConfigurationError
    ) -> JSONResponse:
        logger.error("Configuration error: %s", exc)
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            str(exc),
            "CONFIGURATION_ERROR",
        )

    @app.exception_handler(DatabaseConnectionError)
    async def database_connection_error_handler(
        _: Request, exc: DatabaseConnectionError
    ) -> JSONResponse:
        logger.error("Database connection error: %s", exc)
        return _error_response(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Database service is currently unavailable.",
            "DATABASE_UNAVAILABLE",
        )

    @app.exception_handler(DatabaseError)
    async def database_error_handler(_: Request, exc: DatabaseError) -> JSONResponse:
        logger.error("Database error: %s", exc)
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "A database error occurred.",
            "DATABASE_ERROR",
        )

    @app.exception_handler(SQLAlchemyError)
    async def sqlalchemy_error_handler(_: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.exception("Unhandled SQLAlchemy error: %s", type(exc).__name__)
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "A database error occurred.",
            "DATABASE_ERROR",
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _: Request, exc: RequestValidationError
    ) -> JSONResponse:
        logger.warning("Request validation error: %s", exc.errors())
        return _error_response(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Request validation failed.",
            "VALIDATION_ERROR",
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception: %s", type(exc).__name__)
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "An unexpected internal server error occurred.",
            "INTERNAL_SERVER_ERROR",
        )


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    app_name = "HoneyTrace API"
    app_version = "0.1.0"
    debug = False

    try:
        settings = get_settings()
        app_name = settings.app_name
        app_version = settings.app_version
        debug = settings.debug
    except ConfigurationError:
        # Allow app creation when env vars are not yet populated (e.g. partial test setups);
        # /health and exception handlers will report configuration issues safely.
        pass

    application = FastAPI(
        title=app_name,
        version=app_version,
        debug=debug,
        lifespan=lifespan,
    )
    _register_exception_handlers(application)
    application.include_router(health_router)
    application.include_router(event_router)
    application.include_router(alert_router)
    application.include_router(incident_router)
    application.include_router(incident_ai_router)
    application.include_router(ai_provider_router)
    application.include_router(investigation_report_router)
    application.include_router(honeytoken_router)
    application.include_router(fingerprint_router)
    application.include_router(sensor_router)
    application.include_router(summary_router)
    application.include_router(demo_router)
    return application


app = create_app()
