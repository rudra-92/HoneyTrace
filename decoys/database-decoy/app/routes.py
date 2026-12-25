"""Simulated database API routes for the HoneyTrace database decoy.

This module does NOT connect to PostgreSQL or execute any SQL statements.
All responses are predefined fictional records.
"""

from datetime import datetime, timezone
import hmac
from typing import Any, Mapping
import uuid

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.detector import DatabaseThreatDetector, compute_severity
from app.forwarder import HoneyTraceForwarder, build_database_canonical_payload
from app.logger import DatabaseEvent, JSONLEventLogger

FICTIONAL_DATABASES: frozenset[str] = frozenset(
    {"sales_sim", "analytics_decoy", "inventory_mock"}
)

# Fictional demo credentials only; never real system credentials.
DEFAULT_DB_CREDENTIALS: dict[str, str] = {
    "db_analyst": "decoy-db-pass",
    "readonly_sim": "sim-readonly",
}

MOCK_DEFAULT_ROWS: tuple[dict[str, Any], ...] = (
    {"id": 1, "sku": "SIM-101", "item": "Mock Wireless Headset", "qty": 24},
    {"id": 2, "sku": "SIM-204", "item": "Decoy Mechanical Keypad", "qty": 15},
)

MOCK_SENSITIVE_ROWS: tuple[dict[str, Any], ...] = (
    {"id": 901, "username": "demo_user_a", "role": "viewer", "status": "placeholder"},
    {"id": 902, "username": "demo_user_b", "role": "tester", "status": "placeholder"},
)


class ConnectRequest(BaseModel):
    """Payload for simulated database connection requests."""

    database: str = Field(..., min_length=1, max_length=128)
    client_name: str | None = Field(default=None, max_length=128)


class AuthRequest(BaseModel):
    """Payload for simulated database authentication requests."""

    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)
    session_id: str | None = Field(default=None, max_length=64)
    database: str | None = Field(default=None, max_length=128)


class QueryRequest(BaseModel):
    """Payload for simulated SQL query requests."""

    query: str = Field(..., min_length=1, max_length=4000)
    session_id: str | None = Field(default=None, max_length=64)
    database: str | None = Field(default="sales_sim", max_length=128)
    username: str | None = Field(default=None, max_length=128)


def _utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _source_ip(request: Request) -> str:
    """Extract client IP safely."""
    return request.client.host if request.client else "unknown"


def _build_fictional_query_response(
    query: str, indicators: list[dict[str, str]]
) -> dict[str, Any]:
    """Return a static fictional query result without executing SQL."""
    rules = {ind["rule"] for ind in indicators}
    lowered = query.strip().lower()

    if "drop_table_attempt" in rules or "delete_operation_attempt" in rules:
        return {
            "status": "blocked_simulation",
            "executed": False,
            "rows_affected": 0,
            "message": "Simulated read-only decoy: destructive SQL statements are not permitted.",
            "rows": [],
        }

    if "system_catalog_access" in rules:
        return {
            "status": "ok",
            "executed": False,
            "columns": ["table_name", "table_schema"],
            "rows": [
                {"table_name": "mock_orders", "table_schema": "public"},
                {"table_name": "mock_products", "table_schema": "public"},
            ],
            "row_count": 2,
        }

    if "sensitive_table_select" in rules or "union_query_pattern" in rules:
        return {
            "status": "ok",
            "executed": False,
            "columns": ["id", "username", "role", "status"],
            "rows": [dict(row) for row in MOCK_SENSITIVE_ROWS],
            "row_count": len(MOCK_SENSITIVE_ROWS),
        }

    if lowered.startswith("select 1"):
        return {
            "status": "ok",
            "executed": False,
            "columns": ["result"],
            "rows": [{"result": 1}],
            "row_count": 1,
        }

    return {
        "status": "ok",
        "executed": False,
        "columns": ["id", "sku", "item", "qty"],
        "rows": [dict(row) for row in MOCK_DEFAULT_ROWS],
        "row_count": len(MOCK_DEFAULT_ROWS),
    }


def _resolve_simulation_id(request: Request, default_simulation_id: str | None) -> str | None:
    """Resolve optional simulation_id from X-Simulation-Id header or server default."""
    header_val = request.headers.get("x-simulation-id", "").strip()
    return header_val or default_simulation_id


def _record_db_event(
    event_logger: JSONLEventLogger,
    event: DatabaseEvent,
    *,
    forwarder: HoneyTraceForwarder | None,
    simulation_id: str | None,
) -> None:
    """Persist a DatabaseEvent locally and enqueue its canonical payload for forwarding."""
    event_logger.log_event(event)
    if forwarder is not None:
        forwarder.enqueue(
            build_database_canonical_payload(event, simulation_id=simulation_id)
        )


def create_router(
    event_logger: JSONLEventLogger,
    detector: DatabaseThreatDetector,
    credentials: Mapping[str, str] | None = None,
    forwarder: HoneyTraceForwarder | None = None,
    simulation_id: str | None = None,
) -> APIRouter:
    """Build the FastAPI router bound to the supplied logger and detector."""
    router = APIRouter()
    decoy_creds = credentials or DEFAULT_DB_CREDENTIALS

    @router.get("/health")
    def health_check() -> dict[str, str]:
        """Lightweight liveness endpoint confirming simulation-only mode."""
        return {
            "status": "ok",
            "honeypot_id": "database-decoy",
            "mode": "simulation_no_real_db",
        }

    @router.post("/db/connect")
    def db_connect(payload: ConnectRequest, request: Request) -> JSONResponse:
        """Simulate opening a database session and log connection metadata."""
        source_ip = _source_ip(request)
        session_id = str(uuid.uuid4())
        db_name = payload.database.strip()
        accepted = db_name in FICTIONAL_DATABASES
        outcome = "accepted" if accepted else "rejected"

        indicators = detector.evaluate_connection(source_ip)
        severity = compute_severity(indicators)

        _record_db_event(
            event_logger,
            DatabaseEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                event_type="db_connect",
                timestamp_utc=_utc_now(),
                source_ip=source_ip,
                severity=severity,
                threat_indicators=indicators,
                details={
                    "database": db_name,
                    "connection_outcome": outcome,
                    "client_name": payload.client_name,
                },
            ),
            forwarder=forwarder,
            simulation_id=_resolve_simulation_id(request, simulation_id),
        )

        if not accepted:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={
                    "session_id": session_id,
                    "database": db_name,
                    "connection_outcome": outcome,
                    "message": f"Fictional database '{db_name}' does not exist in decoy catalog.",
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "session_id": session_id,
                "database": db_name,
                "connection_outcome": outcome,
                "server_version": "PostgreSQL 16.0 (Simulated Decoy)",
            },
        )

    @router.post("/db/auth")
    def db_auth(payload: AuthRequest, request: Request) -> JSONResponse:
        """Simulate database login against fictional accounts without logging passwords."""
        source_ip = _source_ip(request)
        session_id = payload.session_id or str(uuid.uuid4())
        username = payload.username.strip()

        expected = decoy_creds.get(username)
        is_valid = expected is not None and hmac.compare_digest(
            payload.password, expected
        )
        # Never store, log, or echo payload.password beyond this comparison.

        outcome = "success" if is_valid else "failure"
        indicators = detector.evaluate_auth_attempt(
            source_ip=source_ip,
            username=username,
            success=is_valid,
        )
        severity = compute_severity(indicators)

        _record_db_event(
            event_logger,
            DatabaseEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                event_type="db_auth",
                timestamp_utc=_utc_now(),
                source_ip=source_ip,
                severity=severity,
                threat_indicators=indicators,
                details={
                    "username": username,
                    "auth_outcome": outcome,
                    "database": payload.database,
                },
            ),
            forwarder=forwarder,
            simulation_id=_resolve_simulation_id(request, simulation_id),
        )

        if not is_valid:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={
                    "session_id": session_id,
                    "username": username,
                    "auth_outcome": outcome,
                    "message": "Simulated password authentication failed.",
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "session_id": session_id,
                "username": username,
                "auth_outcome": outcome,
                "message": "Simulated database session authenticated.",
            },
        )

    @router.post("/db/query")
    def db_query(payload: QueryRequest, request: Request) -> JSONResponse:
        """Analyze submitted SQL patterns and return static fictional responses."""
        source_ip = _source_ip(request)
        session_id = payload.session_id or str(uuid.uuid4())
        sql_text = payload.query.strip()

        indicators = detector.evaluate_query(source_ip=source_ip, query=sql_text)
        severity = compute_severity(indicators)

        _record_db_event(
            event_logger,
            DatabaseEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                event_type="db_query",
                timestamp_utc=_utc_now(),
                source_ip=source_ip,
                severity=severity,
                threat_indicators=indicators,
                details={
                    "database": payload.database,
                    "username": payload.username,
                    "query": sql_text,
                    "executed": False,
                },
            ),
            forwarder=forwarder,
            simulation_id=_resolve_simulation_id(request, simulation_id),
        )

        response_body = _build_fictional_query_response(sql_text, indicators)
        response_body["session_id"] = session_id
        response_body["database"] = payload.database
        return JSONResponse(status_code=status.HTTP_200_OK, content=response_body)

    return router
