"""Centralized request monitoring middleware for the HTTP honeypot.

In FastAPI/Starlette, middleware wraps every incoming HTTP request. It runs
BEFORE the route handler executes and AFTER the route handler returns a
response. Here we inspect only safe request metadata before passing control
to the decoy route, ensuring sensitive values (passwords, cookies, auth
headers, bodies, and query values) are never read or stored.
"""

from datetime import datetime, timezone
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

from app.detector import ThreatDetector
from app.forwarder import HoneyTraceForwarder, build_http_canonical_payload
from app.logger import HoneypotEvent, JSONLEventLogger


class HoneypotMonitoringMiddleware(BaseHTTPMiddleware):
    """Captures incoming request metadata and logs events prior to routing."""

    def __init__(
        self,
        app: ASGIApp,
        event_logger: JSONLEventLogger,
        detector: ThreatDetector,
        forwarder: HoneyTraceForwarder | None = None,
        simulation_id: str | None = None,
    ) -> None:
        super().__init__(app)
        self.event_logger = event_logger
        self.detector = detector
        self.forwarder = forwarder
        self.simulation_id = simulation_id

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        # 1. Extract only safe, non-sensitive metadata before reaching the route.
        source_ip = request.client.host if request.client else "unknown"
        method = request.method
        path = request.url.path
        user_agent = request.headers.get("user-agent", "")
        timestamp_utc = datetime.now(timezone.utc).isoformat()

        # Record ONLY query parameter names (keys), never their values.
        query_param_names = list(dict.fromkeys(request.query_params.keys()))

        # Intentionally DO NOT read request.body(), request.cookies,
        # Authorization headers, or query parameter values.

        # 2. Run separate rule-based detection on the observed IP and path.
        indicators = self.detector.evaluate(source_ip=source_ip, path=path)

        # 3. Build the structured event and persist it to data/events.jsonl.
        event = HoneypotEvent(
            event_id=str(uuid.uuid4()),
            event_type="http_request",
            honeypot_id="http-honeypot",
            timestamp_utc=timestamp_utc,
            source_ip=source_ip,
            method=method,
            path=path,
            query_param_names=query_param_names,
            user_agent=user_agent,
            threat_indicators=indicators,
        )
        self.event_logger.log_event(event)

        if self.forwarder is not None:
            header_sim_id = request.headers.get("x-simulation-id", "").strip()
            active_sim_id = header_sim_id or self.simulation_id
            canonical_payload = build_http_canonical_payload(
                event,
                simulation_id=active_sim_id,
            )
            self.forwarder.enqueue(canonical_payload)

        # 4. Forward the request to the matching decoy route (or 404 handler).
        return await call_next(request)
