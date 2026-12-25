"""Authenticated periodic heartbeat client for database-decoy."""

from __future__ import annotations

from collections.abc import Callable
import logging
import os
from threading import Event as ThreadEvent, Lock, Thread
from typing import Any

import httpx

logger = logging.getLogger("database_decoy.heartbeat")

DEFAULT_HEARTBEAT_URL = "http://127.0.0.1:8003/api/v1/sensors/heartbeat"
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 20.0
DEFAULT_HEARTBEAT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_RETRY_BASE_SECONDS = 1.0

SENSOR_ID = "database-decoy"
SENSOR_PROTOCOL = "database"
TOKEN_ENV_VAR = "SENSOR_HEARTBEAT_TOKEN_DATABASE"


def _parse_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
        return value if value > 0 else default
    except ValueError:
        return default


class SensorHeartbeatClient:
    """Sends periodic authenticated heartbeats on a single daemon background thread.

    Guarantees:
    - Never blocks the FastAPI/asyncio event loop.
    - Never spawns duplicate heartbeat loops.
    - Never logs, prints, or places credentials in URLs or request bodies.
    - Uses bounded retries with exponential backoff and stops promptly on shutdown.
    - Heartbeat failures never crash the decoy or block event forwarding.
    """

    def __init__(
        self,
        *,
        sensor_id: str = SENSOR_ID,
        protocol: str = SENSOR_PROTOCOL,
        url: str | None = None,
        token: str | None = None,
        interval_seconds: float | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_seconds: float = DEFAULT_RETRY_BASE_SECONDS,
        transport: httpx.BaseTransport | None = None,
        telemetry_provider: Callable[[], tuple[int, str | None] | tuple[int, str | None, int]] | None = None,
    ) -> None:
        self.sensor_id = sensor_id
        self.protocol = protocol
        self.url = (url or os.getenv("HONEYTRACE_HEARTBEAT_URL", "").strip() or DEFAULT_HEARTBEAT_URL)
        raw_token = os.getenv(TOKEN_ENV_VAR, "") if token is None else token
        self._token = raw_token.strip()
        self.interval_seconds = (
            interval_seconds
            if interval_seconds is not None and interval_seconds > 0
            else _parse_float_env("HONEYTRACE_HEARTBEAT_INTERVAL_SECONDS", DEFAULT_HEARTBEAT_INTERVAL_SECONDS)
        )
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None and timeout_seconds > 0
            else _parse_float_env("HONEYTRACE_HEARTBEAT_TIMEOUT_SECONDS", DEFAULT_HEARTBEAT_TIMEOUT_SECONDS)
        )
        self.max_retries = max(0, max_retries)
        self.retry_base_seconds = max(0.05, retry_base_seconds)
        self._transport = transport
        self._telemetry_provider = telemetry_provider

        self._lock = Lock()
        self._stop_event = ThreadEvent()
        self._thread: Thread | None = None
        self._warned_missing_token = False

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        """Start the single heartbeat loop if a token is configured. Idempotent."""
        if not self._token:
            if not self._warned_missing_token:
                self._warned_missing_token = True
                logger.warning(
                    "Heartbeat disabled for %s: %s is not configured.",
                    self.sensor_id,
                    TOKEN_ENV_VAR,
                )
            return False

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            self._thread = Thread(
                target=self._run_loop,
                name=f"honeytrace-heartbeat-{self.sensor_id}",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the heartbeat loop to stop and wait briefly for clean exit."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.1, timeout))

    def send_once(self, client: httpx.Client | None = None) -> bool:
        """Send one heartbeat with bounded retries and backoff. Returns True on HTTP 2xx."""
        if not self._token:
            return False

        payload: dict[str, Any] = {
            "sensor_id": self.sensor_id,
            "protocol": self.protocol,
        }
        if self._telemetry_provider is not None:
            try:
                telemetry = self._telemetry_provider()
                failures = telemetry[0]
                last_forward_at = telemetry[1]
                payload["consecutive_forwarding_failures"] = max(0, int(failures))
                payload["last_successful_forward_at"] = last_forward_at
                if len(telemetry) >= 3 and telemetry[2] is not None:
                    payload["pending_event_count"] = max(0, int(telemetry[2]))
            except Exception as exc:
                logger.warning(
                    "Unable to read forwarding telemetry for %s (%s).",
                    self.sensor_id,
                    type(exc).__name__,
                )
        headers = {"X-Sensor-Token": self._token}
        owns_client = client is None
        active_client = (
            httpx.Client(timeout=self.timeout_seconds, transport=self._transport)
            if owns_client
            else client
        )
        try:
            for attempt in range(self.max_retries + 1):
                if self._stop_event.is_set():
                    return False
                try:
                    response = active_client.post(
                        self.url,
                        json=payload,
                        headers=headers,
                        timeout=self.timeout_seconds,
                    )
                    if 200 <= response.status_code < 300:
                        return True
                    if 400 <= response.status_code < 500:
                        logger.warning(
                            "Heartbeat rejected for %s with HTTP %d (no retry).",
                            self.sensor_id,
                            response.status_code,
                        )
                        return False
                    logger.warning(
                        "Heartbeat server error for %s: HTTP %d (attempt %d/%d).",
                        self.sensor_id,
                        response.status_code,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPError) as exc:
                    logger.warning(
                        "Heartbeat failed for %s (%s, attempt %d/%d).",
                        self.sensor_id,
                        type(exc).__name__,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                except Exception as exc:
                    logger.warning(
                        "Unexpected heartbeat error for %s (%s).",
                        self.sensor_id,
                        type(exc).__name__,
                    )
                    return False

                if attempt < self.max_retries:
                    backoff = self.retry_base_seconds * (2 ** attempt)
                    if self._stop_event.wait(timeout=backoff):
                        return False
            return False
        finally:
            if owns_client:
                active_client.close()

    def _run_loop(self) -> None:
        with httpx.Client(timeout=self.timeout_seconds, transport=self._transport) as client:
            while not self._stop_event.is_set():
                self.send_once(client=client)
                if self._stop_event.wait(timeout=self.interval_seconds):
                    break
