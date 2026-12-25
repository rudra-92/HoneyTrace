"""Canonical payload conversion and resilient event forwarding for ssh-decoy."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import queue
from threading import Event as ThreadEvent, Lock, Thread
import time
from typing import Any

import httpx

from app.logger import SSHEvent

logger = logging.getLogger("ssh_decoy.forwarder")

DEFAULT_INGEST_URL = "http://127.0.0.1:8003/api/v1/events"
DEFAULT_PENDING_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "pending_events.jsonl"
)

ALLOWED_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
SENSITIVE_DETAIL_KEYS: frozenset[str] = frozenset(
    {"password", "passwd", "secret", "token", "authorization", "cookie", "api_key"}
)


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
        return value if value > 0 else default
    except ValueError:
        return default


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
        return value if value >= 0 else default
    except ValueError:
        return default


def normalize_severity(raw_severity: str | None) -> str:
    """Normalize SSH severities (mapping 'info' -> 'low') for HoneyTrace ingestion."""
    if not isinstance(raw_severity, str):
        return "low"
    cleaned = raw_severity.strip().lower()
    if cleaned == "info":
        return "low"
    if cleaned in ALLOWED_SEVERITIES:
        return cleaned
    return "low"


def build_ssh_canonical_payload(
    event: SSHEvent,
    *,
    simulation_id: str | None = None,
) -> dict[str, Any]:
    """Convert a local SSHEvent into HoneyTrace's canonical ingestion payload."""
    cleaned_sim_id = (
        simulation_id.strip()
        if isinstance(simulation_id, str) and simulation_id.strip()
        else None
    )

    details: dict[str, Any] = {
        k: v
        for k, v in event.details.items()
        if k.lower() not in SENSITIVE_DETAIL_KEYS
    }
    details["protocol"] = "ssh"
    details["sensor_event_id"] = event.event_id
    details["simulation_id"] = cleaned_sim_id
    if event.username is not None:
        details["username"] = event.username
    if event.auth_outcome is not None:
        details["auth_outcome"] = event.auth_outcome
    if event.command is not None:
        details["command"] = event.command

    return {
        "honeypot_id": event.honeypot_id,
        "event_type": event.event_type,
        "timestamp_utc": event.timestamp_utc,
        "source_ip": event.source_ip,
        "session_id": event.session_id,
        "severity": normalize_severity(event.severity),
        "threat_indicators": list(event.threat_indicators),
        "details": details,
    }


class HoneyTraceForwarder:
    """Non-blocking background HTTP forwarder with retries and pending-event persistence."""

    def __init__(
        self,
        ingest_url: str | None = None,
        *,
        enabled: bool | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        backoff_seconds: float = 0.2,
        retry_interval_seconds: float | None = None,
        pending_path: Path | str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        env_url = os.getenv("HONEYTRACE_INGEST_URL", "").strip()
        self.ingest_url = (ingest_url if ingest_url is not None else env_url) or DEFAULT_INGEST_URL
        self.enabled = (
            enabled
            if enabled is not None
            else _parse_bool_env("HONEYTRACE_FORWARD_ENABLED", True)
        )
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else _parse_float_env("HONEYTRACE_TIMEOUT_SECONDS", 2.0)
        )
        self.max_retries = (
            max_retries
            if max_retries is not None
            else _parse_int_env("HONEYTRACE_MAX_RETRIES", 2)
        )
        self.backoff_seconds = max(0.0, backoff_seconds)
        self.retry_interval_seconds = (
            retry_interval_seconds
            if retry_interval_seconds is not None
            else _parse_float_env("HONEYTRACE_RETRY_INTERVAL_SECONDS", 5.0)
        )
        self.retry_interval_seconds = max(0.01, self.retry_interval_seconds)
        env_pending = os.getenv("HONEYTRACE_PENDING_PATH", "").strip()
        resolved_pending = pending_path or (env_pending if env_pending else DEFAULT_PENDING_PATH)
        self.pending_path = Path(resolved_pending)

        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=self.timeout_seconds)
        self._file_lock = Lock()
        self._state_lock = Lock()
        self._telemetry_lock = Lock()
        self._consecutive_forwarding_failures = 0
        self._last_successful_forward_at: str | None = None
        self._accepting = self.enabled
        self._closed = False
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._stop_event = ThreadEvent()
        self._worker: Thread | None = None

        if self.enabled:
            self._worker = Thread(
                target=self._run_worker,
                name="ssh-decoy-forwarder",
                daemon=True,
            )
            self._worker.start()

    @property
    def is_accepting(self) -> bool:
        """Return True while the forwarder is open and accepting queued events."""
        with self._state_lock:
            return self._accepting

    @property
    def is_closed(self) -> bool:
        """Return True after close() has been called."""
        with self._state_lock:
            return self._closed

    def get_forwarding_telemetry(self) -> tuple[int, str | None]:
        """Return (consecutive_forwarding_failures, last_successful_forward_at) atomically."""
        with self._telemetry_lock:
            return (
                self._consecutive_forwarding_failures,
                self._last_successful_forward_at,
            )

    def get_pending_event_count(self) -> int:
        """Return total queued in-memory and persisted pending events (never exposes paths/contents)."""
        disk_count = 0
        try:
            with self._file_lock:
                if self.pending_path.exists():
                    with self.pending_path.open("r", encoding="utf-8") as handle:
                        disk_count = sum(1 for line in handle if line.strip())
        except OSError:
            disk_count = 0
        try:
            mem_count = max(0, self._queue.qsize())
        except Exception:
            mem_count = 0
        return disk_count + mem_count

    def get_heartbeat_telemetry(self) -> tuple[int, str | None, int]:
        """Return (consecutive_failures, last_successful_forward_at, pending_event_count)."""
        failures, last_forward_at = self.get_forwarding_telemetry()
        return failures, last_forward_at, self.get_pending_event_count()

    def _record_forward_success(self) -> None:
        with self._telemetry_lock:
            self._consecutive_forwarding_failures = 0
            self._last_successful_forward_at = datetime.now(timezone.utc).isoformat()

    def _record_forward_failure(self) -> None:
        with self._telemetry_lock:
            self._consecutive_forwarding_failures += 1

    def enqueue(self, payload: dict[str, Any]) -> None:
        """Queue a canonical event payload, or persist to pending log if shutting down."""
        if not self.enabled:
            return
        with self._state_lock:
            if not self._accepting:
                self._append_pending(payload)
                return
            self._queue.put(payload)

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until currently queued events finish processing."""
        if not self.enabled or self._worker is None:
            return True
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        return self._queue.unfinished_tasks == 0

    def close(self, drain_timeout: float = 2.0) -> None:
        """Stop accepting new queued events, drain queue, and persist undelivered items."""
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            self._accepting = False

        if self._worker is not None:
            self.flush(timeout=drain_timeout)
            self._stop_event.set()
            self._queue.put(None)
            self._worker.join(timeout=2.0)
            self._worker = None
            self._persist_remaining_queue()
        if self._owns_client:
            self._client.close()

    def _persist_remaining_queue(self) -> None:
        """Persist any items still left in the memory queue when shutdown completes."""
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                if item is not None:
                    self._append_pending(item)
            finally:
                self._queue.task_done()

    def _run_worker(self) -> None:
        if not self._stop_event.is_set() and self.pending_path.exists():
            self.flush_pending()

        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=self.retry_interval_seconds)
            except queue.Empty:
                if not self._stop_event.is_set() and self.pending_path.exists():
                    self.flush_pending()
                continue

            try:
                if item is None:
                    return
                if self.forward_payload(item):
                    self.flush_pending()
            finally:
                self._queue.task_done()

    def forward_payload(self, payload: dict[str, Any], *, queue_on_failure: bool = True) -> bool:
        """Send one canonical payload to HoneyTrace with bounded retries."""
        if not self.enabled:
            return False

        sensor_event_id = str(payload.get("details", {}).get("sensor_event_id", "unknown"))
        headers = {"Idempotency-Key": sensor_event_id}
        attempts = 1 + self.max_retries

        for attempt in range(attempts):
            try:
                response = self._client.post(
                    self.ingest_url,
                    json=payload,
                    headers=headers,
                    timeout=self.timeout_seconds,
                )
                if 200 <= response.status_code < 300:
                    self._record_forward_success()
                    return True
                if 400 <= response.status_code < 500:
                    self._record_forward_failure()
                    logger.warning(
                        "HoneyTrace rejected SSH event %s with HTTP %s; not retrying.",
                        sensor_event_id,
                        response.status_code,
                    )
                    return False
                logger.warning(
                    "HoneyTrace returned HTTP %s for SSH event %s (attempt %s/%s).",
                    response.status_code,
                    sensor_event_id,
                    attempt + 1,
                    attempts,
                )
            except httpx.HTTPError as exc:
                logger.warning(
                    "Failed to forward SSH event %s to HoneyTrace (%s, attempt %s/%s).",
                    sensor_event_id,
                    type(exc).__name__,
                    attempt + 1,
                    attempts,
                )

            if attempt + 1 < attempts and self.backoff_seconds > 0:
                time.sleep(self.backoff_seconds * (attempt + 1))

        self._record_forward_failure()
        if queue_on_failure:
            self._append_pending(payload)
        return False

    def _append_pending(self, payload: dict[str, Any]) -> None:
        """Persist an undelivered canonical payload to pending_events.jsonl."""
        try:
            with self._file_lock:
                self.pending_path.parent.mkdir(parents=True, exist_ok=True)
                with self.pending_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(payload, separators=(",", ":")) + "\n")
        except OSError as exc:
            logger.warning("Failed to record pending SSH event (%s).", type(exc).__name__)

    def flush_pending(self) -> int:
        """Retry previously failed events from pending_events.jsonl. Returns delivered count."""
        if not self.enabled:
            return 0

        with self._file_lock:
            if not self.pending_path.exists():
                return 0
            try:
                raw_lines = self.pending_path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return 0

        pending_items: list[dict[str, Any]] = []
        for line in raw_lines:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    pending_items.append(parsed)
            except json.JSONDecodeError:
                continue

        if not pending_items:
            return 0

        delivered = 0
        remaining: list[dict[str, Any]] = []
        for idx, item in enumerate(pending_items):
            if self.forward_payload(item, queue_on_failure=False):
                delivered += 1
            else:
                remaining = pending_items[idx:]
                break

        with self._file_lock:
            try:
                if remaining:
                    content = "\n".join(
                        json.dumps(entry, separators=(",", ":")) for entry in remaining
                    ) + "\n"
                    self.pending_path.write_text(content, encoding="utf-8")
                elif self.pending_path.exists():
                    self.pending_path.unlink()
            except OSError as exc:
                logger.warning("Failed to update pending SSH events file (%s).", type(exc).__name__)

        return delivered
