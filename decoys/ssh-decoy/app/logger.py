"""Structured JSONL event model and file logger for the SSH decoy."""

import logging
from pathlib import Path
from threading import Lock
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger("ssh_decoy.logger")

DEFAULT_EVENTS_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "events.jsonl"
)


class SSHEvent(BaseModel):
    """Structured SSH honeypot event record.

    By design, this model contains no password or secret fields so attempted
    credentials can never be serialized or stored.
    """

    event_id: str
    session_id: str
    honeypot_id: str = "ssh-decoy"
    event_type: str
    timestamp_utc: str
    source_ip: str
    username: str | None = None
    auth_outcome: str | None = None
    command: str | None = None
    severity: str = "info"
    threat_indicators: list[dict[str, str]] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class JSONLEventLogger:
    """Thread-safe writer that appends one JSON event per line to data/events.jsonl."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        self.log_path = Path(log_path) if log_path else DEFAULT_EVENTS_PATH
        self._lock = Lock()

    def log_event(self, event: SSHEvent) -> bool:
        """Persist one event as a JSON line without raising on I/O errors."""
        line = event.model_dump_json()
        try:
            with self._lock:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            return True
        except OSError as exc:
            logger.warning("Failed to write SSH event to %s: %s", self.log_path, exc)
            return False
