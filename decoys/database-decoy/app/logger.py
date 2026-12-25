"""Structured JSONL event model and file logger for the database decoy."""

import logging
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from pydantic import BaseModel, Field

logger = logging.getLogger("database_decoy.logger")

DEFAULT_EVENTS_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "events.jsonl"
)

SeverityLevel = Literal["low", "medium", "high"]


class DatabaseEvent(BaseModel):
    """Structured JSONL record for simulated database honeypot events.

    By design, no password or credential fields exist on this schema.
    """

    event_id: str
    session_id: str
    honeypot_id: str = "database-decoy"
    event_type: str
    timestamp_utc: str
    source_ip: str
    severity: SeverityLevel = "low"
    threat_indicators: list[dict[str, str]] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class JSONLEventLogger:
    """Thread-safe JSON Lines writer for database decoy telemetry."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        self.log_path = Path(log_path) if log_path else DEFAULT_EVENTS_PATH
        self._lock = Lock()

    def log_event(self, event: DatabaseEvent) -> bool:
        """Append one validated JSON event line to data/events.jsonl.

        Creates missing parent directories automatically and handles I/O
        errors gracefully without crashing request handlers.
        """
        serialized = event.model_dump_json()
        try:
            with self._lock:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(serialized + "\n")
            return True
        except OSError as exc:
            logger.warning(
                "Failed to write database decoy event to %s: %s",
                self.log_path,
                exc,
            )
            return False
