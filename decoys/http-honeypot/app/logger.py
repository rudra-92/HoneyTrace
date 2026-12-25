"""JSON Lines (JSONL) event model and file logger for the HTTP honeypot."""

import logging
from pathlib import Path
from threading import Lock

from pydantic import BaseModel, Field

logger = logging.getLogger("http_honeypot.logger")

DEFAULT_EVENTS_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "events.jsonl"
)


class HoneypotEvent(BaseModel):
    """Structured representation of a single captured HTTP request event.

    Observed request metadata and rule-based threat indicators are kept in
    separate fields so downstream analysis can distinguish raw facts from rules.
    """

    event_id: str
    event_type: str = "http_request"
    honeypot_id: str = "http-honeypot"
    timestamp_utc: str
    source_ip: str
    method: str
    path: str
    query_param_names: list[str] = Field(default_factory=list)
    user_agent: str = ""
    threat_indicators: list[dict[str, str]] = Field(default_factory=list)


class JSONLEventLogger:
    """Appends one validated JSON event per line to a JSONL file."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        self.log_path = Path(log_path) if log_path else DEFAULT_EVENTS_PATH
        self._lock = Lock()

    def log_event(self, event: HoneypotEvent) -> bool:
        """Write an event as a single JSON line.

        Creates missing parent directories automatically and handles file I/O
        errors gracefully so logging problems never crash the web server.
        """
        serialized = event.model_dump_json()

        try:
            with self._lock:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as file_handle:
                    file_handle.write(serialized + "\n")
            return True
        except OSError as exc:
            logger.warning(
                "Failed to write honeypot event to %s: %s",
                self.log_path,
                exc,
            )
            return False
