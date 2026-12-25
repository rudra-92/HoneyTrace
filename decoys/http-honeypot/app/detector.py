"""Rule-based threat indicator detection for the HTTP honeypot.

This module is intentionally separate from the request-logging middleware.
The middleware records raw observed facts first, and this detector evaluates
simple heuristic rules to attach optional threat indicators without labeling
every request as malicious.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from threading import Lock
import time


# Decoy routes exposed by the honeypot. Requests outside this set are unusual.
KNOWN_DECOY_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/login",
        "/admin",
        "/dashboard",
        "/api/users",
        "/api/config",
        "/backup",
    }
)

# High-interest paths that attackers and scanners frequently probe.
SENSITIVE_PATHS: frozenset[str] = frozenset(
    {
        "/admin",
        "/backup",
        "/api/config",
    }
)


@dataclass(frozen=True)
class ThreatIndicator:
    """Represents a single rule match without asserting full attack certainty."""

    rule: str
    severity: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "description": self.description,
        }


class ThreatDetector:
    """Evaluates simple, stateless and rate-based rules on incoming requests."""

    def __init__(
        self,
        repeat_threshold: int = 5,
        window_seconds: int = 60,
    ) -> None:
        self.repeat_threshold = repeat_threshold
        self.window_seconds = window_seconds
        # Keep recent request timestamps per source IP inside a sliding window.
        self._ip_history: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    @staticmethod
    def normalize_path(path: str) -> str:
        """Normalize trailing slashes so '/admin/' matches '/admin'."""
        if path != "/" and path.endswith("/"):
            return path.rstrip("/")
        return path

    def _record_and_count_ip(self, source_ip: str, now: float) -> int:
        """Record the current request timestamp and return recent count for this IP."""
        cutoff = now - self.window_seconds
        with self._lock:
            timestamps = self._ip_history[source_ip]
            while timestamps and timestamps[0] < cutoff:
                timestamps.popleft()
            timestamps.append(now)
            return len(timestamps)

    def evaluate(self, source_ip: str, path: str) -> list[dict[str, str]]:
        """Return triggered threat indicators for a request (empty list if routine)."""
        indicators: list[ThreatIndicator] = []
        normalized_path = self.normalize_path(path)

        # Rule 1: Probing sensitive-looking administrative or configuration endpoints.
        if normalized_path in SENSITIVE_PATHS:
            indicators.append(
                ThreatIndicator(
                    rule="sensitive_path_access",
                    severity="medium",
                    description=f"Request targeted sensitive decoy path '{normalized_path}'.",
                )
            )

        # Rule 2: Unusual or nonexistent path probing (common in automated scans).
        if normalized_path not in KNOWN_DECOY_PATHS:
            indicators.append(
                ThreatIndicator(
                    rule="unusual_or_nonexistent_path",
                    severity="low",
                    description=f"Request targeted unknown path '{normalized_path}'.",
                )
            )

        # Rule 3: Repeated requests from the same source IP in a short window.
        recent_count = self._record_and_count_ip(source_ip, time.monotonic())
        if recent_count >= self.repeat_threshold:
            indicators.append(
                ThreatIndicator(
                    rule="repeated_requests_from_ip",
                    severity="medium",
                    description=(
                        f"Source IP '{source_ip}' sent {recent_count} requests "
                        f"within {self.window_seconds} seconds."
                    ),
                )
            )

        return [indicator.to_dict() for indicator in indicators]
