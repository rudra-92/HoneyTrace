"""Rule-based threat indicator detection for the SSH decoy."""

from collections import defaultdict, deque
from threading import Lock
import time

ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {"whoami", "pwd", "ls", "uname", "id", "help", "exit"}
)

SHELL_METACHARACTERS: tuple[str, ...] = (";", "|", "&", "`", "$(", ">", "<")

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
}


def compute_overall_severity(indicators: list[dict[str, str]]) -> str:
    """Return the highest severity among triggered indicators, or 'info'."""
    if not indicators:
        return "info"
    return max(
        (ind.get("severity", "info") for ind in indicators),
        key=lambda level: SEVERITY_RANK.get(level, 0),
    )


class SSHThreatDetector:
    """Detects suspicious SSH connection, authentication, and command patterns."""

    def __init__(
        self,
        connection_threshold: int = 4,
        auth_failure_threshold: int = 3,
        username_threshold: int = 3,
        window_seconds: int = 60,
    ) -> None:
        self.connection_threshold = connection_threshold
        self.auth_failure_threshold = auth_failure_threshold
        self.username_threshold = username_threshold
        self.window_seconds = window_seconds

        self._lock = Lock()
        self._connections_by_ip: dict[str, deque[float]] = defaultdict(deque)
        self._failures_by_ip: dict[str, deque[float]] = defaultdict(deque)
        self._usernames_by_ip: dict[str, deque[tuple[float, str]]] = defaultdict(deque)

    def _prune(self, dq: deque, cutoff: float, is_tuple: bool = False) -> None:
        """Remove entries older than the sliding time window."""
        while dq:
            ts = dq[0][0] if is_tuple else dq[0]
            if ts < cutoff:
                dq.popleft()
            else:
                break

    def evaluate_connection(self, source_ip: str) -> list[dict[str, str]]:
        """Track connection frequency per source IP."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        indicators: list[dict[str, str]] = []

        with self._lock:
            dq = self._connections_by_ip[source_ip]
            self._prune(dq, cutoff)
            dq.append(now)
            count = len(dq)

        if count >= self.connection_threshold:
            indicators.append(
                {
                    "rule": "repeated_connections",
                    "severity": "medium",
                    "description": (
                        f"Source IP '{source_ip}' opened {count} SSH connections "
                        f"within {self.window_seconds}s."
                    ),
                }
            )
        return indicators

    def evaluate_auth_attempt(
        self, source_ip: str, username: str, success: bool
    ) -> list[dict[str, str]]:
        """Detect repeated authentication failures and multiple attempted usernames."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        indicators: list[dict[str, str]] = []

        with self._lock:
            user_dq = self._usernames_by_ip[source_ip]
            self._prune(user_dq, cutoff, is_tuple=True)
            user_dq.append((now, username))
            distinct_usernames = {name for _, name in user_dq}

            fail_count = 0
            if not success:
                fail_dq = self._failures_by_ip[source_ip]
                self._prune(fail_dq, cutoff)
                fail_dq.append(now)
                fail_count = len(fail_dq)

        if not success and fail_count >= self.auth_failure_threshold:
            indicators.append(
                {
                    "rule": "repeated_auth_failures",
                    "severity": "high",
                    "description": (
                        f"Source IP '{source_ip}' had {fail_count} failed login "
                        f"attempts within {self.window_seconds}s."
                    ),
                }
            )

        if len(distinct_usernames) >= self.username_threshold:
            indicators.append(
                {
                    "rule": "multiple_usernames_attempted",
                    "severity": "medium",
                    "description": (
                        f"Source IP '{source_ip}' attempted {len(distinct_usernames)} "
                        f"distinct usernames within {self.window_seconds}s."
                    ),
                }
            )

        return indicators

    def evaluate_command(self, raw_command: str) -> list[dict[str, str]]:
        """Flag commands outside the allowed harmless set or containing shell operators."""
        cleaned = raw_command.strip()
        if not cleaned:
            return []

        has_metachar = any(token in cleaned for token in SHELL_METACHARACTERS)
        base_cmd = cleaned.split()[0]

        if has_metachar or base_cmd not in ALLOWED_COMMANDS:
            severity = "high" if has_metachar else "medium"
            return [
                {
                    "rule": "unusual_command_attempt",
                    "severity": severity,
                    "description": f"Unusual or disallowed command attempted: '{cleaned}'.",
                }
            ]

        return []
