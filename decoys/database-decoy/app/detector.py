"""Rule-based threat detection for simulated database connections, auth, and SQL.

Submitted SQL text is analyzed strictly with string/regex inspection and is
NEVER executed against any database engine.
"""

from collections import defaultdict, deque
import re
from threading import Lock
import time

from app.logger import SeverityLevel

SEVERITY_RANK: dict[SeverityLevel, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

SENSITIVE_TABLES_PATTERN = re.compile(
    r"\bselect\b[\s\S]*\bfrom\b[\s\S]*\b"
    r"(users|passwords|credentials|secrets|admin_users|accounts|api_keys|tokens|credit_cards)\b",
    re.IGNORECASE,
)

SYSTEM_CATALOG_PATTERN = re.compile(
    r"\b(pg_catalog|pg_tables|pg_user|pg_shadow|pg_roles|pg_stat_activity|"
    r"information_schema|sqlite_master|sys\.tables)\b",
    re.IGNORECASE,
)

DROP_TABLE_PATTERN = re.compile(
    r"\bdrop\s+(table|database|schema)\b",
    re.IGNORECASE,
)

DELETE_PATTERN = re.compile(
    r"\bdelete\s+from\b",
    re.IGNORECASE,
)

UNION_PATTERN = re.compile(
    r"\bunion\s+(all\s+)?select\b",
    re.IGNORECASE,
)


def compute_severity(indicators: list[dict[str, str]]) -> SeverityLevel:
    """Return the highest severity ('low', 'medium', or 'high') among indicators."""
    if not indicators:
        return "low"
    highest: SeverityLevel = "low"
    for ind in indicators:
        level = ind.get("severity", "low")
        if level in SEVERITY_RANK and SEVERITY_RANK[level] > SEVERITY_RANK[highest]:  # type: ignore[index]
            highest = level  # type: ignore[assignment]
    return highest


class DatabaseThreatDetector:
    """Evaluates connection, authentication, and SQL query threat patterns."""

    def __init__(
        self,
        connection_threshold: int = 4,
        auth_failure_threshold: int = 3,
        username_threshold: int = 3,
        query_threshold: int = 5,
        window_seconds: int = 60,
    ) -> None:
        self.connection_threshold = connection_threshold
        self.auth_failure_threshold = auth_failure_threshold
        self.username_threshold = username_threshold
        self.query_threshold = query_threshold
        self.window_seconds = window_seconds

        self._lock = Lock()
        self._connections_by_ip: dict[str, deque[float]] = defaultdict(deque)
        self._failures_by_ip: dict[str, deque[float]] = defaultdict(deque)
        self._usernames_by_ip: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._queries_by_ip: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, dq: deque, cutoff: float, is_tuple: bool = False) -> None:
        """Remove timestamps older than the configured sliding window."""
        while dq:
            ts = dq[0][0] if is_tuple else dq[0]
            if ts < cutoff:
                dq.popleft()
            else:
                break

    def evaluate_connection(self, source_ip: str) -> list[dict[str, str]]:
        """Detect repeated database connection attempts from the same IP."""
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
                    "rule": "repeated_connection_attempts",
                    "severity": "medium",
                    "description": (
                        f"Source IP '{source_ip}' made {count} database connection "
                        f"requests within {self.window_seconds}s."
                    ),
                }
            )
        return indicators

    def evaluate_auth_attempt(
        self, source_ip: str, username: str, success: bool
    ) -> list[dict[str, str]]:
        """Detect repeated authentication failures and multiple usernames attempted."""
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
                        f"Source IP '{source_ip}' recorded {fail_count} failed "
                        f"database auth attempts within {self.window_seconds}s."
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
                        f"distinct database usernames within {self.window_seconds}s."
                    ),
                }
            )

        return indicators

    def evaluate_query(self, source_ip: str, query: str) -> list[dict[str, str]]:
        """Detect suspicious SQL patterns and repeated query bursts without executing SQL."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        indicators: list[dict[str, str]] = []

        if SENSITIVE_TABLES_PATTERN.search(query):
            indicators.append(
                {
                    "rule": "sensitive_table_select",
                    "severity": "medium",
                    "description": "SELECT query targeted a sensitive-looking table name.",
                }
            )

        if SYSTEM_CATALOG_PATTERN.search(query):
            indicators.append(
                {
                    "rule": "system_catalog_access",
                    "severity": "medium",
                    "description": "Query attempted to inspect database system catalog tables.",
                }
            )

        if DROP_TABLE_PATTERN.search(query):
            indicators.append(
                {
                    "rule": "drop_table_attempt",
                    "severity": "high",
                    "description": "Destructive DROP statement detected in query input.",
                }
            )

        if DELETE_PATTERN.search(query):
            indicators.append(
                {
                    "rule": "delete_operation_attempt",
                    "severity": "high",
                    "description": "Destructive DELETE FROM statement detected in query input.",
                }
            )

        if UNION_PATTERN.search(query):
            indicators.append(
                {
                    "rule": "union_query_pattern",
                    "severity": "high",
                    "description": "UNION SELECT injection pattern detected in query input.",
                }
            )

        with self._lock:
            q_dq = self._queries_by_ip[source_ip]
            self._prune(q_dq, cutoff)
            q_dq.append(now)
            query_count = len(q_dq)

        if query_count >= self.query_threshold:
            indicators.append(
                {
                    "rule": "repeated_query_attempts",
                    "severity": "medium",
                    "description": (
                        f"Source IP '{source_ip}' submitted {query_count} queries "
                        f"within {self.window_seconds}s."
                    ),
                }
            )

        return indicators
