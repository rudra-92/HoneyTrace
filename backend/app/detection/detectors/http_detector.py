"""Rule-based HTTP detector implementing rules D001 and D002."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.rules import (
    HTTP_API_ENUM_THRESHOLD,
    HTTP_AUTH_PATHS,
    HTTP_AUTH_PROBE_THRESHOLD,
    HTTP_CONFIG_FILE_PATTERNS,
    HTTP_SCAN_THRESHOLD,
    HTTP_SCAN_WINDOW_SECONDS,
    NORMAL_HTTP_PATHS,
    RULE_D001,
    RULE_D002,
    RULE_D003,
    RULE_D004,
    RULE_D005,
    RULE_D006,
    RULE_D007,
    RULE_D008,
    RULE_D009,
    RULE_D010,
    SCANNER_USER_AGENT_TOKENS,
    SENSITIVE_HTTP_PATHS,
    SUSPICIOUS_HTTP_METHODS,
    DetectionResult,
)
from app.models.event import Event

_PATH_KEYS: tuple[str, ...] = ("path", "uri", "url", "request_path", "endpoint")
_HTTP_METADATA_KEYS: tuple[str, ...] = (
    "method",
    "http_method",
    "status_code",
    "http_status",
    "headers",
    "user_agent",
    "query_params",
)
_NON_HTTP_PROTOCOL_RE = re.compile(
    r"(?:^|[_\-\s.])"
    r"(ssh|telnet|ftp|smtp|rdp|smb|mysql|postgres|postgresql|mssql|oracle|mongodb|redis|database|db|sql)"
    r"(?:$|[_\-\s.])"
)
_MULTI_SLASH_RE = re.compile(r"/+")

_TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|\.\.%2f|\.\.%5c|/etc/passwd|win\.ini)",
    re.IGNORECASE,
)
_HTTP_SQLI_RE = re.compile(
    r"(\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*--|;\s*drop\b|\bsleep\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b)",
    re.IGNORECASE,
)
_HTTP_XSS_RE = re.compile(
    r"(<\s*script|%3c\s*script|javascript:|onerror\s*=|onload\s*=|<\s*svg\b|alert\s*\()",
    re.IGNORECASE,
)


def _extract_raw_path(details: Any) -> str:
    if not isinstance(details, dict):
        return ""
    for key in _PATH_KEYS:
        val = details.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_http_method(details: Any) -> str:
    if not isinstance(details, dict):
        return ""
    for key in ("method", "http_method"):
        val = details.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
    return ""


def _extract_user_agent(details: Any) -> str:
    if not isinstance(details, dict):
        return ""
    ua = details.get("user_agent")
    if isinstance(ua, str) and ua.strip():
        return ua.strip()
    headers = details.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == "user-agent" and isinstance(v, str):
                return v.strip()
    return ""


def _extract_inspection_blob(details: Any) -> str:
    """Combine raw path/uri and query_param_names safely without inspecting secrets."""
    parts = [_extract_raw_path(details)]
    if isinstance(details, dict):
        qnames = details.get("query_param_names")
        if isinstance(qnames, list):
            parts.extend(str(item) for item in qnames if isinstance(item, str))
    return " ".join(p for p in parts if p)


def _has_http_request_details(details: Any) -> bool:
    """Return True if details contain a path key alongside HTTP request metadata."""
    if not isinstance(details, dict):
        return False

    has_path = any(
        isinstance(details.get(key), str) and details.get(key, "").strip()
        for key in _PATH_KEYS
    )
    if not has_path:
        return False

    for key in _HTTP_METADATA_KEYS:
        if key not in details:
            continue
        value = details[key]
        if key in {"method", "http_method", "user_agent"} and isinstance(value, str) and value.strip():
            return True
        if key in {"status_code", "http_status"} and isinstance(value, int) and not isinstance(value, bool):
            return True
        if key in {"headers", "query_params"} and isinstance(value, dict):
            return True

    return False


def _is_http_event(event: Event) -> bool:
    """Return True if the event represents an HTTP or web honeypot interaction."""
    event_type = event.event_type.strip().lower() if isinstance(event.event_type, str) else ""
    honeypot_id = event.honeypot_id.strip().lower() if isinstance(event.honeypot_id, str) else ""

    if "http" in event_type or "web" in event_type:
        return True

    if _NON_HTTP_PROTOCOL_RE.search(event_type):
        return False

    if _NON_HTTP_PROTOCOL_RE.search(honeypot_id):
        return False

    if "http" in honeypot_id or "web" in honeypot_id:
        return True

    return _has_http_request_details(event.details)


def _extract_http_path(details: Any) -> str | None:
    """Safely extract and normalize the request path from event details."""
    if not isinstance(details, dict):
        return None

    raw_path: str | None = None
    for key in _PATH_KEYS:
        candidate = details.get(key)
        if isinstance(candidate, str) and candidate.strip():
            raw_path = candidate.strip()
            break

    if raw_path is None:
        return None

    parsed_path = urlsplit(raw_path).path.strip()
    if not parsed_path:
        return None

    if not parsed_path.startswith("/"):
        parsed_path = f"/{parsed_path}"

    normalized = _MULTI_SLASH_RE.sub("/", parsed_path).lower()
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    return normalized


def _extract_simulation_id(details: Any) -> str | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("simulation_id")
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned or None
    return None


def _is_sensitive_path(normalized_path: str) -> bool:
    """Return True when the normalized path targets a known sensitive resource."""
    for target in SENSITIVE_HTTP_PATHS:
        if (
            normalized_path == target
            or normalized_path.startswith(f"{target}/")
            or normalized_path.startswith(f"{target}.")
        ):
            return True
    return False


def _is_unusual_path(details: Any, normalized_path: str) -> bool:
    """Determine safely whether an HTTP event path is unusual for scanning detection."""
    if isinstance(details, dict):
        explicit_flag = details.get("is_unusual")
        if explicit_flag is None:
            explicit_flag = details.get("unusual")
        if isinstance(explicit_flag, bool):
            return explicit_flag

        status_code = details.get("status_code")
        if isinstance(status_code, int) and not isinstance(status_code, bool) and status_code == 404:
            return True

    if normalized_path in NORMAL_HTTP_PATHS:
        return False
    if normalized_path.startswith(("/static/", "/assets/")):
        return False
    return True


class HttpDetector:
    """Detector evaluating HTTP-specific rules against stored Event records."""

    def detect(self, db: Session, event: Event) -> list[DetectionResult]:
        """Evaluate HTTP rules D001 and D002 for a stored Event."""
        if not _is_http_event(event):
            return []

        normalized_path = _extract_http_path(event.details)
        if normalized_path is None:
            return []

        results: list[DetectionResult] = []

        d001_result = self._check_sensitive_path(event, normalized_path)
        if d001_result is not None:
            results.append(d001_result)

        d002_result = self._check_path_scanning(db, event, normalized_path)
        if d002_result is not None:
            results.append(d002_result)

        for rule_result in (
            self._check_auth_probing(db, event, normalized_path),
            self._check_api_enumeration(db, event, normalized_path),
            self._check_config_file_discovery(event, normalized_path),
            self._check_directory_traversal(event),
            self._check_suspicious_method(event),
            self._check_scanner_user_agent(event),
            self._check_http_sqli_pattern(event),
            self._check_http_xss_pattern(event),
        ):
            if rule_result is not None:
                results.append(rule_result)

        return results

    def _check_sensitive_path(
        self, event: Event, normalized_path: str
    ) -> DetectionResult | None:
        """Rule D001: detect access to sensitive paths such as /admin, /backup, /api/config."""
        if not _is_sensitive_path(normalized_path):
            return None

        return DetectionResult(
            rule_id=RULE_D001.rule_id,
            title=RULE_D001.title,
            description=(
                f"Sensitive HTTP path '{normalized_path}' accessed on honeypot "
                f"'{event.honeypot_id}' from {event.source_ip}."
            ),
            severity=RULE_D001.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_path_scanning(
        self, db: Session, event: Event, normalized_path: str
    ) -> DetectionResult | None:
        """Rule D002: detect 10+ unusual-path events from the same IP within 60 seconds."""
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None
        if not _is_unusual_path(event.details, normalized_path):
            return None

        window_start = event.timestamp_utc - timedelta(seconds=HTTP_SCAN_WINDOW_SECONDS)
        stmt = (
            select(Event)
            .where(
                Event.honeypot_id == event.honeypot_id,
                Event.source_ip == event.source_ip,
                Event.timestamp_utc >= window_start,
                Event.timestamp_utc <= event.timestamp_utc,
            )
            .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        )
        candidate_events = list(db.execute(stmt).scalars().all())

        target_sim_id = _extract_simulation_id(event.details)
        unusual_events: list[Event] = []
        for candidate in candidate_events:
            if not _is_http_event(candidate):
                continue
            if _extract_simulation_id(candidate.details) != target_sim_id:
                continue
            candidate_path = _extract_http_path(candidate.details)
            if candidate_path is not None and _is_unusual_path(candidate.details, candidate_path):
                unusual_events.append(candidate)

        if len(unusual_events) < HTTP_SCAN_THRESHOLD:
            return None

        return DetectionResult(
            rule_id=RULE_D002.rule_id,
            title=RULE_D002.title,
            description=(
                f"Detected {len(unusual_events)} unusual HTTP path requests from "
                f"{event.source_ip} on honeypot '{event.honeypot_id}' within "
                f"{HTTP_SCAN_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_D002.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in unusual_events),
            first_seen=unusual_events[0].timestamp_utc,
            last_seen=unusual_events[-1].timestamp_utc,
        )

    def _window_http_events(self, db: Session, event: Event) -> list[Event]:
        window_start = event.timestamp_utc - timedelta(seconds=HTTP_SCAN_WINDOW_SECONDS)
        stmt = (
            select(Event)
            .where(
                Event.honeypot_id == event.honeypot_id,
                Event.source_ip == event.source_ip,
                Event.timestamp_utc >= window_start,
                Event.timestamp_utc <= event.timestamp_utc,
            )
            .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        )
        target_sim_id = _extract_simulation_id(event.details)
        return [
            item
            for item in db.execute(stmt).scalars().all()
            if _is_http_event(item) and _extract_simulation_id(item.details) == target_sim_id
        ]

    def _check_auth_probing(
        self, db: Session, event: Event, normalized_path: str
    ) -> DetectionResult | None:
        if normalized_path not in HTTP_AUTH_PATHS:
            return None
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None
        matches = [
            item
            for item in self._window_http_events(db, event)
            if _extract_http_path(item.details) in HTTP_AUTH_PATHS
        ]
        if len(matches) < HTTP_AUTH_PROBE_THRESHOLD:
            return None
        return DetectionResult(
            rule_id=RULE_D003.rule_id,
            title=RULE_D003.title,
            description=(
                f"Detected {len(matches)} HTTP authentication probes from {event.source_ip} "
                f"on honeypot '{event.honeypot_id}' within {HTTP_SCAN_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_D003.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in matches),
            first_seen=matches[0].timestamp_utc,
            last_seen=matches[-1].timestamp_utc,
        )

    def _check_api_enumeration(
        self, db: Session, event: Event, normalized_path: str
    ) -> DetectionResult | None:
        if not normalized_path.startswith("/api/"):
            return None
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None
        api_events: list[Event] = []
        distinct_paths: set[str] = set()
        for item in self._window_http_events(db, event):
            p = _extract_http_path(item.details)
            if p is not None and p.startswith("/api/"):
                api_events.append(item)
                distinct_paths.add(p)
        if len(distinct_paths) < HTTP_API_ENUM_THRESHOLD:
            return None
        return DetectionResult(
            rule_id=RULE_D004.rule_id,
            title=RULE_D004.title,
            description=(
                f"Detected {len(distinct_paths)} distinct API endpoints probed from "
                f"{event.source_ip} on honeypot '{event.honeypot_id}' within "
                f"{HTTP_SCAN_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_D004.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in api_events),
            first_seen=api_events[0].timestamp_utc,
            last_seen=api_events[-1].timestamp_utc,
        )

    def _check_config_file_discovery(
        self, event: Event, normalized_path: str
    ) -> DetectionResult | None:
        if not any(tok in normalized_path for tok in HTTP_CONFIG_FILE_PATTERNS):
            return None
        return DetectionResult(
            rule_id=RULE_D005.rule_id,
            title=RULE_D005.title,
            description=(
                f"Configuration-like file path '{normalized_path}' requested on "
                f"honeypot '{event.honeypot_id}' from {event.source_ip}."
            ),
            severity=RULE_D005.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_directory_traversal(self, event: Event) -> DetectionResult | None:
        raw_path = _extract_raw_path(event.details)
        if not raw_path or not _TRAVERSAL_RE.search(raw_path):
            return None
        return DetectionResult(
            rule_id=RULE_D006.rule_id,
            title=RULE_D006.title,
            description=(
                f"Directory traversal pattern detected on honeypot '{event.honeypot_id}' "
                f"from {event.source_ip}."
            ),
            severity=RULE_D006.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_suspicious_method(self, event: Event) -> DetectionResult | None:
        method = _extract_http_method(event.details)
        if method not in SUSPICIOUS_HTTP_METHODS:
            return None
        return DetectionResult(
            rule_id=RULE_D007.rule_id,
            title=RULE_D007.title,
            description=(
                f"Unusual HTTP method '{method}' used on honeypot '{event.honeypot_id}' "
                f"from {event.source_ip}."
            ),
            severity=RULE_D007.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_scanner_user_agent(self, event: Event) -> DetectionResult | None:
        ua = _extract_user_agent(event.details).lower()
        if not ua:
            return None
        matched = next((tok for tok in SCANNER_USER_AGENT_TOKENS if tok in ua), None)
        if matched is None:
            return None
        return DetectionResult(
            rule_id=RULE_D008.rule_id,
            title=RULE_D008.title,
            description=(
                f"Scanner User-Agent token '{matched}' observed on honeypot "
                f"'{event.honeypot_id}' from {event.source_ip}."
            ),
            severity=RULE_D008.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_http_sqli_pattern(self, event: Event) -> DetectionResult | None:
        blob = _extract_inspection_blob(event.details)
        if not blob or not _HTTP_SQLI_RE.search(blob):
            return None
        return DetectionResult(
            rule_id=RULE_D009.rule_id,
            title=RULE_D009.title,
            description=(
                f"SQL injection test pattern observed in HTTP request on honeypot "
                f"'{event.honeypot_id}' from {event.source_ip} (never executed)."
            ),
            severity=RULE_D009.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_http_xss_pattern(self, event: Event) -> DetectionResult | None:
        blob = _extract_inspection_blob(event.details)
        if not blob or not _HTTP_XSS_RE.search(blob):
            return None
        return DetectionResult(
            rule_id=RULE_D010.rule_id,
            title=RULE_D010.title,
            description=(
                f"Inert XSS test pattern observed in HTTP request on honeypot "
                f"'{event.honeypot_id}' from {event.source_ip} (never executed)."
            ),
            severity=RULE_D010.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )
