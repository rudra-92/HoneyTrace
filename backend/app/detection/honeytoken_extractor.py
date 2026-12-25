"""Restricted candidate extraction for registered synthetic honeytoken detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.core.security import SYNTHETIC_HONEYTOKEN_PREFIX, is_synthetic_honeytoken
from app.models.event import Event
from app.schemas.event import EventCreate

SYNTHETIC_CANDIDATE_RE = re.compile(
    rf"{re.escape(SYNTHETIC_HONEYTOKEN_PREFIX)}[0-9a-f]{{40}}(?![0-9a-f])"
)
_HTTP_PATH_KEYS: tuple[str, ...] = ("path", "uri", "url", "request_path", "endpoint")
_NON_HTTP_PROTOCOL_RE = re.compile(
    r"(?:^|[_\-\s.])"
    r"(ssh|telnet|ftp|smtp|rdp|smb|mysql|postgres|postgresql|mssql|oracle|mongodb|redis|database|db|sql)"
    r"(?:$|[_\-\s.])"
)


@dataclass(frozen=True)
class HoneytokenCandidate:
    """Transient in-memory candidate token paired with the approved field it came from."""

    source_field: str
    token: str

    def __repr__(self) -> str:
        """Never expose candidate token plaintext in representations."""
        return f"HoneytokenCandidate(source_field={self.source_field!r})"


def _resolve_event_protocol(
    honeypot_id: str,
    event_type: str,
    details: dict[str, Any],
) -> str:
    hp = honeypot_id.strip().lower() if isinstance(honeypot_id, str) else ""
    et = event_type.strip().lower() if isinstance(event_type, str) else ""

    if "ssh" in et or "ssh" in hp:
        return "ssh"
    if et.startswith("db_") or "database" in et or "database" in hp or "db-decoy" in hp:
        return "database"
    if _NON_HTTP_PROTOCOL_RE.search(et) or _NON_HTTP_PROTOCOL_RE.search(hp):
        return "unknown"
    if "http" in et or "web" in et or "http" in hp or "web" in hp:
        return "http"

    raw_proto = details.get("protocol")
    if isinstance(raw_proto, str):
        proto_clean = raw_proto.strip().lower()
        if proto_clean in {"http", "https", "web"}:
            return "http"
        if proto_clean == "ssh":
            return "ssh"
        if proto_clean in {"database", "db", "sql", "postgres", "postgresql", "mysql"}:
            return "database"
    return "unknown"


def _extract_matches_from_string(
    value: object,
    *,
    source_field: str,
    results: list[HoneytokenCandidate],
    seen: set[tuple[str, str]],
) -> None:
    if not isinstance(value, str) or SYNTHETIC_HONEYTOKEN_PREFIX not in value:
        return
    for match in SYNTHETIC_CANDIDATE_RE.finditer(value):
        candidate = match.group(0)
        if not is_synthetic_honeytoken(candidate):
            continue
        key = (source_field, candidate)
        if key not in seen:
            seen.add(key)
            results.append(HoneytokenCandidate(source_field=source_field, token=candidate))


def extract_honeytoken_candidates(event_data: EventCreate | Event) -> list[HoneytokenCandidate]:
    """Extract synthetic honeytoken candidates ONLY from approved per-protocol fields.

    HTTP inspects only approved non-sensitive path/param-name/user-agent metadata
    (never headers, cookies, authorization, passwords, request bodies, or query values).
    SSH inspects only username and command.
    Database inspects only username and query.
    Never performs recursive inspection of arbitrary JSON fields.
    """
    details = event_data.details if isinstance(event_data.details, dict) else {}
    protocol = _resolve_event_protocol(event_data.honeypot_id, event_data.event_type, details)

    candidates: list[HoneytokenCandidate] = []
    seen: set[tuple[str, str]] = set()

    if protocol == "http":
        for path_key in _HTTP_PATH_KEYS:
            raw_path = details.get(path_key)
            if isinstance(raw_path, str) and raw_path.strip():
                # Inspect only the URL path segment, never query parameter values.
                path_only = urlsplit(raw_path.strip()).path
                _extract_matches_from_string(
                    path_only,
                    source_field=f"details.{path_key}",
                    results=candidates,
                    seen=seen,
                )
                break

        raw_param_names = details.get("query_param_names")
        if isinstance(raw_param_names, list):
            for name in raw_param_names:
                _extract_matches_from_string(
                    name,
                    source_field="details.query_param_names",
                    results=candidates,
                    seen=seen,
                )

        _extract_matches_from_string(
            details.get("user_agent"),
            source_field="details.user_agent",
            results=candidates,
            seen=seen,
        )

    elif protocol == "ssh":
        _extract_matches_from_string(
            details.get("username"),
            source_field="details.username",
            results=candidates,
            seen=seen,
        )
        _extract_matches_from_string(
            details.get("command"),
            source_field="details.command",
            results=candidates,
            seen=seen,
        )

    elif protocol == "database":
        _extract_matches_from_string(
            details.get("username"),
            source_field="details.username",
            results=candidates,
            seen=seen,
        )
        _extract_matches_from_string(
            details.get("query"),
            source_field="details.query",
            results=candidates,
            seen=seen,
        )

    return candidates
