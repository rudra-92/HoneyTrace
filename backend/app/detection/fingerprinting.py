"""Deterministic, explainable behavioral fingerprinting and similarity scoring.

Design principles:
- Extracts features strictly from explicitly allowlisted protocol telemetry and verified
  detection alerts without calling external APIs, LLMs, or ML libraries.
- Excludes source IP addresses, passwords, cookies, Authorization values, API keys,
  raw URL query values, raw SQL literals, arbitrary SSH arguments, and synthetic
  honeytoken plaintext/hashes from all behavioral features.
- Behavioral similarity indicates potentially related patterns or shared tooling and
  must never be presented as proof that two sessions belong to the same actor/person.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit

from app.detection.mitre import get_rule_mitre_mappings
from app.detection.rules import (
    ALLOWED_SSH_COMMANDS,
    NORMAL_HTTP_PATHS,
    SENSITIVE_HTTP_PATHS,
    SSH_SHELL_METACHARACTERS,
)

ProtocolName = Literal["http", "ssh", "database", "unknown"]
ConfidenceLevel = Literal["insufficient_evidence", "low", "medium", "high"]
DimensionStatus = Literal["comparable", "one_sided", "not_applicable"]

SIMILARITY_DISCLAIMER = (
    "Behavioral similarity indicates potentially related activity or shared tooling "
    "and does not prove that two sessions belong to the same attacker or person."
)

DEFAULT_FINGERPRINT_VERSION = "1.0"

_HTTP_PATH_KEYS: tuple[str, ...] = ("path", "uri", "url", "request_path", "endpoint")
_HTTP_METADATA_KEYS: tuple[str, ...] = (
    "method",
    "http_method",
    "status_code",
    "http_status",
    "query_params",
    "query_param_names",
    "user_agent",
)
_NON_HTTP_PROTOCOL_RE = re.compile(
    r"(?:^|[_\-\s.])"
    r"(ssh|telnet|ftp|smtp|rdp|smb|mysql|postgres|postgresql|mssql|oracle|mongodb|redis|database|db|sql)"
    r"(?:$|[_\-\s.])"
)
_SYNTHETIC_TOKEN_PREFIX = "htk_sim_"
_SYNTHETIC_TOKEN_RE = re.compile(r"htk_sim_[0-9a-f]{40}(?![0-9a-f])")

_UUID_SEGMENT_RE = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
    re.IGNORECASE,
)
_LONG_HEX_SEGMENT_RE = re.compile(r"/[0-9a-f]{12,}(?=/|$)", re.IGNORECASE)
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")
_MULTI_SLASH_RE = re.compile(r"/+")
_SAFE_IDENT_RE = re.compile(r"^[a-z0-9._-]+$")
_SAFE_UA_PRODUCT_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")

_UA_KNOWN_FAMILIES: tuple[tuple[str, str], ...] = (
    ("sqlmap", "sqlmap"),
    ("nikto", "nikto"),
    ("gobuster", "gobuster"),
    ("feroxbuster", "feroxbuster"),
    ("dirbuster", "dirbuster"),
    ("dirb", "dirb"),
    ("ffuf", "ffuf"),
    ("nuclei", "nuclei"),
    ("wpscan", "wpscan"),
    ("nmap", "nmap"),
    ("masscan", "masscan"),
    ("zgrab", "zgrab"),
    ("python-requests", "python-requests"),
    ("python-urllib", "python-urllib"),
    ("aiohttp", "aiohttp"),
    ("httpx", "httpx"),
    ("curl", "curl"),
    ("wget", "wget"),
    ("go-http-client", "go-http-client"),
    ("libwww-perl", "libwww-perl"),
    ("okhttp", "okhttp"),
    ("postman", "postman"),
    ("headlesschrome", "headless-browser"),
    ("playwright", "headless-browser"),
    ("puppeteer", "headless-browser"),
    ("mozilla", "browser-mozilla"),
)

_SSH_DOWNLOAD_VERBS = frozenset({"curl", "wget", "fetch", "tftp", "scp", "sftp", "nc", "ncat"})
_SSH_ENUM_VERBS = frozenset(
    {"whoami", "id", "uname", "hostname", "ifconfig", "ip", "ps", "env", "printenv", "cat", "ls"}
)
_SSH_PERSIST_VERBS = frozenset({"chmod", "chown", "sudo", "su", "crontab", "useradd", "adduser", "ssh-keygen"})
_SSH_META_MAP: tuple[tuple[str, str], ...] = (
    (";", "ssh:meta:semicolon"),
    ("|", "ssh:meta:pipe"),
    ("&", "ssh:meta:and_or_bg"),
    ("`", "ssh:meta:backtick"),
    ("$(", "ssh:meta:subshell"),
    (">", "ssh:meta:redirect"),
    ("<", "ssh:meta:redirect"),
)
_SSH_SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|[;|\n]+")

_SQL_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"")
_SQL_NUMERIC_LITERAL_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_SQL_SENSITIVE_TABLES = (
    "users",
    "passwords",
    "credentials",
    "secrets",
    "admin_users",
    "accounts",
    "api_keys",
    "tokens",
    "credit_cards",
)
_SQL_SYSTEM_CATALOGS = (
    "pg_catalog",
    "pg_tables",
    "pg_user",
    "pg_shadow",
    "pg_roles",
    "pg_stat_activity",
    "information_schema",
    "sqlite_master",
    "sys.tables",
)
_SQL_SENSITIVE_TABLE_RE = re.compile(
    rf"\b({'|'.join(re.escape(t) for t in _SQL_SENSITIVE_TABLES)})\b",
    re.IGNORECASE,
)
_SQL_SYSTEM_CATALOG_RE = re.compile(
    rf"\b({'|'.join(re.escape(t) for t in _SQL_SYSTEM_CATALOGS)})\b",
    re.IGNORECASE,
)
_SQL_UNION_RE = re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE)
_SQL_DROP_RE = re.compile(r"\bdrop\s+(?:table|database|schema)\b", re.IGNORECASE)
_SQL_DELETE_RE = re.compile(r"\bdelete\s+from\b", re.IGNORECASE)
_SQL_TRUNCATE_RE = re.compile(r"\btruncate\b", re.IGNORECASE)
_SQL_STACKED_RE = re.compile(r";\s*(?:select|insert|update|delete|drop|truncate|alter|create)\b", re.IGNORECASE)
_SQL_TAUTOLOGY_RE = re.compile(r"\bor\s+1\s*=\s*1\b", re.IGNORECASE)
_SQL_VERB_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("select", re.compile(r"\bselect\b", re.IGNORECASE)),
    ("insert", re.compile(r"\binsert\b", re.IGNORECASE)),
    ("update", re.compile(r"\bupdate\b", re.IGNORECASE)),
    ("alter", re.compile(r"\balter\b", re.IGNORECASE)),
    ("create", re.compile(r"\bcreate\b", re.IGNORECASE)),
    ("show", re.compile(r"\bshow\b", re.IGNORECASE)),
    ("describe", re.compile(r"\b(?:describe|desc)\b", re.IGNORECASE)),
)

# Common background traffic tokens that receive lower weight and cannot alone drive matches.
COMMON_BACKGROUND_TOKENS: frozenset[str] = frozenset(
    {
        "http:method:GET",
        "http:method:HEAD",
        "http:method:POST",
        "http:path:/",
        "http:path:/favicon.ico",
        "http:path:/robots.txt",
        "http:status_class:2xx",
        "http:status_class:4xx",
        "http:ua:browser-mozilla",
        "ssh:user:root",
        "ssh:user:admin",
        "ssh:auth:failure",
        "db:stmt:select",
        "db:auth:failure",
        "db:auth:success",
        "db:executed:true",
        "db:executed:false",
    }
)


def _redact_text(value: str) -> str:
    """Apply HoneyTrace secret + synthetic honeytoken redaction safely without circular imports."""
    from app.services.evidence_service import redact_secrets

    cleaned = _SYNTHETIC_TOKEN_RE.sub("[REDACTED_HONEYTOKEN]", value)
    return redact_secrets(cleaned)


def _sanitize_text(value: object, *, max_length: int = 256) -> str | None:
    """Normalize whitespace/control chars, redact secrets/honeytokens, and bound length."""
    from app.services.evidence_service import sanitize_untrusted_text

    cleaned = sanitize_untrusted_text(value, max_length=max_length)
    if cleaned is None:
        return None
    if _SYNTHETIC_TOKEN_PREFIX in cleaned:
        cleaned = _SYNTHETIC_TOKEN_RE.sub("[REDACTED_HONEYTOKEN]", cleaned)
    return cleaned


def _contains_redacted_marker(value: str) -> bool:
    return "[REDACTED" in value


@dataclass(frozen=True)
class SimilarityWeights:
    """Configurable per-dimension weights for behavioral similarity scoring."""

    protocols: float = 0.15
    sequence_bigrams: float = 0.20
    http: float = 0.20
    ssh: float = 0.20
    database: float = 0.15
    temporal_cadence: float = 0.05
    rule_deception: float = 0.05

    def __post_init__(self) -> None:
        values = (
            self.protocols,
            self.sequence_bigrams,
            self.http,
            self.ssh,
            self.database,
            self.temporal_cadence,
            self.rule_deception,
        )
        if any(val < 0 for val in values):
            raise ValueError("Similarity weights must be non-negative.")
        if sum(values) <= 0:
            raise ValueError("At least one similarity weight must be > 0.")


@dataclass(frozen=True)
class SimilarityThresholds:
    """Configurable minimum-evidence gates, down-weighting, and confidence thresholds."""

    min_events: int = 3
    min_feature_tokens: int = 4
    low_score_threshold: float = 0.55
    medium_score_threshold: float = 0.70
    high_score_threshold: float = 0.85
    min_matching_dimensions_for_medium: int = 2
    min_matching_dimensions_for_high: int = 3
    common_token_weight: float = 0.25
    require_non_generic_overlap: bool = True

    def __post_init__(self) -> None:
        if self.min_events < 1 or self.min_feature_tokens < 1:
            raise ValueError("Minimum event and token gates must be >= 1.")
        if not (0.0 <= self.low_score_threshold <= self.medium_score_threshold <= self.high_score_threshold <= 1.0):
            raise ValueError("Confidence score thresholds must satisfy 0 <= low <= medium <= high <= 1.")
        if not (0.0 < self.common_token_weight <= 1.0):
            raise ValueError("common_token_weight must be in (0.0, 1.0].")


DEFAULT_SIMILARITY_WEIGHTS = SimilarityWeights()
DEFAULT_SIMILARITY_THRESHOLDS = SimilarityThresholds()


@dataclass(frozen=True)
class BehavioralFingerprint:
    """Deterministic, non-identifying behavioral summary of an event session/window."""

    fingerprint_version: str
    protocols: tuple[ProtocolName, ...]
    honeypot_order: tuple[str, ...]
    sequence_bigrams: tuple[str, ...]
    http_tokens: tuple[str, ...]
    ssh_tokens: tuple[str, ...]
    database_tokens: tuple[str, ...]
    temporal_tokens: tuple[str, ...]
    rule_deception_tokens: tuple[str, ...]
    event_count: int
    token_count: int
    honeytoken_triggered: bool
    first_seen: datetime | None
    last_seen: datetime | None
    signature_hash: str
    session_key: str | None = None

    def to_feature_vector(self) -> dict[str, list[str]]:
        """Return a JSON-serializable dictionary of behavioral dimensions (excluding IPs/secrets)."""
        return {
            "protocols": list(self.protocols),
            "sequence_bigrams": list(self.sequence_bigrams),
            "http": list(self.http_tokens),
            "ssh": list(self.ssh_tokens),
            "database": list(self.database_tokens),
            "temporal_cadence": list(self.temporal_tokens),
            "rule_deception": list(self.rule_deception_tokens),
        }


@dataclass(frozen=True)
class DimensionComparison:
    """Detailed comparison breakdown for a single behavioral feature dimension."""

    dimension: str
    weight: float
    similarity: float | None
    weighted_contribution: float
    status: DimensionStatus
    shared_tokens: tuple[str, ...]
    left_only_tokens: tuple[str, ...]
    right_only_tokens: tuple[str, ...]


@dataclass(frozen=True)
class SimilarityResult:
    """Explainable behavioral comparison output between two fingerprints."""

    comparable: bool
    similarity_score: float | None
    confidence: ConfidenceLevel
    potentially_related: bool
    generic_only_suppressed: bool
    matching_dimensions: tuple[str, ...]
    dimension_scores: tuple[DimensionComparison, ...]
    shared_patterns: tuple[str, ...]
    differences: tuple[str, ...]
    explanation: str
    disclaimer: str = SIMILARITY_DISCLAIMER


def _resolve_protocol(event: Any) -> ProtocolName:
    """Resolve originating protocol using trusted honeypot/event metadata before details."""
    raw_type = getattr(event, "event_type", None)
    raw_hp = getattr(event, "honeypot_id", None)
    raw_details = getattr(event, "details", None)

    event_type = raw_type.strip().lower() if isinstance(raw_type, str) else ""
    honeypot_id = raw_hp.strip().lower() if isinstance(raw_hp, str) else ""
    details = raw_details if isinstance(raw_details, dict) else {}

    if "ssh" in event_type or "ssh" in honeypot_id:
        return "ssh"
    if (
        event_type.startswith("db_")
        or "database" in event_type
        or "database" in honeypot_id
        or "db-decoy" in honeypot_id
    ):
        return "database"
    if _NON_HTTP_PROTOCOL_RE.search(event_type) or _NON_HTTP_PROTOCOL_RE.search(honeypot_id):
        return "unknown"
    if "http" in event_type or "web" in event_type or "http" in honeypot_id or "web" in honeypot_id:
        return "http"

    proto = details.get("protocol")
    if isinstance(proto, str):
        clean_proto = proto.strip().lower()
        if clean_proto in {"http", "https", "web"}:
            return "http"
        if clean_proto == "ssh":
            return "ssh"
        if clean_proto in {"database", "db", "sql", "postgres", "postgresql", "mysql"}:
            return "database"

    has_path = any(
        isinstance(details.get(k), str) and details.get(k, "").strip() for k in _HTTP_PATH_KEYS
    )
    has_http_meta = any(k in details for k in _HTTP_METADATA_KEYS)
    if has_path and has_http_meta:
        return "http"
    return "unknown"


def _normalize_http_path(raw_path: str) -> str | None:
    """Extract URL path only (no query values/fragments), normalize IDs, and redact secrets."""
    parsed = urlsplit(raw_path.strip())
    path_only = (parsed.path or "/") if parsed.netloc else parsed.path
    if not path_only:
        return None
    sanitized = _sanitize_text(path_only, max_length=120)
    if sanitized is None:
        return None
    if _contains_redacted_marker(sanitized):
        return None

    normalized = sanitized.lower()
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    normalized = _MULTI_SLASH_RE.sub("/", normalized)
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    normalized = _UUID_SEGMENT_RE.sub("/{uuid}", normalized)
    normalized = _LONG_HEX_SEGMENT_RE.sub("/{hex}", normalized)
    normalized = _NUMERIC_SEGMENT_RE.sub("/{id}", normalized)
    return normalized


def _classify_user_agent(raw_ua: object) -> str | None:
    clean_ua = _sanitize_text(raw_ua, max_length=160)
    if clean_ua is None:
        return None
    if _contains_redacted_marker(clean_ua):
        return "redacted"
    lowered = clean_ua.lower()
    for needle, family in _UA_KNOWN_FAMILIES:
        if needle in lowered:
            return family
    first_product = lowered.split("/", 1)[0].split(" ", 1)[0].strip()
    if _SAFE_UA_PRODUCT_RE.fullmatch(first_product):
        return first_product
    return "custom"


def _is_sensitive_http_path(path: str) -> bool:
    return any(
        path == target or path.startswith(f"{target}/") or path.startswith(f"{target}.")
        for target in SENSITIVE_HTTP_PATHS
    )


def _extract_http_features(
    event: Any,
    details: dict[str, Any],
    http_tokens: set[str],
    unusual_paths: set[str],
) -> str:
    """Extract safe HTTP behavior tokens and return the coarse HTTP timeline action."""
    raw_method = (
        details.get("method") if details.get("method") is not None else details.get("http_method")
    )
    clean_method = _sanitize_text(raw_method, max_length=16)
    if clean_method and clean_method.isalpha():
        http_tokens.add(f"http:method:{clean_method.upper()}")

    raw_status = (
        details.get("status_code")
        if details.get("status_code") is not None
        else details.get("http_status")
    )
    status_code: int | None = None
    if isinstance(raw_status, int) and not isinstance(raw_status, bool) and 100 <= raw_status <= 599:
        status_code = raw_status
        http_tokens.add(f"http:status_class:{status_code // 100}xx")

    raw_path: str | None = None
    for key in _HTTP_PATH_KEYS:
        candidate = details.get(key)
        if isinstance(candidate, str) and candidate.strip():
            raw_path = candidate.strip()
            break

    normalized_path: str | None = None
    if raw_path is not None:
        parsed = urlsplit(raw_path)
        # Extract query parameter NAMES only; never store query values.
        if parsed.query:
            for q_name, _ in parse_qsl(parsed.query, keep_blank_values=True):
                clean_q = _sanitize_text(q_name, max_length=48)
                if clean_q and not _contains_redacted_marker(clean_q):
                    http_tokens.add(f"http:qparam:{clean_q.lower()}")
                elif clean_q and _contains_redacted_marker(clean_q):
                    http_tokens.add("http:qparam_redacted")

        path_candidate = (parsed.path or "/") if parsed.netloc else parsed.path
        clean_raw_path = _sanitize_text(path_candidate, max_length=160)
        if clean_raw_path and _contains_redacted_marker(clean_raw_path):
            http_tokens.add("http:path_contains_redacted")
        normalized_path = _normalize_http_path(raw_path)
        if normalized_path is not None:
            http_tokens.add(f"http:path:{normalized_path}")

    raw_qnames = details.get("query_param_names")
    if isinstance(raw_qnames, list):
        for item in raw_qnames[:25]:
            clean_name = _sanitize_text(item, max_length=48)
            if clean_name and not _contains_redacted_marker(clean_name):
                http_tokens.add(f"http:qparam:{clean_name.lower()}")

    raw_qdict = details.get("query_params")
    if isinstance(raw_qdict, dict):
        for key in list(raw_qdict.keys())[:25]:
            clean_name = _sanitize_text(key, max_length=48)
            if clean_name and not _contains_redacted_marker(clean_name):
                http_tokens.add(f"http:qparam:{clean_name.lower()}")

    ua_family = _classify_user_agent(details.get("user_agent"))
    if ua_family is not None:
        http_tokens.add(f"http:ua:{ua_family}")

    sensitive = normalized_path is not None and _is_sensitive_http_path(normalized_path)
    if sensitive:
        http_tokens.add("http:pattern:sensitive_path")

    explicit_unusual = details.get("is_unusual")
    if explicit_unusual is None:
        explicit_unusual = details.get("unusual")
    is_unusual = False
    if isinstance(explicit_unusual, bool):
        is_unusual = explicit_unusual
    elif status_code == 404:
        is_unusual = True
    elif normalized_path is not None:
        is_unusual = normalized_path not in NORMAL_HTTP_PATHS and not normalized_path.startswith(
            ("/static/", "/assets/")
        )

    if is_unusual:
        http_tokens.add("http:pattern:unusual_path")
        if normalized_path is not None:
            unusual_paths.add(normalized_path)

    if sensitive:
        return "http:sensitive"
    if is_unusual:
        return "http:scan"
    return "http:request"


def _extract_safe_identifier(value: object, *, max_length: int = 32) -> tuple[str | None, bool]:
    """Return (clean_identifier, had_redaction_marker) discarding secrets/arguments."""
    cleaned = _sanitize_text(value, max_length=max_length + 32)
    if cleaned is None:
        return None, False
    if _contains_redacted_marker(cleaned):
        return None, True
    candidate = cleaned.lower()
    if len(candidate) > max_length or not _SAFE_IDENT_RE.fullmatch(candidate):
        return None, False
    return candidate, False


def _extract_ssh_features(
    event: Any,
    details: dict[str, Any],
    ssh_tokens: set[str],
    auth_sequence: list[str],
) -> str:
    """Extract safe SSH username, auth outcome, command-verb, and metacharacter tokens."""
    event_type = (
        getattr(event, "event_type", "").strip().lower()
        if isinstance(getattr(event, "event_type", None), str)
        else ""
    )

    username, user_redacted = _extract_safe_identifier(details.get("username"), max_length=32)
    if user_redacted:
        ssh_tokens.add("ssh:user_redacted")
    elif username is not None:
        ssh_tokens.add(f"ssh:user:{username}")

    raw_outcome = details.get("auth_outcome")
    outcome_norm: str | None = None
    if isinstance(raw_outcome, str):
        lowered_outcome = raw_outcome.strip().lower()
        if lowered_outcome in {"failure", "failed", "denied", "rejected"}:
            outcome_norm = "failure"
        elif lowered_outcome in {"success", "succeeded", "accepted"}:
            outcome_norm = "success"
    if outcome_norm is not None:
        ssh_tokens.add(f"ssh:auth:{outcome_norm}")
        auth_sequence.append(outcome_norm)

    raw_cmd = details.get("command")
    has_suspicious_cmd = False
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        redacted_cmd = _redact_text(raw_cmd.strip())
        for token, label in _SSH_META_MAP:
            if token in raw_cmd:
                ssh_tokens.add(label)
                has_suspicious_cmd = True

        # Extract ONLY base command verbs per segment; drop all command arguments/secrets.
        for segment in _SSH_SEGMENT_SPLIT_RE.split(redacted_cmd):
            seg_clean = segment.strip()
            if not seg_clean:
                continue
            first_word = seg_clean.split()[0]
            if _contains_redacted_marker(first_word):
                ssh_tokens.add("ssh:cmd_redacted")
                has_suspicious_cmd = True
                continue
            verb_raw = first_word.rsplit("/", 1)[-1].lower()
            if _SAFE_IDENT_RE.fullmatch(verb_raw) and len(verb_raw) <= 32:
                ssh_tokens.add(f"ssh:cmd_verb:{verb_raw}")
                if verb_raw not in ALLOWED_SSH_COMMANDS:
                    has_suspicious_cmd = True
                if verb_raw in _SSH_DOWNLOAD_VERBS:
                    ssh_tokens.add("ssh:pattern:download_attempt")
                if verb_raw in _SSH_ENUM_VERBS:
                    ssh_tokens.add("ssh:pattern:system_enum")
                if verb_raw in _SSH_PERSIST_VERBS:
                    ssh_tokens.add("ssh:pattern:privilege_or_persistence")

        if any(meta in raw_cmd for meta in SSH_SHELL_METACHARACTERS):
            has_suspicious_cmd = True
        if has_suspicious_cmd:
            ssh_tokens.add("ssh:pattern:suspicious_command")

    if outcome_norm == "failure" or (event_type == "ssh_auth_attempt" and outcome_norm is None):
        return "ssh:auth_fail"
    if outcome_norm == "success":
        return "ssh:auth_success"
    if has_suspicious_cmd:
        return "ssh:command_suspicious"
    if event_type == "ssh_command" or isinstance(raw_cmd, str):
        return "ssh:command"
    return "ssh:session"


def _extract_database_features(
    event: Any,
    details: dict[str, Any],
    db_tokens: set[str],
) -> str:
    """Extract SQL structural statement/target/auth tokens without persisting raw SQL literals."""
    username, user_redacted = _extract_safe_identifier(details.get("username"), max_length=32)
    if user_redacted:
        db_tokens.add("db:user_redacted")
    elif username is not None:
        db_tokens.add(f"db:user:{username}")

    raw_db = details.get("database") if details.get("database") is not None else details.get("db_name")
    db_name, db_redacted = _extract_safe_identifier(raw_db, max_length=32)
    if db_redacted:
        db_tokens.add("db:target_db_redacted")
    elif db_name is not None:
        db_tokens.add(f"db:target_db:{db_name}")

    raw_outcome = details.get("auth_outcome")
    if isinstance(raw_outcome, str):
        lowered_outcome = raw_outcome.strip().lower()
        if lowered_outcome in {"failure", "failed", "denied", "rejected"}:
            db_tokens.add("db:auth:failure")
        elif lowered_outcome in {"success", "succeeded", "accepted"}:
            db_tokens.add("db:auth:success")

    executed = details.get("executed")
    if isinstance(executed, bool):
        db_tokens.add(f"db:executed:{str(executed).lower()}")

    raw_query = details.get("query")
    is_destructive = False
    is_sensitive = False
    if isinstance(raw_query, str) and raw_query.strip():
        # Redact credentials first and strip literals so no SQL payload data enters tokens.
        skeleton = _redact_text(raw_query)
        if _contains_redacted_marker(skeleton):
            db_tokens.add("db:query_contained_redacted")
        skeleton = _SQL_STRING_LITERAL_RE.sub(" '' ", skeleton)
        skeleton = _SQL_NUMERIC_LITERAL_RE.sub(" 0 ", skeleton)

        for verb_label, verb_pattern in _SQL_VERB_PATTERNS:
            if verb_pattern.search(skeleton):
                db_tokens.add(f"db:stmt:{verb_label}")

        if _SQL_UNION_RE.search(skeleton):
            db_tokens.add("db:stmt:union_select")
            db_tokens.add("db:pattern:injection_probe")
            is_destructive = True
        if _SQL_DROP_RE.search(skeleton):
            db_tokens.add("db:stmt:drop")
            db_tokens.add("db:pattern:destructive_sql")
            is_destructive = True
        if _SQL_DELETE_RE.search(skeleton):
            db_tokens.add("db:stmt:delete")
            db_tokens.add("db:pattern:destructive_sql")
            is_destructive = True
        if _SQL_TRUNCATE_RE.search(skeleton):
            db_tokens.add("db:stmt:truncate")
            db_tokens.add("db:pattern:destructive_sql")
            is_destructive = True
        if _SQL_STACKED_RE.search(skeleton) or _SQL_TAUTOLOGY_RE.search(skeleton):
            db_tokens.add("db:pattern:injection_probe")

        for table_match in _SQL_SENSITIVE_TABLE_RE.finditer(skeleton):
            db_tokens.add(f"db:table_cat:{table_match.group(1).lower()}")
            db_tokens.add("db:pattern:sensitive_table_access")
            is_sensitive = True

        for catalog_match in _SQL_SYSTEM_CATALOG_RE.finditer(skeleton):
            db_tokens.add(f"db:catalog:{catalog_match.group(1).lower()}")
            db_tokens.add("db:pattern:system_catalog_enum")
            is_sensitive = True

    if is_destructive:
        return "database:destructive"
    if is_sensitive:
        return "database:sensitive_query"
    if isinstance(raw_query, str) and raw_query.strip():
        return "database:query"
    return "database:auth"


def _bucket_temporal_features(timestamps: list[datetime]) -> tuple[str, ...]:
    """Bucket inter-event median interval and total duration without keeping raw timestamps."""
    if len(timestamps) < 2:
        return ()
    deltas = sorted(
        max(0.0, (timestamps[i + 1] - timestamps[i]).total_seconds())
        for i in range(len(timestamps) - 1)
    )
    mid = len(deltas) // 2
    median_delta = deltas[mid] if len(deltas) % 2 == 1 else (deltas[mid - 1] + deltas[mid]) / 2.0

    if median_delta < 2.0:
        cadence_token = "cadence:burst_lt_2s"
    elif median_delta < 15.0:
        cadence_token = "cadence:fast_2_15s"
    elif median_delta < 60.0:
        cadence_token = "cadence:moderate_15_60s"
    else:
        cadence_token = "cadence:slow_ge_60s"

    total_span = max(0.0, (timestamps[-1] - timestamps[0]).total_seconds())
    if total_span < 60.0:
        duration_token = "duration:lt_1m"
    elif total_span < 300.0:
        duration_token = "duration:1_5m"
    elif total_span < 1800.0:
        duration_token = "duration:5_30m"
    else:
        duration_token = "duration:ge_30m"

    return (cadence_token, duration_token)


def _compute_signature_hash(feature_vector: dict[str, list[str]]) -> str:
    canonical_json = json.dumps(feature_vector, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def extract_behavioral_fingerprint(
    events: Sequence[Any],
    *,
    alerts: Sequence[Any] = (),
    session_key: str | None = None,
    honeytoken_triggered: bool = False,
) -> BehavioralFingerprint:
    """Build a deterministic, secret-free BehavioralFingerprint from events and alerts.

    Source IP addresses are never incorporated into behavioral features or signature hashes.
    """
    valid_events = [
        ev for ev in events if ev is not None and isinstance(getattr(ev, "timestamp_utc", None), datetime)
    ]
    sorted_events = sorted(
        valid_events,
        key=lambda ev: (ev.timestamp_utc, str(getattr(ev, "event_id", ""))),
    )

    protocols_found: set[ProtocolName] = set()
    honeypot_order: list[str] = []
    action_timeline: list[str] = []
    http_tokens: set[str] = set()
    ssh_tokens: set[str] = set()
    database_tokens: set[str] = set()
    unusual_http_paths: set[str] = set()
    ssh_auth_sequence: list[str] = []
    timestamps: list[datetime] = []

    for ev in sorted_events:
        timestamps.append(ev.timestamp_utc)
        protocol = _resolve_protocol(ev)
        protocols_found.add(protocol)

        clean_hp = _sanitize_text(getattr(ev, "honeypot_id", None), max_length=64)
        if clean_hp and not _contains_redacted_marker(clean_hp):
            if not honeypot_order or honeypot_order[-1] != clean_hp:
                honeypot_order.append(clean_hp)

        raw_details = getattr(ev, "details", None)
        details = raw_details if isinstance(raw_details, dict) else {}

        if protocol == "http":
            action = _extract_http_features(ev, details, http_tokens, unusual_http_paths)
        elif protocol == "ssh":
            action = _extract_ssh_features(ev, details, ssh_tokens, ssh_auth_sequence)
        elif protocol == "database":
            action = _extract_database_features(ev, details, database_tokens)
        else:
            action = "unknown:event"

        action_timeline.append(action)

    # Multi-event aggregates (derived strictly from observed protocol telemetry)
    if len(unusual_http_paths) >= 5:
        http_tokens.add("http:pattern:path_scanning_burst")

    ssh_failures = sum(1 for item in ssh_auth_sequence if item == "failure")
    if ssh_failures >= 3:
        ssh_tokens.add("ssh:pattern:repeated_auth_failure")
    if "failure" in ssh_auth_sequence and "success" in ssh_auth_sequence:
        first_fail = ssh_auth_sequence.index("failure")
        if "success" in ssh_auth_sequence[first_fail + 1 :]:
            ssh_tokens.add("ssh:pattern:auth_fail_then_success")

    # Compress consecutive identical states to isolate behavioral transitions.
    compressed_actions: list[str] = []
    for act in action_timeline:
        if not compressed_actions or compressed_actions[-1] != act:
            compressed_actions.append(act)

    bigrams: set[str] = set()
    for idx in range(len(compressed_actions) - 1):
        bigrams.add(f"{compressed_actions[idx]}->{compressed_actions[idx + 1]}")

    # Protocol-level transition bigrams ensure sequence correlation across varied path/command rules.
    compressed_protos: list[str] = []
    for act in compressed_actions:
        proto = act.split(":", 1)[0]
        if not compressed_protos or compressed_protos[-1] != proto:
            compressed_protos.append(proto)
    for idx in range(len(compressed_protos) - 1):
        bigrams.add(f"{compressed_protos[idx]}->{compressed_protos[idx + 1]}")

    known_protocols = sorted(p for p in protocols_found if p != "unknown")
    final_protocols: tuple[ProtocolName, ...] = (
        tuple(known_protocols) if known_protocols else (("unknown",) if protocols_found else ())
    )

    temporal_tokens = _bucket_temporal_features(timestamps)

    # Verified alert & deception metadata only (never trust raw event.details for rule/MITRE tags).
    rule_deception_tokens: set[str] = set()
    htk_detected = honeytoken_triggered
    for alert in alerts:
        raw_rule_id = getattr(alert, "rule_id", None)
        if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
            continue
        norm_rule = raw_rule_id.strip().upper()
        if not _SAFE_IDENT_RE.fullmatch(norm_rule.lower()) or len(norm_rule) > 32:
            continue
        rule_deception_tokens.add(f"rule:{norm_rule}")
        for mapping in get_rule_mitre_mappings(norm_rule):
            rule_deception_tokens.add(f"mitre:{mapping.technique_id}")
        if norm_rule == "HTK001":
            htk_detected = True

    if htk_detected:
        rule_deception_tokens.add("deception:honeytoken_triggered")

    sorted_bigrams = tuple(sorted(bigrams))
    sorted_http = tuple(sorted(http_tokens))
    sorted_ssh = tuple(sorted(ssh_tokens))
    sorted_db = tuple(sorted(database_tokens))
    sorted_rule_dec = tuple(sorted(rule_deception_tokens))

    feature_vector = {
        "protocols": list(final_protocols),
        "sequence_bigrams": list(sorted_bigrams),
        "http": list(sorted_http),
        "ssh": list(sorted_ssh),
        "database": list(sorted_db),
        "temporal_cadence": list(temporal_tokens),
        "rule_deception": list(sorted_rule_dec),
    }
    signature_hash = _compute_signature_hash(feature_vector)

    total_tokens = (
        len(final_protocols)
        + len(sorted_bigrams)
        + len(sorted_http)
        + len(sorted_ssh)
        + len(sorted_db)
        + len(temporal_tokens)
        + len(sorted_rule_dec)
    )

    return BehavioralFingerprint(
        fingerprint_version=DEFAULT_FINGERPRINT_VERSION,
        protocols=final_protocols,
        honeypot_order=tuple(honeypot_order),
        sequence_bigrams=sorted_bigrams,
        http_tokens=sorted_http,
        ssh_tokens=sorted_ssh,
        database_tokens=sorted_db,
        temporal_tokens=temporal_tokens,
        rule_deception_tokens=sorted_rule_dec,
        event_count=len(sorted_events),
        token_count=total_tokens,
        honeytoken_triggered=htk_detected,
        first_seen=timestamps[0] if timestamps else None,
        last_seen=timestamps[-1] if timestamps else None,
        signature_hash=signature_hash,
        session_key=session_key,
    )


def _token_weight(token: str, common_token_weight: float) -> float:
    return common_token_weight if token in COMMON_BACKGROUND_TOKENS else 1.0


def _weighted_jaccard(
    left_tokens: tuple[str, ...],
    right_tokens: tuple[str, ...],
    *,
    common_token_weight: float,
) -> float:
    left_set = set(left_tokens)
    right_set = set(right_tokens)
    union = left_set | right_set
    if not union:
        return 0.0
    intersection = left_set & right_set
    numerator = sum(_token_weight(tok, common_token_weight) for tok in intersection)
    denominator = sum(_token_weight(tok, common_token_weight) for tok in union)
    return numerator / denominator if denominator > 0 else 0.0


def _is_informative_token(token: str) -> bool:
    return token not in COMMON_BACKGROUND_TOKENS


def compare_fingerprints(
    left: BehavioralFingerprint,
    right: BehavioralFingerprint,
    *,
    weights: SimilarityWeights | None = None,
    thresholds: SimilarityThresholds | None = None,
) -> SimilarityResult:
    """Compare two BehavioralFingerprints with weighted Jaccard similarity and explanations."""
    active_weights = weights or DEFAULT_SIMILARITY_WEIGHTS
    active_thresholds = thresholds or DEFAULT_SIMILARITY_THRESHOLDS

    if (
        left.event_count < active_thresholds.min_events
        or right.event_count < active_thresholds.min_events
        or left.token_count < active_thresholds.min_feature_tokens
        or right.token_count < active_thresholds.min_feature_tokens
    ):
        return SimilarityResult(
            comparable=False,
            similarity_score=None,
            confidence="insufficient_evidence",
            potentially_related=False,
            generic_only_suppressed=False,
            matching_dimensions=(),
            dimension_scores=(),
            shared_patterns=(),
            differences=(
                f"Insufficient behavioral evidence (minimum {active_thresholds.min_events} events "
                f"and {active_thresholds.min_feature_tokens} feature tokens required per session).",
            ),
            explanation=(
                "Comparison skipped due to insufficient behavioral evidence; no similarity "
                "score assigned. " + SIMILARITY_DISCLAIMER
            ),
        )

    dimensions_spec: tuple[tuple[str, float, tuple[str, ...], tuple[str, ...], bool], ...] = (
        ("protocols", active_weights.protocols, left.protocols, right.protocols, False),
        (
            "sequence_bigrams",
            active_weights.sequence_bigrams,
            left.sequence_bigrams,
            right.sequence_bigrams,
            True,
        ),
        ("http", active_weights.http, left.http_tokens, right.http_tokens, True),
        ("ssh", active_weights.ssh, left.ssh_tokens, right.ssh_tokens, True),
        ("database", active_weights.database, left.database_tokens, right.database_tokens, True),
        (
            "temporal_cadence",
            active_weights.temporal_cadence,
            left.temporal_tokens,
            right.temporal_tokens,
            False,
        ),
        (
            "rule_deception",
            active_weights.rule_deception,
            left.rule_deception_tokens,
            right.rule_deception_tokens,
            True,
        ),
    )

    dim_results: list[DimensionComparison] = []
    weighted_sum = 0.0
    active_weight_total = 0.0
    matching_dims: list[str] = []
    shared_all: list[str] = []
    differences: list[str] = []
    informative_shared_count = 0

    for dim_name, weight, left_vals, right_vals, counts_for_informative in dimensions_spec:
        left_set = set(left_vals)
        right_set = set(right_vals)

        if not left_set and not right_set:
            dim_results.append(
                DimensionComparison(
                    dimension=dim_name,
                    weight=weight,
                    similarity=None,
                    weighted_contribution=0.0,
                    status="not_applicable",
                    shared_tokens=(),
                    left_only_tokens=(),
                    right_only_tokens=(),
                )
            )
            continue

        if (not left_set or not right_set) and dim_name in {"http", "ssh", "database", "sequence_bigrams", "temporal_cadence", "rule_deception"}:
            # One-sided presence penalizes partial protocol coverage in the denominator.
            active_weight_total += weight
            left_only = tuple(sorted(left_set))
            right_only = tuple(sorted(right_set))
            side_label = "first session only" if left_set else "second session only"
            differences.append(f"{dim_name}: present in {side_label}")
            dim_results.append(
                DimensionComparison(
                    dimension=dim_name,
                    weight=weight,
                    similarity=0.0,
                    weighted_contribution=0.0,
                    status="one_sided",
                    shared_tokens=(),
                    left_only_tokens=left_only,
                    right_only_tokens=right_only,
                )
            )
            continue

        sim = _weighted_jaccard(
            left_vals,
            right_vals,
            common_token_weight=active_thresholds.common_token_weight,
        )
        contribution = weight * sim
        weighted_sum += contribution
        active_weight_total += weight

        shared = tuple(sorted(left_set & right_set))
        left_only = tuple(sorted(left_set - right_set))
        right_only = tuple(sorted(right_set - left_set))

        if shared:
            matching_dims.append(dim_name)
            shared_all.extend(shared)
            if counts_for_informative:
                informative_shared_count += sum(
                    1 for tok in shared if _is_informative_token(tok)
                )

        if left_only or right_only:
            differences.append(
                f"{dim_name}: +{len(left_only)} left-only / +{len(right_only)} right-only tokens"
            )

        dim_results.append(
            DimensionComparison(
                dimension=dim_name,
                weight=weight,
                similarity=round(sim, 4),
                weighted_contribution=round(contribution, 4),
                status="comparable",
                shared_tokens=shared,
                left_only_tokens=left_only,
                right_only_tokens=right_only,
            )
        )

    raw_score = (weighted_sum / active_weight_total) if active_weight_total > 0 else 0.0
    score = round(min(1.0, max(0.0, raw_score)), 4)

    generic_only_suppressed = (
        active_thresholds.require_non_generic_overlap and informative_shared_count == 0
    )

    if generic_only_suppressed:
        confidence: ConfidenceLevel = "low"
        potentially_related = False
        effective_score = round(min(score, 0.25), 4)
    else:
        effective_score = score
        if (
            effective_score >= active_thresholds.high_score_threshold
            and len(matching_dims) >= active_thresholds.min_matching_dimensions_for_high
        ):
            confidence = "high"
        elif (
            effective_score >= active_thresholds.medium_score_threshold
            and len(matching_dims) >= active_thresholds.min_matching_dimensions_for_medium
        ):
            confidence = "medium"
        else:
            confidence = "low"
        potentially_related = effective_score >= active_thresholds.low_score_threshold

    if generic_only_suppressed:
        explanation = (
            f"Raw overlap ({score:.2%}) consisted exclusively of common background tokens with no "
            f"distinctive shared behavioral patterns; suppressed as unrelated noise "
            f"(effective score {effective_score:.2%}, confidence: {confidence}). "
            + SIMILARITY_DISCLAIMER
        )
    else:
        dims_str = ", ".join(matching_dims) if matching_dims else "none"
        explanation = (
            f"Behavioral similarity score {effective_score:.2%} ({confidence} confidence) across "
            f"matching dimensions [{dims_str}] with {len(shared_all)} shared pattern(s). "
            + SIMILARITY_DISCLAIMER
        )

    return SimilarityResult(
        comparable=True,
        similarity_score=effective_score,
        confidence=confidence,
        potentially_related=potentially_related,
        generic_only_suppressed=generic_only_suppressed,
        matching_dimensions=tuple(matching_dims),
        dimension_scores=tuple(dim_results),
        shared_patterns=tuple(shared_all),
        differences=tuple(differences),
        explanation=explanation,
    )


__all__ = [
    "COMMON_BACKGROUND_TOKENS",
    "ConfidenceLevel",
    "DEFAULT_FINGERPRINT_VERSION",
    "DEFAULT_SIMILARITY_THRESHOLDS",
    "DEFAULT_SIMILARITY_WEIGHTS",
    "DimensionComparison",
    "DimensionStatus",
    "ProtocolName",
    "SIMILARITY_DISCLAIMER",
    "SimilarityResult",
    "SimilarityThresholds",
    "SimilarityWeights",
    "BehavioralFingerprint",
    "compare_fingerprints",
    "extract_behavioral_fingerprint",
]
