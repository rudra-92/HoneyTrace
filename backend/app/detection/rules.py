"""Rule definitions and structured output types for the HoneyTrace detection engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID

DetectionSeverity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class DetectionRule:
    """Immutable definition of a rule-based detection signature."""

    rule_id: str
    title: str
    description: str
    severity: DetectionSeverity


@dataclass(frozen=True)
class DetectionResult:
    """Structured output returned when a detection rule matches stored events."""

    rule_id: str
    title: str
    description: str
    severity: DetectionSeverity
    honeypot_id: str
    source_ip: str | None
    supporting_event_ids: tuple[UUID, ...]
    first_seen: datetime
    last_seen: datetime
    alert_id: UUID | None = field(default=None)


RULE_D001 = DetectionRule(
    rule_id="D001",
    title="Sensitive Path Access",
    description="HTTP request targeted a sensitive administrative, backup, or configuration path.",
    severity="medium",
)

RULE_D002 = DetectionRule(
    rule_id="D002",
    title="HTTP Path Scanning",
    description="Multiple unusual HTTP paths requested from the same source IP within 60 seconds.",
    severity="high",
)

RULE_S001 = DetectionRule(
    rule_id="S001",
    title="Repeated SSH Authentication Failures",
    description="Multiple failed SSH authentication attempts observed from the same source IP within 60 seconds.",
    severity="high",
)

RULE_S002 = DetectionRule(
    rule_id="S002",
    title="Unusual SSH Command Attempt",
    description="Disallowed or suspicious shell command attempted during an SSH decoy session.",
    severity="medium",
)

RULE_DB001 = DetectionRule(
    rule_id="DB001",
    title="Sensitive Database Query Attempt",
    description="SQL query targeted sensitive tables or database system catalogs.",
    severity="medium",
)

RULE_DB002 = DetectionRule(
    rule_id="DB002",
    title="Destructive Database Query Attempt",
    description="Destructive SQL operation or UNION injection pattern detected in query input.",
    severity="high",
)

RULE_HTK001 = DetectionRule(
    rule_id="HTK001",
    title="Honeytoken Interaction Detected",
    description="Interaction with a registered synthetic honeytoken detected on a HoneyTrace sensor.",
    severity="critical",
)

# Phase B — Expanded HTTP rules
RULE_D003 = DetectionRule(
    rule_id="D003",
    title="Repeated HTTP Authentication Probing",
    description="Multiple HTTP requests targeted authentication endpoints from the same source IP within 60 seconds.",
    severity="medium",
)

RULE_D004 = DetectionRule(
    rule_id="D004",
    title="API Endpoint Enumeration",
    description="Multiple distinct API endpoints were requested from the same source IP within 60 seconds.",
    severity="medium",
)

RULE_D005 = DetectionRule(
    rule_id="D005",
    title="Configuration File Discovery",
    description="HTTP request targeted a configuration, backup, or environment metadata file path.",
    severity="medium",
)

RULE_D006 = DetectionRule(
    rule_id="D006",
    title="Directory Traversal Pattern",
    description="HTTP request path contained path-traversal sequences or sensitive OS file targets.",
    severity="high",
)

RULE_D007 = DetectionRule(
    rule_id="D007",
    title="Suspicious HTTP Method Usage",
    description="Unusual or high-risk HTTP method was used against the HTTP honeypot.",
    severity="medium",
)

RULE_D008 = DetectionRule(
    rule_id="D008",
    title="Suspicious Scanner User-Agent",
    description="HTTP request User-Agent matched a known security scanner or automated probing tool.",
    severity="low",
)

RULE_D009 = DetectionRule(
    rule_id="D009",
    title="HTTP SQL Injection Pattern",
    description="HTTP request path or query indicators contained SQL injection test patterns.",
    severity="high",
)

RULE_D010 = DetectionRule(
    rule_id="D010",
    title="HTTP XSS Pattern",
    description="HTTP request path or query indicators contained inert cross-site scripting patterns.",
    severity="high",
)

# Phase B — Expanded SSH rules
RULE_S003 = DetectionRule(
    rule_id="S003",
    title="SSH Username Enumeration",
    description="Multiple distinct usernames were attempted against the SSH decoy from one source IP within 60 seconds.",
    severity="medium",
)

RULE_S004 = DetectionRule(
    rule_id="S004",
    title="SSH Privilege Escalation Probing",
    description="Command string submitted to the SSH decoy resembled a privilege escalation attempt.",
    severity="high",
)

RULE_S005 = DetectionRule(
    rule_id="S005",
    title="SSH Reconnaissance Command Sequence",
    description="Multiple distinct system-discovery commands were issued in an SSH decoy session within 60 seconds.",
    severity="low",
)

# Phase B — Expanded Database rules
RULE_DB003 = DetectionRule(
    rule_id="DB003",
    title="Database Schema Enumeration",
    description="Simulated SQL query attempted to enumerate database names, schemas, or table metadata.",
    severity="medium",
)

RULE_DB004 = DetectionRule(
    rule_id="DB004",
    title="Database Privilege Escalation Attempt",
    description="Simulated SQL query contained privilege or role manipulation statements.",
    severity="high",
)

RULE_DB005 = DetectionRule(
    rule_id="DB005",
    title="Bulk Data Extraction Pattern",
    description="Simulated SQL query matched bulk extraction or export patterns (large LIMIT, COPY, OUTFILE).",
    severity="high",
)

SENSITIVE_HTTP_PATHS: tuple[str, ...] = (
    "/admin",
    "/backup",
    "/api/config",
    "/.env",
    "/.git",
    "/wp-admin",
    "/phpmyadmin",
    "/server-status",
)

HTTP_AUTH_PATHS: frozenset[str] = frozenset(
    {"/login", "/signin", "/auth", "/api/login", "/api/auth", "/wp-login.php"}
)
HTTP_AUTH_PROBE_THRESHOLD: int = 3
HTTP_API_ENUM_THRESHOLD: int = 3
HTTP_CONFIG_FILE_PATTERNS: tuple[str, ...] = (
    "config.bak",
    "config.json",
    "config.yaml",
    "config.yml",
    "settings.py",
    "web.config",
    "docker-compose.yml",
    "docker-compose.yaml",
    ".htpasswd",
    ".htaccess",
    "application.properties",
    "appsettings.json",
    "secrets.json",
    "credentials.json",
)
SUSPICIOUS_HTTP_METHODS: frozenset[str] = frozenset(
    {
        "TRACE",
        "TRACK",
        "CONNECT",
        "DEBUG",
        "PROPFIND",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "PUT",
        "DELETE",
    }
)
SCANNER_USER_AGENT_TOKENS: tuple[str, ...] = (
    "sqlmap",
    "nikto",
    "nmap",
    "nuclei",
    "gobuster",
    "dirbuster",
    "wfuzz",
    "ffuf",
    "masscan",
    "zgrab",
    "acunetix",
    "burpsuite",
)

NORMAL_HTTP_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/index.html",
        "/home",
        "/about",
        "/contact",
        "/health",
        "/api/health",
        "/favicon.ico",
        "/robots.txt",
    }
)

HTTP_SCAN_THRESHOLD: int = 10
HTTP_SCAN_WINDOW_SECONDS: int = 60

SSH_AUTH_FAILURE_THRESHOLD: int = 3
SSH_AUTH_FAILURE_WINDOW_SECONDS: int = 60
SSH_USERNAME_ENUM_THRESHOLD: int = 3
SSH_RECON_SEQUENCE_THRESHOLD: int = 3
SSH_RECON_COMMANDS: frozenset[str] = frozenset(
    {"whoami", "id", "uname", "hostname", "pwd", "ls", "ifconfig", "ip", "env", "ps"}
)
ALLOWED_SSH_COMMANDS: frozenset[str] = frozenset(
    {"whoami", "pwd", "ls", "uname", "id", "help", "exit"}
)
SSH_SHELL_METACHARACTERS: tuple[str, ...] = (";", "|", "&", "`", "$(", ">", "<")
