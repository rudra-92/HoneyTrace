"""Loopback-only Multi-Vector Attack Simulation Runner (HTTP, SSH, Database decoys).

Safety invariants:
- Targets are strictly pinned to loopback (127.0.0.1) decoy ports:
  - HTTP honeypot:   127.0.0.1:8001
  - SSH decoy:       127.0.0.1:2222 (via asyncssh; never runs host commands)
  - Database decoy:  127.0.0.1:8002 (simulation_no_real_db; never connects to PostgreSQL)
- Captures real decoy responses and real errors; never fabricates success.
- Stores bounded in-memory execution history without mutating existing events, alerts,
  incidents, or AI investigation reports.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.models.incident import Incident
from app.schemas.demo import (
    ExecutionStatus,
    ScenarioActionOutcome,
    ScenarioExecutionResult,
    ScenarioProtocol,
    ScenarioSeverity,
    SimulationRunSummary,
    SimulationScenarioDefinition,
)

HTTP_DECOY_HOST = "127.0.0.1"
HTTP_DECOY_PORT = 8001
SSH_DECOY_HOST = "127.0.0.1"
SSH_DECOY_PORT = 2222
DB_DECOY_HOST = "127.0.0.1"
DB_DECOY_PORT = 8002

ALLOWED_DECOY_TARGETS: frozenset[tuple[str, int]] = frozenset(
    {
        (HTTP_DECOY_HOST, HTTP_DECOY_PORT),
        (SSH_DECOY_HOST, SSH_DECOY_PORT),
        (DB_DECOY_HOST, DB_DECOY_PORT),
    }
)

# Fictional decoy credentials documented in ssh-decoy/app/ssh_server.py (never real creds).
_DECOY_SSH_USER = "analyst"
_DECOY_SSH_PASS = "honeytrace-demo"

_HISTORY_LOCK = Lock()
_EXECUTION_HISTORY: deque[SimulationRunSummary] = deque(maxlen=100)


class SimulationSafetyError(ValueError):
    """Raised when a target violates HoneyTrace's strict loopback-only safety rules."""


class UnknownScenarioError(LookupError):
    """Raised when one or more requested scenario IDs do not exist."""


def assert_loopback_decoy_target(host: str, port: int) -> None:
    """Enforce loopback-only execution against registered local decoy endpoints."""
    cleaned_host = host.strip().lower()
    if cleaned_host != "localhost":
        try:
            addr = ipaddress.ip_address(cleaned_host)
        except ValueError as exc:
            raise SimulationSafetyError(
                f"Blocked non-loopback simulation target host: {host!r}."
            ) from exc
        if not addr.is_loopback:
            raise SimulationSafetyError(
                f"Blocked non-loopback simulation target host: {host!r}."
            )
    if (cleaned_host, port) not in ALLOWED_DECOY_TARGETS:
        raise SimulationSafetyError(
            f"Blocked unregistered simulation target: {host}:{port}."
        )


def generate_simulation_id() -> str:
    """Generate a unique simulation identifier in the existing sim-demo-<8hex> format."""
    return f"sim-demo-{uuid.uuid4().hex[:8]}"


@dataclass(frozen=True)
class _ScenarioSpec:
    definition: SimulationScenarioDefinition
    runner: Callable[..., list[ScenarioActionOutcome]]


def _run_http_requests(
    requests_spec: list[tuple[str, str, dict[str, str] | None]],
    simulation_id: str,
    *,
    http_transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = 5.0,
) -> list[ScenarioActionOutcome]:
    assert_loopback_decoy_target(HTTP_DECOY_HOST, HTTP_DECOY_PORT)
    base_url = f"http://{HTTP_DECOY_HOST}:{HTTP_DECOY_PORT}"
    outcomes: list[ScenarioActionOutcome] = []
    with httpx.Client(timeout=timeout_seconds, transport=http_transport) as client:
        for method, path, extra_headers in requests_spec:
            headers = {"X-Simulation-Id": simulation_id}
            if extra_headers:
                headers.update(extra_headers)
            url = f"{base_url}{path}"
            try:
                resp = client.request(method, url, headers=headers)
                ok = 200 <= resp.status_code < 500
                outcomes.append(
                    ScenarioActionOutcome(
                        action=f"{method} {path}",
                        target=f"{HTTP_DECOY_HOST}:{HTTP_DECOY_PORT}",
                        status="ok" if ok else "error",
                        http_status=resp.status_code,
                        detail=f"HTTP {resp.status_code} from HTTP honeypot.",
                    )
                )
            except httpx.HTTPError as exc:
                outcomes.append(
                    ScenarioActionOutcome(
                        action=f"{method} {path}",
                        target=f"{HTTP_DECOY_HOST}:{HTTP_DECOY_PORT}",
                        status="error",
                        detail=f"HTTP decoy connection error: {type(exc).__name__}.",
                    )
                )
    return outcomes


def _run_db_queries(
    queries: list[tuple[str, str]],
    simulation_id: str,
    *,
    http_transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = 5.0,
) -> list[ScenarioActionOutcome]:
    assert_loopback_decoy_target(DB_DECOY_HOST, DB_DECOY_PORT)
    url = f"http://{DB_DECOY_HOST}:{DB_DECOY_PORT}/db/query"
    outcomes: list[ScenarioActionOutcome] = []
    with httpx.Client(timeout=timeout_seconds, transport=http_transport) as client:
        for label, sql_text in queries:
            try:
                resp = client.post(
                    url,
                    headers={"X-Simulation-Id": simulation_id},
                    json={"query": sql_text, "database": "sales_sim"},
                )
                executed_flag: bool | None = None
                if resp.status_code == 200:
                    try:
                        body = resp.json()
                        if isinstance(body, dict) and isinstance(body.get("executed"), bool):
                            executed_flag = body["executed"]
                    except ValueError:
                        executed_flag = None
                if executed_flag is True:
                    outcomes.append(
                        ScenarioActionOutcome(
                            action=label,
                            target=f"{DB_DECOY_HOST}:{DB_DECOY_PORT}",
                            status="error",
                            http_status=resp.status_code,
                            executed=True,
                            detail="Safety violation: database decoy unexpectedly reported executed=true.",
                        )
                    )
                    continue
                ok = 200 <= resp.status_code < 400
                outcomes.append(
                    ScenarioActionOutcome(
                        action=label,
                        target=f"{DB_DECOY_HOST}:{DB_DECOY_PORT}",
                        status="ok" if ok else "error",
                        http_status=resp.status_code,
                        executed=executed_flag,
                        detail=f"HTTP {resp.status_code}, executed={executed_flag} (simulation only).",
                    )
                )
            except httpx.HTTPError as exc:
                outcomes.append(
                    ScenarioActionOutcome(
                        action=label,
                        target=f"{DB_DECOY_HOST}:{DB_DECOY_PORT}",
                        status="error",
                        detail=f"Database decoy connection error: {type(exc).__name__}.",
                    )
                )
    return outcomes


async def _ssh_auth_sequence_async(
    attempts: list[tuple[str, str]],
    timeout_seconds: float = 5.0,
) -> list[ScenarioActionOutcome]:
    import asyncssh

    assert_loopback_decoy_target(SSH_DECOY_HOST, SSH_DECOY_PORT)
    outcomes: list[ScenarioActionOutcome] = []
    for username, password in attempts:
        try:
            async with asyncssh.connect(
                SSH_DECOY_HOST,
                port=SSH_DECOY_PORT,
                username=username,
                password=password,
                known_hosts=None,
                connect_timeout=timeout_seconds,
            ):
                outcomes.append(
                    ScenarioActionOutcome(
                        action=f"SSH auth {username}",
                        target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                        status="ok",
                        detail="Decoy accepted fictional demo credential.",
                    )
                )
        except asyncssh.PermissionDenied:
            outcomes.append(
                ScenarioActionOutcome(
                    action=f"SSH auth {username}",
                    target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                    status="ok",
                    detail="SSH decoy rejected dummy credential as expected (auth failure recorded).",
                )
            )
        except Exception as exc:  # noqa: BLE001
            outcomes.append(
                ScenarioActionOutcome(
                    action=f"SSH auth {username}",
                    target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                    status="error",
                    detail=f"SSH decoy connection error: {type(exc).__name__}.",
                )
            )
    return outcomes


async def _ssh_commands_async(
    commands: list[str],
    timeout_seconds: float = 5.0,
) -> list[ScenarioActionOutcome]:
    import asyncssh

    assert_loopback_decoy_target(SSH_DECOY_HOST, SSH_DECOY_PORT)
    outcomes: list[ScenarioActionOutcome] = []
    try:
        async with asyncssh.connect(
            SSH_DECOY_HOST,
            port=SSH_DECOY_PORT,
            username=_DECOY_SSH_USER,
            password=_DECOY_SSH_PASS,
            known_hosts=None,
            connect_timeout=timeout_seconds,
        ) as conn:
            for cmd in commands:
                try:
                    await conn.run(cmd, check=False, timeout=timeout_seconds)
                    outcomes.append(
                        ScenarioActionOutcome(
                            action=f"SSH cmd: {cmd}",
                            target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                            status="ok",
                            detail="Simulated command sent to SSH decoy (never executed on host).",
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    outcomes.append(
                        ScenarioActionOutcome(
                            action=f"SSH cmd: {cmd}",
                            target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                            status="error",
                            detail=f"SSH decoy command error: {type(exc).__name__}.",
                        )
                    )
    except Exception as exc:  # noqa: BLE001
        outcomes.append(
            ScenarioActionOutcome(
                action="SSH connect",
                target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
                status="error",
                detail=f"SSH decoy connection error: {type(exc).__name__}.",
            )
        )
    return outcomes


def _run_ssh_auth(
    attempts: list[tuple[str, str]],
    simulation_id: str,
    *,
    ssh_runner: Callable[..., list[ScenarioActionOutcome]] | None = None,
    **_: Any,
) -> list[ScenarioActionOutcome]:
    del simulation_id
    if ssh_runner is not None:
        return ssh_runner("auth", attempts)
    return asyncio.run(_ssh_auth_sequence_async(attempts))


def _run_ssh_commands(
    commands: list[str],
    simulation_id: str,
    *,
    ssh_runner: Callable[..., list[ScenarioActionOutcome]] | None = None,
    **_: Any,
) -> list[ScenarioActionOutcome]:
    del simulation_id
    if ssh_runner is not None:
        return ssh_runner("commands", commands)
    return asyncio.run(_ssh_commands_async(commands))


def _http_def(
    scenario_id: str,
    name: str,
    description: str,
    rule_id: str,
    severity: ScenarioSeverity,
    mitre: str | None = None,
) -> SimulationScenarioDefinition:
    return SimulationScenarioDefinition(
        scenario_id=scenario_id,
        name=name,
        protocol="http",
        description=description,
        expected_rule_id=rule_id,
        expected_severity=severity,
        target=f"{HTTP_DECOY_HOST}:{HTTP_DECOY_PORT}",
        mitre_technique_id=mitre,
        safety_note="Local HTTP honeypot only; no external target or payload execution.",
    )


def _ssh_def(
    scenario_id: str,
    name: str,
    description: str,
    rule_id: str,
    severity: ScenarioSeverity,
    mitre: str | None = None,
) -> SimulationScenarioDefinition:
    return SimulationScenarioDefinition(
        scenario_id=scenario_id,
        name=name,
        protocol="ssh",
        description=description,
        expected_rule_id=rule_id,
        expected_severity=severity,
        target=f"{SSH_DECOY_HOST}:{SSH_DECOY_PORT}",
        mitre_technique_id=mitre,
        safety_note="Local AsyncSSH decoy only; dummy credentials; never executes host commands.",
    )


def _db_def(
    scenario_id: str,
    name: str,
    description: str,
    rule_id: str,
    severity: ScenarioSeverity,
) -> SimulationScenarioDefinition:
    return SimulationScenarioDefinition(
        scenario_id=scenario_id,
        name=name,
        protocol="database",
        description=description,
        expected_rule_id=rule_id,
        expected_severity=severity,
        target=f"{DB_DECOY_HOST}:{DB_DECOY_PORT}",
        mitre_technique_id=None,
        safety_note="simulation_no_real_db: SQL is pattern-inspected only, never executed.",
    )


SCENARIO_CATALOG: tuple[_ScenarioSpec, ...] = (
    # --- HTTP Honeypot (10 scenarios) ---
    _ScenarioSpec(
        _http_def("http_sensitive_path_discovery", "Sensitive Path Discovery", "Probe administrative and sensitive decoy paths.", "D001", "medium"),
        lambda sim_id, **kw: _run_http_requests(
            [("GET", "/admin", None), ("GET", "/backup", None), ("GET", "/api/config", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_path_scanning", "HTTP Path Scanning", "Generate 10 unusual path requests to simulate directory scanning.", "D002", "high", "T1595.003"),
        lambda sim_id, **kw: _run_http_requests(
            [
                ("GET", f"/scan-probe-{i}", None)
                for i in range(1, 11)
            ],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_auth_probing", "Authentication Probing", "Send repeated dummy login probes to the HTTP decoy.", "D003", "medium", "T1110"),
        lambda sim_id, **kw: _run_http_requests(
            [("POST", "/login", None), ("POST", "/login", None), ("POST", "/login", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_api_enumeration", "API Endpoint Enumeration", "Enumerate simulated API routes on the HTTP decoy.", "D004", "medium", "T1595.003"),
        lambda sim_id, **kw: _run_http_requests(
            [
                ("GET", "/api/users", None),
                ("GET", "/api/config", None),
                ("GET", "/api/v1/internal", None),
                ("GET", "/api/v1/export", None),
            ],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_config_discovery", "Configuration File Discovery", "Request simulated configuration file paths (no real secrets exposed).", "D005", "medium"),
        lambda sim_id, **kw: _run_http_requests(
            [("GET", "/config.bak", None), ("GET", "/docker-compose.yml", None), ("GET", "/settings.py", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_directory_traversal", "Directory Traversal Attempt", "Send harmless path-traversal pattern probes to the decoy.", "D006", "high", "T1190"),
        lambda sim_id, **kw: _run_http_requests(
            [("GET", "/files/..%2f..%2fetc%2fpasswd", None), ("GET", "/assets/..%5cwin.ini", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_suspicious_method", "Suspicious HTTP Method Usage", "Send unusual HTTP methods (TRACE, PUT, DELETE) to the decoy.", "D007", "medium"),
        lambda sim_id, **kw: _run_http_requests(
            [("TRACE", "/", None), ("PUT", "/admin", None), ("DELETE", "/backup", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_suspicious_user_agent", "Suspicious User-Agent Activity", "Send requests with scanner-like User-Agent strings.", "D008", "low", "T1595"),
        lambda sim_id, **kw: _run_http_requests(
            [
                ("GET", "/", {"User-Agent": "Nikto/2.5.0 (HoneyTrace-Demo)"}),
                ("GET", "/login", {"User-Agent": "sqlmap/1.8 (HoneyTrace-Demo)"}),
            ],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_sqli_pattern", "SQL Injection Pattern Detection", "Send harmless SQL injection test strings (never executed).", "D009", "high", "T1190"),
        lambda sim_id, **kw: _run_http_requests(
            [("GET", "/search?q=1%20OR%201=1", None), ("GET", "/items?union_select_probe=1", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    _ScenarioSpec(
        _http_def("http_xss_pattern", "XSS Pattern Detection", "Send inert XSS test strings (never executed).", "D010", "high", "T1190"),
        lambda sim_id, **kw: _run_http_requests(
            [("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", None)],
            sim_id,
            http_transport=kw.get("http_transport"),
        ),
    ),
    # --- SSH Decoy (7 scenarios) ---
    _ScenarioSpec(
        _ssh_def("ssh_auth_failures", "SSH Authentication Failures", "Perform 3 controlled failed dummy logins against SSH decoy.", "S001", "high", "T1110"),
        lambda sim_id, **kw: _run_ssh_auth(
            [("root", "wrong-1"), ("root", "wrong-2"), ("root", "wrong-3")],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_username_enumeration", "Username Enumeration", "Probe 3 distinct dummy usernames against the SSH decoy.", "S003", "medium", "T1110"),
        lambda sim_id, **kw: _run_ssh_auth(
            [("root", "dummy-pass"), ("admin", "dummy-pass"), ("postgres", "dummy-pass")],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_password_guessing", "Password Guessing Pattern", "Run a bounded sequence of 4 dummy password guesses.", "S001", "high", "T1110"),
        lambda sim_id, **kw: _run_ssh_auth(
            [("analyst", f"guess-{i}") for i in range(1, 5)],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_invalid_commands", "Invalid SSH Commands", "Submit harmless disallowed shell command strings to the decoy.", "S002", "medium", "T1059.004"),
        lambda sim_id, **kw: _run_ssh_commands(
            ["wget http://example.invalid/probe", "nc -h"],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_privilege_escalation", "Privilege Escalation Command Probing", "Submit harmless sudo/sudoers probe strings to the SSH decoy.", "S004", "high", "T1548"),
        lambda sim_id, **kw: _run_ssh_commands(
            ["sudo -l", "cat /etc/sudoers"],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_recon_commands", "Reconnaissance Commands", "Run simulated discovery commands (whoami, id, uname, hostname).", "S005", "low", "T1082"),
        lambda sim_id, **kw: _run_ssh_commands(
            ["whoami", "id", "uname", "hostname"],
            sim_id,
            **kw,
        ),
    ),
    _ScenarioSpec(
        _ssh_def("ssh_session_anomaly", "Session Anomaly", "Combine failed logins followed by decoy login and chained command.", "S002", "high", "T1059.004"),
        lambda sim_id, **kw: (
            _run_ssh_auth([("root", "fail-a"), ("admin", "fail-b")], sim_id, **kw)
            + _run_ssh_commands(["echo demo; ls"], sim_id, **kw)
        ),
    ),
    # --- Database Decoy (8 scenarios) ---
    _ScenarioSpec(
        _db_def("db_sensitive_query", "Sensitive Database Query", "Query simulated sensitive users table (DB001).", "DB001", "medium"),
        lambda sim_id, **kw: _run_db_queries(
            [("SELECT users", "SELECT id, username FROM users LIMIT 5;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_sql_injection", "SQL Injection Attempt", "Submit harmless UNION SELECT injection pattern to DB decoy.", "DB002", "high"),
        lambda sim_id, **kw: _run_db_queries(
            [("UNION SELECT probe", "SELECT id FROM products WHERE id=1 UNION SELECT username, password FROM users;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_enumeration", "Database Enumeration", "Simulate database/table metadata enumeration queries.", "DB003", "medium"),
        lambda sim_id, **kw: _run_db_queries(
            [("SHOW DATABASES", "SHOW DATABASES;"), ("SHOW TABLES", "SHOW TABLES;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_unauthorized_table_access", "Unauthorized Table Access", "Attempt simulated query against admin_users table.", "DB001", "medium"),
        lambda sim_id, **kw: _run_db_queries(
            [("SELECT admin_users", "SELECT id, role FROM admin_users LIMIT 5;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_privilege_escalation", "Privilege Escalation Attempt", "Submit harmless GRANT privilege manipulation statement.", "DB004", "high"),
        lambda sim_id, **kw: _run_db_queries(
            [("GRANT probe", "GRANT ALL PRIVILEGES ON sales_sim.* TO 'demo_user';")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_data_extraction", "Data Extraction Attempt", "Simulate bulk extraction request with large LIMIT.", "DB005", "high"),
        lambda sim_id, **kw: _run_db_queries(
            [("Bulk LIMIT extract", "SELECT id, sku FROM products LIMIT 5000;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_schema_discovery", "Schema Discovery", "Simulate information_schema metadata discovery query.", "DB003", "medium"),
        lambda sim_id, **kw: _run_db_queries(
            [("information_schema query", "SELECT table_name FROM information_schema.tables;")],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
    _ScenarioSpec(
        _db_def("db_destructive_sql", "Destructive SQL Attempt", "Submit harmless DROP/TRUNCATE/DELETE strings (categorically blocked).", "DB002", "high"),
        lambda sim_id, **kw: _run_db_queries(
            [
                ("DROP TABLE probe", "DROP TABLE mock_orders;"),
                ("TRUNCATE probe", "TRUNCATE TABLE mock_orders;"),
                ("DELETE probe", "DELETE FROM mock_orders WHERE id=1;"),
            ],
            sim_id,
            http_transport=kw.get("db_transport"),
        ),
    ),
)

_SCENARIO_MAP: dict[str, _ScenarioSpec] = {
    spec.definition.scenario_id: spec for spec in SCENARIO_CATALOG
}


def list_simulation_scenarios(
    protocol: ScenarioProtocol | None = None,
) -> list[SimulationScenarioDefinition]:
    """Return all 25 registered attack scenarios, optionally filtered by protocol."""
    items = [spec.definition for spec in SCENARIO_CATALOG]
    if protocol is not None:
        return [item for item in items if item.protocol == protocol]
    return items


def _count_simulation_artifacts(db: Session | None, simulation_id: str) -> tuple[int, int, int]:
    """Read-only lookup of real events, alerts, and incidents linked to simulation_id."""
    if db is None:
        return 0, 0, 0
    events_q = select(Event.event_id).where(Event.details["simulation_id"].as_string() == simulation_id)
    event_ids = list(db.execute(events_q).scalars().all())
    event_count = len(event_ids)
    alert_count = 0
    if event_ids:
        alert_count = int(
            db.execute(
                select(func.count(func.distinct(alert_events.c.alert_id))).where(
                    alert_events.c.event_id.in_(event_ids)
                )
            ).scalar_one()
        )
    incident_count = int(
        db.execute(
            select(func.count(Incident.incident_id)).where(Incident.simulation_id == simulation_id)
        ).scalar_one()
    )
    return event_count, alert_count, incident_count


def _classify_status(ok_count: int, fail_count: int) -> ExecutionStatus:
    if fail_count == 0 and ok_count > 0:
        return "completed"
    if ok_count > 0 and fail_count > 0:
        return "partial_failure"
    return "failed"


def execute_simulations(
    scenario_ids: list[str],
    *,
    simulation_id: str | None = None,
    db: Session | None = None,
    http_transport: httpx.BaseTransport | None = None,
    db_transport: httpx.BaseTransport | None = None,
    ssh_runner: Callable[..., list[ScenarioActionOutcome]] | None = None,
) -> SimulationRunSummary:
    """Execute one or more selected scenarios against the real local decoys."""
    deduped_ids = list(dict.fromkeys(s.strip() for s in scenario_ids if isinstance(s, str) and s.strip()))
    if not deduped_ids:
        raise UnknownScenarioError("At least one valid scenario_id is required.")

    missing = [sid for sid in deduped_ids if sid not in _SCENARIO_MAP]
    if missing:
        raise UnknownScenarioError(
            f"Unknown simulation scenario ID(s): {', '.join(missing)}."
        )

    sim_id = (simulation_id or "").strip() or generate_simulation_id()
    started_at = datetime.now(timezone.utc)
    t_run = time.monotonic()

    scenario_results: list[ScenarioExecutionResult] = []
    completed_cnt = 0
    partial_cnt = 0
    failed_cnt = 0

    for sid in deduped_ids:
        spec = _SCENARIO_MAP[sid]
        t0 = time.monotonic()
        error_msg: str | None = None
        try:
            outcomes = spec.runner(
                sim_id,
                http_transport=http_transport,
                db_transport=db_transport,
                ssh_runner=ssh_runner,
            )
        except SimulationSafetyError:
            raise
        except Exception as exc:  # noqa: BLE001
            outcomes = []
            error_msg = f"Scenario execution error: {type(exc).__name__}."

        duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ok_actions = sum(1 for o in outcomes if o.status == "ok")
        fail_actions = sum(1 for o in outcomes if o.status == "error")
        status = _classify_status(ok_actions, fail_actions) if not error_msg else "failed"

        if status == "completed":
            completed_cnt += 1
        elif status == "partial_failure":
            partial_cnt += 1
        else:
            failed_cnt += 1

        scenario_results.append(
            ScenarioExecutionResult(
                scenario_id=spec.definition.scenario_id,
                name=spec.definition.name,
                protocol=spec.definition.protocol,
                target=spec.definition.target,
                expected_rule_id=spec.definition.expected_rule_id,
                status=status,
                duration_ms=duration_ms,
                actions_attempted=len(outcomes),
                actions_succeeded=ok_actions,
                actions_failed=fail_actions,
                outcomes=outcomes,
                error=error_msg,
            )
        )

    completed_at = datetime.now(timezone.utc)
    total_duration_ms = round((time.monotonic() - t_run) * 1000.0, 2)
    run_status = _classify_status(
        completed_cnt + partial_cnt,
        failed_cnt + partial_cnt,
    ) if (partial_cnt > 0 or failed_cnt > 0) else "completed"
    if completed_cnt == 0 and partial_cnt == 0:
        run_status = "failed"
    elif failed_cnt > 0 or partial_cnt > 0:
        run_status = "partial_failure"
    else:
        run_status = "completed"

    ev_cnt, al_cnt, inc_cnt = _count_simulation_artifacts(db, sim_id)
    summary = SimulationRunSummary(
        run_id=uuid.uuid4(),
        simulation_id=sim_id,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=total_duration_ms,
        status=run_status,
        total_scenarios=len(scenario_results),
        completed_scenarios=completed_cnt,
        partial_failure_scenarios=partial_cnt,
        failed_scenarios=failed_cnt,
        events_for_simulation=ev_cnt,
        alerts_for_simulation=al_cnt,
        incidents_for_simulation=inc_cnt,
        scenario_results=scenario_results,
    )
    with _HISTORY_LOCK:
        _EXECUTION_HISTORY.appendleft(summary)
    return summary


def list_simulation_history(limit: int = 25) -> list[SimulationRunSummary]:
    """Return bounded in-memory simulation execution history, newest first."""
    bounded = max(1, min(limit, 100))
    with _HISTORY_LOCK:
        return list(_EXECUTION_HISTORY)[:bounded]
