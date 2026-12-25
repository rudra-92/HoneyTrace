"""AsyncSSH low-interaction honeypot server and simulated shell handler."""

import asyncio
from datetime import datetime, timezone
import hmac
import os
from pathlib import Path
from typing import Any, Mapping
import uuid
from weakref import WeakKeyDictionary

import asyncssh

from app.detector import SSHThreatDetector, compute_overall_severity
from app.forwarder import HoneyTraceForwarder, build_ssh_canonical_payload
from app.heartbeat import SensorHeartbeatClient
from app.logger import JSONLEventLogger, SSHEvent
from app.terminal import SimulatedTerminal

# Entirely fictional decoy credentials for simulation purposes only.
DEFAULT_DECOY_CREDENTIALS: dict[str, str] = {
    "analyst": "honeytrace-demo",
    "guest": "guest-demo",
}


def _utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _record_ssh_event(
    event_logger: JSONLEventLogger,
    event: SSHEvent,
    *,
    forwarder: HoneyTraceForwarder | None = None,
    simulation_id: str | None = None,
) -> None:
    """Persist an SSHEvent locally and enqueue its canonical payload for forwarding."""
    event_logger.log_event(event)
    if forwarder is not None:
        forwarder.enqueue(
            build_ssh_canonical_payload(event, simulation_id=simulation_id)
        )


class DecoySSHServer(asyncssh.SSHServer):
    """AsyncSSH server callback handler capturing metadata without storing passwords."""

    def __init__(
        self,
        event_logger: JSONLEventLogger,
        detector: SSHThreatDetector,
        session_map: WeakKeyDictionary[asyncssh.SSHServerConnection, str],
        decoy_credentials: Mapping[str, str] | None = None,
        forwarder: HoneyTraceForwarder | None = None,
        simulation_id: str | None = None,
    ) -> None:
        self.event_logger = event_logger
        self.detector = detector
        self.session_map = session_map
        self.decoy_credentials = decoy_credentials or DEFAULT_DECOY_CREDENTIALS
        self.forwarder = forwarder
        self.simulation_id = simulation_id
        self.session_id = str(uuid.uuid4())
        self.source_ip = "unknown"
        self.username: str | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        """Record incoming connection metadata before authentication starts."""
        peername = conn.get_extra_info("peername")
        self.source_ip = peername[0] if peername else "unknown"
        self.session_map[conn] = self.session_id

        indicators = self.detector.evaluate_connection(self.source_ip)
        _record_ssh_event(
            self.event_logger,
            SSHEvent(
                event_id=str(uuid.uuid4()),
                session_id=self.session_id,
                event_type="ssh_connection",
                timestamp_utc=_utc_now(),
                source_ip=self.source_ip,
                severity=compute_overall_severity(indicators),
                threat_indicators=indicators,
            ),
            forwarder=self.forwarder,
            simulation_id=self.simulation_id,
        )

    def connection_lost(self, exc: Exception | None) -> None:
        """Record session closure without logging exception traces."""
        _record_ssh_event(
            self.event_logger,
            SSHEvent(
                event_id=str(uuid.uuid4()),
                session_id=self.session_id,
                event_type="ssh_disconnect",
                timestamp_utc=_utc_now(),
                source_ip=self.source_ip,
                username=self.username,
                severity="info",
                details={"clean_close": exc is None},
            ),
            forwarder=self.forwarder,
            simulation_id=self.simulation_id,
        )

    def begin_auth(self, username: str) -> bool:
        """Require password authentication for all usernames."""
        self.username = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    def validate_password(self, username: str, password: str) -> bool:
        """Validate against fictional decoy credentials; never store or log passwords."""
        expected = self.decoy_credentials.get(username)
        is_valid = expected is not None and hmac.compare_digest(password, expected)
        # Do not pass or retain `password` beyond this line.

        outcome = "success" if is_valid else "failure"
        indicators = self.detector.evaluate_auth_attempt(
            source_ip=self.source_ip,
            username=username,
            success=is_valid,
        )

        severity = compute_overall_severity(indicators)
        if not indicators and not is_valid:
            severity = "low"

        _record_ssh_event(
            self.event_logger,
            SSHEvent(
                event_id=str(uuid.uuid4()),
                session_id=self.session_id,
                event_type="ssh_auth_attempt",
                timestamp_utc=_utc_now(),
                source_ip=self.source_ip,
                username=username,
                auth_outcome=outcome,
                severity=severity,
                threat_indicators=indicators,
            ),
            forwarder=self.forwarder,
            simulation_id=self.simulation_id,
        )

        if is_valid:
            self.username = username
        return is_valid


def _log_command_event(
    event_logger: JSONLEventLogger,
    detector: SSHThreatDetector,
    session_id: str,
    source_ip: str,
    username: str,
    command: str,
    *,
    forwarder: HoneyTraceForwarder | None = None,
    simulation_id: str | None = None,
) -> None:
    """Record one simulated command event along with any threat indicators."""
    cleaned = command.strip()
    if not cleaned:
        return

    indicators = detector.evaluate_command(cleaned)
    _record_ssh_event(
        event_logger,
        SSHEvent(
            event_id=str(uuid.uuid4()),
            session_id=session_id,
            event_type="ssh_command",
            timestamp_utc=_utc_now(),
            source_ip=source_ip,
            username=username,
            auth_outcome="success",
            command=cleaned,
            severity=compute_overall_severity(indicators),
            threat_indicators=indicators,
        ),
        forwarder=forwarder,
        simulation_id=simulation_id,
    )


async def _read_interactive_line(
    process: asyncssh.SSHServerProcess, has_pty: bool
) -> str | None:
    """Read a command line cleanly from either PTY or raw stream SSH clients."""
    if not has_pty:
        raw_line = await process.stdin.readline()
        if raw_line == "":
            return None
        return raw_line.rstrip("\r\n")

    buffer: list[str] = []
    while True:
        ch = await process.stdin.read(1)
        if ch == "":
            return None
        if ch in ("\r", "\n"):
            process.stdout.write("\r\n")
            return "".join(buffer)
        if ch in ("\x7f", "\x08"):
            if buffer:
                buffer.pop()
                process.stdout.write("\b \b")
            continue
        if ch == "\x03":  # Ctrl-C
            process.stdout.write("^C\r\n")
            return ""
        if ch == "\x04":  # Ctrl-D on empty line disconnects
            if not buffer:
                return None
            continue
        buffer.append(ch)
        process.stdout.write(ch)


class _ManagedSSHAcceptor:
    """Wraps asyncssh.SSHAcceptor so shutdown stops heartbeats and drains the event forwarder."""

    def __init__(
        self,
        acceptor: asyncssh.SSHAcceptor,
        forwarder: HoneyTraceForwarder,
        heartbeat_client: SensorHeartbeatClient | None = None,
    ) -> None:
        self._acceptor = acceptor
        self._forwarder = forwarder
        self._heartbeat_client = heartbeat_client

    def _shutdown_resources(self) -> None:
        if self._heartbeat_client is not None:
            self._heartbeat_client.stop()
        self._forwarder.close()

    def close(self) -> None:
        self._acceptor.close()

    async def wait_closed(self) -> None:
        try:
            await self._acceptor.wait_closed()
        finally:
            await asyncio.to_thread(self._shutdown_resources)

    async def __aenter__(self) -> "_ManagedSSHAcceptor":
        await self._acceptor.__aenter__()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            await self._acceptor.__aexit__(exc_type, exc, tb)
        finally:
            await asyncio.to_thread(self._shutdown_resources)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._acceptor, name)


async def start_ssh_decoy_server(
    host: str = "127.0.0.1",
    port: int = 2222,
    events_path: Path | str | None = None,
    decoy_credentials: Mapping[str, str] | None = None,
    connection_threshold: int = 4,
    auth_failure_threshold: int = 3,
    username_threshold: int = 3,
    window_seconds: int = 60,
    forwarder: HoneyTraceForwarder | None = None,
    pending_path: Path | str | None = None,
    simulation_id: str | None = None,
    heartbeat_client: SensorHeartbeatClient | None = None,
) -> tuple[_ManagedSSHAcceptor, JSONLEventLogger]:
    """Start the localhost-only AsyncSSH decoy server and return its acceptor."""
    if host != "127.0.0.1":
        raise ValueError("Security policy restricts ssh-decoy to bind to 127.0.0.1 only.")

    resolved_pending = pending_path
    if resolved_pending is None and events_path is not None:
        resolved_pending = Path(events_path).with_name("pending_events.jsonl")

    active_forwarder = forwarder or HoneyTraceForwarder(pending_path=resolved_pending)
    active_heartbeat = heartbeat_client or SensorHeartbeatClient(
        telemetry_provider=active_forwarder.get_heartbeat_telemetry
    )
    active_sim_id = simulation_id or (os.getenv("HONEYTRACE_SIMULATION_ID", "").strip() or None)

    event_logger = JSONLEventLogger(log_path=events_path)
    detector = SSHThreatDetector(
        connection_threshold=connection_threshold,
        auth_failure_threshold=auth_failure_threshold,
        username_threshold=username_threshold,
        window_seconds=window_seconds,
    )
    session_map: WeakKeyDictionary[asyncssh.SSHServerConnection, str] = (
        WeakKeyDictionary()
    )

    # Generate an ephemeral in-memory SSH host key so no key files are stored.
    ephemeral_host_key = asyncssh.generate_private_key("ssh-ed25519")

    async def handle_client_process(process: asyncssh.SSHServerProcess) -> None:
        conn = process.channel.get_connection()
        peername = process.get_extra_info("peername")
        source_ip = peername[0] if peername else "unknown"
        username = process.get_extra_info("username") or "guest"
        session_id = session_map.get(conn, str(uuid.uuid4()))

        terminal = SimulatedTerminal(username=username)

        # Support single-command execution (e.g., ssh user@127.0.0.1 -p 2222 whoami)
        if process.command is not None:
            _log_command_event(
                event_logger,
                detector,
                session_id,
                source_ip,
                username,
                process.command,
                forwarder=active_forwarder,
                simulation_id=active_sim_id,
            )
            result = terminal.execute(process.command)
            if result.output:
                process.stdout.write(result.output + "\n")
            process.exit(0 if result.is_allowed else 127)
            return

        # Interactive simulated terminal session
        has_pty = bool(process.get_terminal_type())
        newline = "\r\n" if has_pty else "\n"
        process.stdout.write(terminal.welcome_banner)
        process.stdout.write(terminal.prompt)

        while not process.stdin.at_eof():
            line = await _read_interactive_line(process, has_pty=has_pty)
            if line is None:
                break

            _log_command_event(
                event_logger,
                detector,
                session_id,
                source_ip,
                username,
                line,
                forwarder=active_forwarder,
                simulation_id=active_sim_id,
            )
            result = terminal.execute(line)

            if result.output:
                process.stdout.write(result.output + newline)
            if result.should_exit:
                break
            process.stdout.write(terminal.prompt)

        process.exit(0)

    server = await asyncssh.create_server(
        lambda: DecoySSHServer(
            event_logger=event_logger,
            detector=detector,
            session_map=session_map,
            decoy_credentials=decoy_credentials,
            forwarder=active_forwarder,
            simulation_id=active_sim_id,
        ),
        host,
        port,
        server_host_keys=[ephemeral_host_key],
        process_factory=handle_client_process,
    )
    active_heartbeat.start()
    return (
        _ManagedSSHAcceptor(
            server,
            active_forwarder,
            heartbeat_client=active_heartbeat if heartbeat_client is None else None,
        ),
        event_logger,
    )
