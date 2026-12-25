"""Automated tests for the HoneyTrace simulated database decoy."""

import json
from pathlib import Path
import sys
import time
import uuid

from fastapi.testclient import TestClient
import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.forwarder import HoneyTraceForwarder, build_database_canonical_payload  # noqa: E402
from app.logger import DatabaseEvent, JSONLEventLogger  # noqa: E402
from app.main import create_app  # noqa: E402
from app.routes import MOCK_DEFAULT_ROWS  # noqa: E402


def _read_events(log_file: Path) -> list[dict]:
    """Read all JSONL records from a test events.jsonl file."""
    content = log_file.read_text(encoding="utf-8").strip()
    if not content:
        return []
    return [json.loads(line) for line in content.splitlines() if line.strip()]


def test_health_and_connection_attempts(tmp_path: Path) -> None:
    """Health check and /db/connect capture accepted and rejected DB attempts."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["honeypot_id"] == "database-decoy"

    ok_res = client.post(
        "/db/connect",
        json={"database": "sales_sim", "client_name": "psql-sim"},
    )
    assert ok_res.status_code == 200
    ok_body = ok_res.json()
    assert ok_body["connection_outcome"] == "accepted"
    assert str(uuid.UUID(ok_body["session_id"])) == ok_body["session_id"]

    bad_res = client.post("/db/connect", json={"database": "prod_secrets"})
    assert bad_res.status_code == 404
    assert bad_res.json()["connection_outcome"] == "rejected"

    events = _read_events(log_file)
    assert len(events) == 2
    assert events[0]["event_type"] == "db_connect"
    assert events[0]["honeypot_id"] == "database-decoy"
    assert events[0]["details"]["database"] == "sales_sim"
    assert events[0]["details"]["connection_outcome"] == "accepted"
    assert events[1]["details"]["connection_outcome"] == "rejected"


def test_authentication_success_failure_and_password_exclusion(tmp_path: Path) -> None:
    """/db/auth records outcomes and never logs or returns submitted passwords."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(
        events_path=log_file,
        credentials={"db_analyst": "CorrectDecoyPass!"},
    )
    client = TestClient(app)

    wrong_pw = "WrongSecretPassword123!"
    right_pw = "CorrectDecoyPass!"

    fail_res = client.post(
        "/db/auth",
        json={"username": "postgres", "password": wrong_pw, "database": "sales_sim"},
    )
    assert fail_res.status_code == 401
    assert fail_res.json()["auth_outcome"] == "failure"
    assert wrong_pw not in fail_res.text

    ok_res = client.post(
        "/db/auth",
        json={"username": "db_analyst", "password": right_pw, "database": "sales_sim"},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["auth_outcome"] == "success"
    assert right_pw not in ok_res.text

    raw_log = log_file.read_text(encoding="utf-8")
    assert wrong_pw not in raw_log
    assert right_pw not in raw_log

    events = _read_events(log_file)
    assert len(events) == 2
    assert events[0]["details"]["username"] == "postgres"
    assert events[0]["details"]["auth_outcome"] == "failure"
    assert events[1]["details"]["username"] == "db_analyst"
    assert events[1]["details"]["auth_outcome"] == "success"


def test_query_detection_and_no_sql_execution(tmp_path: Path) -> None:
    """Suspicious SQL patterns are flagged without executing SQL or mutating mock data."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file, query_threshold=10)
    client = TestClient(app)

    initial_rows = [dict(r) for r in MOCK_DEFAULT_ROWS]

    queries = [
        ("SELECT * FROM users;", "sensitive_table_select", "medium"),
        ("SELECT tablename FROM pg_catalog.pg_tables;", "system_catalog_access", "medium"),
        ("DROP TABLE mock_orders;", "drop_table_attempt", "high"),
        ("DELETE FROM mock_orders WHERE id = 1;", "delete_operation_attempt", "high"),
        (
            "SELECT id, sku FROM mock_products UNION SELECT id, username FROM users;",
            "union_query_pattern",
            "high",
        ),
    ]

    for sql, expected_rule, expected_severity in queries:
        res = client.post("/db/query", json={"query": sql, "database": "sales_sim"})
        assert res.status_code == 200
        body = res.json()
        assert body["executed"] is False

    # Confirm a subsequent benign query still sees unmodified fictional rows.
    benign_res = client.post("/db/query", json={"query": "SELECT * FROM products_sim;"})
    assert benign_res.status_code == 200
    assert benign_res.json()["executed"] is False
    assert benign_res.json()["rows"] == initial_rows

    events = _read_events(log_file)
    assert len(events) == 6
    for idx, (_, expected_rule, expected_severity) in enumerate(queries):
        rules = {ind["rule"] for ind in events[idx]["threat_indicators"]}
        assert expected_rule in rules
        assert events[idx]["severity"] == expected_severity
        assert events[idx]["details"]["executed"] is False

    # Confirm the benign query has low severity and no SQL injection indicators.
    assert events[-1]["severity"] == "low"
    assert events[-1]["threat_indicators"] == []

    # Confirm no real database driver module is loaded by the application.
    assert "psycopg2" not in sys.modules
    assert "sqlite3" not in sys.modules


def test_repeated_attempts_detection(tmp_path: Path) -> None:
    """Repeated connections, auth failures, multiple usernames, and queries trigger alerts."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(
        events_path=log_file,
        connection_threshold=3,
        auth_failure_threshold=2,
        username_threshold=3,
        query_threshold=3,
    )
    client = TestClient(app)

    for _ in range(3):
        client.post("/db/connect", json={"database": "sales_sim"})

    client.post("/db/auth", json={"username": "root", "password": "p1"})
    client.post("/db/auth", json={"username": "admin", "password": "p2"})
    client.post("/db/auth", json={"username": "postgres", "password": "p3"})

    for _ in range(3):
        client.post("/db/query", json={"query": "SELECT 1;"})

    events = _read_events(log_file)
    all_rules = {
        ind["rule"]
        for event in events
        for ind in event.get("threat_indicators", [])
    }
    assert "repeated_connection_attempts" in all_rules
    assert "repeated_auth_failures" in all_rules
    assert "multiple_usernames_attempted" in all_rules
    assert "repeated_query_attempts" in all_rules


def test_logger_handles_io_errors_gracefully(tmp_path: Path) -> None:
    """Logger returns False on file I/O errors without crashing."""
    bad_dir = tmp_path / "directory_as_file"
    bad_dir.mkdir()

    event_logger = JSONLEventLogger(log_path=bad_dir)
    event = DatabaseEvent(
        event_id=str(uuid.uuid4()),
        session_id=str(uuid.uuid4()),
        event_type="db_connect",
        timestamp_utc="2026-12-12T11:30:00+00:00",
        source_ip="127.0.0.1",
        severity="low",
    )
    assert event_logger.log_event(event) is False


def test_database_canonical_payload_mapping_and_secret_exclusion() -> None:
    """Database events normalize into canonical payload without leaking credentials."""
    evt = DatabaseEvent(
        event_id="55555555-5555-4555-8555-555555555555",
        session_id="66666666-6666-4666-8666-666666666666",
        event_type="db_query",
        timestamp_utc="2026-12-12T11:46:00+00:00",
        source_ip="203.0.113.77",
        severity="high",
        threat_indicators=[{"rule": "drop_table_attempt", "severity": "high", "description": "DROP"}],
        details={
            "database": "sales_sim",
            "username": "db_analyst",
            "query": "DROP TABLE mock_orders;",
            "executed": False,
            "password": "must_be_stripped",
        },
    )
    payload = build_database_canonical_payload(evt, simulation_id="sim-db-1")

    assert payload["honeypot_id"] == "database-decoy"
    assert payload["event_type"] == "db_query"
    assert payload["session_id"] == "66666666-6666-4666-8666-666666666666"
    assert payload["severity"] == "high"
    assert payload["details"]["protocol"] == "database"
    assert payload["details"]["sensor_event_id"] == "55555555-5555-4555-8555-555555555555"
    assert payload["details"]["simulation_id"] == "sim-db-1"
    assert payload["details"]["database"] == "sales_sim"
    assert payload["details"]["username"] == "db_analyst"
    assert payload["details"]["query"] == "DROP TABLE mock_orders;"
    assert "password" not in payload["details"]


def test_database_forwarding_success_unavailable_and_retry(tmp_path: Path) -> None:
    """Database decoy forwards auth/query events without passwords and retries failures."""
    forwarded: list[dict] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        forwarded.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"status": "created"})

    ok_client = httpx.Client(transport=httpx.MockTransport(ok_handler))
    ok_forwarder = HoneyTraceForwarder(
        enabled=True,
        backoff_seconds=0.0,
        pending_path=tmp_path / "pending.jsonl",
        http_client=ok_client,
    )
    db_secret = "DecoySecretPassword777!"
    app = create_app(
        events_path=tmp_path / "events.jsonl",
        credentials={"db_analyst": db_secret},
        forwarder=ok_forwarder,
    )

    with TestClient(app) as client:
        auth_res = client.post(
            "/db/auth",
            json={"username": "db_analyst", "password": db_secret, "database": "sales_sim"},
            headers={"X-Simulation-Id": "sim-db-99"},
        )
        assert auth_res.status_code == 200
        query_res = client.post(
            "/db/query",
            json={"query": "SELECT * FROM users;", "database": "sales_sim", "username": "db_analyst"},
            headers={"X-Simulation-Id": "sim-db-99"},
        )
        assert query_res.status_code == 200
        assert ok_forwarder.flush(timeout=3.0)

    ok_forwarder.close()
    ok_client.close()

    assert len(forwarded) == 2
    assert all(db_secret not in json.dumps(item) for item in forwarded)
    assert forwarded[0]["details"]["auth_outcome"] == "success"
    assert forwarded[0]["details"]["simulation_id"] == "sim-db-99"
    assert forwarded[1]["details"]["query"] == "SELECT * FROM users;"

    # Unavailable + retry flush
    pending_file = tmp_path / "pending_db.jsonl"
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts <= 2:
            return httpx.Response(503, json={"detail": "down"})
        return httpx.Response(201, json={"status": "ok"})

    retry_client = httpx.Client(transport=httpx.MockTransport(flaky_handler))
    retry_forwarder = HoneyTraceForwarder(
        enabled=True,
        max_retries=1,
        backoff_seconds=0.0,
        pending_path=pending_file,
        http_client=retry_client,
    )
    sample = build_database_canonical_payload(
        DatabaseEvent(
            event_id=str(uuid.uuid4()),
            session_id=str(uuid.uuid4()),
            event_type="db_connect",
            timestamp_utc="2026-12-12T11:47:00+00:00",
            source_ip="127.0.0.1",
            severity="low",
            details={"database": "sales_sim", "connection_outcome": "accepted"},
        )
    )
    assert retry_forwarder.forward_payload(sample) is False
    assert pending_file.exists()
    assert retry_forwarder.flush_pending() == 1
    assert not pending_file.exists()
    retry_forwarder.close()
    retry_client.close()


def test_database_periodic_pending_recovery_without_new_events(tmp_path: Path) -> None:
    """Database forwarder retries pending_events.jsonl periodically with no new events."""
    pending_file = tmp_path / "pending_db_periodic.jsonl"
    sample = build_database_canonical_payload(
        DatabaseEvent(
            event_id=str(uuid.uuid4()),
            session_id=str(uuid.uuid4()),
            event_type="db_query",
            timestamp_utc="2026-12-12T11:50:00+00:00",
            source_ip="127.0.0.1",
            severity="medium",
            details={"database": "sales_sim", "query": "SELECT * FROM users;", "executed": False},
        )
    )
    pending_file.write_text(json.dumps(sample) + "\n", encoding="utf-8")

    attempts = 0
    delivered: list[dict] = []

    def recover_on_second(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ConnectError("Offline", request=request)
        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"status": "created"})

    client = httpx.Client(transport=httpx.MockTransport(recover_on_second))
    forwarder = HoneyTraceForwarder(
        enabled=True,
        max_retries=0,
        backoff_seconds=0.0,
        retry_interval_seconds=0.05,
        pending_path=pending_file,
        http_client=client,
    )
    try:
        deadline = time.monotonic() + 2.0
        while pending_file.exists() and time.monotonic() < deadline:
            time.sleep(0.03)
        assert not pending_file.exists()
        assert len(delivered) == 1
        assert delivered[0]["details"]["sensor_event_id"] == sample["details"]["sensor_event_id"]
    finally:
        forwarder.close()
        client.close()
