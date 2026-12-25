"""Automated tests for the HoneyTrace HTTP honeypot."""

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

from app.forwarder import HoneyTraceForwarder, build_http_canonical_payload  # noqa: E402
from app.logger import HoneypotEvent, JSONLEventLogger  # noqa: E402
from app.main import create_app  # noqa: E402


def _read_events(log_file: Path) -> list[dict]:
    """Read and parse all JSON lines written to a test events.jsonl file."""
    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_all_decoy_endpoints(tmp_path: Path) -> None:
    """All seven decoy routes respond with 200 and safe fictional payloads."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file)
    client = TestClient(app)

    html_routes = ["/", "/login", "/admin", "/dashboard"]
    for route in html_routes:
        response = client.get(route)
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]

    users_res = client.get("/api/users")
    assert users_res.status_code == 200
    assert "users" in users_res.json()

    config_res = client.get("/api/config")
    assert config_res.status_code == 200
    assert config_res.json()["environment"] == "staging-decoy"

    backup_res = client.get("/backup")
    assert backup_res.status_code == 200
    assert "archives" in backup_res.json()


def test_middleware_event_capture_and_jsonl_storage(tmp_path: Path) -> None:
    """Middleware records required metadata fields as valid JSON Lines."""
    log_file = tmp_path / "nested" / "events.jsonl"
    app = create_app(events_path=log_file)
    client = TestClient(app)

    response = client.get(
        "/dashboard?view=summary&filter=active",
        headers={"User-Agent": "HoneyTrace-TestAgent/1.0"},
    )
    assert response.status_code == 200
    assert log_file.exists()

    events = _read_events(log_file)
    assert len(events) == 1
    event = events[0]

    # Validate UUID format and all mandatory metadata fields.
    parsed_uuid = uuid.UUID(event["event_id"])
    assert str(parsed_uuid) == event["event_id"]
    assert event["honeypot_id"] == "http-honeypot"
    assert event["event_type"] == "http_request"
    assert event["method"] == "GET"
    assert event["path"] == "/dashboard"
    assert event["user_agent"] == "HoneyTrace-TestAgent/1.0"
    assert event["source_ip"]
    assert event["timestamp_utc"].endswith("+00:00")
    assert event["query_param_names"] == ["view", "filter"]
    # Normal decoy route on first visit should not be labeled an attack.
    assert event["threat_indicators"] == []


def test_sensitive_data_is_excluded(tmp_path: Path) -> None:
    """Passwords, cookies, auth headers, bodies, and query values are never logged."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file)
    client = TestClient(app)

    secret_password = "MyVerySecretPassword987!"
    secret_cookie = "session_secret_cookie_xyz"
    secret_bearer = "Bearer super_secret_token_abc"
    secret_query_val = "top_secret_api_key_555"
    secret_body = '{"password": "BodySecretPassword!"}'

    client.post(
        f"/login?token={secret_query_val}&password={secret_password}",
        content=secret_body,
        headers={
            "Authorization": secret_bearer,
            "Cookie": f"session={secret_cookie}",
            "Content-Type": "application/json",
            "User-Agent": "PrivacyCheck/1.0",
        },
    )

    raw_log_text = log_file.read_text(encoding="utf-8")
    assert secret_password not in raw_log_text
    assert secret_cookie not in raw_log_text
    assert secret_bearer not in raw_log_text
    assert secret_query_val not in raw_log_text
    assert "BodySecretPassword!" not in raw_log_text

    events = _read_events(log_file)
    assert events[0]["query_param_names"] == ["token", "password"]


def test_unknown_routes_and_threat_indicators(tmp_path: Path) -> None:
    """Unknown paths return 404 and sensitive/repeated requests trigger indicators."""
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file, repeat_threshold=3, window_seconds=60)
    client = TestClient(app)

    # 1. Sensitive path probe
    admin_res = client.get("/admin")
    assert admin_res.status_code == 200

    # 2. Unknown/nonexistent path probe
    unknown_res = client.get("/wp-login.php")
    assert unknown_res.status_code == 404

    # 3. Third request from same IP triggers repeated_requests_from_ip
    backup_res = client.get("/backup")
    assert backup_res.status_code == 200

    events = _read_events(log_file)
    assert len(events) == 3

    admin_rules = {ind["rule"] for ind in events[0]["threat_indicators"]}
    assert "sensitive_path_access" in admin_rules

    unknown_rules = {ind["rule"] for ind in events[1]["threat_indicators"]}
    assert "unusual_or_nonexistent_path" in unknown_rules

    backup_rules = {ind["rule"] for ind in events[2]["threat_indicators"]}
    assert "sensitive_path_access" in backup_rules
    assert "repeated_requests_from_ip" in backup_rules


def test_logger_handles_io_errors_gracefully(tmp_path: Path) -> None:
    """Passing a directory path instead of a file path fails safely without raising."""
    directory_as_file = tmp_path / "existing_dir"
    directory_as_file.mkdir()

    event_logger = JSONLEventLogger(log_path=directory_as_file)
    sample_event = HoneypotEvent(
        event_id=str(uuid.uuid4()),
        timestamp_utc="2026-12-12T10:00:00+00:00",
        source_ip="127.0.0.1",
        method="GET",
        path="/",
    )

    assert event_logger.log_event(sample_event) is False


def test_canonical_payload_and_severity_derivation() -> None:
    """HTTP events normalize into HoneyTrace's canonical payload with derived severity."""
    routine = HoneypotEvent(
        event_id="11111111-1111-4111-8111-111111111111",
        timestamp_utc="2026-12-12T10:00:00+00:00",
        source_ip="203.0.113.10",
        method="GET",
        path="/",
        query_param_names=[],
        user_agent="TestBrowser/1.0",
        threat_indicators=[],
    )
    routine_payload = build_http_canonical_payload(routine, simulation_id="sim-http-1")
    assert routine_payload["honeypot_id"] == "http-honeypot"
    assert routine_payload["event_type"] == "http_request"
    assert routine_payload["session_id"] is None
    assert routine_payload["severity"] == "low"
    assert routine_payload["source_ip"] == "203.0.113.10"
    assert routine_payload["details"] == {
        "protocol": "http",
        "sensor_event_id": "11111111-1111-4111-8111-111111111111",
        "simulation_id": "sim-http-1",
        "method": "GET",
        "path": "/",
        "query_param_names": [],
        "user_agent": "TestBrowser/1.0",
    }

    sensitive = HoneypotEvent(
        event_id="22222222-2222-4222-8222-222222222222",
        timestamp_utc="2026-12-12T10:01:00+00:00",
        source_ip="203.0.113.10",
        method="POST",
        path="/admin",
        query_param_names=["token"],
        user_agent="Scanner/2.0",
        threat_indicators=[{"rule": "sensitive_path_access", "severity": "medium", "description": "test"}],
    )
    sensitive_payload = build_http_canonical_payload(sensitive)
    assert sensitive_payload["severity"] == "medium"
    assert sensitive_payload["details"]["simulation_id"] is None
    assert sensitive_payload["details"]["query_param_names"] == ["token"]


def test_forwarding_success_and_secret_exclusion(tmp_path: Path) -> None:
    """HTTP honeypot forwards canonical payloads without exposing secrets."""
    sent_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"status": "created"})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    forwarder = HoneyTraceForwarder(
        ingest_url="http://127.0.0.1:8003/api/v1/events",
        enabled=True,
        backoff_seconds=0.0,
        pending_path=tmp_path / "pending.jsonl",
        http_client=mock_client,
    )
    log_file = tmp_path / "events.jsonl"
    app = create_app(events_path=log_file, forwarder=forwarder)

    with TestClient(app) as client:
        res = client.post(
            "/login?password=SecretQueryPassword!",
            content='{"password": "SecretBodyPassword!"}',
            headers={
                "Authorization": "Bearer SecretBearerToken!",
                "Cookie": "session=SecretCookieVal!",
                "X-Simulation-Id": "sim-demo-42",
                "User-Agent": "TestAgent/1.0",
            },
        )
        assert res.status_code == 405
        assert forwarder.flush(timeout=3.0)

    forwarder.close()
    mock_client.close()

    assert len(sent_payloads) == 1
    forwarded = sent_payloads[0]
    assert forwarded["honeypot_id"] == "http-honeypot"
    assert forwarded["details"]["protocol"] == "http"
    assert forwarded["details"]["simulation_id"] == "sim-demo-42"
    assert forwarded["details"]["path"] == "/login"
    assert forwarded["details"]["query_param_names"] == ["password"]
    raw_forwarded = json.dumps(forwarded)
    assert "SecretQueryPassword!" not in raw_forwarded
    assert "SecretBodyPassword!" not in raw_forwarded
    assert "SecretBearerToken!" not in raw_forwarded
    assert "SecretCookieVal!" not in raw_forwarded


def test_forwarding_handles_unavailable_and_retries(tmp_path: Path) -> None:
    """Failed deliveries queue to pending_events.jsonl; transient errors retry and flush."""
    pending_file = tmp_path / "pending_events.jsonl"

    # 1. HoneyTrace completely unreachable -> honeypot still responds 200 and queues pending event
    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    down_client = httpx.Client(transport=httpx.MockTransport(down_handler))
    down_forwarder = HoneyTraceForwarder(
        enabled=True,
        max_retries=1,
        backoff_seconds=0.0,
        pending_path=pending_file,
        http_client=down_client,
    )
    app = create_app(events_path=tmp_path / "events.jsonl", forwarder=down_forwarder)
    with TestClient(app) as client:
        res = client.get("/admin")
        assert res.status_code == 200
        assert down_forwarder.flush(timeout=3.0)
    down_forwarder.close()
    down_client.close()

    assert pending_file.exists()
    pending_lines = _read_events(pending_file)
    assert len(pending_lines) == 1
    assert pending_lines[0]["details"]["path"] == "/admin"

    # 2. Retry succeeds on 2nd attempt and flushes pending queue
    attempts = 0
    delivered: list[dict] = []

    def flaky_then_ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, json={"detail": "unavailable"})
        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"status": "ok"})

    retry_client = httpx.Client(transport=httpx.MockTransport(flaky_then_ok_handler))
    retry_forwarder = HoneyTraceForwarder(
        enabled=True,
        max_retries=2,
        backoff_seconds=0.0,
        pending_path=pending_file,
        http_client=retry_client,
    )
    sample = build_http_canonical_payload(
        HoneypotEvent(
            event_id=str(uuid.uuid4()),
            timestamp_utc="2026-12-12T10:02:00+00:00",
            source_ip="127.0.0.1",
            method="GET",
            path="/",
        )
    )
    retry_forwarder.enqueue(sample)
    assert retry_forwarder.flush(timeout=3.0)
    retry_forwarder.close()
    retry_client.close()

    assert attempts == 3  # 1 failed + 1 retry for current + 1 for pending flush
    assert len(delivered) == 2
    assert not pending_file.exists()


def test_http_periodic_pending_recovery_without_new_events(tmp_path: Path) -> None:
    """HTTP forwarder retries pending_events.jsonl periodically with no new events."""
    pending_file = tmp_path / "pending_http_periodic.jsonl"
    sample = build_http_canonical_payload(
        HoneypotEvent(
            event_id=str(uuid.uuid4()),
            timestamp_utc="2026-12-12T10:05:00+00:00",
            source_ip="127.0.0.1",
            method="GET",
            path="/admin",
        )
    )
    pending_file.write_text(json.dumps(sample) + "\n", encoding="utf-8")

    attempts = 0
    delivered: list[dict] = []

    def recover_on_second(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, json={"detail": "down"})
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
