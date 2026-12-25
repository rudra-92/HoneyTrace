"""Unit tests for the http-honeypot authenticated heartbeat client."""

from __future__ import annotations

import json
import logging
import time

import httpx
import pytest

from app.heartbeat import SENSOR_ID, SENSOR_PROTOCOL, SensorHeartbeatClient


def test_heartbeat_sends_exact_payload_and_header() -> None:
    captured: list[httpx.Request] = []
    secret = "super-secret-http-heartbeat-token-value"

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"status": "online"})

    client = SensorHeartbeatClient(
        token=secret,
        transport=httpx.MockTransport(handler),
        retry_base_seconds=0.05,
    )
    assert client.send_once() is True
    assert len(captured) == 1
    req = captured[0]
    assert req.headers.get("X-Sensor-Token") == secret
    assert secret not in str(req.url)
    assert json.loads(req.content.decode("utf-8")) == {
        "sensor_id": SENSOR_ID,
        "protocol": SENSOR_PROTOCOL,
    }


def test_heartbeat_disabled_when_token_missing(caplog: pytest.LogCaptureFixture) -> None:
    client = SensorHeartbeatClient(token="")
    with caplog.at_level(logging.WARNING):
        assert client.start() is False
        assert client.send_once() is False
    assert client.is_running is False


def test_heartbeat_no_retry_on_4xx_and_no_secret_leak(
    caplog: pytest.LogCaptureFixture,
) -> None:
    attempts = 0
    secret = "do-not-log-this-http-token-123456"

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(401, json={"detail": "Unauthorized"})

    client = SensorHeartbeatClient(
        token=secret,
        transport=httpx.MockTransport(handler),
        max_retries=2,
        retry_base_seconds=0.05,
    )
    with caplog.at_level(logging.WARNING):
        assert client.send_once() is False
    assert attempts == 1
    assert secret not in caplog.text


def test_heartbeat_bounded_retries_on_5xx_and_connection_error() -> None:
    attempts = 0

    def handler_500(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503) if attempts < 3 else httpx.Response(200)

    client_500 = SensorHeartbeatClient(
        token="valid-test-token-123456",
        transport=httpx.MockTransport(handler_500),
        max_retries=2,
        retry_base_seconds=0.05,
    )
    assert client_500.send_once() is True
    assert attempts == 3

    err_attempts = 0

    def handler_err(request: httpx.Request) -> httpx.Response:
        nonlocal err_attempts
        err_attempts += 1
        raise httpx.ConnectError("offline")

    client_err = SensorHeartbeatClient(
        token="valid-test-token-123456",
        transport=httpx.MockTransport(handler_err),
        max_retries=2,
        retry_base_seconds=0.05,
    )
    assert client_err.send_once() is False
    assert err_attempts == 3


def test_heartbeat_start_idempotent_and_stops_cleanly() -> None:
    hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(200)

    client = SensorHeartbeatClient(
        token="valid-test-token-123456",
        interval_seconds=0.2,
        transport=httpx.MockTransport(handler),
    )
    assert client.start() is True
    assert client.start() is False  # Idempotent: no duplicate loop
    assert client.is_running is True
    time.sleep(0.15)
    client.stop(timeout=2.0)
    assert client.is_running is False
    assert hits >= 1


def test_forwarding_telemetry_lifecycle_and_heartbeat_integration(tmp_path) -> None:
    from datetime import datetime, timedelta
    from threading import Thread
    from app.forwarder import HoneyTraceForwarder

    pending_file = tmp_path / "pending_events.jsonl"
    state = {"status": 503}

    def ingest_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(state["status"])

    fwd = HoneyTraceForwarder(
        enabled=True,
        ingest_url="http://127.0.0.1:8003/api/v1/events",
        max_retries=1,
        backoff_seconds=0.0,
        retry_interval_seconds=10.0,
        pending_path=pending_file,
        http_client=httpx.Client(transport=httpx.MockTransport(ingest_handler)),
    )
    try:
        # Initial telemetry: 0 failures, None timestamp (never fabricated)
        assert fwd.get_forwarding_telemetry() == (0, None)

        captured_hb: list[dict] = []

        def hb_handler(request: httpx.Request) -> httpx.Response:
            captured_hb.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200)

        hb = SensorHeartbeatClient(
            token="valid-test-token-123456",
            transport=httpx.MockTransport(hb_handler),
            telemetry_provider=fwd.get_forwarding_telemetry,
        )
        assert hb.send_once() is True
        assert captured_hb[-1]["consecutive_forwarding_failures"] == 0
        assert captured_hb[-1]["last_successful_forward_at"] is None

        # Failed forwarding increments failure count and preserves pending file
        sample = {"honeypot_id": SENSOR_ID, "details": {"sensor_event_id": "evt-1"}}
        assert fwd.forward_payload(sample) is False
        assert fwd.get_forwarding_telemetry() == (1, None)
        assert pending_file.exists()

        sample2 = {"honeypot_id": SENSOR_ID, "details": {"sensor_event_id": "evt-2"}}
        assert fwd.forward_payload(sample2) is False
        assert fwd.get_forwarding_telemetry() == (2, None)

        # Heartbeat succeeds even while forwarding fails (metrics stay separate)
        assert hb.send_once() is True
        assert captured_hb[-1]["consecutive_forwarding_failures"] == 2
        assert captured_hb[-1]["last_successful_forward_at"] is None

        # Backend recovers: pending events flush, failure count resets, UTC ts advances
        state["status"] = 201
        assert fwd.flush_pending() == 2
        failures, last_ts = fwd.get_forwarding_telemetry()
        assert failures == 0
        assert last_ts is not None
        parsed = datetime.fromisoformat(last_ts)
        assert parsed.utcoffset() == timedelta(0)

        # Subsequent failure keeps previous last_successful_forward_at unchanged
        state["status"] = 500
        assert fwd.forward_payload({"honeypot_id": SENSOR_ID, "details": {"sensor_event_id": "evt-3"}}) is False
        f_after, ts_after = fwd.get_forwarding_telemetry()
        assert f_after == 1
        assert ts_after == last_ts

        # Heartbeat failure does NOT modify forwarding telemetry
        hb_fail = SensorHeartbeatClient(
            token="valid-test-token-123456",
            transport=httpx.MockTransport(lambda _: httpx.Response(503)),
            max_retries=0,
            telemetry_provider=fwd.get_forwarding_telemetry,
        )
        assert hb_fail.send_once() is False
        assert fwd.get_forwarding_telemetry() == (1, last_ts)

        # Thread-safe concurrent reads and updates
        def worker() -> None:
            for _ in range(25):
                fwd._record_forward_failure()
                _ = fwd.get_forwarding_telemetry()

        threads = [Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert fwd.get_forwarding_telemetry()[0] == 101
    finally:
        fwd.close()


def test_pending_event_count_reported_and_clears_after_retry(tmp_path) -> None:
    from app.forwarder import HoneyTraceForwarder

    pending_file = tmp_path / "pending_events.jsonl"
    state = {"status": 503}

    fwd = HoneyTraceForwarder(
        enabled=True,
        ingest_url="http://127.0.0.1:8003/api/v1/events",
        max_retries=0,
        backoff_seconds=0.0,
        retry_interval_seconds=10.0,
        pending_path=pending_file,
        http_client=httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(state["status"]))),
    )
    try:
        assert fwd.get_pending_event_count() == 0
        captured: list[dict] = []
        hb = SensorHeartbeatClient(
            token="valid-test-token-123456",
            transport=httpx.MockTransport(
                lambda req: (captured.append(json.loads(req.content.decode("utf-8"))), httpx.Response(200))[1]
            ),
            telemetry_provider=fwd.get_heartbeat_telemetry,
        )
        assert hb.send_once() is True
        assert captured[-1]["pending_event_count"] == 0

        assert fwd.forward_payload({"honeypot_id": SENSOR_ID, "details": {"sensor_event_id": "p1"}}) is False
        assert fwd.forward_payload({"honeypot_id": SENSOR_ID, "details": {"sensor_event_id": "p2"}}) is False
        assert fwd.get_pending_event_count() == 2
        assert hb.send_once() is True
        assert captured[-1]["pending_event_count"] == 2
        assert str(pending_file) not in json.dumps(captured[-1])

        state["status"] = 201
        assert fwd.flush_pending() == 2
        assert fwd.get_pending_event_count() == 0
        assert hb.send_once() is True
        assert captured[-1]["pending_event_count"] == 0
    finally:
        fwd.close()
