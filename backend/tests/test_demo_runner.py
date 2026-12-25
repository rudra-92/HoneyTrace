"""Comprehensive unit tests for Phase C Backend Attack Simulation Runner (25 scenarios)."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.schemas.demo import ScenarioActionOutcome
from app.services.demo_service import (
    SimulationSafetyError,
    UnknownScenarioError,
    assert_loopback_decoy_target,
    execute_simulations,
    list_simulation_history,
    list_simulation_scenarios,
)


def _http_ok_transport(seen_urls: list[str]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.url.host == "127.0.0.1"
        assert request.url.port == 8001
        assert request.headers.get("X-Simulation-Id")
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handler)


def _db_ok_transport(seen_sql: list[str], *, executed: bool = False) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.1"
        assert request.url.port == 8002
        body = request.content.decode("utf-8")
        seen_sql.append(body)
        return httpx.Response(200, json={"status": "ok", "executed": executed})

    return httpx.MockTransport(handler)


def _mock_ssh_runner(mode: str, items: list) -> list[ScenarioActionOutcome]:
    return [
        ScenarioActionOutcome(
            action=f"{mode}:{item}",
            target="127.0.0.1:2222",
            status="ok",
            detail="mocked ssh decoy ok",
        )
        for item in items
    ]


def test_catalog_contains_25_unique_scenarios_by_protocol() -> None:
    all_scenarios = list_simulation_scenarios()
    assert len(all_scenarios) == 25
    assert len({s.scenario_id for s in all_scenarios}) == 25
    assert len(list_simulation_scenarios("http")) == 10
    assert len(list_simulation_scenarios("ssh")) == 7
    assert len(list_simulation_scenarios("database")) == 8
    for s in all_scenarios:
        assert s.target in {"127.0.0.1:8001", "127.0.0.1:2222", "127.0.0.1:8002"}


def test_loopback_safety_rejects_external_targets_and_wrong_ports() -> None:
    assert_loopback_decoy_target("127.0.0.1", 8001)
    assert_loopback_decoy_target("127.0.0.1", 2222)
    assert_loopback_decoy_target("127.0.0.1", 8002)

    for bad_host, bad_port in (
        ("8.8.8.8", 8001),
        ("example.com", 8001),
        ("192.168.1.10", 8001),
        ("127.0.0.1", 5432),  # real PostgreSQL port must NEVER be allowed
        ("127.0.0.1", 8003),  # backend API port must not be targeted
    ):
        with pytest.raises(SimulationSafetyError):
            assert_loopback_decoy_target(bad_host, bad_port)


def test_execute_all_25_scenarios_using_isolated_transports() -> None:
    seen_http: list[str] = []
    seen_sql: list[str] = []
    all_ids = [s.scenario_id for s in list_simulation_scenarios()]

    summary = execute_simulations(
        all_ids,
        simulation_id="sim-test-all25",
        http_transport=_http_ok_transport(seen_http),
        db_transport=_db_ok_transport(seen_sql, executed=False),
        ssh_runner=_mock_ssh_runner,
    )
    assert summary.total_scenarios == 25
    assert summary.completed_scenarios == 25
    assert summary.partial_failure_scenarios == 0
    assert summary.failed_scenarios == 0
    assert summary.status == "completed"
    assert len(seen_http) > 0
    assert len(seen_sql) > 0
    assert summary.simulation_id == "sim-test-all25"


def test_db_non_execution_safety_violation_is_flagged_failed() -> None:
    summary = execute_simulations(
        ["db_sensitive_query"],
        db_transport=_db_ok_transport([], executed=True),
    )
    assert summary.status == "failed"
    assert summary.failed_scenarios == 1
    assert "executed=true" in summary.scenario_results[0].outcomes[0].detail


def test_partial_failure_and_connection_error_reporting() -> None:
    call_count = 0

    def flaky_http(_: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise httpx.ConnectError("simulated decoy down")
        return httpx.Response(200, json={"ok": True})

    summary = execute_simulations(
        ["http_sensitive_path_discovery"],
        http_transport=httpx.MockTransport(flaky_http),
    )
    assert summary.status == "partial_failure"
    assert summary.partial_failure_scenarios == 1
    res = summary.scenario_results[0]
    assert res.actions_attempted == 3
    assert res.actions_succeeded == 2
    assert res.actions_failed == 1


def test_unknown_scenario_raises_error_and_api_returns_404() -> None:
    with pytest.raises(UnknownScenarioError):
        execute_simulations(["does_not_exist"])

    client = TestClient(app)
    r_list = client.get("/api/v1/demo/scenarios")
    assert r_list.status_code == 200
    assert len(r_list.json()) == 25

    r_http = client.get("/api/v1/demo/scenarios?protocol=http")
    assert r_http.status_code == 200
    assert len(r_http.json()) == 10

    r_bad = client.post("/api/v1/demo/scenarios/run", json={"scenario_ids": ["invalid_id"]})
    assert r_bad.status_code == 404

    r_hist = client.get("/api/v1/demo/history")
    assert r_hist.status_code == 200
    assert len(list_simulation_history()) >= 1
