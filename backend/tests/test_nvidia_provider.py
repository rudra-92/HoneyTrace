"""Unit tests for NVIDIA Nemotron provider, provider catalog/status APIs, and prompt upgrades."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.ai import (
    AIConfigurationError,
    AIProviderAuthError,
    AIRateLimitError,
    AIRequest,
    build_investigation_request,
    get_ai_provider,
    list_provider_statuses,
    redact_sensitive_ai_text,
)
from app.ai.providers.nvidia_provider import (
    DEFAULT_NVIDIA_MODEL,
    NVIDIA_CHAT_COMPLETIONS_URL,
    NVIDIA_MODEL_CATALOG,
    NvidiaProvider,
)
from app.core.config import Settings
from app.main import app
from app.schemas.evidence import (
    EvidenceAlert,
    EvidenceIncidentSummary,
    EvidenceMetadata,
    EvidenceTimelineEvent,
    IncidentEvidencePackage,
)
from app.services.investigation_service import probe_ai_provider_connection

TEST_DB_URL = "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace_test"


def _make_settings(**overrides) -> Settings:
    defaults = {
        "database_url": TEST_DB_URL,
        "ai_provider": "nvidia",
        "nvidia_api_key": "nvapi-test-secret-key-0123456789abcdef",
        "groq_api_key": "gsk_test_groq_key_0123456789abcdef",
        "ai_max_retries": 0,
        "ai_timeout_seconds": 10,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_nvidia_provider_requires_api_key() -> None:
    with pytest.raises(AIConfigurationError, match="NVIDIA_API_KEY"):
        NvidiaProvider(api_key="   ")


def test_nvidia_provider_uses_nim_endpoint_and_strict_schema() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_NVIDIA_MODEL,
                "choices": [
                    {
                        "message": {"content": '{"status":"ok"}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 12,
                    "completion_tokens": 5,
                    "total_tokens": 17,
                },
            },
        )

    provider = NvidiaProvider(
        api_key="nvapi-secret-value-1234567890",
        transport=httpx.MockTransport(handler),
    )
    result = provider.generate_investigation(
        AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=256)
    )

    assert captured["url"] == NVIDIA_CHAT_COMPLETIONS_URL
    assert captured["auth"] == "Bearer nvapi-secret-value-1234567890"
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == DEFAULT_NVIDIA_MODEL
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    assert "reasoning_effort" not in body  # Groq-only param must never leak to NVIDIA

    assert result.provider == "nvidia"
    assert result.model == DEFAULT_NVIDIA_MODEL
    assert result.prompt_tokens == 12
    assert result.completion_tokens == 5
    assert result.total_tokens == 17
    assert result.finish_reason == "stop"


def test_nvidia_model_catalog_has_distinct_verified_limits() -> None:
    by_id = {spec.model_id: spec for spec in NVIDIA_MODEL_CATALOG}
    # Only verified callable models should be in the active selectable catalog
    assert set(by_id.keys()) == {
        "nvidia/nemotron-3.5-super-vl-120b-a12b",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
    }
    assert DEFAULT_NVIDIA_MODEL == "nvidia/nemotron-3.5-super-vl-120b-a12b"
    # Deprecated and unavailable-for-account models must not be selectable
    assert "nvidia/nemotron-3-super-120b-a12b" not in by_id
    assert "nvidia/nemotron-3-ultra-550b-a55b" not in by_id
    assert "nvidia/nemotron-3.5-decision-8b" not in by_id
    # Do not assume unverified 1M/131K limits universally across models
    for spec in NVIDIA_MODEL_CATALOG:
        assert spec.context_window_tokens is None
        assert spec.max_output_tokens is None


def test_nvidia_provider_rejects_deprecated_and_unavailable_models() -> None:
    with pytest.raises(AIConfigurationError, match="deprecated"):
        NvidiaProvider(
            api_key="nvapi-test-secret-0123456789abcdef",
            model="nvidia/nemotron-3-super-120b-a12b",
        )
    for unavailable in (
        "nvidia/nemotron-3-ultra-550b-a55b",
        "nvidia/nemotron-3.5-decision-8b",
    ):
        with pytest.raises(AIConfigurationError, match="unavailable"):
            NvidiaProvider(
                api_key="nvapi-test-secret-0123456789abcdef",
                model=unavailable,
            )


def test_nvidia_provider_auth_and_rate_limit_errors_never_leak_key() -> None:
    secret = "nvapi-do-not-leak-abcdef1234567890"

    def auth_fail(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": f"bad key {secret}"}})

    provider = NvidiaProvider(api_key=secret, transport=httpx.MockTransport(auth_fail))
    with pytest.raises(AIProviderAuthError) as exc_info:
        provider.generate_investigation(
            AIRequest(system_prompt="s", user_prompt="u", max_output_tokens=256)
        )
    assert secret not in str(exc_info.value)

    def rate_limit(_: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "12"})

    rl_provider = NvidiaProvider(api_key=secret, transport=httpx.MockTransport(rate_limit))
    with pytest.raises(AIRateLimitError) as rl_exc:
        rl_provider.generate_investigation(
            AIRequest(system_prompt="s", user_prompt="u", max_output_tokens=256)
        )
    assert rl_exc.value.retry_after_seconds == 12.0


def test_registry_supports_nvidia_and_provider_override_without_fallback() -> None:
    cfg = _make_settings(ai_provider="groq", nvidia_api_key="nvapi-override-key-1234567890")
    selected = get_ai_provider(
        cfg,
        provider_override="nvidia",
        model_override="nvidia/nemotron-3.5-lightning-30b-a3b",
    )
    assert isinstance(selected, NvidiaProvider)
    assert selected.provider_name == "nvidia"
    assert selected.model == "nvidia/nemotron-3.5-lightning-30b-a3b"

    # Missing key for explicit override must fail strictly, never fall back to groq
    no_nvidia = _make_settings(ai_provider="groq", nvidia_api_key="")
    with pytest.raises(AIConfigurationError, match="NVIDIA_API_KEY"):
        get_ai_provider(no_nvidia, provider_override="nvidia")


def test_list_provider_statuses_never_exposes_api_keys() -> None:
    secret_nv = "nvapi-top-secret-key-9876543210"
    secret_groq = "gsk_top_secret_key_9876543210"
    cfg = _make_settings(nvidia_api_key=secret_nv, groq_api_key=secret_groq, openrouter_api_key="")
    statuses = list_provider_statuses(cfg)
    serialized = json.dumps(statuses)
    assert secret_nv not in serialized
    assert secret_groq not in serialized

    by_id = {item["provider_id"]: item for item in statuses}
    assert set(by_id.keys()) == {"groq", "openrouter", "gemini", "openai", "anthropic", "nvidia"}
    assert by_id["nvidia"]["api_key_configured"] is True
    assert by_id["nvidia"]["availability"] == "configured_untested"
    assert by_id["openrouter"]["api_key_configured"] is False
    assert by_id["openrouter"]["availability"] == "missing_api_key"


def test_provider_list_api_returns_all_six_providers_safely() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/ai/providers")
    assert resp.status_code == 200
    items = resp.json()
    ids = {i["provider_id"] for i in items}
    assert ids == {"groq", "openrouter", "gemini", "openai", "anthropic", "nvidia"}
    for item in items:
        assert "api_key" not in item
        assert "api_key_configured" in item
        assert item["availability"] in {"configured_untested", "missing_api_key"}


def test_nvapi_key_is_redacted_and_prompt_includes_demo_safety_rules() -> None:
    sample_bare = "key=nvapi-abc123def456ghi789jkl012"
    redacted_bare = redact_sensitive_ai_text(sample_bare)
    assert "nvapi-abc123def456ghi789jkl012" not in redacted_bare
    assert "[REDACTED_API_KEY]" in redacted_bare

    sample_bearer = "Authorization: Bearer nvapi-abc123def456ghi789jkl012"
    redacted_bearer = redact_sensitive_ai_text(sample_bearer)
    assert "nvapi-abc123def456ghi789jkl012" not in redacted_bearer

    now = datetime.now(timezone.utc)
    inc_id = uuid4()
    ev_id = uuid4()
    al_id = uuid4()
    pkg = IncidentEvidencePackage(
        incident=EvidenceIncidentSummary(
            incident_id=inc_id,
            title="Test Cross-Honeypot",
            description="Demo",
            severity="high",
            status="open",
            source_ip="127.0.0.1",
            simulation_id="sim-test-1234",
            honeypot_ids=["http-honeypot", "database-decoy"],
            alert_count=1,
            first_seen=now,
            last_seen=now,
            created_at=now,
            updated_at=now,
        ),
        alerts=[
            EvidenceAlert(
                alert_id=al_id,
                rule_id="DB001",
                title="Sensitive DB Query",
                description="Simulated",
                honeypot_id="database-decoy",
                source_ip="127.0.0.1",
                severity="medium",
                status="open",
                event_count=1,
                first_seen=now,
                last_seen=now,
                supporting_event_ids=[ev_id],
                mitre_mappings=[],
                mitre_classification="unmapped_insufficient_evidence",
                unmapped_reason="Simulated",
                analytical_note=None,
            )
        ],
        mitre_summary=[],
        timeline=[
            EvidenceTimelineEvent(
                event_id=ev_id,
                timestamp_utc=now,
                honeypot_id="database-decoy",
                protocol="database",
                event_type="db_query",
                source_ip="127.0.0.1",
                session_id=None,
                sensor_severity="medium",
                threat_indicators=[],
                linked_alert_ids=[al_id],
                linked_rule_ids=["DB001"],
                observed_details={"executed": False},
            )
        ],
        metadata=EvidenceMetadata(
            collected_at=now,
            total_alerts=1,
            included_alerts=1,
            total_events=1,
            included_events=1,
            honeypot_count=2,
            included_honeypot_count=2,
            truncated=False,
            max_alerts=25,
            max_events=100,
            max_string_length=500,
            max_threat_indicators=20,
            untrusted_data_notice="Untrusted telemetry.",
        ),
    )
    req = build_investigation_request(pkg)
    assert "127.0.0.1" in req.system_prompt
    assert "executed=false" in req.system_prompt
    assert "observed facts" in req.system_prompt.lower()


def test_connection_test_service_returns_provider_latency_and_detail() -> None:
    def ok_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "private/nvidia/nemotron-3.5-super-120b-a12b",
                "choices": [{"message": {"content": '{"status":"ok"}'}, "finish_reason": "stop"}],
            },
        )

    provider = NvidiaProvider(
        api_key="nvapi-test-probe-0123456789abcdef",
        transport=httpx.MockTransport(ok_handler),
    )
    name, returned_model, latency_ms, detail = probe_ai_provider_connection("nvidia", provider=provider)
    assert name == "nvidia"
    assert returned_model == "private/nvidia/nemotron-3.5-super-120b-a12b"
    assert "requested=nvidia/nemotron-3.5-super-vl-120b-a12b" in detail
    assert "returned=private/nvidia/nemotron-3.5-super-120b-a12b" in detail
    assert latency_ms >= 0.0
    assert "responded successfully" in detail


def test_default_provider_preference_persists_without_storing_keys(tmp_path) -> None:
    from app.ai.registry import _load_saved_default, set_default_provider_preference

    prefs_file = tmp_path / "ai_preferences.json"
    prov, model = set_default_provider_preference(
        "nvidia",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        prefs_path=prefs_file,
    )
    assert prov == "nvidia"
    assert model == "nvidia/nemotron-3.5-lightning-30b-a3b"

    raw = prefs_file.read_text(encoding="utf-8")
    assert "api_key" not in raw.lower()
    assert "nvapi-" not in raw
    loaded_prov, loaded_model = _load_saved_default(prefs_file)
    assert loaded_prov == "nvidia"
    assert loaded_model == "nvidia/nemotron-3.5-lightning-30b-a3b"

    cfg = _make_settings(ai_provider="groq", nvidia_api_key="nvapi-test-secret-0123456789abcdef")
    statuses = list_provider_statuses(cfg, prefs_path=prefs_file)
    by_id = {s["provider_id"]: s for s in statuses}
    assert by_id["nvidia"]["is_default_provider"] is True
    assert by_id["nvidia"]["selected_model"] == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert by_id["groq"]["is_default_provider"] is False


def test_nvidia_uses_120s_timeout_no_retry_and_disables_thinking() -> None:
    from app.ai import AITimeoutError

    cfg = _make_settings(ai_timeout_seconds=30, ai_max_retries=2)
    assert cfg.nvidia_timeout_seconds == 120

    nvidia = get_ai_provider(cfg, provider_override="nvidia")
    assert isinstance(nvidia, NvidiaProvider)
    assert nvidia._timeout_seconds == 120
    assert nvidia._max_retries == 0

    # Groq timeout and retry behavior must remain completely unchanged
    groq = get_ai_provider(cfg, provider_override="groq")
    assert groq._timeout_seconds == 30  # type: ignore[attr-defined]
    assert groq._max_retries == 2  # type: ignore[attr-defined]

    custom_cfg = _make_settings(nvidia_timeout_seconds=180)
    custom_nv = get_ai_provider(custom_cfg, provider_override="nvidia")
    assert custom_nv._timeout_seconds == 180  # type: ignore[attr-defined]

    # Verify enable_thinking=False is sent and timeout raises cleanly without retry
    attempts = 0

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        body = json.loads(request.content.decode("utf-8"))
        assert body["chat_template_kwargs"] == {"enable_thinking": False}
        raise httpx.ReadTimeout("simulated slow response")

    nv = NvidiaProvider(
        api_key="nvapi-timeout-test-0123456789abcdef",
        timeout_seconds=120,
        max_retries=0,
        transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(AITimeoutError, match="nvidia request timed out after 120s"):
        nv.generate_investigation(
            AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=256)
        )
    assert attempts == 1
