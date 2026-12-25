"""Unit tests for all 5 real AI providers (Groq, OpenRouter, Gemini, OpenAI, Anthropic)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest

from app.ai import (
    AIConfigurationError,
    AIProviderAuthError,
    AIProviderHTTPError,
    AIRateLimitError,
    AIRequest,
    AITimeoutError,
    build_investigation_request,
    get_ai_provider,
    parse_and_validate_report,
)
from app.ai.providers import (
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_GROQ_MODEL,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    AnthropicProvider,
    GeminiProvider,
    GroqProvider,
    OpenAIProvider,
    OpenRouterProvider,
)
from app.core.config import ConfigurationError, Settings
from app.schemas.evidence import (
    EvidenceAlert,
    EvidenceIncidentSummary,
    EvidenceMetadata,
    EvidenceMitreSummaryEntry,
    EvidenceTimelineEvent,
    IncidentEvidencePackage,
)
from app.services.evidence_service import UNTRUSTED_DATA_NOTICE


def _make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "database_url": "postgresql+psycopg://user:pass@localhost:5432/honeytrace",
        "ai_provider": "groq",
        "ai_model": "",
        "groq_api_key": "gsk_test_secret_key_value_1234567890",
        "openrouter_api_key": "sk-or-v1-test-secret-key-value-1234567890",
        "gemini_api_key": "AIzaSyTestSecretKeyValue1234567890",
        "openai_api_key": "sk-test-openai-secret-key-1234567890",
        "anthropic_api_key": "sk-ant-api03-test-secret-key-1234567890",
        "ai_timeout_seconds": 15,
        "ai_max_retries": 1,
        "ai_max_output_tokens": 1200,
    }
    base.update(overrides)
    return Settings(**base)


def _sample_evidence_package() -> IncidentEvidencePackage:
    now = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    incident_id = uuid4()
    alert_id = uuid4()
    event_id = uuid4()
    return IncidentEvidencePackage(
        incident=EvidenceIncidentSummary(
            incident_id=incident_id,
            title="Cross-honeypot activity",
            description="Correlated SSH and HTTP activity.",
            severity="high",
            status="open",
            source_ip="203.0.113.10",
            simulation_id="sim-ai-test",
            honeypot_ids=["http-honeypot", "ssh-decoy"],
            alert_count=1,
            first_seen=now,
            last_seen=now,
            created_at=now,
            updated_at=now,
        ),
        alerts=[
            EvidenceAlert(
                alert_id=alert_id,
                rule_id="S001",
                title="Repeated SSH auth failures",
                description="Multiple SSH auth failures detected.",
                honeypot_id="ssh-decoy",
                source_ip="203.0.113.10",
                severity="high",
                status="open",
                event_count=1,
                first_seen=now,
                last_seen=now,
                supporting_event_ids=[event_id],
            )
        ],
        mitre_summary=[
            EvidenceMitreSummaryEntry(
                technique_id="T1110",
                technique_name="Brute Force",
                tactic_id="TA0006",
                tactic="Credential Access",
                mapping_status="suspected",
                supporting_alert_ids=[alert_id],
                supporting_rule_ids=["S001"],
            )
        ],
        timeline=[
            EvidenceTimelineEvent(
                event_id=event_id,
                timestamp_utc=now,
                honeypot_id="ssh-decoy",
                protocol="ssh",
                event_type="ssh_auth_failure",
                source_ip="203.0.113.10",
                session_id="sess-1",
                sensor_severity="medium",
                threat_indicators=["brute_force"],
                linked_alert_ids=[alert_id],
                linked_rule_ids=["S001"],
                observed_details={"username": "admin"},
            )
        ],
        metadata=EvidenceMetadata(
            collected_at=now,
            total_alerts=1,
            included_alerts=1,
            total_events=1,
            included_events=1,
            honeypot_count=2,
            included_honeypot_count=1,
            max_alerts=25,
            max_events=100,
            max_string_length=500,
            max_threat_indicators=20,
            untrusted_data_notice=UNTRUSTED_DATA_NOTICE,
        ),
    )


def _valid_report_json(package: IncidentEvidencePackage) -> str:
    event = package.timeline[0]
    alert = package.alerts[0]
    return json.dumps(
        {
            "incident_summary": "Correlated SSH authentication failures observed.",
            "threat_assessment": "Potential automated credential guessing.",
            "attack_progression_narrative": "Single SSH failure sequence recorded.",
            "observed_facts": [
                {
                    "event_id": str(event.event_id),
                    "timestamp_utc": event.timestamp_utc.isoformat(),
                    "honeypot_id": event.honeypot_id,
                    "protocol": event.protocol,
                    "event_type": event.event_type,
                    "summary": "SSH auth failure for user admin.",
                }
            ],
            "analytical_inferences": [
                {
                    "statement": "Inference: pattern aligns with repeated login attempts.",
                    "confidence": "medium",
                    "supporting_alert_ids": [str(alert.alert_id)],
                    "supporting_event_ids": [str(event.event_id)],
                }
            ],
            "behavioral_correlation_explanation": "No attribution claim is made.",
            "mitre_attack_context": [
                {
                    "technique_id": "T1110",
                    "technique_name": "Brute Force",
                    "tactic_id": "TA0006",
                    "tactic": "Credential Access",
                    "mapping_status": "suspected",
                    "rationale": "Suspected mapping from S001.",
                    "supporting_alert_ids": [str(alert.alert_id)],
                }
            ],
            "risk_assessment": {
                "level": "high",
                "confidence": "medium",
                "rationale": "High severity rule S001 triggered.",
            },
            "defensive_recommendations": [
                {
                    "priority": "high",
                    "action": "Monitor source IP and review SSH authentication policies.",
                    "rationale": "Reduces exposure to credential guessing.",
                }
            ],
            "investigation_conclusion": "Analyst triage recommended.",
            "evidence_references": {
                "event_ids": [str(event.event_id)],
                "alert_ids": [str(alert.alert_id)],
            },
        }
    )


def test_registry_selects_all_five_real_providers() -> None:
    assert isinstance(get_ai_provider(_make_settings(ai_provider="groq")), GroqProvider)
    assert get_ai_provider(_make_settings(ai_provider="groq")).model == DEFAULT_GROQ_MODEL

    or_p = get_ai_provider(_make_settings(ai_provider="openrouter", ai_model="custom/model"))
    assert isinstance(or_p, OpenRouterProvider)
    assert or_p.model == "custom/model"

    gem_p = get_ai_provider(_make_settings(ai_provider="gemini"))
    assert isinstance(gem_p, GeminiProvider)
    assert gem_p.model == DEFAULT_GEMINI_MODEL

    oa_p = get_ai_provider(_make_settings(ai_provider="openai"))
    assert isinstance(oa_p, OpenAIProvider)
    assert oa_p.model == DEFAULT_OPENAI_MODEL

    ant_p = get_ai_provider(_make_settings(ai_provider="anthropic"))
    assert isinstance(ant_p, AnthropicProvider)
    assert ant_p.model == DEFAULT_ANTHROPIC_MODEL


@pytest.mark.parametrize(
    ("provider", "key_field", "expected_env"),
    [
        ("groq", "groq_api_key", "GROQ_API_KEY"),
        ("openrouter", "openrouter_api_key", "OPENROUTER_API_KEY"),
        ("gemini", "gemini_api_key", "GEMINI_API_KEY"),
        ("openai", "openai_api_key", "OPENAI_API_KEY"),
        ("anthropic", "anthropic_api_key", "ANTHROPIC_API_KEY"),
    ],
)
def test_registry_missing_keys_fail_without_fallback(
    provider: str, key_field: str, expected_env: str
) -> None:
    with pytest.raises(AIConfigurationError, match=expected_env):
        get_ai_provider(_make_settings(ai_provider=provider, **{key_field: ""}))


@pytest.mark.parametrize("bad_provider", ["mock", "unsupported_vendor"])
def test_settings_from_env_rejects_mock_and_invalid_provider(
    bad_provider: str, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/honeytrace")
    monkeypatch.setenv("AI_PROVIDER", bad_provider)
    with pytest.raises(ConfigurationError, match="AI_PROVIDER"):
        Settings.from_env(env_file=tmp_path / "missing.env")


def test_groq_request_construction_and_strict_schema() -> None:
    pkg = _sample_evidence_package()
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_GROQ_MODEL,
                "choices": [{"message": {"content": _valid_report_json(pkg)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 210, "completion_tokens": 180, "total_tokens": 390},
            },
        )

    provider = GroqProvider(
        api_key="gsk_super_secret_do_not_leak_999999",
        timeout_seconds=10,
        max_retries=1,
        transport=httpx.MockTransport(handler),
    )
    raw = provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=1500))

    assert captured["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert captured["auth"] == "Bearer gsk_super_secret_do_not_leak_999999"
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == DEFAULT_GROQ_MODEL
    assert body["max_tokens"] == 1500
    assert body["reasoning_effort"] == "low"
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    schema = body["response_format"]["json_schema"]["schema"]
    assert schema["additionalProperties"] is False
    assert set(schema["properties"].keys()) == set(schema["required"])
    schema_text = json.dumps(schema)
    for forbidden_kw in ('"minLength"', '"maxLength"', '"format"', '"const"', '"default"'):
        assert forbidden_kw not in schema_text
    assert schema["$defs"]["MitreContextItem"]["properties"]["mapping_status"] == {
        "type": "string",
        "enum": ["suspected"],
    }

    validated = parse_and_validate_report(raw, pkg)
    assert validated.provider == "groq"
    assert validated.usage.total_tokens == 390


def test_openrouter_request_construction_and_headers() -> None:
    pkg = _sample_evidence_package()
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["title"] = request.headers.get("x-title")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_OPENROUTER_MODEL,
                "choices": [{"message": {"content": _valid_report_json(pkg)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 90, "total_tokens": 190},
            },
        )

    provider = OpenRouterProvider(
        api_key="sk-or-v1-test_openrouter_secret_123456",
        transport=httpx.MockTransport(handler),
    )
    raw = provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=900))
    assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert captured["title"] == "HoneyTrace"
    body = captured["body"]
    assert isinstance(body, dict)
    assert "reasoning_effort" not in body
    assert body["response_format"] == {"type": "json_object"}
    assert raw.total_tokens == 190


def test_gemini_request_construction_header_auth_and_usage() -> None:
    pkg = _sample_evidence_package()
    secret = "AIzaSySecretGeminiKeyDoNotPutInUrl12345"
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["api_key_header"] = request.headers.get("x-goog-api-key")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "modelVersion": DEFAULT_GEMINI_MODEL,
                "candidates": [
                    {
                        "content": {"parts": [{"text": _valid_report_json(pkg)}]},
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 300,
                    "candidatesTokenCount": 250,
                    "totalTokenCount": 550,
                },
            },
        )

    provider = GeminiProvider(api_key=secret, transport=httpx.MockTransport(handler))
    raw = provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=2048))
    assert secret not in str(captured["url"])
    assert captured["api_key_header"] == secret
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["maxOutputTokens"] == 2048
    assert raw.provider == "gemini"
    assert raw.total_tokens == 550
    assert parse_and_validate_report(raw, pkg).provider == "gemini"


def test_openai_request_construction_and_strict_schema() -> None:
    pkg = _sample_evidence_package()
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_OPENAI_MODEL,
                "choices": [{"message": {"content": _valid_report_json(pkg)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 200, "completion_tokens": 150, "total_tokens": 350},
            },
        )

    provider = OpenAIProvider(
        api_key="sk-test-openai-secret-key-1234567890",
        transport=httpx.MockTransport(handler),
    )
    raw = provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=2000))
    assert captured["url"] == "https://api.openai.com/v1/chat/completions"
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == DEFAULT_OPENAI_MODEL
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    assert "reasoning_effort" not in body
    assert raw.total_tokens == 350


def test_anthropic_request_construction_no_temperature_and_usage() -> None:
    pkg = _sample_evidence_package()
    secret = "sk-ant-api03-secret-do-not-leak-12345678"
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["api_key"] = request.headers.get("x-api-key")
        captured["version"] = request.headers.get("anthropic-version")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_ANTHROPIC_MODEL,
                "content": [{"type": "text", "text": _valid_report_json(pkg)}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 400, "output_tokens": 300},
            },
        )

    provider = AnthropicProvider(api_key=secret, transport=httpx.MockTransport(handler))
    raw = provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=2000))
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["api_key"] == secret
    assert captured["version"] == "2026-10-21"
    body = captured["body"]
    assert isinstance(body, dict)
    assert "temperature" not in body
    assert body["max_tokens"] == 2000
    assert raw.prompt_tokens == 400
    assert raw.completion_tokens == 300
    assert raw.total_tokens == 700
    assert parse_and_validate_report(raw, pkg).provider == "anthropic"


def test_http_429_does_not_retry_and_preserves_retry_after() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"Retry-After": "12"}, json={"error": "rate_limit"})

    provider = GroqProvider(
        api_key="gsk_never_expose_me_12345678901234",
        max_retries=3,
        transport=httpx.MockTransport(handler),
    )
    req = AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=200)
    with pytest.raises(AIRateLimitError) as exc_info:
        provider.generate_investigation(req)

    assert calls == 1
    assert exc_info.value.retry_after_seconds == 12.0
    assert "gsk_never_expose_me" not in str(exc_info.value)


def test_http_401_does_not_retry_and_never_leaks_api_key() -> None:
    secret_key = "gsk_secret_token_should_never_leak_abc"
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, text=f"Invalid key: {secret_key}")

    provider = GroqProvider(
        api_key=secret_key,
        max_retries=2,
        transport=httpx.MockTransport(handler),
    )
    req = AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=200)
    with pytest.raises(AIProviderAuthError) as exc_info:
        provider.generate_investigation(req)

    assert calls == 1
    assert secret_key not in str(exc_info.value)


def test_http_5xx_bounded_retry_then_error() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="Service unavailable")

    provider = OpenRouterProvider(
        api_key="sk-or-v1-secret_5xx_test_1234567890",
        max_retries=1,
        transport=httpx.MockTransport(handler),
    )
    req = AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=200)
    with pytest.raises(AIProviderHTTPError) as exc_info:
        provider.generate_investigation(req)

    assert calls == 2
    assert exc_info.value.status_code == 503


def test_timeout_retries_and_raises_ai_timeout_error() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("timed out", request=request)

    provider = GeminiProvider(
        api_key="AIzaSyTimeoutTestKey1234567890123",
        timeout_seconds=5,
        max_retries=1,
        transport=httpx.MockTransport(handler),
    )
    req = AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=200)
    with pytest.raises(AITimeoutError, match="timed out"):
        provider.generate_investigation(req)

    assert calls == 2


@pytest.mark.parametrize("effort", ["low", "medium", "high"])
def test_groq_reasoning_effort_options_and_4096_token_budget(effort: str) -> None:
    pkg = _sample_evidence_package()
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": DEFAULT_GROQ_MODEL,
                "choices": [{"message": {"content": _valid_report_json(pkg)}}],
            },
        )

    settings = _make_settings(
        ai_provider="groq",
        groq_reasoning_effort=effort,
        ai_max_output_tokens=4096,
    )
    provider = get_ai_provider(settings, transport=httpx.MockTransport(handler))
    provider.generate_investigation(build_investigation_request(pkg, max_output_tokens=4096))
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["reasoning_effort"] == effort
    assert body["max_tokens"] == 4096


def test_groq_reasoning_effort_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    with pytest.raises(AIConfigurationError, match="GROQ_REASONING_EFFORT"):
        GroqProvider(api_key="gsk_valid_key_value_1234567890", reasoning_effort="extreme")

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/honeytrace")
    monkeypatch.setenv("GROQ_REASONING_EFFORT", "extreme")
    with pytest.raises(ConfigurationError, match="GROQ_REASONING_EFFORT"):
        Settings.from_env(env_file=tmp_path / "missing.env")


@pytest.mark.parametrize(
    ("status_code", "body", "expected_parts", "forbidden_parts"),
    [
        (
            400,
            {
                "error": {
                    "code": "json_validate_failed",
                    "type": "invalid_request_error",
                    "message": "secret_prompt_fragment_123",
                    "failed_generation": "htk_sim_" + "f" * 40,
                }
            },
            ["HTTP 400", "code=json_validate_failed", "type=invalid_request_error"],
            ["secret_prompt_fragment_123", "htk_sim_", "failed_generation"],
        ),
        (
            400,
            {"error": {"message": "no code or type here"}},
            ["HTTP 400"],
            ["no code or type here"],
        ),
        (
            400,
            {"error": {"code": "bad code with spaces secret=123", "type": "invalid\nnewline"}},
            ["HTTP 400"],
            ["bad code", "secret=123", "newline"],
        ),
    ],
)
def test_http_400_safe_allowlisted_error_diagnostics(
    status_code: int,
    body: dict[str, object],
    expected_parts: list[str],
    forbidden_parts: list[str],
    caplog,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json=body)

    provider = GroqProvider(
        api_key="gsk_never_expose_in_400_1234567890",
        max_retries=2,
        transport=httpx.MockTransport(handler),
    )
    req = AIRequest(system_prompt="sys", user_prompt="usr", max_output_tokens=200)
    with caplog.at_level("WARNING", logger="app.ai.providers._openai_compat"):
        with pytest.raises(AIProviderHTTPError) as exc_info:
            provider.generate_investigation(req)

    combined = f"{exc_info.value}\n{caplog.text}"
    for part in expected_parts:
        assert part in str(exc_info.value)
    for forbidden in forbidden_parts:
        assert forbidden not in combined
