"""Groq Chat Completions API provider adapter."""

from __future__ import annotations

import httpx

from app.ai.base import (
    AIConfigurationError,
    AIProvider,
    AIRequest,
    RawAIResult,
    build_strict_investigation_json_schema,
)
from app.ai.providers._openai_compat import execute_chat_completion

GROQ_CHAT_COMPLETIONS_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_GROQ_REASONING_EFFORT = "low"
ALLOWED_GROQ_REASONING_EFFORTS: tuple[str, ...] = ("low", "medium", "high")


class GroqProvider(AIProvider):
    """Primary real AI provider backed by the Groq OpenAI-compatible API."""

    provider_name = "groq"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        reasoning_effort: str = DEFAULT_GROQ_REASONING_EFFORT,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        endpoint_url: str = GROQ_CHAT_COMPLETIONS_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "GROQ_API_KEY is required when AI_PROVIDER is set to 'groq'."
            )
        normalized_effort = (reasoning_effort or "").strip().lower()
        if normalized_effort not in ALLOWED_GROQ_REASONING_EFFORTS:
            raise AIConfigurationError(
                "GROQ_REASONING_EFFORT must be one of: low, medium, high."
            )
        self._api_key = cleaned_key
        self.model = (model or "").strip() or DEFAULT_GROQ_MODEL
        self.reasoning_effort = normalized_effort
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._endpoint_url = endpoint_url
        self._transport = transport

    def generate_investigation(self, request: AIRequest) -> RawAIResult:
        response_format = {
            "type": "json_schema",
            "json_schema": {
                "name": "honeytrace_investigation_report",
                "strict": True,
                "schema": build_strict_investigation_json_schema(),
            },
        }
        return execute_chat_completion(
            provider_name=self.provider_name,
            endpoint_url=self._endpoint_url,
            api_key=self._api_key,
            model=self.model,
            request=request,
            timeout_seconds=self._timeout_seconds,
            max_retries=self._max_retries,
            response_format=response_format,
            extra_body={"reasoning_effort": self.reasoning_effort},
            transport=self._transport,
        )
