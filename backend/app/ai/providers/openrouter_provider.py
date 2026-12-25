"""OpenRouter Chat Completions API provider adapter."""

from __future__ import annotations

import httpx

from app.ai.base import AIConfigurationError, AIProvider, AIRequest, RawAIResult
from app.ai.providers._openai_compat import execute_chat_completion

OPENROUTER_CHAT_COMPLETIONS_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_OPENROUTER_MODEL = "openrouter/free"


class OpenRouterProvider(AIProvider):
    """Alternative real AI provider backed by the OpenRouter OpenAI-compatible API."""

    provider_name = "openrouter"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        endpoint_url: str = OPENROUTER_CHAT_COMPLETIONS_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "OPENROUTER_API_KEY is required when AI_PROVIDER is set to 'openrouter'."
            )
        self._api_key = cleaned_key
        self.model = (model or "").strip() or DEFAULT_OPENROUTER_MODEL
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._endpoint_url = endpoint_url
        self._transport = transport

    def generate_investigation(self, request: AIRequest) -> RawAIResult:
        return execute_chat_completion(
            provider_name=self.provider_name,
            endpoint_url=self._endpoint_url,
            api_key=self._api_key,
            model=self.model,
            request=request,
            timeout_seconds=self._timeout_seconds,
            max_retries=self._max_retries,
            extra_headers={"X-Title": "HoneyTrace"},
            transport=self._transport,
        )
