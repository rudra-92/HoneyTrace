"""OpenAI Chat Completions API provider adapter."""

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

OPENAI_CHAT_COMPLETIONS_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"


class OpenAIProvider(AIProvider):
    """Real AI provider backed by the OpenAI Chat Completions API."""

    provider_name = "openai"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        endpoint_url: str = OPENAI_CHAT_COMPLETIONS_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "OPENAI_API_KEY is required when AI_PROVIDER is set to 'openai'."
            )
        self._api_key = cleaned_key
        self.model = (model or "").strip() or DEFAULT_OPENAI_MODEL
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
            transport=self._transport,
        )
