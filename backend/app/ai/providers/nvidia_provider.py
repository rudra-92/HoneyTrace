"""NVIDIA Nemotron hosted API provider adapter (OpenAI-compatible NIM endpoint)."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.ai.base import (
    AIConfigurationError,
    AIProvider,
    AIRequest,
    RawAIResult,
    build_strict_investigation_json_schema,
)
from app.ai.providers._openai_compat import execute_chat_completion

NVIDIA_CHAT_COMPLETIONS_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
# Verified live callable default model (HTTP 200 on integrate.api.nvidia.com).
DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3.5-super-vl-120b-a12b"


@dataclass(frozen=True)
class NvidiaModelSpec:
    """Verified metadata for selectable hosted Nemotron models on build.nvidia.com."""

    model_id: str
    display_name: str
    context_window_tokens: int | None
    max_output_tokens: int | None
    max_output_tokens_note: str


# Only models verified callable (HTTP 200) on /v1/chat/completions are selectable.
# Context/output limits are left unset unless independently confirmed for the exact hosted endpoint.
NVIDIA_MODEL_CATALOG: tuple[NvidiaModelSpec, ...] = (
    NvidiaModelSpec(
        model_id="nvidia/nemotron-3.5-super-vl-120b-a12b",
        display_name="Nemotron-3.5 Super VL 120B-A12B",
        context_window_tokens=None,
        max_output_tokens=None,
        max_output_tokens_note=(
            "Verified callable (returns reasoning_tokens; governed by AI_MAX_OUTPUT_TOKENS). "
            "Verify exact hosted endpoint limits on build.nvidia.com."
        ),
    ),
    NvidiaModelSpec(
        model_id="nvidia/nemotron-3.5-lightning-30b-a3b",
        display_name="Nemotron-3.5 Lightning 30B-A3B",
        context_window_tokens=None,
        max_output_tokens=None,
        max_output_tokens_note=(
            "Verified callable fast 30B MoE (returns reasoning_tokens). "
            "Verify exact hosted endpoint limits on build.nvidia.com."
        ),
    ),
    NvidiaModelSpec(
        model_id="nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        display_name="Nemotron-3 Nano Omni 30B-A3B Reasoning",
        context_window_tokens=None,
        max_output_tokens=None,
        max_output_tokens_note=(
            "Verified callable omni-modal reasoning model (returns reasoning_tokens). "
            "Verify exact hosted endpoint limits on build.nvidia.com."
        ),
    ),
)

# Deprecated hosted prototype endpoint (not selectable).
DEPRECATED_NVIDIA_HOSTED_MODELS: frozenset[str] = frozenset(
    {"nvidia/nemotron-3-super-120b-a12b"}
)

# Listed in /v1/models but returned HTTP 404 on /v1/chat/completions for this account.
UNAVAILABLE_NVIDIA_ACCOUNT_MODELS: frozenset[str] = frozenset(
    {
        "nvidia/nemotron-3-ultra-550b-a55b",
        "nvidia/nemotron-3.5-decision-8b",
    }
)


class NvidiaProvider(AIProvider):
    """Real AI provider backed by NVIDIA's hosted Nemotron OpenAI-compatible API."""

    provider_name = "nvidia"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        timeout_seconds: int = 120,
        max_retries: int = 0,
        endpoint_url: str = NVIDIA_CHAT_COMPLETIONS_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "NVIDIA_API_KEY is required when AI_PROVIDER is set to 'nvidia'."
            )
        selected_model = (model or "").strip() or DEFAULT_NVIDIA_MODEL
        if selected_model in DEPRECATED_NVIDIA_HOSTED_MODELS:
            raise AIConfigurationError(
                f"NVIDIA hosted prototype endpoint for '{selected_model}' is deprecated. "
                f"Select an active hosted model such as '{DEFAULT_NVIDIA_MODEL}'."
            )
        if selected_model in UNAVAILABLE_NVIDIA_ACCOUNT_MODELS:
            raise AIConfigurationError(
                f"NVIDIA hosted chat-completions endpoint for '{selected_model}' is unavailable "
                f"for this account (HTTP 404). Select '{DEFAULT_NVIDIA_MODEL}' or another verified model."
            )
        self._api_key = cleaned_key
        self.model = selected_model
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
            extra_body={"chat_template_kwargs": {"enable_thinking": False}},
            transport=self._transport,
        )
