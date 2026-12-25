"""Google Gemini REST API provider adapter."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.ai.base import (
    AIConfigurationError,
    AIProvider,
    AIProviderAuthError,
    AIProviderHTTPError,
    AIRateLimitError,
    AIRequest,
    AITimeoutError,
    RawAIResult,
)
from app.ai.providers._openai_compat import _parse_retry_after, _safe_int

logger = logging.getLogger(__name__)

GEMINI_API_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"


class GeminiProvider(AIProvider):
    """Real AI provider backed by the Google Gemini generateContent REST API."""

    provider_name = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        base_url: str = GEMINI_API_BASE_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "GEMINI_API_KEY is required when AI_PROVIDER is set to 'gemini'."
            )
        self._api_key = cleaned_key
        self.model = (model or "").strip() or DEFAULT_GEMINI_MODEL
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._base_url = base_url.rstrip("/")
        self._transport = transport

    def generate_investigation(self, request: AIRequest) -> RawAIResult:
        endpoint_url = f"{self._base_url}/{self.model}:generateContent"
        # Pass API key strictly via header, never in the URL query string.
        headers = {
            "x-goog-api-key": self._api_key,
            "Content-Type": "application/json",
        }
        body: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": request.system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": request.user_prompt}]}],
            "generationConfig": {
                "temperature": request.temperature,
                "maxOutputTokens": request.max_output_tokens,
                "responseMimeType": "application/json",
            },
        }

        attempts = max(1, self._max_retries + 1)
        last_error: Exception | None = None

        with httpx.Client(timeout=float(self._timeout_seconds), transport=self._transport) as client:
            for attempt in range(1, attempts + 1):
                try:
                    response = client.post(endpoint_url, headers=headers, json=body)
                except httpx.TimeoutException as exc:
                    last_error = AITimeoutError(
                        f"{self.provider_name} request timed out after {self._timeout_seconds}s."
                    )
                    logger.warning(
                        "AI provider timeout: provider=%s model=%s attempt=%d/%d",
                        self.provider_name,
                        self.model,
                        attempt,
                        attempts,
                    )
                    if attempt < attempts:
                        continue
                    raise last_error from exc
                except httpx.HTTPError as exc:
                    last_error = AIProviderHTTPError(
                        f"{self.provider_name} transport error occurred."
                    )
                    logger.warning(
                        "AI provider transport error: provider=%s model=%s attempt=%d/%d",
                        self.provider_name,
                        self.model,
                        attempt,
                        attempts,
                    )
                    if attempt < attempts:
                        continue
                    raise last_error from exc

                status = response.status_code
                if status == 429:
                    retry_after = _parse_retry_after(response.headers.get("retry-after"))
                    detail = f" Retry after {retry_after:g}s." if retry_after is not None else ""
                    raise AIRateLimitError(
                        f"{self.provider_name} rate limit exceeded (HTTP 429).{detail}",
                        retry_after_seconds=retry_after,
                    )
                if status in {401, 403}:
                    raise AIProviderAuthError(
                        f"{self.provider_name} authentication failed (HTTP {status}). "
                        "Verify GEMINI_API_KEY."
                    )
                if 400 <= status < 500:
                    logger.warning(
                        "AI provider rejected request: provider=%s model=%s status=%d",
                        self.provider_name,
                        self.model,
                        status,
                    )
                    raise AIProviderHTTPError(
                        f"{self.provider_name} rejected request (HTTP {status}).",
                        status_code=status,
                    )
                if status >= 500:
                    last_error = AIProviderHTTPError(
                        f"{self.provider_name} server error (HTTP {status}).",
                        status_code=status,
                    )
                    logger.warning(
                        "AI provider server error: provider=%s model=%s status=%d attempt=%d/%d",
                        self.provider_name,
                        self.model,
                        status,
                        attempt,
                        attempts,
                    )
                    if attempt < attempts:
                        continue
                    raise last_error

                try:
                    payload = response.json()
                except ValueError as exc:
                    raise AIProviderHTTPError(
                        f"{self.provider_name} returned a non-JSON response envelope.",
                        status_code=status,
                    ) from exc

                candidates = payload.get("candidates") if isinstance(payload, dict) else None
                if not isinstance(candidates, list) or not candidates:
                    raise AIProviderHTTPError(
                        f"{self.provider_name} response did not contain any candidates.",
                        status_code=status,
                    )

                first = candidates[0] if isinstance(candidates[0], dict) else {}
                content_obj = first.get("content") if isinstance(first.get("content"), dict) else {}
                parts = content_obj.get("parts") if isinstance(content_obj.get("parts"), list) else []
                text_parts = [
                    p.get("text", "")
                    for p in parts
                    if isinstance(p, dict) and isinstance(p.get("text"), str)
                ]
                content = "".join(text_parts)
                if not content:
                    raise AIProviderHTTPError(
                        f"{self.provider_name} response candidate did not include text content.",
                        status_code=status,
                    )

                usage = (
                    payload.get("usageMetadata")
                    if isinstance(payload.get("usageMetadata"), dict)
                    else {}
                )
                finish_reason = first.get("finishReason")
                if not isinstance(finish_reason, str):
                    finish_reason = None

                return RawAIResult(
                    provider=self.provider_name,
                    model=str(payload.get("modelVersion") or self.model),
                    content=content,
                    prompt_tokens=_safe_int(usage.get("promptTokenCount")),
                    completion_tokens=_safe_int(usage.get("candidatesTokenCount")),
                    total_tokens=_safe_int(usage.get("totalTokenCount")),
                    finish_reason=finish_reason,
                )

        if last_error is not None:
            raise last_error
        raise AIProviderHTTPError(f"{self.provider_name} request failed unexpectedly.")
