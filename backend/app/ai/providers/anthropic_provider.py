"""Anthropic Claude Messages API provider adapter."""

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
from app.ai.providers._openai_compat import (
    _extract_safe_error_metadata,
    _parse_retry_after,
    _safe_int,
)

logger = logging.getLogger(__name__)

ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_API_VERSION = "2026-10-21"
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-5-6"


class AnthropicProvider(AIProvider):
    """Real AI provider backed by the Anthropic Claude Messages API."""

    provider_name = "anthropic"

    def __init__(
        self,
        *,
        api_key: str,
        model: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        endpoint_url: str = ANTHROPIC_MESSAGES_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise AIConfigurationError(
                "ANTHROPIC_API_KEY is required when AI_PROVIDER is set to 'anthropic'."
            )
        self._api_key = cleaned_key
        self.model = (model or "").strip() or DEFAULT_ANTHROPIC_MODEL
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._endpoint_url = endpoint_url
        self._transport = transport

    def generate_investigation(self, request: AIRequest) -> RawAIResult:
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_API_VERSION,
            "Content-Type": "application/json",
        }
        # Anthropic API version 2026-10-21 rejects legacy temperature/top_p/top_k params.
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_output_tokens,
            "system": request.system_prompt,
            "messages": [{"role": "user", "content": request.user_prompt}],
        }

        attempts = max(1, self._max_retries + 1)
        last_error: Exception | None = None

        with httpx.Client(timeout=float(self._timeout_seconds), transport=self._transport) as client:
            for attempt in range(1, attempts + 1):
                try:
                    response = client.post(self._endpoint_url, headers=headers, json=body)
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
                        "Verify ANTHROPIC_API_KEY."
                    )
                if 400 <= status < 500:
                    error_code, error_type = _extract_safe_error_metadata(response)
                    parts = []
                    if error_code:
                        parts.append(f"code={error_code}")
                    if error_type:
                        parts.append(f"type={error_type}")
                    suffix = f"; {', '.join(parts)}" if parts else ""
                    logger.warning(
                        "AI provider rejected request: provider=%s model=%s status=%d code=%s type=%s",
                        self.provider_name,
                        self.model,
                        status,
                        error_code or "unknown",
                        error_type or "unknown",
                    )
                    raise AIProviderHTTPError(
                        f"{self.provider_name} rejected request (HTTP {status}{suffix}).",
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

                blocks = payload.get("content") if isinstance(payload, dict) else None
                if not isinstance(blocks, list) or not blocks:
                    raise AIProviderHTTPError(
                        f"{self.provider_name} response did not contain any content blocks.",
                        status_code=status,
                    )

                text_parts = [
                    blk.get("text", "")
                    for blk in blocks
                    if isinstance(blk, dict)
                    and blk.get("type") == "text"
                    and isinstance(blk.get("text"), str)
                ]
                content = "".join(text_parts)
                if not content:
                    raise AIProviderHTTPError(
                        f"{self.provider_name} response did not include text content.",
                        status_code=status,
                    )

                usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
                in_tokens = _safe_int(usage.get("input_tokens"))
                out_tokens = _safe_int(usage.get("output_tokens"))
                total_tokens = (
                    in_tokens + out_tokens
                    if in_tokens is not None and out_tokens is not None
                    else None
                )
                stop_reason = payload.get("stop_reason")
                if not isinstance(stop_reason, str):
                    stop_reason = None

                return RawAIResult(
                    provider=self.provider_name,
                    model=str(payload.get("model") or self.model),
                    content=content,
                    prompt_tokens=in_tokens,
                    completion_tokens=out_tokens,
                    total_tokens=total_tokens,
                    finish_reason=stop_reason,
                )

        if last_error is not None:
            raise last_error
        raise AIProviderHTTPError(f"{self.provider_name} request failed unexpectedly.")
