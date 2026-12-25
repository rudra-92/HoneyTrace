"""Shared HTTP execution logic for OpenAI-compatible chat completions providers."""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from app.ai.base import (
    AIProviderAuthError,
    AIProviderHTTPError,
    AIRateLimitError,
    AIRequest,
    AITimeoutError,
    RawAIResult,
)

logger = logging.getLogger(__name__)


_SAFE_ERROR_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _extract_safe_error_metadata(response: httpx.Response) -> tuple[str | None, str | None]:
    """Extract ONLY allowlisted error.code and error.type tokens from a JSON error envelope.

    Never reads, logs, or exposes error.message, failed_generation, raw bodies,
    API keys, or authorization headers.
    """
    try:
        body = response.json()
    except ValueError:
        return None, None
    if not isinstance(body, dict):
        return None, None
    err_obj = body.get("error")
    if not isinstance(err_obj, dict):
        return None, None

    def _safe_token(raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        cleaned = raw.strip()
        if _SAFE_ERROR_TOKEN_RE.match(cleaned):
            return cleaned
        return None

    return _safe_token(err_obj.get("code")), _safe_token(err_obj.get("type"))


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
        return seconds if seconds >= 0 else None
    except ValueError:
        return None


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def execute_chat_completion(
    *,
    provider_name: str,
    endpoint_url: str,
    api_key: str,
    model: str,
    request: AIRequest,
    timeout_seconds: int,
    max_retries: int,
    extra_headers: dict[str, str] | None = None,
    response_format: dict[str, Any] | None = None,
    extra_body: dict[str, Any] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> RawAIResult:
    """Send a bounded chat completions request with strict retry and key-safety rules.

    Retry policy:
    - HTTP 429: NEVER retried in a loop; raises AIRateLimitError with Retry-After if present.
    - HTTP 401/403: NEVER retried; raises AIProviderAuthError.
    - Other HTTP 4xx: NEVER retried; raises AIProviderHTTPError.
    - HTTP 5xx and timeouts/network errors: retried at most ``max_retries`` times.
    - API keys are never included in logs or exception messages.
    """
    headers: dict[str, str] = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)

    body: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": request.system_prompt},
            {"role": "user", "content": request.user_prompt},
        ],
        "temperature": request.temperature,
        "max_tokens": request.max_output_tokens,
        "response_format": response_format if response_format is not None else {"type": "json_object"},
    }
    if extra_body:
        body.update(extra_body)

    attempts = max(1, max_retries + 1)
    last_error: Exception | None = None

    with httpx.Client(timeout=float(timeout_seconds), transport=transport) as client:
        for attempt in range(1, attempts + 1):
            try:
                response = client.post(endpoint_url, headers=headers, json=body)
            except httpx.TimeoutException as exc:
                last_error = AITimeoutError(
                    f"{provider_name} request timed out after {timeout_seconds}s."
                )
                logger.warning(
                    "AI provider timeout: provider=%s model=%s attempt=%d/%d",
                    provider_name,
                    model,
                    attempt,
                    attempts,
                )
                if attempt < attempts:
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                last_error = AIProviderHTTPError(
                    f"{provider_name} transport error occurred."
                )
                logger.warning(
                    "AI provider transport error: provider=%s model=%s attempt=%d/%d",
                    provider_name,
                    model,
                    attempt,
                    attempts,
                )
                if attempt < attempts:
                    continue
                raise last_error from exc

            status = response.status_code
            if status == 429:
                retry_after = _parse_retry_after(response.headers.get("retry-after"))
                detail = (
                    f" Retry after {retry_after:g}s."
                    if retry_after is not None
                    else ""
                )
                raise AIRateLimitError(
                    f"{provider_name} rate limit exceeded (HTTP 429).{detail}",
                    retry_after_seconds=retry_after,
                )

            if status in {401, 403}:
                raise AIProviderAuthError(
                    f"{provider_name} authentication failed (HTTP {status}). "
                    "Verify the configured API key."
                )

            if 400 <= status < 500:
                error_code, error_type = _extract_safe_error_metadata(response)
                meta_parts = []
                if error_code is not None:
                    meta_parts.append(f"code={error_code}")
                if error_type is not None:
                    meta_parts.append(f"type={error_type}")
                meta_suffix = f"; {', '.join(meta_parts)}" if meta_parts else ""
                logger.warning(
                    "AI provider rejected request: provider=%s model=%s status=%d code=%s type=%s",
                    provider_name,
                    model,
                    status,
                    error_code or "unknown",
                    error_type or "unknown",
                )
                raise AIProviderHTTPError(
                    f"{provider_name} rejected request (HTTP {status}{meta_suffix}).",
                    status_code=status,
                )

            if status >= 500:
                last_error = AIProviderHTTPError(
                    f"{provider_name} server error (HTTP {status}).",
                    status_code=status,
                )
                logger.warning(
                    "AI provider server error: provider=%s model=%s status=%d attempt=%d/%d",
                    provider_name,
                    model,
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
                    f"{provider_name} returned a non-JSON response envelope.",
                    status_code=status,
                ) from exc

            choices = payload.get("choices") if isinstance(payload, dict) else None
            if not isinstance(choices, list) or not choices:
                raise AIProviderHTTPError(
                    f"{provider_name} response did not contain any choices.",
                    status_code=status,
                )

            first = choices[0]
            message = first.get("message") if isinstance(first, dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, str):
                raise AIProviderHTTPError(
                    f"{provider_name} response choice did not include text content.",
                    status_code=status,
                )

            usage = payload.get("usage") if isinstance(payload, dict) else None
            prompt_tokens = _safe_int(usage.get("prompt_tokens")) if isinstance(usage, dict) else None
            completion_tokens = (
                _safe_int(usage.get("completion_tokens")) if isinstance(usage, dict) else None
            )
            total_tokens = _safe_int(usage.get("total_tokens")) if isinstance(usage, dict) else None
            finish_reason = first.get("finish_reason") if isinstance(first, dict) else None
            if not isinstance(finish_reason, str):
                finish_reason = None

            return RawAIResult(
                provider=provider_name,
                model=str(payload.get("model") or model),
                content=content,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                finish_reason=finish_reason,
            )

    if last_error is not None:
        raise last_error
    raise AIProviderHTTPError(f"{provider_name} request failed unexpectedly.")
