"""Configuration-driven AI provider registry with no silent fallback."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from threading import Lock

import httpx

from app.ai.base import AIConfigurationError, AIProvider
from app.ai.providers.anthropic_provider import (
    DEFAULT_ANTHROPIC_MODEL,
    AnthropicProvider,
)
from app.ai.providers.gemini_provider import DEFAULT_GEMINI_MODEL, GeminiProvider
from app.ai.providers.groq_provider import DEFAULT_GROQ_MODEL, GroqProvider
from app.ai.providers.nvidia_provider import (
    DEFAULT_NVIDIA_MODEL,
    NVIDIA_MODEL_CATALOG,
    NvidiaProvider,
)
from app.ai.providers.openai_provider import DEFAULT_OPENAI_MODEL, OpenAIProvider
from app.ai.providers.openrouter_provider import (
    DEFAULT_OPENROUTER_MODEL,
    OpenRouterProvider,
)
from app.core.config import Settings, get_settings

SUPPORTED_AI_PROVIDERS: tuple[str, ...] = (
    "groq",
    "openrouter",
    "gemini",
    "openai",
    "anthropic",
    "nvidia",
)


@dataclass(frozen=True)
class ProviderModelDescriptor:
    """Safe, public metadata describing a provider model option."""

    model_id: str
    display_name: str
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None
    max_output_tokens_note: str | None = None


@dataclass(frozen=True)
class ProviderDescriptor:
    """Safe, public metadata for a supported AI provider (never contains API keys)."""

    provider_id: str
    display_name: str
    default_model: str
    api_key_env: str
    base_url: str
    models: tuple[ProviderModelDescriptor, ...]


PROVIDER_CATALOG: tuple[ProviderDescriptor, ...] = (
    ProviderDescriptor(
        provider_id="groq",
        display_name="Groq",
        default_model=DEFAULT_GROQ_MODEL,
        api_key_env="GROQ_API_KEY",
        base_url="https://api.groq.com/openai/v1",
        models=(
            ProviderModelDescriptor(
                model_id=DEFAULT_GROQ_MODEL,
                display_name="GPT-OSS 120B (Groq)",
            ),
        ),
    ),
    ProviderDescriptor(
        provider_id="openrouter",
        display_name="OpenRouter",
        default_model=DEFAULT_OPENROUTER_MODEL,
        api_key_env="OPENROUTER_API_KEY",
        base_url="https://openrouter.ai/api/v1",
        models=(
            ProviderModelDescriptor(
                model_id=DEFAULT_OPENROUTER_MODEL,
                display_name="OpenRouter Free Router",
            ),
        ),
    ),
    ProviderDescriptor(
        provider_id="gemini",
        display_name="Google Gemini",
        default_model=DEFAULT_GEMINI_MODEL,
        api_key_env="GEMINI_API_KEY",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        models=(
            ProviderModelDescriptor(
                model_id=DEFAULT_GEMINI_MODEL,
                display_name="Gemini 2.5 Flash",
            ),
        ),
    ),
    ProviderDescriptor(
        provider_id="openai",
        display_name="OpenAI",
        default_model=DEFAULT_OPENAI_MODEL,
        api_key_env="OPENAI_API_KEY",
        base_url="https://api.openai.com/v1",
        models=(
            ProviderModelDescriptor(
                model_id=DEFAULT_OPENAI_MODEL,
                display_name="GPT-4o Mini",
            ),
        ),
    ),
    ProviderDescriptor(
        provider_id="anthropic",
        display_name="Anthropic Claude",
        default_model=DEFAULT_ANTHROPIC_MODEL,
        api_key_env="ANTHROPIC_API_KEY",
        base_url="https://api.anthropic.com/v1",
        models=(
            ProviderModelDescriptor(
                model_id=DEFAULT_ANTHROPIC_MODEL,
                display_name="Claude Sonnet",
            ),
        ),
    ),
    ProviderDescriptor(
        provider_id="nvidia",
        display_name="NVIDIA Nemotron",
        default_model=DEFAULT_NVIDIA_MODEL,
        api_key_env="NVIDIA_API_KEY",
        base_url="https://integrate.api.nvidia.com/v1",
        models=tuple(
            ProviderModelDescriptor(
                model_id=spec.model_id,
                display_name=spec.display_name,
                context_window_tokens=spec.context_window_tokens,
                max_output_tokens=spec.max_output_tokens,
                max_output_tokens_note=spec.max_output_tokens_note,
            )
            for spec in NVIDIA_MODEL_CATALOG
        ),
    ),
)

_PROVIDER_KEY_ATTR: dict[str, str] = {
    "groq": "groq_api_key",
    "openrouter": "openrouter_api_key",
    "gemini": "gemini_api_key",
    "openai": "openai_api_key",
    "anthropic": "anthropic_api_key",
    "nvidia": "nvidia_api_key",
}

def is_provider_key_configured(provider_id: str, settings: Settings | None = None) -> bool:
    """Return True if the provider has a non-empty API key configured (never returns the key)."""
    cfg = settings or get_settings()
    attr = _PROVIDER_KEY_ATTR.get(provider_id.strip().lower())
    if attr is None:
        return False
    return bool((getattr(cfg, attr, "") or "").strip())


_PREFS_LOCK = Lock()
_DEFAULT_PREFS_PATH = Path(__file__).resolve().parents[2] / "data" / "ai_preferences.json"


def _load_saved_default(prefs_path: Path | None = None) -> tuple[str | None, str | None]:
    """Load persisted default provider/model (never stores or reads API keys)."""
    target = prefs_path or _DEFAULT_PREFS_PATH
    with _PREFS_LOCK:
        if not target.exists():
            return None, None
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, None
    if not isinstance(raw, dict):
        return None, None
    prov = raw.get("default_provider")
    model = raw.get("default_model")
    clean_prov = prov.strip().lower() if isinstance(prov, str) and prov.strip() else None
    clean_model = model.strip() if isinstance(model, str) and model.strip() else None
    if clean_prov not in SUPPORTED_AI_PROVIDERS:
        return None, None
    return clean_prov, clean_model


def set_default_provider_preference(
    provider_id: str,
    model: str | None = None,
    *,
    prefs_path: Path | None = None,
) -> tuple[str, str]:
    """Persist default AI provider/model selection safely (never modifies .env or stores keys)."""
    normalized = provider_id.strip().lower()
    if normalized not in SUPPORTED_AI_PROVIDERS:
        raise AIConfigurationError(
            f"Unsupported AI_PROVIDER value: {provider_id!r}. "
            f"Expected one of: {', '.join(SUPPORTED_AI_PROVIDERS)}."
        )
    descriptor = next(d for d in PROVIDER_CATALOG if d.provider_id == normalized)
    selected_model = (model or "").strip() or descriptor.default_model
    target = prefs_path or _DEFAULT_PREFS_PATH
    payload = {"default_provider": normalized, "default_model": selected_model}
    with _PREFS_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return normalized, selected_model


def list_provider_statuses(
    settings: Settings | None = None,
    *,
    prefs_path: Path | None = None,
) -> list[dict[str, object]]:
    """Return safe, non-secret status metadata for all supported AI providers."""
    cfg = settings or get_settings()
    saved_provider, saved_model = _load_saved_default(prefs_path)
    active_provider = saved_provider or cfg.ai_provider.strip().lower()
    active_model = saved_model if saved_provider else cfg.ai_model.strip()

    statuses: list[dict[str, object]] = []
    for desc in PROVIDER_CATALOG:
        is_active = desc.provider_id == active_provider
        configured = is_provider_key_configured(desc.provider_id, cfg)
        selected_model = (active_model or desc.default_model) if is_active else desc.default_model
        statuses.append(
            {
                "provider_id": desc.provider_id,
                "display_name": desc.display_name,
                "api_key_env": desc.api_key_env,
                "base_url": desc.base_url,
                "api_key_configured": configured,
                "is_default_provider": is_active,
                "default_model": desc.default_model,
                "selected_model": selected_model,
                "availability": "configured_untested" if configured else "missing_api_key",
                "models": [
                    {
                        "model_id": m.model_id,
                        "display_name": m.display_name,
                        "context_window_tokens": m.context_window_tokens,
                        "max_output_tokens": m.max_output_tokens,
                        "max_output_tokens_note": m.max_output_tokens_note,
                    }
                    for m in desc.models
                ],
            }
        )
    return statuses


def get_ai_provider(
    settings: Settings | None = None,
    *,
    provider_override: str | None = None,
    model_override: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> AIProvider:
    """Instantiate the explicitly configured or requested real AI provider.

    Never falls back silently and never auto-switches between providers.
    """
    cfg = settings or get_settings()
    saved_provider, saved_model = _load_saved_default()
    provider = (provider_override or saved_provider or cfg.ai_provider).strip().lower()
    if provider_override is not None:
        model = (model_override or "").strip() or None
    elif saved_provider is not None:
        model = (model_override or saved_model or "").strip() or None
    else:
        model = (model_override or cfg.ai_model).strip() or None

    if provider == "groq":
        return GroqProvider(
            api_key=cfg.groq_api_key,
            model=model,
            reasoning_effort=cfg.groq_reasoning_effort,
            timeout_seconds=cfg.ai_timeout_seconds,
            max_retries=cfg.ai_max_retries,
            transport=transport,
        )

    if provider == "openrouter":
        return OpenRouterProvider(
            api_key=cfg.openrouter_api_key,
            model=model,
            timeout_seconds=cfg.ai_timeout_seconds,
            max_retries=cfg.ai_max_retries,
            transport=transport,
        )

    if provider == "gemini":
        return GeminiProvider(
            api_key=cfg.gemini_api_key,
            model=model,
            timeout_seconds=cfg.ai_timeout_seconds,
            max_retries=cfg.ai_max_retries,
            transport=transport,
        )

    if provider == "openai":
        return OpenAIProvider(
            api_key=cfg.openai_api_key,
            model=model,
            timeout_seconds=cfg.ai_timeout_seconds,
            max_retries=cfg.ai_max_retries,
            transport=transport,
        )

    if provider == "anthropic":
        return AnthropicProvider(
            api_key=cfg.anthropic_api_key,
            model=model,
            timeout_seconds=cfg.ai_timeout_seconds,
            max_retries=cfg.ai_max_retries,
            transport=transport,
        )

    if provider == "nvidia":
        return NvidiaProvider(
            api_key=cfg.nvidia_api_key,
            model=model,
            timeout_seconds=cfg.nvidia_timeout_seconds,
            max_retries=0,
            transport=transport,
        )

    raise AIConfigurationError(
        f"Unsupported AI_PROVIDER value: {provider!r}. "
        f"Expected one of: {', '.join(SUPPORTED_AI_PROVIDERS)}."
    )
