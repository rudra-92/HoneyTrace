"""Pydantic schemas for AI provider metadata, selection, and live connection testing."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

AIProviderId = Literal["groq", "openrouter", "gemini", "openai", "anthropic", "nvidia"]


class AIProviderModelInfo(BaseModel):
    """Safe, public metadata describing a selectable model for a provider."""

    model_id: str
    display_name: str
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None
    max_output_tokens_note: str | None = None


class AIProviderStatusResponse(BaseModel):
    """Safe status summary for a configured or unconfigured AI provider (no API keys)."""

    provider_id: AIProviderId
    display_name: str
    api_key_env: str
    base_url: str
    api_key_configured: bool
    is_default_provider: bool
    default_model: str
    selected_model: str
    availability: Literal["configured_untested", "missing_api_key"]
    models: list[AIProviderModelInfo] = Field(default_factory=list)


class AnalyzeIncidentRequest(BaseModel):
    """Optional per-request provider and model override for manual AI investigations."""

    provider: AIProviderId | None = None
    model: str | None = Field(default=None, min_length=1, max_length=200)


class AIProviderTestRequest(BaseModel):
    """Optional model override for a genuine live provider connection test."""

    model: str | None = Field(default=None, min_length=1, max_length=200)


class AIProviderTestResponse(BaseModel):
    """Outcome of a genuine live connection test against a real AI provider."""

    provider: AIProviderId
    model: str
    requested_model: str
    returned_model: str
    status: Literal["ok", "error"]
    latency_ms: float | None = None
    detail: str


class SetDefaultAIProviderRequest(BaseModel):
    """Persist default AI provider and model selection (never stores API keys)."""

    provider_id: AIProviderId
    model: str | None = Field(default=None, min_length=1, max_length=200)


class DefaultAIProviderResponse(BaseModel):
    """Confirmed persisted default AI provider and model selection."""

    provider_id: AIProviderId
    model: str
