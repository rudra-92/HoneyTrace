"""Real AI provider adapter implementations."""

from app.ai.providers.anthropic_provider import (
    DEFAULT_ANTHROPIC_MODEL,
    AnthropicProvider,
)
from app.ai.providers.gemini_provider import DEFAULT_GEMINI_MODEL, GeminiProvider
from app.ai.providers.groq_provider import DEFAULT_GROQ_MODEL, GroqProvider
from app.ai.providers.nvidia_provider import (
    DEFAULT_NVIDIA_MODEL,
    NVIDIA_MODEL_CATALOG,
    NvidiaModelSpec,
    NvidiaProvider,
)
from app.ai.providers.openai_provider import DEFAULT_OPENAI_MODEL, OpenAIProvider
from app.ai.providers.openrouter_provider import (
    DEFAULT_OPENROUTER_MODEL,
    OpenRouterProvider,
)

__all__ = [
    "DEFAULT_ANTHROPIC_MODEL",
    "DEFAULT_GEMINI_MODEL",
    "DEFAULT_GROQ_MODEL",
    "DEFAULT_NVIDIA_MODEL",
    "DEFAULT_OPENAI_MODEL",
    "DEFAULT_OPENROUTER_MODEL",
    "NVIDIA_MODEL_CATALOG",
    "AnthropicProvider",
    "GeminiProvider",
    "GroqProvider",
    "NvidiaModelSpec",
    "NvidiaProvider",
    "OpenAIProvider",
    "OpenRouterProvider",
]
