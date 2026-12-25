"""Application configuration loaded via python-dotenv and validated with Pydantic."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

BASE_DIR = Path(__file__).resolve().parents[2]


_DEV_FALLBACK_HONEYTOKEN_SECRET = "honeytrace-dev-only-honeytoken-hmac-pepper-change-me"
_DEV_FALLBACK_HEARTBEAT_TOKEN_HTTP = "honeytrace-dev-only-http-heartbeat-token-change-me"
_DEV_FALLBACK_HEARTBEAT_TOKEN_SSH = "honeytrace-dev-only-ssh-heartbeat-token-change-me"
_DEV_FALLBACK_HEARTBEAT_TOKEN_DATABASE = "honeytrace-dev-only-db-heartbeat-token-change-me"


class ConfigurationError(RuntimeError):
    """Raised when required application configuration is missing or invalid."""


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"Invalid boolean environment value: {value!r}")


def _parse_int(value: str | None, default: int, name: str) -> int:
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Environment variable {name} must be an integer.") from exc


class Settings(BaseModel):
    """Validated runtime settings for the HoneyTrace backend."""

    app_name: str = Field(default="HoneyTrace API", min_length=1)
    app_version: str = Field(default="0.1.0", min_length=1)
    environment: str = Field(default="development", min_length=1)
    debug: bool = False
    database_url: str = Field(..., min_length=1)
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=10, ge=0)
    db_pool_pre_ping: bool = True
    db_connect_timeout: int = Field(default=5, ge=1)
    db_echo: bool = False
    correlation_window_minutes: int = Field(default=10, ge=1)
    fingerprint_window_minutes: int = Field(default=15, ge=1)
    fingerprint_max_window_events: int = Field(default=100, ge=1)
    fingerprint_candidate_limit: int = Field(default=25, ge=1)
    fingerprint_retention_days: int = Field(default=90, ge=1)
    sensor_heartbeat_timeout_seconds: int = Field(default=60, ge=1)
    sensor_heartbeat_token_http: str = Field(
        default=_DEV_FALLBACK_HEARTBEAT_TOKEN_HTTP,
        min_length=16,
    )
    sensor_heartbeat_token_ssh: str = Field(
        default=_DEV_FALLBACK_HEARTBEAT_TOKEN_SSH,
        min_length=16,
    )
    sensor_heartbeat_token_database: str = Field(
        default=_DEV_FALLBACK_HEARTBEAT_TOKEN_DATABASE,
        min_length=16,
    )
    honeytoken_hmac_secret: str = Field(
        default=_DEV_FALLBACK_HONEYTOKEN_SECRET,
        min_length=16,
    )
    ai_provider: Literal["groq", "openrouter", "gemini", "openai", "anthropic", "nvidia"] = "groq"
    ai_model: str = ""
    groq_api_key: str = ""
    groq_reasoning_effort: Literal["low", "medium", "high"] = "low"
    openrouter_api_key: str = ""
    gemini_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    nvidia_api_key: str = ""
    nvidia_timeout_seconds: int = Field(default=120, ge=1, le=300)
    ai_timeout_seconds: int = Field(default=30, ge=1, le=120)
    ai_max_retries: int = Field(default=1, ge=0, le=3)
    ai_max_output_tokens: int = Field(default=2000, ge=128, le=8192)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        """Ensure DATABASE_URL is a valid PostgreSQL SQLAlchemy connection URL."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("DATABASE_URL cannot be empty.")
        try:
            parsed = make_url(cleaned)
        except ArgumentError as exc:
            raise ValueError("DATABASE_URL is not a valid SQLAlchemy URL.") from exc

        if parsed.get_backend_name() != "postgresql":
            raise ValueError(
                "DATABASE_URL must use a PostgreSQL dialect (e.g., postgresql+psycopg://...)."
            )
        return cleaned

    @field_validator("honeytoken_hmac_secret")
    @classmethod
    def validate_honeytoken_hmac_secret(cls, value: str) -> str:
        """Ensure HONEYTOKEN_HMAC_SECRET is non-empty and sufficiently long."""
        cleaned = value.strip()
        if len(cleaned) < 16:
            raise ValueError("HONEYTOKEN_HMAC_SECRET must be at least 16 characters.")
        return cleaned

    @field_validator(
        "sensor_heartbeat_token_http",
        "sensor_heartbeat_token_ssh",
        "sensor_heartbeat_token_database",
    )
    @classmethod
    def validate_sensor_heartbeat_tokens(cls, value: str) -> str:
        """Ensure each per-sensor heartbeat credential is non-empty and sufficiently long."""
        cleaned = value.strip()
        if len(cleaned) < 16:
            raise ValueError("Each sensor heartbeat token must be at least 16 characters.")
        return cleaned

    @model_validator(mode="after")
    def validate_distinct_sensor_tokens(self) -> "Settings":
        """Ensure canonical sensors do not share the same heartbeat credential."""
        tokens = [
            self.sensor_heartbeat_token_http,
            self.sensor_heartbeat_token_ssh,
            self.sensor_heartbeat_token_database,
        ]
        if len(set(tokens)) != len(tokens):
            raise ValueError("Each sensor must use a distinct heartbeat token.")
        return self

    def get_sensor_heartbeat_token(self, sensor_id: str) -> str | None:
        """Return the configured heartbeat credential for a canonical sensor_id."""
        return {
            "http-honeypot": self.sensor_heartbeat_token_http,
            "ssh-decoy": self.sensor_heartbeat_token_ssh,
            "database-decoy": self.sensor_heartbeat_token_database,
        }.get(sensor_id)

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "Settings":
        """Load environment variables from .env (if present) and build Settings."""
        dotenv_path = env_file or (BASE_DIR / ".env")
        load_dotenv(dotenv_path=dotenv_path, override=False)

        raw_database_url = os.getenv("DATABASE_URL", "").strip()
        if not raw_database_url:
            raise ConfigurationError(
                "DATABASE_URL environment variable is required and was not provided."
            )

        raw_honeytoken_secret = os.getenv("HONEYTOKEN_HMAC_SECRET", "").strip()
        raw_hb_http = os.getenv("SENSOR_HEARTBEAT_TOKEN_HTTP", "").strip()
        raw_hb_ssh = os.getenv("SENSOR_HEARTBEAT_TOKEN_SSH", "").strip()
        raw_hb_db = os.getenv("SENSOR_HEARTBEAT_TOKEN_DATABASE", "").strip()
        environment = os.getenv("ENVIRONMENT", "development").strip() or "development"
        is_prod = environment.lower() == "production"
        if not raw_honeytoken_secret:
            if is_prod:
                raise ConfigurationError(
                    "HONEYTOKEN_HMAC_SECRET must be set in production environments."
                )
            raw_honeytoken_secret = _DEV_FALLBACK_HONEYTOKEN_SECRET
        for env_name, raw_val in (
            ("SENSOR_HEARTBEAT_TOKEN_HTTP", raw_hb_http),
            ("SENSOR_HEARTBEAT_TOKEN_SSH", raw_hb_ssh),
            ("SENSOR_HEARTBEAT_TOKEN_DATABASE", raw_hb_db),
        ):
            if not raw_val and is_prod:
                raise ConfigurationError(
                    f"{env_name} must be set in production environments."
                )
        if not raw_hb_http:
            raw_hb_http = _DEV_FALLBACK_HEARTBEAT_TOKEN_HTTP
        if not raw_hb_ssh:
            raw_hb_ssh = _DEV_FALLBACK_HEARTBEAT_TOKEN_SSH
        if not raw_hb_db:
            raw_hb_db = _DEV_FALLBACK_HEARTBEAT_TOKEN_DATABASE

        raw_ai_provider = (os.getenv("AI_PROVIDER", "groq").strip().lower() or "groq")
        if raw_ai_provider not in {
            "groq",
            "openrouter",
            "gemini",
            "openai",
            "anthropic",
            "nvidia",
        }:
            raise ConfigurationError(
                "AI_PROVIDER must be one of: groq, openrouter, gemini, openai, anthropic, nvidia."
            )
        raw_groq_reasoning_effort = (
            os.getenv("GROQ_REASONING_EFFORT", "low").strip().lower() or "low"
        )
        if raw_groq_reasoning_effort not in {"low", "medium", "high"}:
            raise ConfigurationError(
                "GROQ_REASONING_EFFORT must be one of: low, medium, high."
            )

        try:
            return cls(
                app_name=os.getenv("APP_NAME", "HoneyTrace API").strip() or "HoneyTrace API",
                app_version=os.getenv("APP_VERSION", "0.1.0").strip() or "0.1.0",
                environment=environment,
                debug=_parse_bool(os.getenv("DEBUG"), False),
                database_url=raw_database_url,
                db_pool_size=_parse_int(os.getenv("DB_POOL_SIZE"), 5, "DB_POOL_SIZE"),
                db_max_overflow=_parse_int(os.getenv("DB_MAX_OVERFLOW"), 10, "DB_MAX_OVERFLOW"),
                db_pool_pre_ping=_parse_bool(os.getenv("DB_POOL_PRE_PING"), True),
                db_connect_timeout=_parse_int(
                    os.getenv("DB_CONNECT_TIMEOUT"), 5, "DB_CONNECT_TIMEOUT"
                ),
                db_echo=_parse_bool(os.getenv("DB_ECHO"), False),
                correlation_window_minutes=_parse_int(
                    os.getenv("CORRELATION_WINDOW_MINUTES"),
                    10,
                    "CORRELATION_WINDOW_MINUTES",
                ),
                fingerprint_window_minutes=_parse_int(
                    os.getenv("FINGERPRINT_WINDOW_MINUTES"),
                    15,
                    "FINGERPRINT_WINDOW_MINUTES",
                ),
                fingerprint_max_window_events=_parse_int(
                    os.getenv("FINGERPRINT_MAX_WINDOW_EVENTS"),
                    100,
                    "FINGERPRINT_MAX_WINDOW_EVENTS",
                ),
                fingerprint_candidate_limit=_parse_int(
                    os.getenv("FINGERPRINT_CANDIDATE_LIMIT"),
                    25,
                    "FINGERPRINT_CANDIDATE_LIMIT",
                ),
                fingerprint_retention_days=_parse_int(
                    os.getenv("FINGERPRINT_RETENTION_DAYS"),
                    90,
                    "FINGERPRINT_RETENTION_DAYS",
                ),
                sensor_heartbeat_timeout_seconds=_parse_int(
                    os.getenv("SENSOR_HEARTBEAT_TIMEOUT_SECONDS"),
                    60,
                    "SENSOR_HEARTBEAT_TIMEOUT_SECONDS",
                ),
                sensor_heartbeat_token_http=raw_hb_http,
                sensor_heartbeat_token_ssh=raw_hb_ssh,
                sensor_heartbeat_token_database=raw_hb_db,
                honeytoken_hmac_secret=raw_honeytoken_secret,
                ai_provider=raw_ai_provider,  # type: ignore[arg-type]
                ai_model=os.getenv("AI_MODEL", "").strip(),
                groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
                groq_reasoning_effort=raw_groq_reasoning_effort,  # type: ignore[arg-type]
                openrouter_api_key=os.getenv("OPENROUTER_API_KEY", "").strip(),
                gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
                openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
                anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
                nvidia_api_key=os.getenv("NVIDIA_API_KEY", "").strip(),
                nvidia_timeout_seconds=_parse_int(
                    os.getenv("NVIDIA_TIMEOUT_SECONDS"), 120, "NVIDIA_TIMEOUT_SECONDS"
                ),
                ai_timeout_seconds=_parse_int(
                    os.getenv("AI_TIMEOUT_SECONDS"), 30, "AI_TIMEOUT_SECONDS"
                ),
                ai_max_retries=_parse_int(
                    os.getenv("AI_MAX_RETRIES"), 1, "AI_MAX_RETRIES"
                ),
                ai_max_output_tokens=_parse_int(
                    os.getenv("AI_MAX_OUTPUT_TOKENS"), 2000, "AI_MAX_OUTPUT_TOKENS"
                ),
            )
        except ValidationError as exc:
            raise ConfigurationError(f"Invalid application configuration: {exc}") from exc


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings loaded from environment variables."""
    return Settings.from_env()
