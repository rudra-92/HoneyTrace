"""Pydantic v2 schemas for persistent Behavioral Fingerprinting and Threat Memory."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.detection.fingerprinting import COMMON_BACKGROUND_TOKENS, SIMILARITY_DISCLAIMER
from app.models.fingerprint import normalize_fingerprint_pair
from app.schemas.event import EventSeverity
from app.schemas.evidence import EvidenceProtocol

FingerprintConfidence = Literal["low", "medium", "high"]
FingerprintFeedback = Literal[
    "confirmed_similar_activity",
    "false_positive",
    "dismissed",
    "unreviewed",
]

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SYNTHETIC_TOKEN_RE = re.compile(r"htk_sim_[0-9a-f]{40}(?![0-9a-f])")
_SECRET_VALUE_MARKERS_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY|"
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b|"
    r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|"
    r"gh[pous]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})"
    r")",
    re.IGNORECASE,
)


def _assert_secret_free(value: Any, *, field_name: str) -> None:
    """Reject raw synthetic honeytokens or obvious credentials inside persisted fields."""
    if isinstance(value, str):
        if _SYNTHETIC_TOKEN_RE.search(value) or _SECRET_VALUE_MARKERS_RE.search(value):
            raise ValueError(f"{field_name} must not contain raw honeytokens or secrets.")
        return
    if isinstance(value, list):
        for item in value:
            _assert_secret_free(item, field_name=field_name)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _assert_secret_free(k, field_name=field_name)
            _assert_secret_free(v, field_name=field_name)


def _require_tz_aware(value: datetime, *, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    return value


class BehavioralFingerprintCreate(BaseModel):
    """Schema for validating sanitized behavioral fingerprint records before persistence."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_ip: str = Field(..., min_length=1, max_length=64)
    simulation_id: str | None = Field(default=None, min_length=1, max_length=255)
    signature_hash: str = Field(..., min_length=64, max_length=64)
    feature_vector: dict[str, list[str]] = Field(default_factory=dict)
    protocols: list[str] = Field(default_factory=list)
    event_count: int = Field(default=0, ge=0)
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime | None = None

    @field_validator("signature_hash")
    @classmethod
    def validate_signature_hash(cls, value: str) -> str:
        lowered = value.lower()
        if not _SHA256_HEX_RE.fullmatch(lowered):
            raise ValueError("signature_hash must be a valid 64-character SHA-256 hex digest.")
        return lowered

    @field_validator("first_seen", "last_seen")
    @classmethod
    def validate_required_timestamps(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="timestamp")

    @field_validator("expires_at")
    @classmethod
    def validate_optional_expires_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_tz_aware(value, field_name="expires_at")

    @field_validator("feature_vector")
    @classmethod
    def validate_feature_vector_safe(
        cls, value: dict[str, list[str]]
    ) -> dict[str, list[str]]:
        for key in value:
            if key.strip().lower() in {"source_ip", "ip", "ip_address"}:
                raise ValueError("feature_vector must not include source IP metadata.")
        _assert_secret_free(value, field_name="feature_vector")
        return value

    @model_validator(mode="after")
    def validate_window_ordering(self) -> BehavioralFingerprintCreate:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must be greater than or equal to first_seen.")
        return self


_ALLOWED_SUMMARY_DIMENSIONS: tuple[str, ...] = (
    "protocols",
    "sequence_bigrams",
    "http",
    "ssh",
    "database",
    "temporal_cadence",
    "rule_deception",
)
_MAX_SUMMARY_TOKENS_PER_DIM = 10
_MAX_SUMMARY_TOKEN_LENGTH = 96


def build_safe_feature_summary(
    feature_vector: Any,
    *,
    source_ip: str | None = None,
    protocols: Any = None,
    max_tokens_per_dimension: int = _MAX_SUMMARY_TOKENS_PER_DIM,
    max_token_length: int = _MAX_SUMMARY_TOKEN_LENGTH,
) -> FingerprintFeatureSummary:
    """Build a bounded, allowlisted, secret-free summary from stored feature_vector JSON."""
    from app.services.evidence_service import redact_secrets

    vec = feature_vector if isinstance(feature_vector, dict) else {}
    ip_clean = source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None

    dimensions_present: list[str] = []
    token_counts: dict[str, int] = {}
    highlighted_patterns: dict[str, list[str]] = {}
    total_tokens = 0
    truncated = False
    honeytoken_triggered = False

    for dim in _ALLOWED_SUMMARY_DIMENSIONS:
        raw_items = vec.get(dim)
        if not isinstance(raw_items, list):
            continue

        safe_tokens: list[str] = []
        seen: set[str] = set()
        for item in raw_items:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if not cleaned:
                continue
            if _SYNTHETIC_TOKEN_RE.search(cleaned) or _SECRET_VALUE_MARKERS_RE.search(cleaned):
                continue
            if redact_secrets(cleaned) != cleaned:
                continue
            if ip_clean and ip_clean in cleaned:
                continue
            if len(cleaned) > max_token_length:
                cleaned = cleaned[: max_token_length - 3] + "..."
                truncated = True
            if cleaned not in seen:
                seen.add(cleaned)
                safe_tokens.append(cleaned)

        if not safe_tokens:
            continue

        if dim == "rule_deception" and (
            "deception:honeytoken_triggered" in safe_tokens or "rule:HTK001" in safe_tokens
        ):
            honeytoken_triggered = True

        dimensions_present.append(dim)
        token_counts[dim] = len(safe_tokens)
        total_tokens += len(safe_tokens)

        # Prioritize non-generic patterns when capping per-dimension preview tokens.
        informative = [t for t in safe_tokens if t not in COMMON_BACKGROUND_TOKENS]
        common = [t for t in safe_tokens if t in COMMON_BACKGROUND_TOKENS]
        prioritized = informative + common
        if len(prioritized) > max_tokens_per_dimension:
            truncated = True
            prioritized = prioritized[:max_tokens_per_dimension]
        highlighted_patterns[dim] = prioritized

    if not dimensions_present and isinstance(protocols, list) and protocols:
        clean_protos = [
            p.strip()
            for p in protocols
            if isinstance(p, str) and p.strip() in {"http", "ssh", "database", "unknown"}
        ]
        if clean_protos:
            dimensions_present.append("protocols")
            token_counts["protocols"] = len(clean_protos)
            highlighted_patterns["protocols"] = clean_protos[:max_tokens_per_dimension]
            total_tokens += len(clean_protos)

    return FingerprintFeatureSummary(
        dimensions_present=dimensions_present,
        token_counts=token_counts,
        total_tokens=total_tokens,
        honeytoken_triggered=honeytoken_triggered,
        highlighted_patterns=highlighted_patterns,
        truncated=truncated,
    )


class FingerprintFeatureSummary(BaseModel):
    """Bounded, allowlisted behavioral feature summary safe for API exposure."""

    model_config = ConfigDict(str_strip_whitespace=True)

    dimensions_present: list[str] = Field(default_factory=list)
    token_counts: dict[str, int] = Field(default_factory=dict)
    total_tokens: int = Field(default=0, ge=0)
    honeytoken_triggered: bool = False
    highlighted_patterns: dict[str, list[str]] = Field(default_factory=dict)
    truncated: bool = False


class BehavioralFingerprintResponse(BaseModel):
    """Serialized behavioral fingerprint metadata exposing a bounded, safe feature summary."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)

    fingerprint_id: UUID
    source_ip: str
    simulation_id: str | None = None
    signature_hash: str
    protocols: list[str] = Field(default_factory=list)
    event_count: int = Field(..., ge=0)
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    expires_at: datetime | None = None
    feature_summary: FingerprintFeatureSummary = Field(default_factory=FingerprintFeatureSummary)

    @model_validator(mode="before")
    @classmethod
    def sanitize_feature_summary(cls, data: Any) -> Any:
        """Convert stored feature_vector into a bounded summary without exposing raw vectors."""
        if isinstance(data, dict):
            if "feature_summary" in data and "feature_vector" not in data:
                return data
            converted = {k: v for k, v in data.items() if k != "feature_vector"}
            converted.setdefault(
                "feature_summary",
                build_safe_feature_summary(
                    data.get("feature_vector"),
                    source_ip=data.get("source_ip"),
                    protocols=data.get("protocols"),
                ),
            )
            return converted

        if hasattr(data, "fingerprint_id"):
            return {
                "fingerprint_id": getattr(data, "fingerprint_id"),
                "source_ip": getattr(data, "source_ip"),
                "simulation_id": getattr(data, "simulation_id", None),
                "signature_hash": getattr(data, "signature_hash"),
                "protocols": list(getattr(data, "protocols", None) or []),
                "event_count": getattr(data, "event_count"),
                "first_seen": getattr(data, "first_seen"),
                "last_seen": getattr(data, "last_seen"),
                "created_at": getattr(data, "created_at"),
                "expires_at": getattr(data, "expires_at", None),
                "feature_summary": build_safe_feature_summary(
                    getattr(data, "feature_vector", None),
                    source_ip=getattr(data, "source_ip", None),
                    protocols=getattr(data, "protocols", None),
                ),
            }
        return data


class BehavioralFingerprintEventCreate(BaseModel):
    """Schema for linking a supporting Event UUID to a BehavioralFingerprint."""

    model_config = ConfigDict(extra="forbid")

    fingerprint_id: UUID
    event_id: UUID


class BehavioralFingerprintEventResponse(BaseModel):
    """Serialized fingerprint-event association record."""

    model_config = ConfigDict(from_attributes=True)

    fingerprint_id: UUID
    event_id: UUID
    created_at: datetime


class FingerprintLinkCreate(BaseModel):
    """Schema for validating symmetric behavioral similarity links before persistence."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    fingerprint_id_a: UUID
    fingerprint_id_b: UUID
    similarity_score: float = Field(..., ge=0.0, le=1.0)
    confidence: FingerprintConfidence
    matching_dimensions: list[str] = Field(default_factory=list)
    match_reasons: list[str] = Field(default_factory=list)
    differences: list[str] = Field(default_factory=list)
    feedback: FingerprintFeedback | None = "unreviewed"

    @field_validator("similarity_score")
    @classmethod
    def validate_finite_score(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("similarity_score must be a finite number.")
        return value

    @field_validator("matching_dimensions", "match_reasons", "differences")
    @classmethod
    def validate_no_secrets_in_explanations(cls, value: list[str]) -> list[str]:
        _assert_secret_free(value, field_name="explanation")
        return value

    @model_validator(mode="after")
    def validate_and_normalize_pair(self) -> FingerprintLinkCreate:
        if self.fingerprint_id_a == self.fingerprint_id_b:
            raise ValueError("A fingerprint cannot be linked to itself.")
        norm_a, norm_b = normalize_fingerprint_pair(
            self.fingerprint_id_a, self.fingerprint_id_b
        )
        self.fingerprint_id_a = norm_a
        self.fingerprint_id_b = norm_b
        return self


class FingerprintLinkResponse(BaseModel):
    """Serialized behavioral similarity link between two distinct fingerprints."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)

    link_id: UUID
    fingerprint_id_a: UUID
    fingerprint_id_b: UUID
    similarity_score: float = Field(..., ge=0.0, le=1.0)
    confidence: FingerprintConfidence
    matching_dimensions: list[str] = Field(default_factory=list)
    match_reasons: list[str] = Field(default_factory=list)
    differences: list[str] = Field(default_factory=list)
    feedback: FingerprintFeedback | None = "unreviewed"
    disclaimer: str = SIMILARITY_DISCLAIMER
    created_at: datetime
    updated_at: datetime


class FingerprintFeedbackUpdate(BaseModel):
    """Schema for validating analyst feedback updates on a fingerprint link."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    feedback: FingerprintFeedback


class FingerprintMatchResponse(FingerprintLinkResponse):
    """Similarity link response contextualized for one fingerprint with compared_fingerprint_id."""

    compared_fingerprint_id: UUID
    compared_fingerprint_source_ip: str | None = None


class FingerprintEventSummaryResponse(BaseModel):
    """Safe, secret-redacted supporting event summary exposed by fingerprint event APIs."""

    model_config = ConfigDict(str_strip_whitespace=True)

    event_id: UUID
    honeypot_id: str
    protocol: EvidenceProtocol
    event_type: str
    timestamp_utc: datetime
    source_ip: str
    session_id: str | None = None
    severity: EventSeverity
    threat_indicators: list[str] = Field(default_factory=list)
    observed_details: dict[str, Any] = Field(default_factory=dict)
