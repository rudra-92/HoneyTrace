"""Business logic services for persistent Behavioral Fingerprinting and Threat Memory."""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import ConfigurationError, get_settings
from app.detection.fingerprinting import (
    DEFAULT_FINGERPRINT_VERSION,
    DEFAULT_SIMILARITY_THRESHOLDS,
    SIMILARITY_DISCLAIMER,
    BehavioralFingerprint as DomainBehavioralFingerprint,
    ProtocolName,
    SimilarityResult,
    SimilarityThresholds,
    SimilarityWeights,
    _compute_signature_hash,
    compare_fingerprints,
    extract_behavioral_fingerprint,
)
from app.models.event import Event
from app.models.fingerprint import BehavioralFingerprint, FingerprintLink
from app.repositories.fingerprint_repository import (
    create_fingerprint as repo_create_fingerprint,
    create_or_get_fingerprint_link as repo_create_or_get_link,
    find_active_window_fingerprint,
    get_fingerprint_by_id,
    get_fingerprint_events,
    get_fingerprint_link_by_id,
    get_fingerprint_link_by_pair,
    link_events_to_fingerprint as repo_link_events_to_fingerprint,
    list_alerts_for_events,
    list_eligible_comparison_candidates,
    list_fingerprints as repo_list_fingerprints,
    list_links_for_fingerprint as repo_list_links_for_fingerprint,
    list_recent_events_in_window,
    update_link_feedback as repo_update_link_feedback,
    update_unreviewed_fingerprint_link,
    update_window_fingerprint,
)
from app.schemas.fingerprint import (
    BehavioralFingerprintCreate,
    FingerprintConfidence,
    FingerprintEventSummaryResponse,
    FingerprintFeedback,
    FingerprintFeedbackUpdate,
    FingerprintLinkCreate,
)
from app.services.evidence_service import (
    DEFAULT_EVIDENCE_LIMITS,
    _detect_protocol,
    _extract_observed_details,
    _sanitize_threat_indicators,
    redact_secrets,
    sanitize_untrusted_text,
)

logger = logging.getLogger(__name__)

ALLOWED_FEATURE_DIMENSIONS: frozenset[str] = frozenset(
    {
        "protocols",
        "sequence_bigrams",
        "http",
        "ssh",
        "database",
        "temporal_cadence",
        "rule_deception",
    }
)
_ALLOWED_PROTOCOL_VALUES: frozenset[str] = frozenset({"http", "ssh", "database", "unknown"})
_MAX_FEATURE_TOKENS_PER_DIMENSION = 500
_MAX_FEATURE_TOKEN_LENGTH = 160
_SYNTHETIC_CANDIDATE_RE = re.compile(r"htk_sim_[0-9a-f]{40}(?![0-9a-f])")
_FORBIDDEN_TOKEN_TEXT_RE = re.compile(
    r"(?:token_hash|plaintext_token|sessionid=|cookie\s*[:=]|authorization\s*[:=])",
    re.IGNORECASE,
)


class FingerprintNotFoundError(LookupError):
    """Raised when a BehavioralFingerprint with the requested fingerprint_id does not exist."""


class FingerprintLinkNotFoundError(LookupError):
    """Raised when a FingerprintLink with the requested link_id does not exist."""


class FingerprintValidationError(ValueError):
    """Raised when fingerprint or comparison input fails sanitization or structural rules."""


class FingerprintConflictError(RuntimeError):
    """Raised when persisting a fingerprint conflicts with database constraints."""


@dataclass(frozen=True)
class FingerprintComparisonOutcome:
    """Result of comparing two stored fingerprints, pairing any persisted link with explanation."""

    link: FingerprintLink | None
    created: bool
    similarity: SimilarityResult
    disclaimer: str = SIMILARITY_DISCLAIMER


def _clean_optional_filter(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _validate_token_safe(token: object, *, source_ip: str | None = None) -> str:
    if not isinstance(token, str) or not token.strip():
        raise FingerprintValidationError("Feature tokens must be non-empty strings.")
    cleaned = token.strip()
    if len(cleaned) > _MAX_FEATURE_TOKEN_LENGTH:
        raise FingerprintValidationError("Feature token exceeds maximum allowed length.")
    if _SYNTHETIC_CANDIDATE_RE.search(cleaned) or _FORBIDDEN_TOKEN_TEXT_RE.search(cleaned):
        raise FingerprintValidationError("Feature token contains forbidden secret/credential pattern.")
    if redact_secrets(cleaned) != cleaned:
        raise FingerprintValidationError("Feature token contains secret or credential-like material.")
    if source_ip and source_ip.strip() and source_ip.strip() in cleaned:
        raise FingerprintValidationError("Feature vector must not embed source IP addresses.")
    return cleaned


def _validate_sanitized_feature_vector(
    feature_vector: dict[str, Any],
    *,
    protocols: Sequence[str],
    source_ip: str | None = None,
) -> dict[str, list[str]]:
    if not isinstance(feature_vector, dict):
        raise FingerprintValidationError("feature_vector must be a mapping.")

    normalized_ip = source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None
    sanitized: dict[str, list[str]] = {}

    for key, raw_tokens in feature_vector.items():
        if not isinstance(key, str) or key not in ALLOWED_FEATURE_DIMENSIONS:
            raise FingerprintValidationError(
                f"Unsupported or untrusted feature_vector dimension: {key!r}."
            )
        if not isinstance(raw_tokens, list):
            raise FingerprintValidationError(f"Dimension {key!r} must map to a list of tokens.")
        if len(raw_tokens) > _MAX_FEATURE_TOKENS_PER_DIMENSION:
            raise FingerprintValidationError(
                f"Dimension {key!r} exceeds maximum token limit."
            )

        clean_list: list[str] = []
        seen: set[str] = set()
        for tok in raw_tokens:
            clean_tok = _validate_token_safe(tok, source_ip=normalized_ip)
            if clean_tok not in seen:
                seen.add(clean_tok)
                clean_list.append(clean_tok)
        sanitized[key] = clean_list

    for proto in protocols:
        if not isinstance(proto, str) or proto not in _ALLOWED_PROTOCOL_VALUES:
            raise FingerprintValidationError(f"Unsupported protocol value in fingerprint: {proto!r}.")

    return sanitized


def _orm_to_domain_fingerprint(orm_fp: BehavioralFingerprint) -> DomainBehavioralFingerprint:
    """Convert a stored BehavioralFingerprint ORM row into a domain BehavioralFingerprint."""
    raw_vec = orm_fp.feature_vector if isinstance(orm_fp.feature_vector, dict) else {}
    sanitized_vec = _validate_sanitized_feature_vector(
        raw_vec,
        protocols=orm_fp.protocols if isinstance(orm_fp.protocols, list) else [],
        source_ip=orm_fp.source_ip,
    )
    protocols: tuple[ProtocolName, ...] = tuple(
        sorted(sanitized_vec.get("protocols") or (orm_fp.protocols or []))  # type: ignore[arg-type]
    )
    seq = tuple(sanitized_vec.get("sequence_bigrams", ()))
    http = tuple(sanitized_vec.get("http", ()))
    ssh = tuple(sanitized_vec.get("ssh", ()))
    db = tuple(sanitized_vec.get("database", ()))
    temporal = tuple(sanitized_vec.get("temporal_cadence", ()))
    rule_dec = tuple(sanitized_vec.get("rule_deception", ()))

    total_tokens = (
        len(protocols) + len(seq) + len(http) + len(ssh) + len(db) + len(temporal) + len(rule_dec)
    )
    htk_triggered = "deception:honeytoken_triggered" in rule_dec

    return DomainBehavioralFingerprint(
        fingerprint_version=DEFAULT_FINGERPRINT_VERSION,
        protocols=protocols,
        honeypot_order=(),
        sequence_bigrams=seq,
        http_tokens=http,
        ssh_tokens=ssh,
        database_tokens=db,
        temporal_tokens=temporal,
        rule_deception_tokens=rule_dec,
        event_count=orm_fp.event_count,
        token_count=total_tokens,
        honeytoken_triggered=htk_triggered,
        first_seen=orm_fp.first_seen,
        last_seen=orm_fp.last_seen,
        signature_hash=orm_fp.signature_hash,
    )


def persist_fingerprint(
    db: Session,
    *,
    fingerprint: DomainBehavioralFingerprint | BehavioralFingerprintCreate,
    source_ip: str | None = None,
    simulation_id: str | None = None,
    event_ids: Sequence[UUID] = (),
    expires_at: datetime | None = None,
) -> BehavioralFingerprint:
    """Validate and persist a sanitized behavioral fingerprint into PostgreSQL."""
    if isinstance(fingerprint, DomainBehavioralFingerprint):
        if source_ip is None or not source_ip.strip():
            raise FingerprintValidationError(
                "source_ip is required when persisting an extracted BehavioralFingerprint."
            )
        if fingerprint.first_seen is None or fingerprint.last_seen is None:
            raise FingerprintValidationError(
                "Extracted fingerprint must have first_seen and last_seen timestamps."
            )
        raw_vector = fingerprint.to_feature_vector()
        expected_hash = _compute_signature_hash(raw_vector)
        if fingerprint.signature_hash != expected_hash:
            raise FingerprintValidationError(
                "Extracted fingerprint signature_hash does not match its feature vector."
            )
        payload = BehavioralFingerprintCreate(
            source_ip=source_ip,
            simulation_id=_clean_optional_filter(simulation_id),
            signature_hash=fingerprint.signature_hash,
            feature_vector=raw_vector,
            protocols=list(fingerprint.protocols),
            event_count=fingerprint.event_count,
            first_seen=fingerprint.first_seen,
            last_seen=fingerprint.last_seen,
            expires_at=expires_at,
        )
    else:
        payload = fingerprint

    sanitized_vector = _validate_sanitized_feature_vector(
        payload.feature_vector,
        protocols=payload.protocols,
        source_ip=payload.source_ip,
    )
    cleaned_payload = payload.model_copy(update={"feature_vector": sanitized_vector})

    saved = repo_create_fingerprint(db, data=cleaned_payload, event_ids=event_ids)
    logger.info(
        "Persisted behavioral fingerprint %s (protocols=%s, event_count=%d).",
        saved.fingerprint_id,
        saved.protocols,
        saved.event_count,
    )
    return saved


def create_fingerprint_from_events(
    db: Session,
    *,
    source_ip: str,
    events: Sequence[Event],
    alerts: Sequence[Any] = (),
    simulation_id: str | None = None,
    expires_at: datetime | None = None,
    honeytoken_triggered: bool = False,
) -> BehavioralFingerprint:
    """Extract a fingerprint from Event/Alert records via trusted engine and persist it."""
    if not events:
        raise FingerprintValidationError(
            "At least one event is required to extract and persist a behavioral fingerprint."
        )
    extracted = extract_behavioral_fingerprint(
        events,
        alerts=alerts,
        honeytoken_triggered=honeytoken_triggered,
    )
    event_ids = [ev.event_id for ev in events if getattr(ev, "event_id", None) is not None]
    return persist_fingerprint(
        db,
        fingerprint=extracted,
        source_ip=source_ip,
        simulation_id=simulation_id,
        event_ids=event_ids,
        expires_at=expires_at,
    )


def get_fingerprint(
    db: Session,
    fingerprint_id: UUID,
    *,
    include_events: bool = False,
) -> BehavioralFingerprint:
    """Retrieve a stored BehavioralFingerprint or raise FingerprintNotFoundError."""
    fingerprint = get_fingerprint_by_id(db, fingerprint_id, include_events=include_events)
    if fingerprint is None:
        raise FingerprintNotFoundError(f"Fingerprint '{fingerprint_id}' was not found.")
    return fingerprint


def list_stored_fingerprints(
    db: Session,
    *,
    source_ip: str | None = None,
    simulation_id: str | None = None,
    protocol: str | None = None,
    signature_hash: str | None = None,
    include_expired: bool = True,
    skip: int = 0,
    limit: int = 20,
) -> list[BehavioralFingerprint]:
    """Retrieve stored behavioral fingerprints with optional filters and pagination."""
    cleaned_protocol = _clean_optional_filter(protocol)
    if cleaned_protocol is not None:
        cleaned_protocol = cleaned_protocol.lower()
        if cleaned_protocol not in _ALLOWED_PROTOCOL_VALUES:
            raise FingerprintValidationError(f"Unsupported protocol filter: {protocol!r}.")

    cleaned_sig = _clean_optional_filter(signature_hash)
    if cleaned_sig is not None:
        cleaned_sig = cleaned_sig.lower()

    return repo_list_fingerprints(
        db,
        source_ip=_clean_optional_filter(source_ip),
        simulation_id=_clean_optional_filter(simulation_id),
        protocol=cleaned_protocol,
        signature_hash=cleaned_sig,
        include_expired=include_expired,
        skip=skip,
        limit=limit,
    )


def link_events_to_stored_fingerprint(
    db: Session,
    fingerprint_id: UUID,
    event_ids: Sequence[UUID],
) -> int:
    """Link supporting Event UUIDs to an existing stored BehavioralFingerprint."""
    get_fingerprint(db, fingerprint_id)
    return repo_link_events_to_fingerprint(db, fingerprint_id, event_ids)


def get_fingerprint_supporting_events(
    db: Session,
    fingerprint_id: UUID,
    *,
    skip: int = 0,
    limit: int = 100,
) -> list[Event]:
    """Retrieve chronologically ordered Event records supporting a stored fingerprint."""
    get_fingerprint(db, fingerprint_id)
    return get_fingerprint_events(db, fingerprint_id, skip=skip, limit=limit)


def get_safe_fingerprint_supporting_events(
    db: Session,
    fingerprint_id: UUID,
    *,
    skip: int = 0,
    limit: int = 20,
) -> list[FingerprintEventSummaryResponse]:
    """Retrieve paginated, secret-redacted event summaries supporting a fingerprint."""
    events = get_fingerprint_supporting_events(db, fingerprint_id, skip=skip, limit=limit)
    limits = DEFAULT_EVIDENCE_LIMITS
    summaries: list[FingerprintEventSummaryResponse] = []
    for ev in events:
        protocol = _detect_protocol(ev)
        summaries.append(
            FingerprintEventSummaryResponse(
                event_id=ev.event_id,
                honeypot_id=sanitize_untrusted_text(ev.honeypot_id, max_length=255) or "unknown",
                protocol=protocol,
                event_type=sanitize_untrusted_text(ev.event_type, max_length=255) or "unknown",
                timestamp_utc=ev.timestamp_utc,
                source_ip=sanitize_untrusted_text(ev.source_ip, max_length=64) or "unknown",
                session_id=sanitize_untrusted_text(ev.session_id, max_length=255),
                severity=ev.severity,  # type: ignore[arg-type]
                threat_indicators=_sanitize_threat_indicators(ev.threat_indicators, limits=limits),
                observed_details=_extract_observed_details(ev, protocol, limits=limits),
            )
        )
    return summaries


def _build_match_reasons(similarity: SimilarityResult) -> list[str]:
    reasons: list[str] = [similarity.explanation]
    for dim in similarity.dimension_scores:
        if dim.status == "comparable" and dim.shared_tokens:
            sample = ", ".join(dim.shared_tokens[:10])
            reasons.append(
                f"{dim.dimension} (similarity={dim.similarity}): shared [{sample}]"
            )
    return reasons


def compare_stored_fingerprints(
    db: Session,
    fingerprint_id_a: UUID,
    fingerprint_id_b: UUID,
    *,
    persist: bool = True,
    weights: SimilarityWeights | None = None,
    thresholds: SimilarityThresholds | None = None,
) -> FingerprintComparisonOutcome:
    """Compare two stored fingerprints using compare_fingerprints() and optionally persist link."""
    if fingerprint_id_a == fingerprint_id_b:
        raise FingerprintValidationError("A fingerprint cannot be compared with itself.")

    orm_a = get_fingerprint(db, fingerprint_id_a)
    orm_b = get_fingerprint(db, fingerprint_id_b)

    domain_a = _orm_to_domain_fingerprint(orm_a)
    domain_b = _orm_to_domain_fingerprint(orm_b)
    similarity = compare_fingerprints(
        domain_a,
        domain_b,
        weights=weights,
        thresholds=thresholds,
    )

    existing_link = get_fingerprint_link_by_pair(db, fingerprint_id_a, fingerprint_id_b)
    if existing_link is not None:
        return FingerprintComparisonOutcome(
            link=existing_link,
            created=False,
            similarity=similarity,
            disclaimer=SIMILARITY_DISCLAIMER,
        )

    if (
        not persist
        or not similarity.comparable
        or similarity.similarity_score is None
        or similarity.confidence == "insufficient_evidence"
    ):
        return FingerprintComparisonOutcome(
            link=None,
            created=False,
            similarity=similarity,
            disclaimer=SIMILARITY_DISCLAIMER,
        )

    link_payload = FingerprintLinkCreate(
        fingerprint_id_a=fingerprint_id_a,
        fingerprint_id_b=fingerprint_id_b,
        similarity_score=similarity.similarity_score,
        confidence=similarity.confidence,  # type: ignore[arg-type]
        matching_dimensions=list(similarity.matching_dimensions),
        match_reasons=_build_match_reasons(similarity),
        differences=list(similarity.differences),
        feedback="unreviewed",
    )
    saved_link, created = repo_create_or_get_link(db, data=link_payload)
    logger.info(
        "Fingerprint comparison %s (created=%s, score=%.4f, confidence=%s).",
        saved_link.link_id,
        created,
        saved_link.similarity_score,
        saved_link.confidence,
    )
    return FingerprintComparisonOutcome(
        link=saved_link,
        created=created,
        similarity=similarity,
        disclaimer=SIMILARITY_DISCLAIMER,
    )


def get_comparison_link(
    db: Session,
    link_id: UUID,
) -> FingerprintLink:
    """Retrieve a single stored FingerprintLink by UUID or raise FingerprintLinkNotFoundError."""
    link = get_fingerprint_link_by_id(db, link_id)
    if link is None:
        raise FingerprintLinkNotFoundError(f"Fingerprint link '{link_id}' was not found.")
    return link


def get_comparison_between_fingerprints(
    db: Session,
    fingerprint_id_a: UUID,
    fingerprint_id_b: UUID,
) -> FingerprintLink | None:
    """Retrieve any stored similarity link between two fingerprints (symmetric lookup)."""
    if fingerprint_id_a == fingerprint_id_b:
        raise FingerprintValidationError("A fingerprint cannot be linked to itself.")
    return get_fingerprint_link_by_pair(db, fingerprint_id_a, fingerprint_id_b)


def list_fingerprint_comparisons(
    db: Session,
    fingerprint_id: UUID,
    *,
    confidence: FingerprintConfidence | None = None,
    feedback: FingerprintFeedback | None = None,
    min_score: float | None = None,
    skip: int = 0,
    limit: int = 50,
) -> list[FingerprintLink]:
    """List persisted similarity links involving a stored BehavioralFingerprint."""
    get_fingerprint(db, fingerprint_id)
    return repo_list_links_for_fingerprint(
        db,
        fingerprint_id,
        confidence=confidence,
        feedback=feedback,
        min_score=min_score,
        skip=skip,
        limit=limit,
    )


def update_comparison_feedback(
    db: Session,
    link_id: UUID,
    feedback: FingerprintFeedbackUpdate | FingerprintFeedback,
) -> FingerprintLink:
    """Validate and update analyst similarity feedback on an existing FingerprintLink."""
    validated = (
        feedback
        if isinstance(feedback, FingerprintFeedbackUpdate)
        else FingerprintFeedbackUpdate(feedback=feedback)
    )
    link = get_fingerprint_link_by_id(db, link_id)
    if link is None:
        raise FingerprintLinkNotFoundError(f"Fingerprint link '{link_id}' was not found.")

    updated = repo_update_link_feedback(db, link, validated.feedback)
    logger.info(
        "Updated feedback on fingerprint link %s to %r.",
        updated.link_id,
        updated.feedback,
    )
    return updated


def _get_fingerprint_runtime_config() -> tuple[int, int, int, int]:
    """Return (window_minutes, max_window_events, candidate_limit, retention_days)."""
    try:
        settings = get_settings()
        return (
            settings.fingerprint_window_minutes,
            settings.fingerprint_max_window_events,
            settings.fingerprint_candidate_limit,
            settings.fingerprint_retention_days,
        )
    except ConfigurationError:
        return (15, 100, 25, 90)


def _fingerprint_window_lock_key(source_ip: str, simulation_id: str | None) -> int:
    raw = f"fp-window:{source_ip}|{simulation_id or ''}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=True)


def _acquire_fingerprint_window_lock(
    db: Session,
    source_ip: str,
    simulation_id: str | None,
) -> None:
    try:
        bind = db.get_bind()
    except Exception:
        return
    if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": _fingerprint_window_lock_key(source_ip, simulation_id)},
        )


def _clean_simulation_id(details: object) -> str | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("simulation_id")
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned or None
    return None


def update_activity_window_fingerprint(
    db: Session,
    event: Event,
    *,
    simulation_id: str | None = None,
    window_minutes: int | None = None,
    max_window_events: int | None = None,
    retention_days: int | None = None,
) -> BehavioralFingerprint:
    """Create or update the active behavioral activity-window fingerprint for an event."""
    if not isinstance(event.source_ip, str) or not event.source_ip.strip():
        raise FingerprintValidationError("Event source_ip is required for activity-window grouping.")

    default_window, default_max_events, _, default_retention = _get_fingerprint_runtime_config()
    active_window = window_minutes if window_minutes is not None else default_window
    active_max_events = max_window_events if max_window_events is not None else default_max_events
    active_retention = retention_days if retention_days is not None else default_retention
    if active_window < 1 or active_max_events < 1 or active_retention < 1:
        raise FingerprintValidationError("Activity-window bounds must be >= 1.")

    clean_ip = event.source_ip.strip()
    resolved_sim_id = (
        _clean_optional_filter(simulation_id)
        if simulation_id is not None
        else _clean_simulation_id(event.details)
    )
    event_ts = event.timestamp_utc.astimezone(timezone.utc)

    _acquire_fingerprint_window_lock(db, clean_ip, resolved_sim_id)

    existing = find_active_window_fingerprint(
        db,
        source_ip=clean_ip,
        simulation_id=resolved_sim_id,
        event_ts=event_ts,
        window_minutes=active_window,
    )

    window_delta = timedelta(minutes=active_window)
    recent_events = list_recent_events_in_window(
        db,
        source_ip=clean_ip,
        simulation_id=resolved_sim_id,
        window_start=event_ts - window_delta,
        window_end=event_ts + window_delta,
        limit=active_max_events,
    )
    existing_events = (
        get_fingerprint_events(db, existing.fingerprint_id, limit=active_max_events)
        if existing is not None
        else []
    )

    events_by_id: dict[UUID, Event] = {}
    for ev in (*existing_events, *recent_events, event):
        if getattr(ev, "event_id", None) is not None:
            events_by_id[ev.event_id] = ev

    bounded_events = sorted(
        events_by_id.values(),
        key=lambda ev: (ev.timestamp_utc, ev.event_id),
    )[-active_max_events:]
    window_event_ids = [ev.event_id for ev in bounded_events]
    window_alerts = list_alerts_for_events(db, window_event_ids)

    extracted = extract_behavioral_fingerprint(bounded_events, alerts=window_alerts)
    raw_vector = extracted.to_feature_vector()
    sanitized_vector = _validate_sanitized_feature_vector(
        raw_vector,
        protocols=extracted.protocols,
        source_ip=clean_ip,
    )
    first_seen = extracted.first_seen or event_ts
    last_seen = extracted.last_seen or event_ts
    if existing is not None:
        first_seen = min(existing.first_seen, first_seen)
        last_seen = max(existing.last_seen, last_seen)
    expires_at = last_seen + timedelta(days=active_retention)

    payload = BehavioralFingerprintCreate(
        source_ip=clean_ip,
        simulation_id=resolved_sim_id,
        signature_hash=extracted.signature_hash,
        feature_vector=sanitized_vector,
        protocols=list(extracted.protocols),
        event_count=len(bounded_events),
        first_seen=first_seen,
        last_seen=last_seen,
        expires_at=expires_at,
    )

    if existing is not None:
        return update_window_fingerprint(
            db,
            existing,
            data=payload,
            event_ids=window_event_ids,
        )

    return repo_create_fingerprint(db, data=payload, event_ids=window_event_ids)


def compare_against_threat_memory(
    db: Session,
    fingerprint: BehavioralFingerprint,
    *,
    candidate_limit: int | None = None,
    weights: SimilarityWeights | None = None,
    thresholds: SimilarityThresholds | None = None,
) -> list[FingerprintComparisonOutcome]:
    """Compare an updated window fingerprint against eligible non-expired historical candidates."""
    _, _, default_limit, _ = _get_fingerprint_runtime_config()
    active_limit = candidate_limit if candidate_limit is not None else default_limit
    if active_limit < 1:
        raise FingerprintValidationError("candidate_limit must be >= 1.")

    active_thresholds = thresholds or DEFAULT_SIMILARITY_THRESHOLDS
    domain_fp = _orm_to_domain_fingerprint(fingerprint)

    if (
        domain_fp.event_count < active_thresholds.min_events
        or domain_fp.token_count < active_thresholds.min_feature_tokens
    ):
        return []

    candidates = list_eligible_comparison_candidates(
        db,
        exclude_fingerprint_id=fingerprint.fingerprint_id,
        simulation_id=fingerprint.simulation_id,
        min_event_count=active_thresholds.min_events,
        limit=active_limit,
    )
    if not candidates:
        return []

    candidate_pairs: list[tuple[UUID, DomainBehavioralFingerprint]] = [
        (cand.fingerprint_id, _orm_to_domain_fingerprint(cand)) for cand in candidates
    ]

    outcomes: list[FingerprintComparisonOutcome] = []
    for candidate_id, candidate_domain in candidate_pairs:
        similarity = compare_fingerprints(
            domain_fp,
            candidate_domain,
            weights=weights,
            thresholds=active_thresholds,
        )
        if (
            not similarity.comparable
            or similarity.similarity_score is None
            or similarity.confidence == "insufficient_evidence"
            or similarity.generic_only_suppressed
            or not similarity.potentially_related
        ):
            continue

        link_payload = FingerprintLinkCreate(
            fingerprint_id_a=fingerprint.fingerprint_id,
            fingerprint_id_b=candidate_id,
            similarity_score=similarity.similarity_score,
            confidence=similarity.confidence,  # type: ignore[arg-type]
            matching_dimensions=list(similarity.matching_dimensions),
            match_reasons=_build_match_reasons(similarity),
            differences=list(similarity.differences),
            feedback="unreviewed",
        )

        existing_link = get_fingerprint_link_by_pair(
            db, fingerprint.fingerprint_id, candidate_id
        )
        if existing_link is not None:
            saved_link = update_unreviewed_fingerprint_link(
                db, existing_link, data=link_payload
            )
            created = False
        else:
            saved_link, created = repo_create_or_get_link(db, data=link_payload)

        outcomes.append(
            FingerprintComparisonOutcome(
                link=saved_link,
                created=created,
                similarity=similarity,
                disclaimer=SIMILARITY_DISCLAIMER,
            )
        )

    return outcomes


def process_event_fingerprinting(
    db: Session,
    event: Event,
    *,
    simulation_id: str | None = None,
    window_minutes: int | None = None,
    max_window_events: int | None = None,
    candidate_limit: int | None = None,
    retention_days: int | None = None,
    weights: SimilarityWeights | None = None,
    thresholds: SimilarityThresholds | None = None,
) -> tuple[BehavioralFingerprint | None, list[FingerprintComparisonOutcome]]:
    """Run activity-window fingerprinting (Phase A) then Threat Memory comparison (Phase B).

    Phase A commits before Phase B runs so similarity comparisons never hold advisory
    window locks and a comparison error cannot roll back an already-persisted fingerprint.
    """
    fp = update_activity_window_fingerprint(
        db,
        event,
        simulation_id=simulation_id,
        window_minutes=window_minutes,
        max_window_events=max_window_events,
        retention_days=retention_days,
    )

    try:
        outcomes = compare_against_threat_memory(
            db,
            fp,
            candidate_limit=candidate_limit,
            weights=weights,
            thresholds=thresholds,
        )
    except Exception as exc:
        fp_id = fp.fingerprint_id
        if fp in db:
            db.expunge(fp)
        try:
            db.rollback()
        except Exception:
            pass
        logger.error(
            "Threat Memory comparison failed for fingerprint %s: %s",
            fp_id,
            type(exc).__name__,
        )
        return fp, []

    return fp, outcomes
