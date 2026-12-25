"""In-memory honeytoken matching and pre-persistence event sanitization."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.security import (
    SYNTHETIC_HONEYTOKEN_PREFIX,
    hash_honeytoken,
    verify_honeytoken,
)
from app.detection.honeytoken_extractor import (
    SYNTHETIC_CANDIDATE_RE,
    HoneytokenCandidate,
    extract_honeytoken_candidates,
)
from app.detection.rules import RULE_HTK001
from app.models.alert import Alert, alert_events
from app.models.event import Event
from app.repositories.honeytoken_repository import (
    find_matching_active_tokens,
    record_honeytoken_trigger,
)
from app.schemas.event import EventCreate

logger = logging.getLogger(__name__)

REDACTED_HONEYTOKEN = "[REDACTED_HONEYTOKEN]"


class HoneytokenDetectionError(RuntimeError):
    """Base exception for honeytoken matching failures."""


class HoneytokenDetectionDatabaseError(HoneytokenDetectionError):
    """Raised when a database failure interrupts honeytoken lookup (never exposes candidates)."""


@dataclass(frozen=True)
class HoneytokenMatch:
    """Safe, non-secret metadata describing a matched active or triggered honeytoken."""

    honeytoken_id: UUID
    label: str
    token_type: str
    token_hint: str
    placement: str
    status: str
    severity: str
    source_field: str


@dataclass(frozen=True)
class HoneytokenDetectionResult:
    """Structured, non-secret detection result returned by HoneytokenDetector."""

    detected: bool
    matches: tuple[HoneytokenMatch, ...] = ()

    @property
    def matched_honeytoken_ids(self) -> tuple[UUID, ...]:
        """Return UUIDs of matched honeytokens."""
        return tuple(match.honeytoken_id for match in self.matches)

    @property
    def detection_sources(self) -> tuple[str, ...]:
        """Return approved event field names where honeytokens were detected."""
        return tuple(match.source_field for match in self.matches)


def _redact_synthetic_tokens_in_string(value: str) -> str:
    if SYNTHETIC_HONEYTOKEN_PREFIX not in value:
        return value
    return SYNTHETIC_CANDIDATE_RE.sub(REDACTED_HONEYTOKEN, value)


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_synthetic_tokens_in_string(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {
            _redact_synthetic_tokens_in_string(k) if isinstance(k, str) else k: _redact_value(v)
            for k, v in value.items()
        }
    return value


def sanitize_event_payload(event_data: EventCreate) -> EventCreate:
    """Redact EVERY syntactically valid synthetic honeytoken across all persisted Event fields.

    Runs independently of registry lookup or detection results so unregistered, revoked,
    and registered synthetic tokens alike can never reach PostgreSQL.
    """
    updates: dict[str, Any] = {
        "details": _redact_value(event_data.details),
        "threat_indicators": _redact_value(event_data.threat_indicators),
    }
    if event_data.session_id is not None:
        updates["session_id"] = _redact_synthetic_tokens_in_string(event_data.session_id)
    if isinstance(event_data.honeypot_id, str):
        updates["honeypot_id"] = _redact_synthetic_tokens_in_string(event_data.honeypot_id)
    if isinstance(event_data.event_type, str):
        updates["event_type"] = _redact_synthetic_tokens_in_string(event_data.event_type)
    if isinstance(event_data.source_ip, str):
        updates["source_ip"] = _redact_synthetic_tokens_in_string(event_data.source_ip)

    return event_data.model_copy(update=updates)


def _event_lock_key(event_id: UUID) -> int:
    raw = f"htk-event:{event_id}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=True)


def _acquire_event_lock(db: Session, event_id: UUID) -> None:
    try:
        bind = db.get_bind()
    except Exception:
        return
    if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": _event_lock_key(event_id)},
        )


def _build_honeytoken_alert_text(
    event: Event,
    matches: list[HoneytokenMatch],
) -> tuple[str, str]:
    distinct_token_ids = {m.honeytoken_id for m in matches}
    if len(distinct_token_ids) == 1:
        title = f"{RULE_HTK001.title}: {matches[0].label}"[:255]
    else:
        title = f"{RULE_HTK001.title} ({len(distinct_token_ids)} tokens)"[:255]

    match_parts = [
        (
            f"honeytoken_id={m.honeytoken_id}, label={m.label!r}, "
            f"token_type={m.token_type}, token_hint={m.token_hint}, "
            f"source_field={m.source_field}"
        )
        for m in matches
    ]
    description = (
        f"Registered synthetic honeytoken interaction on honeypot '{event.honeypot_id}' "
        f"from {event.source_ip}: {'; '.join(match_parts)}."
    )
    return title, description


class HoneytokenDetector:
    """Matches approved event fields against registered active/triggered honeytokens."""

    def _match_candidates(
        self,
        db: Session,
        candidates: list[HoneytokenCandidate],
    ) -> HoneytokenDetectionResult:
        if not candidates:
            return HoneytokenDetectionResult(detected=False, matches=())

        hashed_pairs: list[tuple[HoneytokenCandidate, str]] = [
            (candidate, hash_honeytoken(candidate.token)) for candidate in candidates
        ]
        candidate_hashes = [digest for _, digest in hashed_pairs]

        try:
            active_records = find_matching_active_tokens(db, candidate_hashes)
        except SQLAlchemyError as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.error(
                "Database failure during honeytoken lookup: %s",
                type(exc).__name__,
            )
            raise HoneytokenDetectionDatabaseError(
                "Failed to evaluate honeytoken candidates due to a database error."
            ) from exc

        if not active_records:
            return HoneytokenDetectionResult(detected=False, matches=())

        matches: list[HoneytokenMatch] = []
        seen_match_keys: set[tuple[UUID, str]] = set()

        for candidate, _ in hashed_pairs:
            for record in active_records:
                if not verify_honeytoken(candidate.token, record.token_hash):
                    continue
                dedup_key = (record.honeytoken_id, candidate.source_field)
                if dedup_key in seen_match_keys:
                    continue
                seen_match_keys.add(dedup_key)
                matches.append(
                    HoneytokenMatch(
                        honeytoken_id=record.honeytoken_id,
                        label=record.label,
                        token_type=record.token_type,
                        token_hint=record.token_hint,
                        placement=record.placement,
                        status=record.status,
                        severity=record.severity,
                        source_field=candidate.source_field,
                    )
                )

        if not matches:
            return HoneytokenDetectionResult(detected=False, matches=())

        for item in matches:
            logger.info(
                "Honeytoken match detected (honeytoken_id=%s, token_type=%s, source_field=%s).",
                item.honeytoken_id,
                item.token_type,
                item.source_field,
            )

        return HoneytokenDetectionResult(detected=True, matches=tuple(matches))

    def detect_candidates(
        self,
        db: Session,
        event_data: EventCreate | Event,
    ) -> HoneytokenDetectionResult:
        """Inspect approved fields in memory and return non-secret match metadata."""
        candidates = extract_honeytoken_candidates(event_data)
        return self._match_candidates(db, candidates)

    def inspect_and_sanitize(
        self,
        db: Session,
        event_data: EventCreate,
    ) -> tuple[HoneytokenDetectionResult, EventCreate]:
        """Sanitize all synthetic candidates before persistence and match approved fields."""
        sanitized_payload = sanitize_event_payload(event_data)
        candidates = extract_honeytoken_candidates(event_data)
        result = self._match_candidates(db, candidates)
        return result, sanitized_payload

    def process_detection(
        self,
        db: Session,
        event: Event,
        detection_result: HoneytokenDetectionResult,
    ) -> Alert | None:
        """Atomically record honeytoken triggers and create a critical HTK001 alert."""
        if not detection_result.detected or not detection_result.matches:
            return None

        try:
            _acquire_event_lock(db, event.event_id)

            existing_alert = db.execute(
                select(Alert)
                .join(alert_events, Alert.alert_id == alert_events.c.alert_id)
                .where(
                    Alert.rule_id == RULE_HTK001.rule_id,
                    alert_events.c.event_id == event.event_id,
                )
                .limit(1)
            ).scalar_one_or_none()
            if existing_alert is not None:
                return None

            triggered_ids: set[UUID] = set()
            for token_id in sorted({m.honeytoken_id for m in detection_result.matches}):
                updated_token = record_honeytoken_trigger(
                    db,
                    token_id,
                    triggered_at=event.timestamp_utc,
                    commit=False,
                )
                if updated_token is not None:
                    triggered_ids.add(updated_token.honeytoken_id)

            effective_matches = [
                m for m in detection_result.matches if m.honeytoken_id in triggered_ids
            ]
            if not effective_matches:
                db.rollback()
                return None

            event_row = db.execute(
                select(Event).where(Event.event_id == event.event_id)
            ).scalar_one_or_none()
            if event_row is None:
                db.rollback()
                return None

            title, description = _build_honeytoken_alert_text(event_row, effective_matches)
            alert = Alert(
                rule_id=RULE_HTK001.rule_id,
                title=title,
                description=description,
                honeypot_id=event_row.honeypot_id,
                source_ip=event_row.source_ip,
                severity=RULE_HTK001.severity,
                status="open",
                event_count=1,
                first_seen=event_row.timestamp_utc,
                last_seen=event_row.timestamp_utc,
            )
            alert.events = [event_row]

            db.add(alert)
            db.commit()
            db.refresh(alert)
            return alert
        except SQLAlchemyError as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.error(
                "Database failure during honeytoken trigger/alert processing for event %s: %s",
                event.event_id,
                type(exc).__name__,
            )
            raise HoneytokenDetectionDatabaseError(
                "Failed to record honeytoken trigger and alert due to a database error."
            ) from exc
