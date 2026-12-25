"""Rule-based SSH detector implementing rules S001 and S002."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.rules import (
    ALLOWED_SSH_COMMANDS,
    RULE_S001,
    RULE_S002,
    RULE_S003,
    RULE_S004,
    RULE_S005,
    SSH_AUTH_FAILURE_THRESHOLD,
    SSH_AUTH_FAILURE_WINDOW_SECONDS,
    SSH_RECON_COMMANDS,
    SSH_RECON_SEQUENCE_THRESHOLD,
    SSH_SHELL_METACHARACTERS,
    SSH_USERNAME_ENUM_THRESHOLD,
    DetectionResult,
    DetectionSeverity,
)
from app.models.event import Event

_SSH_PRIVESC_RE = re.compile(
    r"(\bsudo\b|\bsu\s+-?|\bchmod\s+\+s\b|\bsetuid\b|/etc/shadow|/etc/sudoers|\bpkexec\b|\bchown\s+root\b)",
    re.IGNORECASE,
)


def _extract_simulation_id(details: Any) -> str | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("simulation_id")
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned or None
    return None


def _is_ssh_event(event: Event) -> bool:
    """Return True if the event represents an SSH honeypot interaction."""
    event_type = event.event_type.strip().lower() if isinstance(event.event_type, str) else ""
    honeypot_id = event.honeypot_id.strip().lower() if isinstance(event.honeypot_id, str) else ""
    return "ssh" in event_type or "ssh" in honeypot_id


def _is_failed_ssh_auth(event: Event) -> bool:
    if not isinstance(event.event_type, str) or event.event_type.strip().lower() != "ssh_auth_attempt":
        return False
    if not isinstance(event.details, dict):
        return False
    outcome = event.details.get("auth_outcome")
    return isinstance(outcome, str) and outcome.strip().lower() == "failure"


def _extract_ssh_command(event: Event) -> str | None:
    if not isinstance(event.event_type, str) or event.event_type.strip().lower() != "ssh_command":
        return None
    if not isinstance(event.details, dict):
        return None
    command = event.details.get("command")
    if not isinstance(command, str):
        return None
    cleaned = command.strip()
    return cleaned or None


class SshDetector:
    """Detector evaluating SSH-specific rules S001 and S002 against stored Event records."""

    def detect(self, db: Session, event: Event) -> list[DetectionResult]:
        """Evaluate SSH rules S001 and S002 for a stored Event."""
        if not _is_ssh_event(event):
            return []

        results: list[DetectionResult] = []

        s001 = self._check_repeated_auth_failures(db, event)
        if s001 is not None:
            results.append(s001)

        s002 = self._check_unusual_command(event)
        if s002 is not None:
            results.append(s002)

        for rule_result in (
            self._check_username_enumeration(db, event),
            self._check_privilege_escalation_probe(event),
            self._check_recon_sequence(db, event),
        ):
            if rule_result is not None:
                results.append(rule_result)

        return results

    def _check_repeated_auth_failures(
        self, db: Session, event: Event
    ) -> DetectionResult | None:
        """Rule S001: detect 3+ failed SSH authentication attempts within 60 seconds."""
        if not _is_failed_ssh_auth(event):
            return None
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None

        target_sim_id = _extract_simulation_id(event.details)
        window_start = event.timestamp_utc - timedelta(seconds=SSH_AUTH_FAILURE_WINDOW_SECONDS)
        stmt = (
            select(Event)
            .where(
                Event.honeypot_id == event.honeypot_id,
                Event.source_ip == event.source_ip,
                Event.event_type == "ssh_auth_attempt",
                Event.timestamp_utc >= window_start,
                Event.timestamp_utc <= event.timestamp_utc,
            )
            .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        )
        candidates = list(db.execute(stmt).scalars().all())
        failures = [
            item
            for item in candidates
            if _is_failed_ssh_auth(item)
            and _extract_simulation_id(item.details) == target_sim_id
        ]

        if len(failures) < SSH_AUTH_FAILURE_THRESHOLD:
            return None

        return DetectionResult(
            rule_id=RULE_S001.rule_id,
            title=RULE_S001.title,
            description=(
                f"Detected {len(failures)} failed SSH authentication attempts from "
                f"{event.source_ip} on honeypot '{event.honeypot_id}' within "
                f"{SSH_AUTH_FAILURE_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_S001.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in failures),
            first_seen=failures[0].timestamp_utc,
            last_seen=failures[-1].timestamp_utc,
        )

    def _check_unusual_command(self, event: Event) -> DetectionResult | None:
        """Rule S002: detect disallowed SSH commands or shell injection metacharacters."""
        cleaned = _extract_ssh_command(event)
        if cleaned is None:
            return None

        has_metachar = any(token in cleaned for token in SSH_SHELL_METACHARACTERS)
        base_cmd = cleaned.split()[0].lower()
        if not has_metachar and base_cmd in ALLOWED_SSH_COMMANDS:
            return None

        rule_severity: DetectionSeverity = "high" if has_metachar else RULE_S002.severity
        return DetectionResult(
            rule_id=RULE_S002.rule_id,
            title=RULE_S002.title,
            description=(
                f"Disallowed or suspicious SSH command '{base_cmd}' attempted on "
                f"honeypot '{event.honeypot_id}' from {event.source_ip}."
            ),
            severity=rule_severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_username_enumeration(
        self, db: Session, event: Event
    ) -> DetectionResult | None:
        if not _is_failed_ssh_auth(event):
            return None
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None
        target_sim_id = _extract_simulation_id(event.details)
        window_start = event.timestamp_utc - timedelta(seconds=SSH_AUTH_FAILURE_WINDOW_SECONDS)
        stmt = (
            select(Event)
            .where(
                Event.honeypot_id == event.honeypot_id,
                Event.source_ip == event.source_ip,
                Event.event_type == "ssh_auth_attempt",
                Event.timestamp_utc >= window_start,
                Event.timestamp_utc <= event.timestamp_utc,
            )
            .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        )
        matched: list[Event] = []
        usernames: set[str] = set()
        for item in db.execute(stmt).scalars().all():
            if not _is_failed_ssh_auth(item):
                continue
            if _extract_simulation_id(item.details) != target_sim_id:
                continue
            if not isinstance(item.details, dict):
                continue
            username = item.details.get("username")
            if isinstance(username, str) and username.strip():
                matched.append(item)
                usernames.add(username.strip().lower())
        if len(usernames) < SSH_USERNAME_ENUM_THRESHOLD:
            return None
        return DetectionResult(
            rule_id=RULE_S003.rule_id,
            title=RULE_S003.title,
            description=(
                f"Detected {len(usernames)} distinct SSH usernames attempted from "
                f"{event.source_ip} on honeypot '{event.honeypot_id}' within "
                f"{SSH_AUTH_FAILURE_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_S003.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in matched),
            first_seen=matched[0].timestamp_utc,
            last_seen=matched[-1].timestamp_utc,
        )

    def _check_privilege_escalation_probe(self, event: Event) -> DetectionResult | None:
        cleaned = _extract_ssh_command(event)
        if cleaned is None or not _SSH_PRIVESC_RE.search(cleaned):
            return None
        return DetectionResult(
            rule_id=RULE_S004.rule_id,
            title=RULE_S004.title,
            description=(
                f"Privilege escalation command pattern attempted on SSH decoy "
                f"'{event.honeypot_id}' from {event.source_ip} (never executed)."
            ),
            severity=RULE_S004.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=(event.event_id,),
            first_seen=event.timestamp_utc,
            last_seen=event.timestamp_utc,
        )

    def _check_recon_sequence(
        self, db: Session, event: Event
    ) -> DetectionResult | None:
        cleaned = _extract_ssh_command(event)
        if cleaned is None:
            return None
        base_cmd = cleaned.split()[0].lower()
        if base_cmd not in SSH_RECON_COMMANDS:
            return None
        if not isinstance(event.source_ip, str) or not event.source_ip.strip():
            return None
        target_sim_id = _extract_simulation_id(event.details)
        window_start = event.timestamp_utc - timedelta(seconds=SSH_AUTH_FAILURE_WINDOW_SECONDS)
        stmt = (
            select(Event)
            .where(
                Event.honeypot_id == event.honeypot_id,
                Event.source_ip == event.source_ip,
                Event.event_type == "ssh_command",
                Event.timestamp_utc >= window_start,
                Event.timestamp_utc <= event.timestamp_utc,
            )
            .order_by(Event.timestamp_utc.asc(), Event.event_id.asc())
        )
        matched: list[Event] = []
        distinct_cmds: set[str] = set()
        for item in db.execute(stmt).scalars().all():
            if _extract_simulation_id(item.details) != target_sim_id:
                continue
            cmd = _extract_ssh_command(item)
            if cmd is None:
                continue
            head = cmd.split()[0].lower()
            if head in SSH_RECON_COMMANDS:
                matched.append(item)
                distinct_cmds.add(head)
        if len(distinct_cmds) < SSH_RECON_SEQUENCE_THRESHOLD:
            return None
        return DetectionResult(
            rule_id=RULE_S005.rule_id,
            title=RULE_S005.title,
            description=(
                f"Detected {len(distinct_cmds)} distinct SSH reconnaissance commands from "
                f"{event.source_ip} on honeypot '{event.honeypot_id}' within "
                f"{SSH_AUTH_FAILURE_WINDOW_SECONDS} seconds."
            ),
            severity=RULE_S005.severity,
            honeypot_id=event.honeypot_id,
            source_ip=event.source_ip,
            supporting_event_ids=tuple(item.event_id for item in matched),
            first_seen=matched[0].timestamp_utc,
            last_seen=matched[-1].timestamp_utc,
        )
