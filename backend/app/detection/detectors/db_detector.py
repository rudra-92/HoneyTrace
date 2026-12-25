"""Rule-based database detector implementing rules DB001 and DB002."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from app.detection.rules import (
    RULE_DB001,
    RULE_DB002,
    RULE_DB003,
    RULE_DB004,
    RULE_DB005,
    DetectionResult,
)
from app.models.event import Event

SENSITIVE_TABLES_PATTERN = re.compile(
    r"\bselect\b[\s\S]*\bfrom\b[\s\S]*\b"
    r"(users|passwords|credentials|secrets|admin_users|accounts|api_keys|tokens|credit_cards)\b",
    re.IGNORECASE,
)

SYSTEM_CATALOG_PATTERN = re.compile(
    r"\b(pg_catalog|pg_tables|pg_user|pg_shadow|pg_roles|pg_stat_activity|"
    r"information_schema|sqlite_master|sys\.tables)\b",
    re.IGNORECASE,
)

DROP_TABLE_PATTERN = re.compile(
    r"\bdrop\s+(table|database|schema)\b",
    re.IGNORECASE,
)

DELETE_PATTERN = re.compile(
    r"\bdelete\s+from\b",
    re.IGNORECASE,
)

TRUNCATE_PATTERN = re.compile(
    r"\btruncate\s+(table\s+)?[a-z_][a-z0-9_.]*",
    re.IGNORECASE,
)

UNION_PATTERN = re.compile(
    r"\bunion\s+(all\s+)?select\b",
    re.IGNORECASE,
)

DB_SCHEMA_ENUM_PATTERN = re.compile(
    r"(\bshow\s+(databases|tables|schemas|columns)\b|\bpg_catalog\b|\bpg_tables\b|"
    r"\binformation_schema\b|\bsqlite_master\b|\bsys\.tables\b)",
    re.IGNORECASE,
)

DB_PRIVESC_PATTERN = re.compile(
    r"\b(grant|revoke|alter\s+role|alter\s+user|create\s+role|create\s+user|superuser)\b",
    re.IGNORECASE,
)

DB_BULK_EXTRACT_PATTERN = re.compile(
    r"(\blimit\s+(?:[1-9]\d{3,})\b|\binto\s+outfile\b|\bcopy\s+[\s\S]+\bto\b|\bmysqldump\b|\bpg_dump\b)",
    re.IGNORECASE,
)


def _is_database_event(event: Event) -> bool:
    """Return True if the event represents a database honeypot interaction."""
    event_type = event.event_type.strip().lower() if isinstance(event.event_type, str) else ""
    honeypot_id = event.honeypot_id.strip().lower() if isinstance(event.honeypot_id, str) else ""
    return (
        event_type.startswith("db_")
        or "database" in event_type
        or "database" in honeypot_id
        or "db-decoy" in honeypot_id
    )


def _extract_sql_query(details: Any) -> str | None:
    """Safely extract raw SQL text from event details without ever executing it."""
    if not isinstance(details, dict):
        return None
    query = details.get("query")
    if not isinstance(query, str):
        return None
    cleaned = query.strip()
    return cleaned or None


class DatabaseDetector:
    """Detector evaluating database-specific rules DB001 and DB002 on stored Events."""

    def detect(self, db: Session, event: Event) -> list[DetectionResult]:
        """Evaluate DB001 and DB002 for a stored database Event."""
        if not _is_database_event(event):
            return []

        if isinstance(event.event_type, str) and event.event_type.strip().lower() not in {
            "db_query",
            "database_query",
        }:
            return []

        query_text = _extract_sql_query(event.details)
        if query_text is None:
            return []

        results: list[DetectionResult] = []

        if SENSITIVE_TABLES_PATTERN.search(query_text) or SYSTEM_CATALOG_PATTERN.search(query_text):
            results.append(
                DetectionResult(
                    rule_id=RULE_DB001.rule_id,
                    title=RULE_DB001.title,
                    description=(
                        f"Database query targeted sensitive tables or system catalogs on "
                        f"honeypot '{event.honeypot_id}' from {event.source_ip}."
                    ),
                    severity=RULE_DB001.severity,
                    honeypot_id=event.honeypot_id,
                    source_ip=event.source_ip,
                    supporting_event_ids=(event.event_id,),
                    first_seen=event.timestamp_utc,
                    last_seen=event.timestamp_utc,
                )
            )

        if (
            DROP_TABLE_PATTERN.search(query_text)
            or DELETE_PATTERN.search(query_text)
            or TRUNCATE_PATTERN.search(query_text)
            or UNION_PATTERN.search(query_text)
        ):
            results.append(
                DetectionResult(
                    rule_id=RULE_DB002.rule_id,
                    title=RULE_DB002.title,
                    description=(
                        f"Destructive SQL statement or UNION injection pattern attempted on "
                        f"honeypot '{event.honeypot_id}' from {event.source_ip}."
                    ),
                    severity=RULE_DB002.severity,
                    honeypot_id=event.honeypot_id,
                    source_ip=event.source_ip,
                    supporting_event_ids=(event.event_id,),
                    first_seen=event.timestamp_utc,
                    last_seen=event.timestamp_utc,
                )
            )

        if DB_SCHEMA_ENUM_PATTERN.search(query_text):
            results.append(
                DetectionResult(
                    rule_id=RULE_DB003.rule_id,
                    title=RULE_DB003.title,
                    description=(
                        f"Simulated SQL query attempted database/schema enumeration on "
                        f"honeypot '{event.honeypot_id}' from {event.source_ip} (never executed)."
                    ),
                    severity=RULE_DB003.severity,
                    honeypot_id=event.honeypot_id,
                    source_ip=event.source_ip,
                    supporting_event_ids=(event.event_id,),
                    first_seen=event.timestamp_utc,
                    last_seen=event.timestamp_utc,
                )
            )

        if DB_PRIVESC_PATTERN.search(query_text):
            results.append(
                DetectionResult(
                    rule_id=RULE_DB004.rule_id,
                    title=RULE_DB004.title,
                    description=(
                        f"Simulated SQL query contained privilege escalation statements on "
                        f"honeypot '{event.honeypot_id}' from {event.source_ip} (never executed)."
                    ),
                    severity=RULE_DB004.severity,
                    honeypot_id=event.honeypot_id,
                    source_ip=event.source_ip,
                    supporting_event_ids=(event.event_id,),
                    first_seen=event.timestamp_utc,
                    last_seen=event.timestamp_utc,
                )
            )

        if DB_BULK_EXTRACT_PATTERN.search(query_text):
            results.append(
                DetectionResult(
                    rule_id=RULE_DB005.rule_id,
                    title=RULE_DB005.title,
                    description=(
                        f"Simulated SQL query matched bulk extraction pattern on "
                        f"honeypot '{event.honeypot_id}' from {event.source_ip} (never executed)."
                    ),
                    severity=RULE_DB005.severity,
                    honeypot_id=event.honeypot_id,
                    source_ip=event.source_ip,
                    supporting_event_ids=(event.event_id,),
                    first_seen=event.timestamp_utc,
                    last_seen=event.timestamp_utc,
                )
            )

        return results
