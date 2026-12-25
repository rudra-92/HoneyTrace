"""Business logic services for HoneyTrace sensor health monitoring and heartbeat handling."""

from __future__ import annotations

import hmac
import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.config import ConfigurationError, get_settings
from app.models.sensor_health import SensorHealth
from app.repositories.sensor_repository import (
    get_sensor_by_id,
    list_sensors,
    record_sensor_event_received,
    record_sensor_heartbeat,
)
from app.schemas.sensor import (
    SensorHealthResponse,
    SensorHeartbeatRequest,
    SensorStatus,
)

logger = logging.getLogger(__name__)

MAX_FORWARD_TIMESTAMP_CLOCK_SKEW_SECONDS = 60


class SensorNotFoundError(LookupError):
    """Raised when a sensor_id is not registered in sensor_health."""


class SensorProtocolMismatchError(ValueError):
    """Raised when a heartbeat protocol does not match the registered sensor protocol."""


class SensorTelemetryValidationError(ValueError):
    """Raised when client-reported forwarding telemetry fails temporal or semantic validation."""


class SensorAuthError(PermissionError):
    """Raised when heartbeat authentication token is missing or invalid."""


def _get_sensor_expected_token(sensor_id: str) -> str | None:
    """Return the configured heartbeat credential for a specific registered sensor."""
    try:
        return get_settings().get_sensor_heartbeat_token(sensor_id)
    except ConfigurationError as exc:
        raise SensorAuthError("Sensor heartbeat authentication is not configured.") from exc


def ensure_token_present(provided_token: str | None) -> str:
    """Ensure X-Sensor-Token header is present and non-empty without logging it."""
    if not provided_token or not provided_token.strip():
        raise SensorAuthError("Missing sensor heartbeat authentication token.")
    return provided_token.strip()


def verify_sensor_heartbeat_token(sensor_id: str, provided_token: str | None) -> None:
    """Validate X-Sensor-Token against the target sensor's dedicated credential."""
    token = ensure_token_present(provided_token)
    expected_token = _get_sensor_expected_token(sensor_id)
    if expected_token is None or not hmac.compare_digest(token, expected_token):
        raise SensorAuthError("Invalid sensor heartbeat authentication token.")


def compute_sensor_status(
    last_heartbeat_at: datetime | None,
    *,
    now_utc: datetime | None = None,
    timeout_seconds: int = 60,
) -> tuple[SensorStatus, float | None]:
    """Determine online/offline/unknown status strictly from server UTC time and timeout."""
    if last_heartbeat_at is None:
        return "unknown", None

    reference = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    hb_utc = (
        last_heartbeat_at.replace(tzinfo=timezone.utc)
        if last_heartbeat_at.tzinfo is None
        else last_heartbeat_at.astimezone(timezone.utc)
    )
    elapsed = max(0.0, (reference - hb_utc).total_seconds())
    status: SensorStatus = "online" if elapsed <= timeout_seconds else "offline"
    return status, round(elapsed, 2)


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _to_health_response(
    sensor: SensorHealth,
    *,
    now_utc: datetime,
    timeout_seconds: int,
) -> SensorHealthResponse:
    status, elapsed = compute_sensor_status(
        sensor.last_heartbeat_at,
        now_utc=now_utc,
        timeout_seconds=timeout_seconds,
    )
    return SensorHealthResponse(
        sensor_id=sensor.sensor_id,
        sensor_name=sensor.sensor_name,
        protocol=sensor.protocol,  # type: ignore[arg-type]
        host=sensor.host,
        port=sensor.port,
        status=status,
        heartbeat_timeout_seconds=timeout_seconds,
        seconds_since_heartbeat=elapsed,
        last_heartbeat_at=_to_utc(sensor.last_heartbeat_at),
        last_event_at=_to_utc(sensor.last_event_at),
        total_events_received=sensor.total_events_received,
        last_successful_forward_at=_to_utc(sensor.last_successful_forward_at),
        consecutive_forwarding_failures=sensor.consecutive_forwarding_failures,
        pending_event_count=sensor.pending_event_count,
        created_at=_to_utc(sensor.created_at) or now_utc,
        updated_at=_to_utc(sensor.updated_at) or now_utc,
    )


def _get_timeout_seconds() -> int:
    try:
        return get_settings().sensor_heartbeat_timeout_seconds
    except ConfigurationError:
        return 60


def process_sensor_heartbeat(
    db: Session,
    payload: SensorHeartbeatRequest,
    *,
    now_utc: datetime | None = None,
) -> SensorHealthResponse:
    """Validate sensor identity & protocol and record a server-side UTC heartbeat."""
    sensor = get_sensor_by_id(db, payload.sensor_id)
    if sensor is None:
        raise SensorNotFoundError(f"Sensor '{payload.sensor_id}' is not registered.")

    if sensor.protocol != payload.protocol:
        raise SensorProtocolMismatchError(
            f"Protocol mismatch for sensor '{payload.sensor_id}': "
            f"expected '{sensor.protocol}', received '{payload.protocol}'."
        )

    server_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    normalized_forward_ts: datetime | None = None
    if payload.last_successful_forward_at is not None:
        normalized_forward_ts = payload.last_successful_forward_at.astimezone(timezone.utc)
        if (normalized_forward_ts - server_now).total_seconds() > MAX_FORWARD_TIMESTAMP_CLOCK_SKEW_SECONDS:
            raise SensorTelemetryValidationError(
                "last_successful_forward_at cannot be in the future."
            )

    updated = record_sensor_heartbeat(
        db,
        sensor,
        heartbeat_at=server_now,
        consecutive_forwarding_failures=payload.consecutive_forwarding_failures,
        last_successful_forward_at=normalized_forward_ts,
        pending_event_count=payload.pending_event_count,
    )
    timeout_seconds = _get_timeout_seconds()
    return _to_health_response(updated, now_utc=server_now, timeout_seconds=timeout_seconds)


def get_sensor_health(
    db: Session,
    sensor_id: str,
    *,
    now_utc: datetime | None = None,
) -> SensorHealthResponse:
    """Retrieve health status for a single registered sensor."""
    cleaned_id = sensor_id.strip()
    sensor = get_sensor_by_id(db, cleaned_id)
    if sensor is None:
        raise SensorNotFoundError(f"Sensor '{cleaned_id}' is not registered.")

    server_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    timeout_seconds = _get_timeout_seconds()
    return _to_health_response(sensor, now_utc=server_now, timeout_seconds=timeout_seconds)


def list_sensor_health(
    db: Session,
    *,
    now_utc: datetime | None = None,
) -> list[SensorHealthResponse]:
    """Retrieve health status for all registered sensors."""
    sensors = list_sensors(db)
    server_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    timeout_seconds = _get_timeout_seconds()
    return [
        _to_health_response(sensor, now_utc=server_now, timeout_seconds=timeout_seconds)
        for sensor in sensors
    ]


def record_event_sensor_health(
    db: Session,
    honeypot_id: str,
    *,
    received_at: datetime | None = None,
) -> bool:
    """Record event reception health metadata for a registered sensor safely.

    Unknown honeypot IDs are ignored so non-registered test emitters do not create
    untrusted sensor rows.
    """
    cleaned_id = honeypot_id.strip() if isinstance(honeypot_id, str) else ""
    if not cleaned_id:
        return False
    server_now = (received_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return record_sensor_event_received(db, cleaned_id, received_at=server_now)
