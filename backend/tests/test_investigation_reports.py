"""Comprehensive Phase 3B tests: persistent AI investigation reports, service, API, security."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.ai import (
    AIConfigurationError,
    AIProviderAuthError,
    AIRateLimitError,
    AIResponseValidationError,
    AITimeoutError,
    RawAIResult,
)
from app.core.config import get_settings
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import app
from app.models.alert import Alert
from app.models.event import Event
from app.models.incident import Incident
from app.models.investigation_report import AIInvestigationReportRecord
from app.repositories.investigation_report_repository import (
    create_investigation_report,
    get_investigation_report_by_id,
    list_investigation_reports_for_incident,
)
from app.services.evidence_service import UNTRUSTED_DATA_NOTICE
from app.services.incident_service import IncidentNotFoundError
from app.services.investigation_service import analyze_incident, get_investigation_report


FAKE_API_KEY = "gsk_phase3b_secret_key_never_expose_999"
FAKE_HONEYTOKEN = "htk_sim_" + "d" * 40


@pytest.fixture()
def db_session():
    get_settings.cache_clear()
    engine = get_engine()
    connection = engine.connect()
    outer_transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        outer_transaction.rollback()
        connection.close()
        dispose_engine()
        get_settings.cache_clear()


def _seed_incident_with_alert_and_event(
    db,
    *,
    source_ip: str = "203.0.113.55",
    event_details: dict | None = None,
) -> tuple[Incident, Alert, Event]:
    now = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
    ev = Event(
        honeypot_id="ssh-decoy",
        event_type="ssh_auth_failure",
        timestamp_utc=now,
        source_ip=source_ip,
        session_id="sess-p3b",
        severity="medium",
        threat_indicators=["brute_force"],
        details=event_details or {"username": "root", "command": "whoami"},
    )
    alert = Alert(
        rule_id="S001",
        title="Repeated SSH auth failures",
        description="Multiple failed SSH authentication attempts.",
        honeypot_id="ssh-decoy",
        source_ip=source_ip,
        severity="high",
        status="open",
        event_count=1,
        first_seen=now,
        last_seen=now,
        events=[ev],
    )
    incident = Incident(
        title="SSH Brute Force Incident",
        description="Correlated SSH authentication alert.",
        severity="high",
        status="open",
        source_ip=source_ip,
        simulation_id="sim-p3b-test",
        honeypot_ids=["ssh-decoy"],
        alert_count=1,
        first_seen=now,
        last_seen=now,
        alerts=[alert],
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    db.refresh(alert)
    db.refresh(ev)
    return incident, alert, ev


class _FailingProvider:
    provider_name = "groq"
    model = "openai/gpt-oss-120b"
    is_mock = False

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def generate_investigation(self, request):  # type: ignore[no-untyped-def]
        raise self._exc


class _BadOutputProvider:
    provider_name = "groq"
    model = "openai/gpt-oss-120b"
    is_mock = False

    def __init__(self, content: str) -> None:
        self._content = content

    def generate_investigation(self, request):  # type: ignore[no-untyped-def]
        return RawAIResult(
            provider=self.provider_name,
            model=self.model,
            content=self._content,
            prompt_tokens=10,
            completion_tokens=10,
            total_tokens=20,
            finish_reason="stop",
        )


class _StubProvider:
    """Test-only stub provider returning schema-valid JSON grounded in the request."""

    provider_name = "groq"
    model = "openai/gpt-oss-120b"

    def generate_investigation(self, request):  # type: ignore[no-untyped-def]
        import re

        match = re.search(
            r"<UNTRUSTED_EVIDENCE_JSON>\s*(\{.*\})\s*</UNTRUSTED_EVIDENCE_JSON>",
            request.user_prompt,
            re.DOTALL,
        )
        evidence = json.loads(match.group(1)) if match else {}
        events = evidence.get("observed_facts", [])
        alerts = evidence.get("analytical_inferences", {}).get("alerts", [])
        mitre = evidence.get("analytical_inferences", {}).get("mitre_summary_suspected_only", [])
        payload = {
            "incident_summary": "Stub test summary.",
            "threat_assessment": "Stub threat assessment.",
            "attack_progression_narrative": "Stub progression narrative.",
            "observed_facts": [
                {
                    "event_id": e["event_id"],
                    "timestamp_utc": e["timestamp_utc"],
                    "honeypot_id": e["honeypot_id"],
                    "protocol": e["protocol"],
                    "event_type": e["event_type"],
                    "summary": "Observed test event.",
                }
                for e in events
            ],
            "analytical_inferences": [
                {
                    "statement": "Inference from test alert.",
                    "confidence": "medium",
                    "supporting_alert_ids": [a["alert_id"]],
                    "supporting_event_ids": list(a.get("supporting_event_ids", []))[:3],
                }
                for a in alerts
            ],
            "behavioral_correlation_explanation": "No attribution claimed.",
            "mitre_attack_context": [
                {
                    "technique_id": m["technique_id"],
                    "technique_name": m["technique_name"],
                    "tactic_id": m["tactic_id"],
                    "tactic": m["tactic"],
                    "mapping_status": "suspected",
                    "rationale": "Suspected match.",
                    "supporting_alert_ids": list(m.get("supporting_alert_ids", [])),
                }
                for m in mitre
            ],
            "risk_assessment": {"level": "high", "confidence": "medium", "rationale": "Test risk."},
            "defensive_recommendations": [
                {"priority": "high", "action": "Review logs.", "rationale": "Triage alert."}
            ],
            "investigation_conclusion": "Test conclusion.",
            "evidence_references": {
                "event_ids": [e["event_id"] for e in events],
                "alert_ids": [a["alert_id"] for a in alerts],
            },
        }
        return RawAIResult(
            provider=self.provider_name,
            model=self.model,
            content=json.dumps(payload),
            prompt_tokens=100,
            completion_tokens=80,
            total_tokens=180,
            finish_reason="stop",
        )


@pytest.fixture()
def api_client(db_session, monkeypatch: pytest.MonkeyPatch):
    def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        lambda _settings: _StubProvider(),
    )
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_repository_persists_multiple_reports_and_enforces_fk(db_session) -> None:
    incident, alert, ev = _seed_incident_with_alert_and_event(db_session)
    t1 = datetime(2026, 12, 21, 11, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(minutes=5)

    r1 = create_investigation_report(
        db_session,
        AIInvestigationReportRecord(
            incident_id=incident.incident_id,
            provider="mock",
            model="mock-deterministic-v1",
            is_mock=True,
            status="completed",
            risk_level="high",
            confidence="medium",
            report_content={"incident_summary": "First report"},
            evidence_references={"event_ids": [str(ev.event_id)], "alert_ids": [str(alert.alert_id)]},
            token_usage={"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            untrusted_data_notice=UNTRUSTED_DATA_NOTICE,
            created_at=t1,
        ),
    )
    r2 = create_investigation_report(
        db_session,
        AIInvestigationReportRecord(
            incident_id=incident.incident_id,
            provider="groq",
            model="openai/gpt-oss-120b",
            is_mock=False,
            status="completed",
            risk_level="high",
            confidence="high",
            report_content={"incident_summary": "Second report"},
            evidence_references={"event_ids": [str(ev.event_id)], "alert_ids": [str(alert.alert_id)]},
            token_usage={"prompt_tokens": 100, "completion_tokens": 120, "total_tokens": 220},
            untrusted_data_notice=UNTRUSTED_DATA_NOTICE,
            created_at=t2,
        ),
    )

    history = list_investigation_reports_for_incident(db_session, incident.incident_id)
    assert [r.report_id for r in history] == [r2.report_id, r1.report_id]
    assert get_investigation_report_by_id(db_session, r1.report_id) is not None
    assert (
        get_investigation_report_by_id(db_session, r1.report_id, incident_id=uuid4()) is None
    )

    # Foreign-key integrity check.
    with pytest.raises(IntegrityError):
        create_investigation_report(
            db_session,
            AIInvestigationReportRecord(
                incident_id=uuid4(),
                provider="mock",
                model="mock-deterministic-v1",
                is_mock=True,
                status="completed",
                untrusted_data_notice=UNTRUSTED_DATA_NOTICE,
            ),
        )


def test_service_successful_analysis_and_failure_preserves_history(db_session) -> None:
    incident, alert, ev = _seed_incident_with_alert_and_event(
        db_session,
        event_details={
            "username": "admin",
            "command": f"echo {FAKE_HONEYTOKEN} password=SuperSecretPassword!",
        },
    )

    first = analyze_incident(db_session, incident.incident_id, provider=_StubProvider())
    assert first.status == "completed"
    assert first.is_mock is False
    assert first.provider == "groq"
    assert first.risk_level == "high"
    assert str(ev.event_id) in first.evidence_references["event_ids"]
    assert str(alert.alert_id) in first.evidence_references["alert_ids"]

    # Secret/honeytoken must not be stored in persisted report content.
    persisted_text = json.dumps(first.report_content)
    assert FAKE_HONEYTOKEN not in persisted_text
    assert "SuperSecretPassword!" not in persisted_text
    assert FAKE_API_KEY not in persisted_text

    # Failure cases must raise sanitized errors and never overwrite existing report history.
    for exc in (
        AIProviderAuthError("groq authentication failed (HTTP 401)."),
        AITimeoutError("groq request timed out after 30s."),
        AIRateLimitError("groq rate limit exceeded (HTTP 429).", retry_after_seconds=10),
    ):
        with pytest.raises(type(exc)):
            analyze_incident(db_session, incident.incident_id, provider=_FailingProvider(exc))

    # Invalid JSON / invalid evidence references must raise AIResponseValidationError.
    with pytest.raises(AIResponseValidationError):
        analyze_incident(
            db_session,
            incident.incident_id,
            provider=_BadOutputProvider("not valid json"),
        )

    history = list_investigation_reports_for_incident(db_session, incident.incident_id)
    assert len(history) == 1
    assert history[0].report_id == first.report_id


def test_service_missing_incident_raises_not_found(db_session) -> None:
    with pytest.raises(IncidentNotFoundError):
        analyze_incident(db_session, uuid4(), provider=_StubProvider())


def test_service_db_persistence_failure_propagates(db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    incident, _, _ = _seed_incident_with_alert_and_event(db_session)

    def _boom(_db, _record):  # type: ignore[no-untyped-def]
        raise OperationalError("INSERT", {}, Exception("db down"))

    monkeypatch.setattr(
        "app.services.investigation_service.create_investigation_report",
        _boom,
    )
    with pytest.raises(OperationalError):
        analyze_incident(db_session, incident.incident_id, provider=_StubProvider())


def test_api_analyze_history_detail_and_cross_incident_protection(api_client, db_session) -> None:
    incident_a, alert_a, ev_a = _seed_incident_with_alert_and_event(db_session, source_ip="203.0.113.1")
    incident_b, _, _ = _seed_incident_with_alert_and_event(db_session, source_ip="203.0.113.2")

    # 1. Analyze existing incident.
    r_create = api_client.post(f"/api/v1/incidents/{incident_a.incident_id}/analyze")
    assert r_create.status_code == 201
    created = r_create.json()
    assert created["incident_id"] == str(incident_a.incident_id)
    assert created["provider"] == "groq"
    assert "is_mock" not in created
    assert created["status"] == "completed"
    assert str(ev_a.event_id) in created["evidence_references"]["event_ids"]
    assert str(alert_a.alert_id) in created["evidence_references"]["alert_ids"]

    # Second analysis adds to history rather than overwriting.
    r_create_2 = api_client.post(f"/api/v1/incidents/{incident_a.incident_id}/analyze")
    assert r_create_2.status_code == 201

    # 2. List report history.
    r_list = api_client.get(f"/api/v1/incidents/{incident_a.incident_id}/reports")
    assert r_list.status_code == 200
    items = r_list.json()
    assert len(items) == 2

    # 3. Retrieve single report.
    report_id = created["report_id"]
    r_get = api_client.get(f"/api/v1/investigation-reports/{report_id}")
    assert r_get.status_code == 200
    assert r_get.json()["report_id"] == report_id

    # Cross-incident protection: wrong incident_id returns 404.
    r_cross = api_client.get(
        f"/api/v1/investigation-reports/{report_id}?incident_id={incident_b.incident_id}"
    )
    assert r_cross.status_code == 404

    # Correct incident_id succeeds.
    r_scoped = api_client.get(
        f"/api/v1/investigation-reports/{report_id}?incident_id={incident_a.incident_id}"
    )
    assert r_scoped.status_code == 200

    # Nonexistent IDs return 404.
    assert api_client.post(f"/api/v1/incidents/{uuid4()}/analyze").status_code == 404
    assert api_client.get(f"/api/v1/incidents/{uuid4()}/reports").status_code == 404
    assert api_client.get(f"/api/v1/investigation-reports/{uuid4()}").status_code == 404


def test_api_error_mapping_and_secret_sanitization(api_client, db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    incident, _, _ = _seed_incident_with_alert_and_event(db_session)

    # Missing config -> 503
    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        lambda _s: (_ for _ in ()).throw(AIConfigurationError("GROQ_API_KEY is required.")),
    )
    r503 = api_client.post(f"/api/v1/incidents/{incident.incident_id}/analyze")
    assert r503.status_code == 503

    # Rate limit -> 429 with Retry-After
    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        lambda _s: _FailingProvider(
            AIRateLimitError("groq rate limit exceeded (HTTP 429).", retry_after_seconds=15)
        ),
    )
    r429 = api_client.post(f"/api/v1/incidents/{incident.incident_id}/analyze")
    assert r429.status_code == 429
    assert r429.headers.get("retry-after") == "15"

    # Auth failure -> 502 without leaking key
    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        lambda _s: _FailingProvider(
            AIProviderAuthError("groq authentication failed (HTTP 401).")
        ),
    )
    r502 = api_client.post(f"/api/v1/incidents/{incident.incident_id}/analyze")
    assert r502.status_code == 502
    assert FAKE_API_KEY not in r502.text

    # Timeout -> 504
    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        lambda _s: _FailingProvider(AITimeoutError("groq request timed out.")),
    )
    r504 = api_client.post(f"/api/v1/incidents/{incident.incident_id}/analyze")
    assert r504.status_code == 504

    # Verify zero reports were fabricated during failures.
    reports = list(
        db_session.execute(
            select(AIInvestigationReportRecord).where(
                AIInvestigationReportRecord.incident_id == incident.incident_id
            )
        )
        .scalars()
        .all()
    )
    assert reports == []


def test_event_ingestion_does_not_trigger_ai_analysis(api_client, db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def _should_not_be_called(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal called
        called = True
        raise AssertionError("AI analysis must never trigger automatically on event ingestion.")

    monkeypatch.setattr(
        "app.services.investigation_service.get_ai_provider",
        _should_not_be_called,
    )

    payload = {
        "honeypot_id": "http-honeypot",
        "event_type": "http_request",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_ip": "198.51.100.77",
        "severity": "medium",
        "threat_indicators": ["sensitive_path"],
        "details": {"method": "GET", "path": "/admin", "status_code": 403},
    }
    resp = api_client.post("/api/v1/events", json=payload)
    assert resp.status_code == 201
    assert called is False
    assert (
        db_session.execute(
            select(AIInvestigationReportRecord).where(
                AIInvestigationReportRecord.created_at >= datetime.now(timezone.utc) - timedelta(seconds=10)
            )
        )
        .scalars()
        .all()
        == []
    )
