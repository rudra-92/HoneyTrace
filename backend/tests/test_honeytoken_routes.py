"""Integration and error-handling tests for HoneyTrace Honeytoken API endpoints."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import SYNTHETIC_HONEYTOKEN_PREFIX, hash_honeytoken
from app.database.connection import dispose_engine, get_db, get_engine
from app.main import create_app
from app.models import Honeytoken
from app.repositories.honeytoken_repository import get_honeytoken_by_id, record_honeytoken_trigger


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated PostgreSQL session wrapped in a rolled-back transaction."""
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


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated PostgreSQL session."""
    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_post_honeytoken_returns_plaintext_once_and_stores_only_hash(
    client: TestClient,
    db_session: Session,
) -> None:
    """POST /api/v1/honeytokens creates a synthetic token, omits hash, and stores only HMAC hash."""
    resp = client.post(
        "/api/v1/honeytokens",
        json={
            "label": "Decoy Stripe Key",
            "token_type": "api_key",
            "placement": "http-honeypot:/api/config",
            "severity": "critical",
        },
    )
    assert resp.status_code == 201
    body = resp.json()

    token_id = UUID(body["honeytoken_id"])
    plaintext_token = body["token"]
    assert plaintext_token.startswith(SYNTHETIC_HONEYTOKEN_PREFIX)
    assert body["token_hint"].startswith(f"{SYNTHETIC_HONEYTOKEN_PREFIX}****")
    assert body["status"] == "active"
    assert body["trigger_count"] == 0
    assert body["severity"] == "critical"
    assert "token_hash" not in body

    stored = get_honeytoken_by_id(db_session, token_id)
    assert stored is not None
    expected_hash = hash_honeytoken(plaintext_token)
    assert stored.token_hash == expected_hash
    assert stored.token_hash != plaintext_token

    # Second creation produces a distinct token and ID
    resp_two = client.post(
        "/api/v1/honeytokens",
        json={
            "label": "Second Decoy Key",
            "token_type": "api_key",
            "placement": "ssh-decoy:~/.env",
        },
    )
    assert resp_two.status_code == 201
    assert resp_two.json()["token"] != plaintext_token
    assert resp_two.json()["honeytoken_id"] != body["honeytoken_id"]

    # Subsequent GET detail & list must NEVER return plaintext token or token_hash
    detail_resp = client.get(f"/api/v1/honeytokens/{token_id}")
    assert detail_resp.status_code == 200
    detail_json = detail_resp.json()
    assert "token" not in detail_json
    assert "token_hash" not in detail_json
    assert plaintext_token not in detail_resp.text
    assert expected_hash not in detail_resp.text

    list_resp = client.get("/api/v1/honeytokens")
    assert list_resp.status_code == 200
    assert plaintext_token not in list_resp.text
    assert expected_hash not in list_resp.text
    for item in list_resp.json():
        assert "token" not in item
        assert "token_hash" not in item


@pytest.mark.parametrize(
    "bad_payload",
    [
        {
            "label": "Client Secret",
            "token_type": "api_key",
            "placement": "http-honeypot",
            "token": "sk-real-prod-secret",
        },
        {
            "label": "Client Plaintext",
            "token_type": "api_key",
            "placement": "http-honeypot",
            "plaintext_token": "real-password",
        },
        {
            "label": "Client Hash",
            "token_type": "api_key",
            "placement": "http-honeypot",
            "token_hash": "a" * 64,
        },
        {
            "label": "",
            "token_type": "api_key",
            "placement": "http-honeypot",
        },
        {
            "label": "Bad Severity",
            "token_type": "api_key",
            "placement": "http-honeypot",
            "severity": "urgent",
        },
    ],
)
def test_post_honeytoken_rejects_invalid_and_client_supplied_credentials(
    client: TestClient,
    bad_payload: dict[str, object],
) -> None:
    """POST /api/v1/honeytokens rejects invalid inputs and client-supplied credentials with 422."""
    resp = client.post("/api/v1/honeytokens", json=bad_payload)
    assert resp.status_code == 422


def test_list_honeytokens_filters_and_pagination(client: TestClient) -> None:
    """GET /api/v1/honeytokens supports status, token_type, severity filters and pagination."""
    t_type_a = f"api_key_{uuid4().hex[:8]}"
    t_type_b = f"db_cred_{uuid4().hex[:8]}"

    r1 = client.post(
        "/api/v1/honeytokens",
        json={"label": "T1", "token_type": t_type_a, "placement": "p1", "severity": "medium"},
    )
    r2 = client.post(
        "/api/v1/honeytokens",
        json={"label": "T2", "token_type": t_type_b, "placement": "p2", "severity": "critical"},
    )
    r3 = client.post(
        "/api/v1/honeytokens",
        json={"label": "T3", "token_type": t_type_a, "placement": "p3", "severity": "high"},
    )
    assert r1.status_code == r2.status_code == r3.status_code == 201
    id1, id2, id3 = r1.json()["honeytoken_id"], r2.json()["honeytoken_id"], r3.json()["honeytoken_id"]

    assert client.patch(f"/api/v1/honeytokens/{id2}/revoke").status_code == 200

    type_a_resp = client.get("/api/v1/honeytokens", params={"token_type": t_type_a})
    assert type_a_resp.status_code == 200
    assert [item["honeytoken_id"] for item in type_a_resp.json()] == [id3, id1]

    revoked_resp = client.get(
        "/api/v1/honeytokens",
        params={"status": "revoked", "token_type": t_type_b},
    )
    assert revoked_resp.status_code == 200
    assert [item["honeytoken_id"] for item in revoked_resp.json()] == [id2]

    sev_resp = client.get(
        "/api/v1/honeytokens",
        params={"token_type": t_type_a, "severity": "high"},
    )
    assert sev_resp.status_code == 200
    assert [item["honeytoken_id"] for item in sev_resp.json()] == [id3]

    page_1 = client.get("/api/v1/honeytokens", params={"token_type": t_type_a, "skip": 0, "limit": 1})
    page_2 = client.get("/api/v1/honeytokens", params={"token_type": t_type_a, "skip": 1, "limit": 1})
    assert page_1.json()[0]["honeytoken_id"] == id3
    assert page_2.json()[0]["honeytoken_id"] == id1

    assert client.get("/api/v1/honeytokens", params={"skip": -1}).status_code == 422
    assert client.get("/api/v1/honeytokens", params={"limit": 101}).status_code == 422
    assert client.get("/api/v1/honeytokens", params={"status": "open"}).status_code == 422


def test_get_and_revoke_honeytoken_lifecycle_and_errors(
    client: TestClient,
    db_session: Session,
) -> None:
    """GET and PATCH /revoke enforce 404/409/422 and preserve secret exclusion."""
    created = client.post(
        "/api/v1/honeytokens",
        json={"label": "Revoke Target", "token_type": "jwt", "placement": "http:/auth"},
    )
    assert created.status_code == 201
    token_id = UUID(created.json()["honeytoken_id"])
    plaintext = created.json()["token"]

    # Trigger before revoking to verify triggered -> revoked succeeds
    record_honeytoken_trigger(db_session, token_id)

    revoked_resp = client.patch(f"/api/v1/honeytokens/{token_id}/revoke")
    assert revoked_resp.status_code == 200
    revoked_body = revoked_resp.json()
    assert revoked_body["status"] == "revoked"
    assert revoked_body["trigger_count"] == 1
    assert "token" not in revoked_body
    assert "token_hash" not in revoked_body
    assert plaintext not in revoked_resp.text

    # Already-revoked returns 409
    repeat_resp = client.patch(f"/api/v1/honeytokens/{token_id}/revoke")
    assert repeat_resp.status_code == 409

    # Missing or malformed UUIDs
    assert client.get(f"/api/v1/honeytokens/{uuid4()}").status_code == 404
    assert client.get("/api/v1/honeytokens/not-a-uuid").status_code == 422
    assert client.patch(f"/api/v1/honeytokens/{uuid4()}/revoke").status_code == 404
    assert client.patch("/api/v1/honeytokens/not-a-uuid/revoke").status_code == 422


def test_honeytoken_endpoints_handle_database_errors_safely() -> None:
    """Honeytoken endpoints return sanitized 503/500 responses on SQLAlchemy failures."""
    app = create_app()
    mock_session = MagicMock(spec=Session)

    def override_get_db() -> Generator[Session, None, None]:
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        mock_session.commit.side_effect = OperationalError(
            "INSERT INTO honeytokens", {}, Exception("db_secret_pw_1")
        )
        post_resp = test_client.post(
            "/api/v1/honeytokens",
            json={"label": "T", "token_type": "api_key", "placement": "p"},
        )
        assert post_resp.status_code == 503
        assert "db_secret_pw_1" not in post_resp.text
        mock_session.rollback.assert_called_once()

        mock_session.reset_mock()
        mock_session.execute.side_effect = SQLAlchemyError("internal_secret_err")
        list_resp = test_client.get("/api/v1/honeytokens")
        assert list_resp.status_code == 500
        assert "internal_secret_err" not in list_resp.text

        detail_resp = test_client.get(f"/api/v1/honeytokens/{uuid4()}")
        assert detail_resp.status_code == 500
        assert "internal_secret_err" not in detail_resp.text

        existing = Honeytoken(
            label="Existing",
            token_type="api_key",
            token_hash="b" * 64,
            token_hint="htk_sim_****bbbb",
            placement="p",
            created_at=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc),
            updated_at=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc),
        )
        mock_session.execute.side_effect = [
            MagicMock(scalar_one_or_none=MagicMock(return_value=existing)),
            SQLAlchemyError("revoke_secret_detail"),
        ]
        revoke_resp = test_client.patch(f"/api/v1/honeytokens/{existing.honeytoken_id}/revoke")
        assert revoke_resp.status_code == 500
        assert "revoke_secret_detail" not in revoke_resp.text
        mock_session.rollback.assert_called_once()
    app.dependency_overrides.clear()
