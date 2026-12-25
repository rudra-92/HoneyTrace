"""Tests for HoneyTrace health endpoint, configuration, and database connectivity."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from app.core.config import ConfigurationError, Settings, get_settings
from app.database import connection as db_connection
from app.main import create_app


@pytest.fixture(autouse=True)
def reset_state(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """Reset cached settings and database singletons around every test."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    get_settings.cache_clear()
    db_connection.dispose_engine()
    yield
    get_settings.cache_clear()
    db_connection.dispose_engine()


def test_health_endpoint_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """GET /health returns 200 OK when PostgreSQL connectivity succeeds."""
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace",
    )
    monkeypatch.setattr("app.main.check_database_connection", lambda: (True, None))
    monkeypatch.setattr(
        "app.services.check_database_connection",
        lambda: (True, None),
    )

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "HoneyTrace API",
        "version": "0.1.0",
        "environment": "development",
        "database": {
            "status": "connected",
            "detail": None,
        },
    }


def test_health_endpoint_degraded_when_db_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /health returns 503 when PostgreSQL connectivity check fails."""
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace",
    )
    monkeypatch.setattr(
        "app.main.check_database_connection",
        lambda: (False, "Unable to connect to the PostgreSQL database."),
    )
    monkeypatch.setattr(
        "app.services.check_database_connection",
        lambda: (False, "Unable to connect to the PostgreSQL database."),
    )

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"] == {
        "status": "disconnected",
        "detail": "Unable to connect to the PostgreSQL database.",
    }


def test_health_endpoint_degraded_when_database_url_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GET /health returns 503 when DATABASE_URL is not configured."""
    monkeypatch.setattr("app.core.config.BASE_DIR", tmp_path)

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"]["status"] == "disconnected"
    assert "DATABASE_URL" in body["database"]["detail"]


def test_settings_loads_from_dotenv(tmp_path: Path) -> None:
    """Settings.from_env loads DATABASE_URL from a .env file using python-dotenv."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "APP_NAME=HoneyTrace Test\n"
        "ENVIRONMENT=staging\n"
        "DATABASE_URL=postgresql+psycopg://user:pass@db.example.com:5432/honeytrace\n",
        encoding="utf-8",
    )

    settings = Settings.from_env(env_file=env_file)

    assert settings.app_name == "HoneyTrace Test"
    assert settings.environment == "staging"
    assert (
        settings.database_url
        == "postgresql+psycopg://user:pass@db.example.com:5432/honeytrace"
    )


def test_settings_rejects_non_postgresql_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Settings rejects non-PostgreSQL database URLs."""
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./local.db")

    with pytest.raises(ConfigurationError, match="PostgreSQL"):
        Settings.from_env(env_file=tmp_path / ".env")


def test_check_database_connection_executes_select_1() -> None:
    """check_database_connection verifies connectivity using SELECT 1."""
    sqlite_engine = create_engine("sqlite:///:memory:")
    try:
        connected, error = db_connection.check_database_connection(engine=sqlite_engine)
        assert connected is True
        assert error is None
    finally:
        sqlite_engine.dispose()


def test_check_database_connection_handles_sqlalchemy_error() -> None:
    """check_database_connection catches SQLAlchemy errors without leaking secrets."""
    failing_engine = MagicMock()
    failing_engine.connect.side_effect = OperationalError(
        "SELECT 1", {}, Exception("connection refused for secret_password")
    )

    connected, error = db_connection.check_database_connection(engine=failing_engine)

    assert connected is False
    assert error == "Unable to connect to the PostgreSQL database."
    assert "secret_password" not in error


def test_session_factory_and_get_db_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_session_factory and get_db provide reusable sessions and clean up."""
    sqlite_engine = create_engine("sqlite:///:memory:")
    factory = db_connection.create_session_factory(sqlite_engine)
    monkeypatch.setattr(db_connection, "get_session_factory", lambda: factory)

    try:
        gen = db_connection.get_db()
        session = next(gen)
        assert session.bind is sqlite_engine
        with pytest.raises(StopIteration):
            next(gen)
    finally:
        sqlite_engine.dispose()


def test_unhandled_exception_returns_sanitized_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Global exception handler returns standardized JSON on unexpected failures."""
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace",
    )
    monkeypatch.setattr("app.main.check_database_connection", lambda: (True, None))
    app = create_app()

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("sensitive internal detail")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/boom")

    assert response.status_code == 500
    assert response.json() == {
        "detail": "An unexpected internal server error occurred.",
        "error_code": "INTERNAL_SERVER_ERROR",
    }


def test_create_db_engine_configures_postgresql_pooling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """create_db_engine forwards PostgreSQL pool and timeout options."""
    captured: dict[str, object] = {}
    mock_engine = MagicMock()

    def fake_create_engine(url: str, **kwargs: object) -> MagicMock:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return mock_engine

    monkeypatch.setattr(db_connection, "create_engine", fake_create_engine)

    engine = db_connection.create_db_engine(
        "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace",
        pool_size=8,
        max_overflow=16,
        pool_pre_ping=True,
        connect_timeout=7,
        echo=True,
    )

    assert engine is mock_engine
    assert captured["url"] == "postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace"
    assert captured["kwargs"] == {
        "echo": True,
        "pool_pre_ping": True,
        "pool_size": 8,
        "max_overflow": 16,
        "connect_args": {"connect_timeout": 7},
    }


def test_get_db_rolls_back_and_closes_on_sqlalchemy_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_db rolls back the session and closes it when a SQLAlchemyError occurs."""
    mock_session = MagicMock()
    monkeypatch.setattr(db_connection, "get_session_factory", lambda: lambda: mock_session)

    gen = db_connection.get_db()
    session = next(gen)
    assert session is mock_session

    with pytest.raises(SQLAlchemyError):
        gen.throw(SQLAlchemyError("query failed"))

    mock_session.rollback.assert_called_once()
    mock_session.close.assert_called_once()
