"""SQLAlchemy 2.x PostgreSQL engine, session factory, and connectivity checks."""

from __future__ import annotations

import logging
import threading
from collections.abc import Generator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import ConfigurationError, get_settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy 2.x ORM models."""


class DatabaseError(RuntimeError):
    """Base exception for database-layer failures."""


class DatabaseConnectionError(DatabaseError):
    """Raised when the PostgreSQL database cannot be reached or initialized."""


_engine_lock = threading.Lock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def create_db_engine(
    database_url: str,
    *,
    pool_size: int = 5,
    max_overflow: int = 10,
    pool_pre_ping: bool = True,
    connect_timeout: int = 5,
    echo: bool = False,
) -> Engine:
    """Create a configured SQLAlchemy 2.x engine for PostgreSQL."""
    try:
        parsed_url = make_url(database_url)
    except ArgumentError as exc:
        raise DatabaseConnectionError("Invalid database URL format.") from exc

    engine_kwargs: dict[str, object] = {
        "echo": echo,
        "pool_pre_ping": pool_pre_ping,
    }

    if parsed_url.get_backend_name() == "postgresql":
        engine_kwargs["pool_size"] = pool_size
        engine_kwargs["max_overflow"] = max_overflow
        engine_kwargs["connect_args"] = {"connect_timeout": connect_timeout}

    try:
        return create_engine(database_url, **engine_kwargs)
    except SQLAlchemyError as exc:
        logger.exception("Failed to initialize SQLAlchemy engine.")
        raise DatabaseConnectionError("Failed to initialize SQLAlchemy engine.") from exc


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a reusable SQLAlchemy 2.x session factory bound to an engine."""
    return sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )


def get_engine() -> Engine:
    """Return the singleton SQLAlchemy engine, initializing it lazily from settings."""
    global _engine, _session_factory

    if _engine is not None:
        return _engine

    with _engine_lock:
        if _engine is None:
            settings = get_settings()
            _engine = create_db_engine(
                settings.database_url,
                pool_size=settings.db_pool_size,
                max_overflow=settings.db_max_overflow,
                pool_pre_ping=settings.db_pool_pre_ping,
                connect_timeout=settings.db_connect_timeout,
                echo=settings.db_echo,
            )
            _session_factory = create_session_factory(_engine)

    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the singleton SQLAlchemy session factory."""
    global _session_factory

    if _session_factory is not None:
        return _session_factory

    engine = get_engine()
    with _engine_lock:
        if _session_factory is None:
            _session_factory = create_session_factory(engine)

    return _session_factory


def dispose_engine() -> None:
    """Dispose the active SQLAlchemy engine and reset cached database singletons."""
    global _engine, _session_factory

    with _engine_lock:
        if _engine is not None:
            _engine.dispose()
            _engine = None
        _session_factory = None


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a managed SQLAlchemy session."""
    session = get_session_factory()()
    try:
        yield session
    except SQLAlchemyError:
        session.rollback()
        raise
    finally:
        session.close()


def check_database_connection(engine: Engine | None = None) -> tuple[bool, str | None]:
    """Verify database connectivity by executing a lightweight SELECT 1 query."""
    try:
        target_engine = engine or get_engine()
        with target_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True, None
    except ConfigurationError as exc:
        logger.warning("Database connectivity check skipped due to configuration error: %s", exc)
        return False, str(exc)
    except (DatabaseError, SQLAlchemyError, OSError) as exc:
        logger.warning("Database connectivity check failed: %s", type(exc).__name__)
        return False, "Unable to connect to the PostgreSQL database."
