"""Database engine/session management."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from phishing_detector.config import Settings, get_settings
from phishing_detector.models import Base


def build_engine(settings: Settings | None = None) -> Engine:
    settings = settings or get_settings()
    connect_args = {}
    if settings.database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    return create_engine(settings.database_url, connect_args=connect_args)


def init_db(engine: Engine) -> None:
    """Create all tables that don't already exist."""
    Base.metadata.create_all(bind=engine)


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Database:
    """Small convenience wrapper bundling an engine with a session factory."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.engine = build_engine(self.settings)
        init_db(self.engine)
        self.session_factory = build_session_factory(self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self.session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
