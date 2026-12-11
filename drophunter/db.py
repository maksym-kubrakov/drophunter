from contextlib import contextmanager

import psycopg
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from drophunter import config

engine = create_engine(config.DATABASE_URL, pool_pre_ping=True, pool_size=5, max_overflow=5)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def get_db():
    """FastAPI-залежність: одна сесія на запит."""
    with SessionLocal() as session:
        yield session


@contextmanager
def session_scope() -> Session:
    with SessionLocal() as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise


def pg_connect() -> psycopg.Connection:
    """Пряме з'єднання psycopg — для масових операцій (COPY)."""
    return psycopg.connect(config.PG_CONNINFO)
