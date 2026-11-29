"""SQLAlchemy 2 database engine, WAL pragmas, and session dependency."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session


class Base(DeclarativeBase):
    pass


def make_engine(database_url: str) -> Engine:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args, future=True)

    if database_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _conn_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.close()

    return engine


def init_db_views_and_triggers(engine: Engine) -> None:
    """Create SQLite triggers (append-only policy_version) and views (v_audit_child)."""
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_policy_version_no_update
                BEFORE UPDATE ON policy_version
                BEGIN
                    SELECT RAISE(ABORT, 'policy_version is immutable');
                END;
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_time_ledger_no_update
                BEFORE UPDATE ON time_ledger
                BEGIN
                    SELECT RAISE(ABORT, 'time_ledger is append-only');
                END;
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE VIEW IF NOT EXISTS v_audit_child AS
                SELECT audit_id, ts, actor_type, actor_id, action, entity, entity_id,
                       child_id, old_json, new_json, prev_hash, hash
                FROM audit_log;
                """
            )
        )


@contextmanager
def begin_immediate(db: Session) -> Iterator[Session]:
    """Start an immediate SQLite write transaction for atomic ledger updates."""
    if db.in_transaction():
        db.commit()
    db.execute(text("BEGIN IMMEDIATE"))
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
