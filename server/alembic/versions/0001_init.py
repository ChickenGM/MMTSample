"""Initial OpenGuard Kids schema (21 tables + immutable triggers + v_audit_child)."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

from server.app.db import Base
from server.app import models  # noqa: F401

revision = "0001_init"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    bind.execute(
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
    bind.execute(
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
    bind.execute(
        text(
            """
            CREATE VIEW IF NOT EXISTS v_audit_child AS
            SELECT audit_id, ts, actor_type, actor_id, action, entity, entity_id,
                   child_id, old_json, new_json, prev_hash, hash
            FROM audit_log;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(text("DROP VIEW IF EXISTS v_audit_child"))
    bind.execute(text("DROP TRIGGER IF EXISTS trg_time_ledger_no_update"))
    bind.execute(text("DROP TRIGGER IF EXISTS trg_policy_version_no_update"))
    Base.metadata.drop_all(bind=bind)
