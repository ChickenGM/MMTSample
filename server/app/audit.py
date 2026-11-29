"""Hash-chained immutable audit log and verification (F4, NT5)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from common.crypto.aes import encrypt_field, normalize_aes_key
from server.app.config import Settings
from server.app.models import AuditLog

GENESIS_HASH = "0" * 64


def _compute_audit_hash(
    prev_hash: str,
    ts_iso: str,
    actor_type: str,
    actor_id: str,
    action: str,
    entity: str,
    entity_id: str,
    old_json: str | None,
    new_json: str | None,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            ts_iso,
            actor_type,
            actor_id,
            action,
            entity,
            entity_id,
            old_json or "",
            new_json or "",
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def write_audit(
    db: Session,
    actor_type: str,
    actor_id: str,
    action: str,
    entity: str,
    entity_id: str,
    settings: Settings,
    child_id: str | None = None,
    old_val: Any = None,
    new_val: Any = None,
    ip: str | None = None,
) -> AuditLog:
    last = db.query(AuditLog).order_by(AuditLog.audit_id.desc()).first()
    prev_hash = last.hash if last else GENESIS_HASH
    now = datetime.now(timezone.utc).replace(microsecond=0)
    ts_iso = now.isoformat()
    old_json = json.dumps(old_val, sort_keys=True, ensure_ascii=False) if old_val is not None else None
    new_json = json.dumps(new_val, sort_keys=True, ensure_ascii=False) if new_val is not None else None
    entry_hash = _compute_audit_hash(
        prev_hash, ts_iso, actor_type, actor_id, action, entity, entity_id, old_json, new_json
    )
    ip_enc = encrypt_field(ip, normalize_aes_key(settings.enc_key)) if ip else None
    row = AuditLog(
        ts=now,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        entity=entity,
        entity_id=entity_id,
        child_id=child_id,
        old_json=old_json,
        new_json=new_json,
        ip_enc=ip_enc,
        prev_hash=prev_hash,
        hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session) -> tuple[bool, int]:
    """Verify SHA-256 hash chain across audit_log rows."""
    rows = db.query(AuditLog).order_by(AuditLog.audit_id.asc()).all()
    prev = GENESIS_HASH
    for r in rows:
        if r.prev_hash != prev:
            return False, r.audit_id
        ts_dt = r.ts.replace(tzinfo=timezone.utc) if r.ts.tzinfo is None else r.ts.astimezone(timezone.utc)
        expected = _compute_audit_hash(
            prev,
            ts_dt.replace(microsecond=0).isoformat(),
            r.actor_type,
            r.actor_id,
            r.action,
            r.entity,
            r.entity_id,
            r.old_json,
            r.new_json,
        )
        if r.hash != expected:
            return False, r.audit_id
        prev = r.hash
    return True, len(rows)
