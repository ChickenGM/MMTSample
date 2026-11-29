"""WebSocket hub and durable command queue (Contract C2)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import WebSocket
from sqlalchemy.orm import Session

from server.app.models import Command


class WebSocketHub:
    """Manages active /ws/device connections for urgent command delivery (<5s)."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}

    async def register(self, device_id: str, ws: WebSocket) -> None:
        self._connections[device_id] = ws

    def unregister(self, device_id: str, ws: WebSocket | None = None) -> None:
        if ws is None or self._connections.get(device_id) is ws:
            self._connections.pop(device_id, None)

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._connections

    async def push(self, device_id: str, msg: dict[str, Any]) -> bool:
        ws = self._connections.get(device_id)
        if not ws:
            return False
        try:
            await ws.send_json(msg)
            return True
        except Exception:
            self.unregister(device_id, ws)
            return False


ws_hub = WebSocketHub()


def create_command(
    db: Session,
    device_id: str,
    cmd_type: str,
    payload: dict[str, Any],
    created_by: str,
    ttl_sec: int = 900,
) -> Command:
    now = datetime.now(timezone.utc)
    cmd = Command(
        command_id=str(uuid.uuid4()),
        device_id=device_id,
        type=cmd_type,
        payload_json=json.dumps(payload, ensure_ascii=False),
        created_by=created_by,
        created_at=now,
        expires_at=now + timedelta(seconds=ttl_sec),
        status="PENDING",
    )
    db.add(cmd)
    db.commit()
    db.refresh(cmd)
    return cmd


def serialize_command(cmd: Command) -> dict[str, Any]:
    issued = cmd.created_at if cmd.created_at.tzinfo else cmd.created_at.replace(tzinfo=timezone.utc)
    exp = cmd.expires_at if cmd.expires_at.tzinfo else cmd.expires_at.replace(tzinfo=timezone.utc)
    return {
        "type": cmd.type,
        "command_id": cmd.command_id,
        "issued_at": issued.isoformat(),
        "expires_at": exp.isoformat(),
        "payload": json.loads(cmd.payload_json or "{}"),
    }


def pending_commands_for_device(db: Session, device_id: str) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    rows = (
        db.query(Command)
        .filter(
            Command.device_id == device_id,
            Command.status == "PENDING",
            Command.expires_at > now,
        )
        .order_by(Command.created_at.asc())
        .all()
    )
    return [serialize_command(r) for r in rows]


def mark_command_acked(db: Session, device_id: str, command_id: str, status_val: str = "APPLIED") -> bool:
    cmd = (
        db.query(Command)
        .filter(Command.command_id == command_id, Command.device_id == device_id)
        .first()
    )
    if not cmd:
        return False
    now = datetime.now(timezone.utc)
    cmd.acked_at = now
    cmd.status = status_val
    db.commit()
    return True
