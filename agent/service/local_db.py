"""Local agent SQLite cache & outbox (7 tables from Plan Section 2.5)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from common.crypto.dpapi import protect_secret, unprotect_secret


class AgentLocalDB:
    """Thread-safe local SQLite storage in ProgramData\\OGK (or configurable test path)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA busy_timeout=5000;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS policy_cache (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                version INTEGER NOT NULL,
                body_json TEXT NOT NULL,
                body_sha256 TEXT NOT NULL,
                signature TEXT NOT NULL,
                received_trusted_ts TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS outbox (
                event_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_trusted_ts TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_try_at REAL NOT NULL DEFAULT 0,
                sent_at TEXT
            );

            CREATE TABLE IF NOT EXISTS time_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_trusted_utc TEXT NOT NULL,
                mono_at_trusted REAL NOT NULL,
                boot_id TEXT NOT NULL,
                last_server_skew INTEGER NOT NULL DEFAULT 0,
                tz_at_policy TEXT NOT NULL DEFAULT 'Asia/Ho_Chi_Minh'
            );

            CREATE TABLE IF NOT EXISTS local_usage (
                local_date TEXT NOT NULL,
                bucket TEXT NOT NULL,
                used_sec INTEGER NOT NULL DEFAULT 0,
                lease_id TEXT,
                leased_sec INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (local_date, bucket)
            );

            CREATE TABLE IF NOT EXISTS command_seen (
                command_id TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tombstone (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                deleted_before TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_secret (
                key TEXT PRIMARY KEY,
                value_enc TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- Secrets ---
    def set_secret(self, key: str, value: str, machine_scope: bool = False) -> None:
        enc = protect_secret(value, machine_scope=machine_scope)
        self._conn.execute(
            "INSERT INTO local_secret(key, value_enc) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc",
            (key, enc),
        )
        self._conn.commit()

    def get_secret(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value_enc FROM local_secret WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        return unprotect_secret(row["value_enc"])

    # --- Policy cache ---
    def save_policy(self, env: dict[str, Any], received_trusted_ts: str) -> None:
        self._conn.execute(
            """
            INSERT INTO policy_cache(
                id, policy_id, child_id, device_id, epoch, version,
                body_json, body_sha256, signature, received_trusted_ts, expires_at
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                policy_id=excluded.policy_id,
                child_id=excluded.child_id,
                device_id=excluded.device_id,
                epoch=excluded.epoch,
                version=excluded.version,
                body_json=excluded.body_json,
                body_sha256=excluded.body_sha256,
                signature=excluded.signature,
                received_trusted_ts=excluded.received_trusted_ts,
                expires_at=excluded.expires_at
            """,
            (
                env["policy_id"],
                env["child_id"],
                env["device_id"],
                int(env["epoch"]),
                int(env["version"]),
                json.dumps(env["body"], ensure_ascii=False),
                env["body_sha256"],
                env["signature"],
                received_trusted_ts,
                env["expires_at"],
            ),
        )
        self._conn.commit()

    def load_policy(self) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM policy_cache WHERE id = 1").fetchone()
        if not row:
            return None
        d = dict(row)
        d["body"] = json.loads(d["body_json"])
        return d

    # --- Time state ---
    def save_time_state(
        self, last_trusted_utc: str, mono: float, boot_id: str, skew: int, tz_name: str
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO time_state(id, last_trusted_utc, mono_at_trusted, boot_id, last_server_skew, tz_at_policy)
            VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                last_trusted_utc=excluded.last_trusted_utc,
                mono_at_trusted=excluded.mono_at_trusted,
                boot_id=excluded.boot_id,
                last_server_skew=excluded.last_server_skew,
                tz_at_policy=excluded.tz_at_policy
            """,
            (last_trusted_utc, mono, boot_id, skew, tz_name),
        )
        self._conn.commit()

    def load_time_state(self) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM time_state WHERE id = 1").fetchone()
        return dict(row) if row else None

    # --- Local usage & lease ---
    def get_usage(self, local_date: str, bucket: str = "TOTAL") -> dict[str, int]:
        row = self._conn.execute(
            "SELECT used_sec, leased_sec FROM local_usage WHERE local_date = ? AND bucket = ?",
            (local_date, bucket),
        ).fetchone()
        if not row:
            return {"used_sec": 0, "leased_sec": 0}
        return {"used_sec": int(row["used_sec"]), "leased_sec": int(row["leased_sec"])}

    def add_usage(self, local_date: str, bucket: str, delta_sec: int) -> int:
        self._conn.execute(
            """
            INSERT INTO local_usage(local_date, bucket, used_sec, leased_sec)
            VALUES (?, ?, MAX(0, ?), 0)
            ON CONFLICT(local_date, bucket) DO UPDATE SET
                used_sec = MAX(0, local_usage.used_sec + ?)
            """,
            (local_date, bucket, delta_sec, delta_sec),
        )
        self._conn.commit()
        return self.get_usage(local_date, bucket)["used_sec"]

    def set_lease(self, local_date: str, bucket: str, leased_sec: int, lease_id: str = "srv") -> None:
        self._conn.execute(
            """
            INSERT INTO local_usage(local_date, bucket, used_sec, lease_id, leased_sec)
            VALUES (?, ?, 0, ?, ?)
            ON CONFLICT(local_date, bucket) DO UPDATE SET
                lease_id = excluded.lease_id,
                leased_sec = excluded.leased_sec
            """,
            (local_date, bucket, lease_id, leased_sec),
        )
        self._conn.commit()

    # --- Outbox ---
    def enqueue_event(self, event_id: str, kind: str, payload: dict[str, Any], created_ts: str) -> None:
        self._conn.execute(
            """
            INSERT INTO outbox(event_id, kind, payload_json, created_trusted_ts)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
            """,
            (event_id, kind, json.dumps(payload, ensure_ascii=False), created_ts),
        )
        self._conn.commit()

    def pending_outbox(self, limit: int = 200, now_mono: float = 0.0) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT * FROM outbox
            WHERE sent_at IS NULL AND next_try_at <= ?
            ORDER BY created_trusted_ts ASC
            LIMIT ?
            """,
            (now_mono, limit),
        ).fetchall()
        return [
            {
                "event_id": r["event_id"],
                "kind": r["kind"],
                "payload": json.loads(r["payload_json"]),
                "created_trusted_ts": r["created_trusted_ts"],
                "attempts": r["attempts"],
            }
            for r in rows
        ]

    def mark_outbox_sent(self, event_ids: list[str], sent_at: str) -> None:
        if not event_ids:
            return
        qmarks = ",".join("?" for _ in event_ids)
        self._conn.execute(
            f"UPDATE outbox SET sent_at = ? WHERE event_id IN ({qmarks})",
            [sent_at, *event_ids],
        )
        self._conn.commit()

    def mark_outbox_retry(self, event_id: str, next_try_at: float) -> None:
        self._conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_try_at = ? WHERE event_id = ?",
            (next_try_at, event_id),
        )
        self._conn.commit()

    # --- Commands & tombstone ---
    def has_seen_command(self, command_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM command_seen WHERE command_id = ?", (command_id,)
        ).fetchone()
        return row is not None

    def mark_command_seen(self, command_id: str, applied_at: str) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO command_seen(command_id, applied_at) VALUES (?, ?)",
            (command_id, applied_at),
        )
        self._conn.commit()

    def apply_tombstone(self, deleted_before: str) -> int:
        self._conn.execute(
            "INSERT INTO tombstone(id, deleted_before) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET deleted_before = excluded.deleted_before",
            (deleted_before,),
        )
        cur = self._conn.execute(
            "DELETE FROM outbox WHERE created_trusted_ts <= ?", (deleted_before,)
        )
        self._conn.execute("DELETE FROM local_usage")
        self._conn.commit()
        return cur.rowcount

    def get_tombstone(self) -> str | None:
        row = self._conn.execute("SELECT deleted_before FROM tombstone WHERE id = 1").fetchone()
        return str(row["deleted_before"]) if row else None
