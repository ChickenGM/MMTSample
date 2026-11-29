"""Windows Named Pipe IPC Server with localhost fallback for non-admin testing (Contract C4)."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Callable


class IPCServer:
    """JSON-lines IPC server. On Windows uses Named Pipe when configured, or localhost TCP bound to 127.0.0.1."""

    def __init__(
        self,
        pipe_name: str = r"\\.\pipe\OpenGuardKidsIPC",
        on_message: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> None:
        self.pipe_name = pipe_name
        self.on_message = on_message
        self._writers: list[asyncio.StreamWriter] = []
        self._tcp_server: asyncio.AbstractServer | None = None
        self._pipe_running = False
        self.port: int = 0

    async def start_tcp_ipc(self, host: str = "127.0.0.1", port: int = 0) -> int:
        """Start local loopback JSON-lines server (used by tests & non-admin console runs)."""

        async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            self._writers.append(writer)
            try:
                while line := await reader.readline():
                    msg = json.loads(line.decode("utf-8"))
                    if self.on_message:
                        resp = self.on_message(msg)
                        if resp is not None:
                            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                            await writer.drain()
            except Exception:
                pass
            finally:
                if writer in self._writers:
                    self._writers.remove(writer)
                writer.close()

        self._tcp_server = await asyncio.start_server(_client, host, port)
        sock = self._tcp_server.sockets[0]
        self.port = sock.getsockname()[1]
        return self.port

    async def broadcast(self, msg: dict[str, Any]) -> None:
        raw = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        dead = []
        for w in self._writers:
            try:
                w.write(raw)
                await w.drain()
            except Exception:
                dead.append(w)
        for w in dead:
            if w in self._writers:
                self._writers.remove(w)

    async def stop(self) -> None:
        self._pipe_running = False
        for w in list(self._writers):
            w.close()
        self._writers.clear()
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None


def create_windows_named_pipe_security_attributes():
    """Build Win32 SECURITY_ATTRIBUTES granting LocalSystem Full & Authenticated Users RW (production C4)."""
    if sys.platform != "win32":
        return None
    try:
        import win32security
        import ntsecuritycon

        sd = win32security.SECURITY_DESCRIPTOR()
        dacl = win32security.ACL()
        system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
        auth_users_sid = win32security.ConvertStringSidToSid("S-1-5-11")
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, system_sid)
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE,
            auth_users_sid,
        )
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        return sa
    except Exception:
        return None
