"""FastAPI application factory, WebSocket /ws/device, static dashboard mount, and lifespan."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import sessionmaker

from common.crypto.ed25519 import generate_ed25519_keypair, public_b64_from_private
from server.app.config import Settings, get_settings
from server.app.db import Base, init_db_views_and_triggers, make_engine
from server.app.models import Device
from server.app.routers import agent, auth, commands, household, policy, reports
from server.app.scheduler import scheduler_loop
from server.app.security import decode_access_jwt
from server.app.seed import seed_demo_household
from server.app.ws_hub import mark_command_acked, pending_commands_for_device, ws_hub


def _ensure_signing_keys(settings: Settings) -> None:
    if settings.ed25519_priv_b64 and settings.ed25519_pub_b64:
        return
    if settings.ed25519_priv_b64:
        settings.ed25519_pub_b64 = public_b64_from_private(settings.ed25519_priv_b64)
        return
    key_file = Path("ogk_ed25519_dev.json")
    if key_file.exists():
        data = json.loads(key_file.read_text(encoding="utf-8"))
        settings.ed25519_priv_b64 = data["priv"]
        settings.ed25519_pub_b64 = data["pub"]
        return
    priv, pub = generate_ed25519_keypair()
    settings.ed25519_priv_b64 = priv
    settings.ed25519_pub_b64 = pub
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        key_file.write_text(json.dumps({"priv": priv, "pub": pub}), encoding="utf-8")


def create_app(settings: Settings | None = None, seed_on_startup: bool = False) -> FastAPI:
    cfg = settings or get_settings()
    _ensure_signing_keys(cfg)

    engine = make_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    init_db_views_and_triggers(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if seed_on_startup:
            db = SessionLocal()
            try:
                seed_demo_household(db, cfg)
            finally:
                db.close()
        stop_ev = asyncio.Event()
        task = None
        if cfg.enable_scheduler:
            task = asyncio.create_task(scheduler_loop(SessionLocal, cfg, stop_ev))
        try:
            yield
        finally:
            stop_ev.set()
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            engine.dispose()

    app = FastAPI(title=cfg.app_name, version="1.0.0", lifespan=lifespan)
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = SessionLocal

    app.include_router(auth.router)
    app.include_router(household.router)
    app.include_router(policy.router)
    app.include_router(agent.router)
    app.include_router(commands.router)
    app.include_router(reports.router)

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "ogk-server"}

    @app.websocket("/ws/device")
    async def device_websocket(websocket: WebSocket, token: str = ""):
        raw_tok = token or websocket.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not raw_tok:
            await websocket.close(code=4401)
            return
        try:
            claims = decode_access_jwt(raw_tok, cfg)
            if claims.get("role") != "device":
                await websocket.close(code=4403)
                return
            dev_id = claims["sub"]
        except Exception:
            await websocket.close(code=4401)
            return

        db = SessionLocal()
        try:
            dev = db.query(Device).filter(Device.device_id == dev_id, Device.status == "ACTIVE").first()
            if not dev:
                await websocket.close(code=4401)
                return
            pending = pending_commands_for_device(db, dev_id)
        finally:
            db.close()

        await websocket.accept()
        await ws_hub.register(dev_id, websocket)
        try:
            for cmd in pending:
                await websocket.send_json(cmd)
            while True:
                msg = await websocket.receive_json()
                if msg.get("type") == "ACK" and msg.get("command_id"):
                    db = SessionLocal()
                    try:
                        mark_command_acked(db, dev_id, msg["command_id"], msg.get("status", "APPLIED"))
                    finally:
                        db.close()
                elif msg.get("type") == "PING":
                    await websocket.send_json({"type": "PONG"})
        except WebSocketDisconnect:
            pass
        finally:
            ws_hub.unregister(dev_id, websocket)

    dash_path = Path(cfg.dashboard_dir)
    if dash_path.exists():
        app.mount("/static", StaticFiles(directory=str(dash_path)), name="static")

        @app.get("/")
        def serve_index():
            return FileResponse(str(dash_path / "index.html"))

        @app.get("/child")
        def serve_child():
            return FileResponse(str(dash_path / "child.html"))

    return app


app = create_app(seed_on_startup=os.environ.get("OGK_AUTO_SEED", "1") == "1")
