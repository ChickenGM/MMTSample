"""Shared pytest fixtures for OpenGuard Kids test suite."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from common.crypto.ed25519 import generate_ed25519_keypair
from server.app.config import Settings
from server.app.main import create_app
from server.app.security import rate_limiter


@pytest.fixture()
def server_app(tmp_path: Path):
    rate_limiter.clear()
    priv, pub = generate_ed25519_keypair()
    db_path = tmp_path / "test_server.db"
    cfg = Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        enc_key="test-aes-key-32-bytes-seed-value",
        jwt_secret="test-jwt-secret-for-openguard-kids-32bytes",
        ed25519_priv_b64=priv,
        ed25519_pub_b64=pub,
        cookie_secure=False,
        enable_scheduler=False,
    )
    app = create_app(settings=cfg, seed_on_startup=True)
    return app


@pytest.fixture()
def client(server_app):
    with TestClient(server_app) as c:
        yield c
