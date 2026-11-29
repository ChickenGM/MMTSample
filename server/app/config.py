"""Server configuration using pydantic-settings."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OGK_", extra="ignore")

    app_name: str = "OpenGuard Kids Server"
    database_url: str = "sqlite:///./ogk_server.db"
    enc_key: str = ""
    jwt_secret: str = "ogk-dev-jwt-secret-change-in-production-32bytes"
    ed25519_priv_b64: str = ""
    ed25519_pub_b64: str = ""
    cookie_secure: bool = False  # True behind HTTPS/TLS in production
    session_ttl_hours: int = 12
    access_token_ttl_min: int = 15
    refresh_token_ttl_days: int = 30
    retention_days: int = 90
    audit_retention_days: int = 365
    enable_scheduler: bool = True
    dashboard_dir: str = str(Path(__file__).resolve().parents[2] / "dashboard")


def get_settings() -> Settings:
    return Settings()
