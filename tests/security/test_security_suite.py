"""Security verification suite (F5, ASVS L1, Threat Model scenarios)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from server.app.models import SessionModel


def test_csrf_required_on_all_write_endpoints(client):
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    )
    assert r.status_code == 200
    # Cookie is set, omit X-CSRF-Token -> must return 403
    r_no_csrf = client.post(
        "/api/v1/children",
        json={"display_name": "Bypass", "birth_year": 2018},
    )
    assert r_no_csrf.status_code == 403


def test_session_expiry_12h_and_logout_invalidation(client, server_app):
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    )
    csrf = r.json()["csrf_token"]
    assert client.get("/api/v1/auth/me").status_code == 200

    # Logout destroys server session
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401

    # Expired session rejected even if cookie kept
    client.post("/api/v1/auth/login", json={"email": "parent@demo.local", "password": "OpenGuard2026!"})
    db = server_app.state.session_factory()
    try:
        sess = db.query(SessionModel).order_by(SessionModel.created_at.desc()).first()
        sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_admin_cannot_read_child_data_or_reports(client):
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@demo.local", "password": "AdminGuard2026!"},
    )
    assert r.status_code == 200
    assert client.get("/api/v1/admin/metrics").status_code == 200
    assert client.get("/api/v1/children").status_code == 403
    assert client.get("/api/v1/reports/any-id").status_code == 403


def test_lockout_scoped_per_ip_prevents_child_dos_on_parent_phone(client):
    # Child fails 5 times from home IP 10.0.0.2
    for _ in range(5):
        client.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": "10.0.0.2"},
            json={"email": "parent@demo.local", "password": "bad"},
        )
    r_child_ip = client.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "10.0.0.2"},
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    )
    assert r_child_ip.status_code == 429

    # Parent logging in from 4G phone IP 172.16.5.9 still succeeds!
    r_parent_4g = client.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "172.16.5.9"},
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    )
    assert r_parent_4g.status_code == 200
