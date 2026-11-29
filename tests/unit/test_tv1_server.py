"""TV1 Unit Tests: Auth lockout, single-use enrollment, token rotation, IDOR, ledger idempotency & audit chain."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date


from common.crypto.aes import decrypt_field, encrypt_field
from server.app.audit import verify_audit_chain
from server.app.ledger import reconcile_ledger, record_ledger_entry


def _login(client, email: str, password: str) -> str:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def test_login_lockout_after_5_failures(client):
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": "parent@demo.local", "password": "wrongpassword"})
        assert r.status_code == 401
    r6 = client.post("/api/v1/auth/login", json={"email": "parent@demo.local", "password": "OpenGuard2026!"})
    assert r6.status_code == 429


def test_enrollment_code_single_use_and_race_safe(client):
    csrf = _login(client, "parent@demo.local", "OpenGuard2026!")
    children = client.get("/api/v1/children").json()["items"]
    cid = children[0]["child_id"]

    r = client.post(
        "/api/v1/devices/enroll-code",
        headers={"X-CSRF-Token": csrf},
        json={"child_id": cid, "guardian_consent_accepted": True},
    )
    assert r.status_code == 201
    code = r.json()["code"]

    def _do_enroll(i: int):
        return client.post(
            "/api/v1/enroll",
            json={"code": code, "device_fingerprint": f"fp-race-{i}-abcdef"},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        res = list(pool.map(_do_enroll, [1, 2]))
    codes = sorted(x.status_code for x in res)
    assert codes == [200, 410]


def test_refresh_token_rotation_and_reuse_revokes_family(client):
    csrf = _login(client, "parent@demo.local", "OpenGuard2026!")
    cid = client.get("/api/v1/children").json()["items"][0]["child_id"]
    code = client.post(
        "/api/v1/devices/enroll-code",
        headers={"X-CSRF-Token": csrf},
        json={"child_id": cid, "guardian_consent_accepted": True},
    ).json()["code"]
    enr = client.post("/api/v1/enroll", json={"code": code, "device_fingerprint": "fp-rot-0001"}).json()
    rt1 = enr["refresh_token"]

    r1 = client.post("/api/v1/agent/token/refresh", json={"refresh_token": rt1})
    assert r1.status_code == 200
    rt2 = r1.json()["refresh_token"]
    assert rt2 != rt1

    # Reusing rt1 triggers family revocation -> rt2 also becomes invalid
    r_reuse = client.post("/api/v1/agent/token/refresh", json={"refresh_token": rt1})
    assert r_reuse.status_code == 401
    r_after = client.post("/api/v1/agent/token/refresh", json={"refresh_token": rt2})
    assert r_after.status_code == 401


def test_idor_cross_household_blocked(client):
    # Register second parent B
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "parentb@demo.local", "password": "StrongPasswordB!", "display_name": "Bố B"},
    )
    assert r.status_code == 201
    _login(client, "parent@demo.local", "OpenGuard2026!")
    child_a = client.get("/api/v1/children").json()["items"][0]["child_id"]

    _login(client, "parentb@demo.local", "StrongPasswordB!")
    r_rep = client.get(f"/api/v1/reports/{child_a}")
    assert r_rep.status_code == 404
    r_pol = client.get(f"/api/v1/children/{child_a}/policy")
    assert r_pol.status_code == 404


def test_ledger_example_2_4c_and_idempotency_and_reconcile(client, server_app):
    """Verify exact Section 2.4c ledger example: +90/+45 -40/-40 -20 +15 +3 => balance 48 / 5."""
    db = server_app.state.session_factory()
    try:
        from server.app.models import Child

        cid = db.query(Child).first().child_id
        d = date(2025, 1, 15)
        assert record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="GRANT_DAILY",
            delta_sec=90 * 60, source_type="policy", source_id="v12",
            idempotency_key="ex:g_total", actor_type="system", actor_id="sched"
        )
        assert record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="GAME", entry_type="GRANT_DAILY",
            delta_sec=45 * 60, source_type="policy", source_id="v12",
            idempotency_key="ex:g_game", actor_type="system", actor_id="sched"
        )
        # USAGE 40 min on TOTAL and GAME
        assert record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="USAGE",
            delta_sec=-40 * 60, source_type="ev", source_id="e1",
            idempotency_key="ex:u_total", actor_type="device", actor_id="d1"
        )
        # Duplicate send is ignored
        assert not record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="USAGE",
            delta_sec=-40 * 60, source_type="ev", source_id="e1",
            idempotency_key="ex:u_total", actor_type="device", actor_id="d1"
        )
        record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="GAME", entry_type="USAGE",
            delta_sec=-40 * 60, source_type="ev", source_id="e1",
            idempotency_key="ex:u_game", actor_type="device", actor_id="d1"
        )
        record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="GRANT_ADJUST",
            delta_sec=-20 * 60, source_type="policy", source_id="v13",
            idempotency_key="ex:adj", actor_type="parent", actor_id="p1"
        )
        record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="OVERRIDE",
            delta_sec=15 * 60, source_type="cmd", source_id="c9",
            idempotency_key="ex:ovr", actor_type="parent", actor_id="p1"
        )
        record_ledger_entry(
            db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="REVERSAL",
            delta_sec=3 * 60, source_type="fix", source_id="f1",
            idempotency_key="ex:rev", actor_type="system", actor_id="admin"
        )
        db.commit()

        from server.app.models import DailyUsage

        u_tot = db.query(DailyUsage).filter_by(child_id=cid, local_date=d, bucket="TOTAL").first()
        u_gam = db.query(DailyUsage).filter_by(child_id=cid, local_date=d, bucket="GAME").first()
        assert u_tot.balance_sec == 48 * 60
        assert u_gam.balance_sec == 5 * 60
        assert reconcile_ledger(db) == []
    finally:
        db.close()


def test_policy_etag_conflict_409(client):
    csrf = _login(client, "parent@demo.local", "OpenGuard2026!")
    cid = client.get("/api/v1/children").json()["items"][0]["child_id"]
    r_get = client.get(f"/api/v1/children/{cid}/policy")
    etag = r_get.headers["ETag"]
    body = r_get.json()["body"]
    body["weekday_quota_min"] = 75

    r1 = client.put(
        f"/api/v1/children/{cid}/policy",
        headers={"X-CSRF-Token": csrf, "If-Match": etag},
        json={"body": body, "change_summary": "Giảm còn 75p"},
    )
    assert r1.status_code == 200

    # Stale ETag must return 409 Conflict
    r2 = client.put(
        f"/api/v1/children/{cid}/policy",
        headers={"X-CSRF-Token": csrf, "If-Match": etag},
        json={"body": body, "change_summary": "Ghi đè cũ"},
    )
    assert r2.status_code == 409


def test_audit_chain_integrity_and_aes_gcm(server_app, client):
    _login(client, "parent@demo.local", "OpenGuard2026!")
    db = server_app.state.session_factory()
    try:
        ok, count = verify_audit_chain(db)
        assert ok is True
        assert count >= 1
    finally:
        db.close()

    ct = encrypt_field("khanacademy.org", key=b"0" * 32)
    assert ct and ct.startswith("v1:") and "khanacademy" not in ct
    assert decrypt_field(ct, key=b"0" * 32) == "khanacademy.org"


def test_password_min_length_10_enforced(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "short@demo.local", "password": "short", "display_name": "Short"},
    )
    assert r.status_code == 422
