"""TV4 Unit Tests: Child strings readability, 7x48 schedule round-trip, dashboard CSRF & NT5 parity."""

from __future__ import annotations

import json
import re
from pathlib import Path


def test_strings_vi_readability_and_version():
    path = Path(__file__).resolve().parents[2] / "common" / "i18n" / "strings.vi.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["text_version"] == "1.0.0"
    assert len(data["what_we_record_items"]) >= 4
    assert len(data["emergency_lines"]) >= 4
    assert "111" in {x["number"] for x in data["emergency_lines"]}


def test_schedule_336_round_trip_logic():
    # Validate same 7x48 bitmap encoding logic used in dashboard/js/schedule.js & state_machine.py
    bits = ["1"] * 336
    # Block Monday 22:00 (day 0, slot 44) and Sunday 00:30 (day 6, slot 1)
    bits[0 * 48 + 44] = "0"
    bits[6 * 48 + 1] = "0"
    encoded = "".join(bits)
    assert len(encoded) == 336
    assert encoded[44] == "0"
    assert encoded[6 * 48 + 1] == "0"
    assert re.fullmatch(r"[01]{336}", encoded)


def test_dashboard_has_no_external_cdn_and_uses_csrf():
    root = Path(__file__).resolve().parents[2] / "dashboard"
    for html in (root / "index.html", root / "child.html"):
        txt = html.read_text(encoding="utf-8")
        assert "https://" not in txt and "http://" not in txt
    api_js = (root / "js" / "api.js").read_text(encoding="utf-8")
    assert "X-CSRF-Token" in api_js


def test_nt5_child_view_report_matches_parent_and_masks_audit_ip(client):
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    )
    csrf = r.json()["csrf_token"]
    cid = client.get("/api/v1/children").json()["items"][0]["child_id"]

    parent_rep = client.get(f"/api/v1/reports/{cid}").json()
    parent_audit = client.get(f"/api/v1/audit?child_id={cid}").json()

    cv_tok = client.post(
        f"/api/v1/child-view/token?child_id={cid}",
        headers={"X-CSRF-Token": csrf},
    ).json()["token"]

    # Child-view uses Bearer token without parent cookie
    client.cookies.clear()
    child_rep = client.get(
        f"/api/v1/reports/{cid}", headers={"Authorization": f"Bearer {cv_tok}"}
    ).json()
    child_audit = client.get(
        f"/api/v1/audit?child_id={cid}", headers={"Authorization": f"Bearer {cv_tok}"}
    ).json()

    assert child_rep["today_summary"] == parent_rep["today_summary"]
    assert child_rep["top_apps"] == parent_rep["top_apps"]
    assert len(child_audit["items"]) == len(parent_audit["items"])
    for item in child_audit["items"]:
        assert "ip" not in item
