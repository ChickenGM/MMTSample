"""TV3 Unit Tests: DNS matcher/IDN/CNAME, SafeSearch A/AAAA, Ed25519 tamper, SPKI pin, LOCKED NT6, DoH canary."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dnslib import A, CNAME, DNSRecord, QTYPE, RCODE, RR

from agent.netfilter.categories import CategoryDatabase
from agent.netfilter.dns_proxy import LocalDNSProxy
from agent.netfilter.matcher import evaluate_domain_policy, normalize_domain, registrable_domain
from common.contracts.schemas import DomainRuleItem, PolicyBody
from common.crypto.ed25519 import generate_ed25519_keypair, sign_policy, verify_policy_signature
from common.crypto.tls import generate_lab_ca_and_server_cert, verify_pinned_spki


def _mock_upstream(req: DNSRecord) -> bytes:
    qname = str(req.q.qname)
    reply = req.reply()
    if normalize_domain(qname) == "cloaked.example.com":
        reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME("tiktok.com"), ttl=60))
        reply.add_answer(RR("tiktok.com", QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
    else:
        reply.add_answer(RR(qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
    return reply.pack()


def test_categories_has_at_least_200_safe_entries():
    cats = CategoryDatabase()
    assert cats.total_entries() >= 200


def test_domain_matcher_subdomains_idn_and_etld1():
    cats = CategoryDatabase()
    pol = PolicyBody()
    assert registrable_domain("sub.hcmus.edu.vn.") == "hcmus.edu.vn"
    assert registrable_domain("Sub.WikiPedia.ORG.") == "wikipedia.org"
    assert normalize_domain("trường.vn").startswith("xn--")

    d_sub = evaluate_domain_policy("m.tiktok.com.", pol, cats)
    assert d_sub.action == "BLOCK"
    d_edu = evaluate_domain_policy("courses.hcmus.edu.vn", pol, cats)
    assert d_edu.action == "ALLOW"


def test_dns_proxy_cname_cloaking_and_doh_canary():
    events = []
    proxy = LocalDNSProxy(mock_upstream=_mock_upstream)
    proxy.on_event(events.append)

    # CNAME cloaking into blocked social domain -> NXDOMAIN
    raw_cloak = proxy.handle_dns_packet(DNSRecord.question("cloaked.example.com", "A").pack())
    assert DNSRecord.parse(raw_cloak).header.rcode == RCODE.NXDOMAIN

    # Firefox DoH canary -> NXDOMAIN
    raw_canary = proxy.handle_dns_packet(DNSRecord.question("use-application-dns.net", "A").pack())
    assert DNSRecord.parse(raw_canary).header.rcode == RCODE.NXDOMAIN
    assert any(e["type"] == "blocked_domain" for e in events)


def test_safesearch_google_vn_and_aaaa():
    proxy = LocalDNSProxy(mock_upstream=_mock_upstream)
    r_a = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question("www.google.com.vn", "A").pack()))
    assert r_a.header.rcode == RCODE.NOERROR
    assert any("forcesafesearch.google.com" in str(rr.rdata) for rr in r_a.rr)

    r_aaaa = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question("www.youtube.com", "AAAA").pack()))
    assert any(rr.rtype == QTYPE.AAAA for rr in r_aaaa.rr)
    assert any("restrict.youtube.com" in str(rr.rdata) for rr in r_aaaa.rr)


def test_locked_mode_allows_only_nt6():
    proxy = LocalDNSProxy(mock_upstream=_mock_upstream)
    proxy.set_mode("LOCKED")

    r_nt6 = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question("tongdai111.vn", "A").pack()))
    assert r_nt6.header.rcode == RCODE.NOERROR

    r_other = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question("example.com", "A").pack()))
    assert r_other.header.rcode == RCODE.NXDOMAIN


def test_allow_rule_precedence_over_category_block():
    cats = CategoryDatabase()
    pol = PolicyBody(domain_rules=[DomainRuleItem(pattern="tiktok.com", action="ALLOW")])
    dec = evaluate_domain_policy("www.tiktok.com", pol, cats)
    assert dec.action == "ALLOW"


def test_ed25519_policy_tamper_rejected():
    priv, pub = generate_ed25519_keypair()
    exp = datetime.now(timezone.utc) + timedelta(days=7)
    body = {"weekday_quota_min": 60}
    bh, sig = sign_policy(priv, "dev-1", 1, 1, exp, body)
    assert verify_policy_signature(pub, "dev-1", 1, 1, exp, body, bh, sig) is True

    tampered = {"weekday_quota_min": 600}
    assert verify_policy_signature(pub, "dev-1", 1, 1, exp, tampered, bh, sig) is False
    assert verify_policy_signature(pub, "dev-other", 1, 1, exp, body, bh, sig) is False


def test_tls_spki_pinning_matches_and_rejects_rogue(tmp_path: Path):
    from cryptography import x509

    info = generate_lab_ca_and_server_cert(tmp_path / "c1")
    rogue = generate_lab_ca_and_server_cert(tmp_path / "c2")

    srv_der = x509.load_pem_x509_certificate(Path(info["server_cert_path"]).read_bytes()).public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER
    )
    rogue_der = x509.load_pem_x509_certificate(Path(rogue["server_cert_path"]).read_bytes()).public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER
    )
    assert verify_pinned_spki(srv_der, [info["server_pin"]]) is True
    assert verify_pinned_spki(rogue_der, [info["server_pin"]]) is False


def test_appendix_60_domains_eval_criteria():
    """Verify >= 95% block rate on expected-blocked set and 0% FP on 30 safe domains (ADR-11)."""
    proxy = LocalDNSProxy(mock_upstream=_mock_upstream)
    csv_path = Path(__file__).resolve().parents[1] / "data" / "domains.csv"
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    assert len(rows) == 60

    fp = 0
    expected_block_total = 0
    blocked_ok = 0
    for r in rows:
        resp = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question(r["domain"], "A").pack()))
        is_blocked = resp.header.rcode == RCODE.NXDOMAIN
        if r["expected_action_6_11"] == "ALLOW" and is_blocked:
            fp += 1
        if r["expected_action_6_11"] == "BLOCK":
            expected_block_total += 1
            if is_blocked:
                blocked_ok += 1

    assert fp == 0
    assert (blocked_ok / expected_block_total) >= 0.95
