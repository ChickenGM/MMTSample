"""Evaluate DNS proxy on the 60-domain Appendix dataset (ADR-11)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from dnslib import A, DNSRecord, RCODE, RR

from agent.netfilter.categories import CategoryDatabase
from agent.netfilter.dns_proxy import LocalDNSProxy


def _mock_upstream(req: DNSRecord) -> bytes:
    reply = req.reply()
    reply.add_answer(RR(req.q.qname, rdata=A("93.184.216.34"), ttl=60))
    return reply.pack()


def evaluate_dns_dataset() -> dict:
    cats = CategoryDatabase()
    proxy = LocalDNSProxy(mock_upstream=_mock_upstream)
    csv_path = Path(__file__).resolve().parents[1] / "data" / "domains.csv"
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))

    by_cat: dict[str, dict[str, int]] = {}
    fp = 0
    safe_total = 0
    block_expected = 0
    block_actual = 0
    logs = []

    for r in rows:
        dom = r["domain"]
        cat = r["category"]
        exp = r["expected_action_6_11"]
        resp = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question(dom, "A").pack()))
        is_blocked = resp.header.rcode == RCODE.NXDOMAIN

        bucket = by_cat.setdefault(cat, {"total": 0, "blocked": 0, "allowed": 0})
        bucket["total"] += 1
        if is_blocked:
            bucket["blocked"] += 1
        else:
            bucket["allowed"] += 1

        if exp == "ALLOW":
            safe_total += 1
            if is_blocked:
                fp += 1
        elif exp == "BLOCK":
            block_expected += 1
            if is_blocked:
                block_actual += 1

        logs.append({"domain": dom, "category": cat, "expected": exp, "rcode": RCODE[resp.header.rcode]})

    block_rate = round((block_actual / block_expected) * 100, 2) if block_expected else 0.0
    return {
        "total_domains": len(rows),
        "classification_entries": cats.total_entries(),
        "expected_block_count": block_expected,
        "blocked_count": block_actual,
        "block_rate_pct": block_rate,
        "safe_domains_count": safe_total,
        "false_positives": fp,
        "by_category": by_cat,
        "sample_logs": logs[:15],
    }


if __name__ == "__main__":
    res = evaluate_dns_dataset()
    out = Path(__file__).resolve().parent / "dns_eval_results.json"
    out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "sample_logs"}, ensure_ascii=False, indent=2))
