"""Domain categorization (6 groups, >= 200 safe entries) and NT6 exemptions."""

from __future__ import annotations

import json
from pathlib import Path

from common.contracts.schemas import DEFAULT_NT6_DOMAINS

DEFAULT_CATEGORIES_PATH = (
    Path(__file__).resolve().parents[2] / "tests" / "data" / "categories_200.json"
)


class CategoryDatabase:
    """Loads safe domain classification table and DoH endpoint list."""

    def __init__(self, json_path: Path | None = None) -> None:
        path = json_path or DEFAULT_CATEGORIES_PATH
        self.domain_to_category: dict[str, str] = {}
        self.doh_endpoints: set[str] = set()
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            for cat, domains in data.get("categories", {}).items():
                for d in domains:
                    self.domain_to_category[d.strip().lower().rstrip(".")] = cat
            self.doh_endpoints = {d.strip().lower().rstrip(".") for d in data.get("doh_endpoints", [])}

    def total_entries(self) -> int:
        return len(self.domain_to_category)

    def lookup(self, fqdn: str) -> str:
        """Walk domain labels up to root to match exact or suffix category."""
        norm = fqdn.strip().lower().rstrip(".")
        parts = norm.split(".")
        for i in range(len(parts)):
            cand = ".".join(parts[i:])
            if cand in self.domain_to_category:
                return self.domain_to_category[cand]
        return "unclassified"

    def is_doh_endpoint(self, fqdn: str) -> bool:
        norm = fqdn.strip().lower().rstrip(".")
        parts = norm.split(".")
        for i in range(len(parts)):
            if ".".join(parts[i:]) in self.doh_endpoints:
                return True
        return False

    @staticmethod
    def is_nt6_exempt(fqdn: str, extra_exempt: list[str] | None = None) -> bool:
        norm = fqdn.strip().lower().rstrip(".")
        exempts = set(DEFAULT_NT6_DOMAINS) | {d.strip().lower().rstrip(".") for d in (extra_exempt or [])}
        parts = norm.split(".")
        for i in range(len(parts)):
            if ".".join(parts[i:]) in exempts:
                return True
        return False
