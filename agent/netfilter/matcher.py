"""Domain normalization, IDN/punycode handling, offline eTLD+1 extraction, and rule matching."""

from __future__ import annotations

from dataclasses import dataclass

import tldextract

from common.contracts.schemas import PolicyBody
from agent.netfilter.categories import CategoryDatabase

# Strictly offline PSL extraction (no third-party network calls)
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def normalize_domain(domain: str) -> str:
    """Lowercase, strip trailing dot, and convert Unicode IDN labels to punycode ASCII."""
    raw = domain.strip().rstrip(".").lower()
    if not raw:
        return ""
    try:
        return raw.encode("idna").decode("ascii").lower()
    except Exception:
        return raw


def registrable_domain(fqdn: str) -> str:
    """Return eTLD+1 registrable domain (ADR-07), e.g., sub.hcmus.edu.vn -> hcmus.edu.vn."""
    norm = normalize_domain(fqdn)
    if not norm:
        return ""
    ext = _EXTRACTOR(norm)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return norm


def domain_matches(fqdn: str, pattern: str, match_type: str = "SUFFIX") -> bool:
    norm = normalize_domain(fqdn)
    pat = normalize_domain(pattern)
    if not norm or not pat:
        return False
    if match_type == "EXACT":
        return norm == pat
    return norm == pat or norm.endswith("." + pat)


@dataclass
class MatchDecision:
    action: str  # ALLOW | BLOCK
    rule_name: str
    reason: str
    actor: str
    category: str
    subject_etld1: str


def evaluate_domain_policy(
    fqdn: str,
    policy: PolicyBody,
    cats: CategoryDatabase,
    mode: str = "NORMAL",
    paused: bool = False,
) -> MatchDecision:
    """Evaluate domain according to precedence ADR-08:
    NT6 > Pause (2h) > Allow rule > Block rule > Category > Default.
    In LOCKED mode: only NT6 exempt domains are allowed.
    """
    norm = normalize_domain(fqdn)
    subj = registrable_domain(norm)

    # 1. NT6 absolute safety exemptions (always allowed, even in LOCKED mode)
    if cats.is_nt6_exempt(norm, policy.nt6_exempt_domains):
        return MatchDecision(
            action="ALLOW",
            rule_name="Miễn chặn an toàn (NT6)",
            reason="Cổng thông tin trường học / Tổng đài 111 / Dịch vụ thiết yếu luôn được phép.",
            actor="Hệ thống an toàn",
            category="education",
            subject_etld1=subj,
        )

    # 2. LOCKED mode blocks everything else
    if mode == "LOCKED":
        return MatchDecision(
            action="BLOCK",
            rule_name="Hết giờ / Ngoài lịch cho phép",
            reason="Máy đang trong trạng thái khóa; chỉ cho phép truy cập cổng trường học và trợ giúp khẩn cấp.",
            actor=policy.updated_by_name,
            category="locked",
            subject_etld1=subj,
        )

    # 3. Parent pause mode (2h)
    if paused:
        return MatchDecision(
            action="ALLOW",
            rule_name="Chế độ tạm nghỉ của phụ huynh",
            reason="Phụ huynh đang tạm dừng kiểm soát trong 2 giờ.",
            actor=policy.updated_by_name,
            category=cats.lookup(norm),
            subject_etld1=subj,
        )

    # 4. DoH canary & endpoint guard
    if policy.doh_guard_enabled and cats.is_doh_endpoint(norm):
        return MatchDecision(
            action="BLOCK",
            rule_name="Chặn điểm cuối DNS-over-HTTPS",
            reason="Không cho phép vượt qua bộ lọc DNS gia đình bằng DoH.",
            actor=policy.updated_by_name,
            category="doh_endpoint",
            subject_etld1=subj,
        )

    # 5. Explicit ALLOW rules override BLOCK rules (ADR-08)
    for rule in policy.domain_rules:
        if rule.action == "ALLOW" and domain_matches(norm, rule.pattern, rule.match_type):
            return MatchDecision(
                action="ALLOW",
                rule_name=f"Cho phép riêng: {rule.pattern}",
                reason="Trang web nằm trong danh sách cho phép.",
                actor=policy.updated_by_name,
                category=rule.category,
                subject_etld1=subj,
            )

    # 6. Explicit BLOCK rules
    for rule in policy.domain_rules:
        if rule.action == "BLOCK" and domain_matches(norm, rule.pattern, rule.match_type):
            return MatchDecision(
                action="BLOCK",
                rule_name=f"Chặn riêng: {rule.pattern}",
                reason=rule.reason,
                actor=policy.updated_by_name,
                category=rule.category,
                subject_etld1=subj,
            )

    # 7. Category policy (6 groups)
    cat = cats.lookup(norm)
    cat_action = policy.category_actions.get(cat, "ALLOW")
    if cat_action == "BLOCK":
        return MatchDecision(
            action="BLOCK",
            rule_name=f"Chính sách nhóm '{cat}'",
            reason=f"Nhóm '{cat}' đang bị chặn theo cấu hình cho lứa tuổi.",
            actor=policy.updated_by_name,
            category=cat,
            subject_etld1=subj,
        )

    return MatchDecision(
        action="ALLOW",
        rule_name="Cho phép mặc định",
        reason="Trang web phù hợp với chính sách hiện hành.",
        actor=policy.updated_by_name,
        category=cat,
        subject_etld1=subj,
    )
