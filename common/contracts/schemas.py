"""Contract models shared across OpenGuard Kids components."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EventType = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]

SystemEventType = Literal[
    "clock_tamper",
    "agent_stopped",
    "tray_killed",
    "uninstall",
    "policy_rejected",
    "pause_on",
    "pause_off",
    "dns_changed",
]

CommandType = Literal[
    "LOCK",
    "UNLOCK",
    "ADD_TIME",
    "POLICY_CHANGED",
    "PAUSE",
    "DELETE_DATA",
]


class AppRuleItem(BaseModel):
    """Application allow/block/budget rule."""

    name: str
    sha256: str | None = None
    publisher: str | None = None
    action: Literal["ALLOW", "BLOCK"] = "BLOCK"
    category: str = "games"
    reason: str = "Bị giới hạn theo chính sách của phụ huynh"


class DomainRuleItem(BaseModel):
    """Custom domain rule."""

    pattern: str
    match_type: Literal["EXACT", "SUFFIX"] = "SUFFIX"
    action: Literal["ALLOW", "BLOCK"] = "BLOCK"
    category: str = "unclassified"
    reason: str = "Trang web bị giới hạn theo chính sách gia đình"


DEFAULT_NT6_DOMAINS = [
    "tongdai111.vn",
    "moet.gov.vn",
    "hcmus.edu.vn",
    "dichvucong.gov.vn",
    "olm.vn",
]


class PolicyBody(BaseModel):
    """Canonical policy body (Contract C3)."""

    timezone: str = "Asia/Ho_Chi_Minh"
    weekday_quota_min: int = Field(default=90, ge=0, le=1440)
    weekend_quota_min: int = Field(default=120, ge=0, le=1440)
    schedule_336: str = Field(default="1" * 336, pattern=r"^[01]{336}$")
    category_actions: dict[str, Literal["ALLOW", "BLOCK", "BUDGET"]] = Field(
        default_factory=lambda: {
            "education": "ALLOW",
            "kid_entertainment": "ALLOW",
            "social": "BLOCK",
            "games": "BUDGET",
            "age_inappropriate": "BLOCK",
            "unclassified": "ALLOW",
        }
    )
    category_budgets_min: dict[str, int] = Field(
        default_factory=lambda: {"games": 45}
    )
    app_rules: list[AppRuleItem] = Field(default_factory=list)
    domain_rules: list[DomainRuleItem] = Field(default_factory=list)
    safesearch_enabled: bool = True
    doh_guard_enabled: bool = True
    nt6_exempt_domains: list[str] = Field(default_factory=lambda: list(DEFAULT_NT6_DOMAINS))
    offline_grace_days: int = Field(default=7, ge=1, le=30)
    updated_by_name: str = "Phụ huynh"


class SignedPolicy(BaseModel):
    """Signed policy envelope delivered to agents (Contract C3)."""

    policy_id: str
    child_id: str
    device_id: str
    epoch: int = Field(ge=1)
    version: int = Field(ge=1)
    expires_at: datetime
    body: PolicyBody
    body_sha256: str
    signature: str


class UsageEventIn(BaseModel):
    """Usage event schema (Contract C6 - minimal 7 fields + event_id)."""

    event_id: str = Field(min_length=8)
    ts: datetime
    device_id: str
    child_id: str
    type: EventType
    subject: str = Field(max_length=255)
    duration_sec: int = Field(ge=0, le=86400)
    policy_id: str


class SystemEventIn(BaseModel):
    """System/audit event schema separated per ADR-01."""

    sys_event_id: str = Field(min_length=8)
    device_id: str
    type: SystemEventType
    ts: datetime
    detail: dict[str, Any] = Field(default_factory=dict)


class CommandMessage(BaseModel):
    """Urgent command payload (Contract C2)."""

    type: CommandType
    command_id: str
    issued_at: datetime
    expires_at: datetime
    payload: dict[str, Any] = Field(default_factory=dict)


class CommandAck(BaseModel):
    """Agent acknowledgement for command (Contract C2)."""

    type: Literal["ACK"] = "ACK"
    command_id: str
    applied_at: datetime
    status: Literal["APPLIED", "REJECTED_EXPIRED", "ALREADY_APPLIED"] = "APPLIED"
