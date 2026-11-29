"""Database seed script: demo accounts, 2 children, 7-day sample ledger, >= 220 domain rules."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from common.contracts.schemas import PolicyBody
from common.crypto.ed25519 import sign_policy
from server.app.config import Settings
from server.app.ledger import household_local_date, record_ledger_entry
from server.app.models import (
    Category,
    Child,
    Consent,
    DailySubjectStat,
    DomainRule,
    Guardian,
    Household,
    HouseholdMember,
    Policy,
    PolicyVersion,
    RewardTask,
)
from server.app.security import enc_col, hash_password

CATEGORIES_VI = {
    "education": "Giáo dục",
    "kid_entertainment": "Giải trí phù hợp lứa tuổi",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "age_inappropriate": "Không phù hợp lứa tuổi",
    "unclassified": "Chưa phân loại",
}


def seed_categories_and_rules(db: Session) -> int:
    for code, name_vi in CATEGORIES_VI.items():
        if not db.query(Category).filter(Category.code == code).first():
            db.add(Category(code=code, name_vi=name_vi))
    db.flush()

    data_path = Path(__file__).resolve().parents[2] / "tests" / "data" / "categories_200.json"
    count = 0
    if data_path.exists():
        raw = json.loads(data_path.read_text(encoding="utf-8"))
        for cat_code, domains in raw.get("categories", {}).items():
            for dom in domains:
                dom_low = dom.strip().lower()
                if not db.query(DomainRule).filter(DomainRule.pattern == dom_low).first():
                    db.add(DomainRule(pattern=dom_low, match_type="SUFFIX", category_code=cat_code, source="seed"))
                    count += 1
    db.commit()
    return count


def seed_demo_household(db: Session, settings: Settings) -> dict[str, str]:
    seed_categories_and_rules(db)
    existing = db.query(Guardian).filter(Guardian.email == "parent@demo.local").first()
    if existing:
        return {"status": "already_seeded", "email": "parent@demo.local"}

    parent_id = str(uuid.uuid4())
    admin_id = str(uuid.uuid4())
    hh_id = str(uuid.uuid4())
    an_id = str(uuid.uuid4())
    binh_id = str(uuid.uuid4())

    parent = Guardian(
        guardian_id=parent_id,
        email="parent@demo.local",
        display_name="Mẹ Lan",
        password_hash=hash_password("OpenGuard2026!"),
        role="parent",
    )
    admin = Guardian(
        guardian_id=admin_id,
        email="admin@demo.local",
        display_name="Quản trị hệ thống",
        password_hash=hash_password("AdminGuard2026!"),
        role="admin",
    )
    hh = Household(household_id=hh_id, name="Gia đình Minh & Lan", timezone="Asia/Ho_Chi_Minh")
    hm = HouseholdMember(household_id=hh_id, guardian_id=parent_id, member_role="owner")
    child_an = Child(
        child_id=an_id,
        household_id=hh_id,
        display_name_enc=enc_col("Bé An (9 tuổi)", settings) or "",
        birth_year=2017,
        age_profile="6-11",
    )
    child_binh = Child(
        child_id=binh_id,
        household_id=hh_id,
        display_name_enc=enc_col("Bé Bình (7 tuổi)", settings) or "",
        birth_year=2019,
        age_profile="6-11",
    )
    db.add_all([parent, admin, hh])
    db.flush()
    db.add_all([hm, child_an, child_binh])
    db.flush()

    now = datetime.now(timezone.utc)
    for cid in (an_id, binh_id):
        db.add(Consent(consent_id=str(uuid.uuid4()), child_id=cid, guardian_id=parent_id, kind="GUARDIAN", text_version="1.0.0", granted_at=now))
        db.add(Consent(consent_id=str(uuid.uuid4()), child_id=cid, kind="CHILD", text_version="1.0.0", granted_at=now))

        pol_id = str(uuid.uuid4())
        body = PolicyBody(updated_by_name="Mẹ Lan")
        bdict = body.model_dump()
        exp = now + timedelta(days=7)
        bh, sig = sign_policy(settings.ed25519_priv_b64, "seed", 1, 1, exp, bdict)
        pv_id = str(uuid.uuid4())
        db.add(Policy(policy_id=pol_id, child_id=cid, current_version=1, epoch=1))
        db.flush()
        db.add(
            PolicyVersion(
                policy_version_id=pv_id,
                policy_id=pol_id,
                version=1,
                body_json=json.dumps(bdict, ensure_ascii=False),
                body_sha256=bh,
                signature=sig.encode("ascii"),
                expires_at=exp,
                change_summary="Khởi tạo chính sách demo",
                created_by=parent_id,
            )
        )
        db.flush()

        today = household_local_date("Asia/Ho_Chi_Minh")
        for offset in range(6, -1, -1):
            d = today - timedelta(days=offset)
            grant = 7200 if d.weekday() >= 5 else 5400
            used = 2400 + (offset * 300)
            record_ledger_entry(
                db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="GRANT_DAILY",
                delta_sec=grant, source_type="policy_version", source_id=pv_id,
                idempotency_key=f"seed:grant:{cid}:{d.isoformat()}", actor_type="system", actor_id="seed",
                note="Hạn mức ngày",
            )
            record_ledger_entry(
                db, child_id=cid, local_date=d, bucket="TOTAL", entry_type="USAGE",
                delta_sec=-used, source_type="usage_event", source_id=f"seed-{cid}-{offset}",
                idempotency_key=f"seed:use:{cid}:{d.isoformat()}", actor_type="device", actor_id="demo-pc",
                note="Thời gian sử dụng mẫu",
            )
            db.add(DailySubjectStat(child_id=cid, local_date=d, subject_type="APP", subject="Chrome", duration_sec=used // 2, query_count=0, blocked_count=0))
            db.add(DailySubjectStat(child_id=cid, local_date=d, subject_type="APP", subject="Scratch", duration_sec=used // 2, query_count=0, blocked_count=0))
            db.add(DailySubjectStat(child_id=cid, local_date=d, subject_type="DOMAIN", subject="khanacademy.org", duration_sec=0, query_count=18, blocked_count=0))
            db.add(DailySubjectStat(child_id=cid, local_date=d, subject_type="DOMAIN", subject="tiktok.com", duration_sec=0, query_count=2, blocked_count=2))

    db.add(
        RewardTask(
            task_id=str(uuid.uuid4()),
            child_id=an_id,
            title="Hoàn thành bài tập Toán tuần 4",
            reward_sec=900,
            status="OPEN",
        )
    )
    db.commit()
    return {
        "status": "seeded",
        "parent_email": "parent@demo.local",
        "parent_password": "OpenGuard2026!",
        "admin_email": "admin@demo.local",
        "admin_password": "AdminGuard2026!",
        "child_an_id": an_id,
    }
