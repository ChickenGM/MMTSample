"""Reports (daily/weekly, top10, blocks, ledger, CSV/PDF export), deletion, and audit log views."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Request, Response
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from server.app.audit import write_audit
from server.app.config import Settings
from server.app.ledger import household_local_date
from server.app.models import (
    AuditLog,
    ChildRequest,
    DailySubjectStat,
    DailyUsage,
    DeletionTombstone,
    Device,
    Household,
    SystemEvent,
    TimeLedger,
    UsageEvent,
)
from server.app.security import (
    AuthContext,
    client_ip_from_request,
    dec_col,
    get_db,
    get_settings_dep,
    require_parent,
    require_parent_or_child,
    scoped_child,
)
from server.app.ws_hub import create_command, serialize_command, ws_hub

router = APIRouter(prefix="/api/v1", tags=["reports_audit"])


def _build_report_data(db: Session, child_id: str, tz_name: str, days: int = 7) -> dict:
    today = household_local_date(tz_name)
    start_date = today - timedelta(days=days - 1)

    usage_rows = (
        db.query(DailyUsage)
        .filter(
            DailyUsage.child_id == child_id,
            DailyUsage.local_date >= start_date,
            DailyUsage.bucket == "TOTAL",
        )
        .order_by(DailyUsage.local_date.asc())
        .all()
    )
    usage_by_day = {r.local_date.isoformat(): r for r in usage_rows}
    daily_series = []
    for i in range(days):
        d = (start_date + timedelta(days=i)).isoformat()
        row = usage_by_day.get(d)
        daily_series.append(
            {
                "date": d,
                "granted_min": round((row.granted_sec if row else 0) / 60, 1),
                "bonus_min": round(((row.bonus_sec + row.override_sec) if row else 0) / 60, 1),
                "used_min": round((row.used_sec if row else 0) / 60, 1),
                "balance_min": round(max(0, row.balance_sec if row else 0) / 60, 1),
            }
        )

    top_apps = (
        db.query(
            DailySubjectStat.subject,
            func.sum(DailySubjectStat.duration_sec).label("dur"),
            func.sum(DailySubjectStat.blocked_count).label("blk"),
        )
        .filter(
            DailySubjectStat.child_id == child_id,
            DailySubjectStat.local_date >= start_date,
            DailySubjectStat.subject_type == "APP",
        )
        .group_by(DailySubjectStat.subject)
        .order_by(func.sum(DailySubjectStat.duration_sec).desc())
        .limit(10)
        .all()
    )
    top_domains = (
        db.query(
            DailySubjectStat.subject,
            func.sum(DailySubjectStat.query_count).label("queries"),
            func.sum(DailySubjectStat.blocked_count).label("blk"),
        )
        .filter(
            DailySubjectStat.child_id == child_id,
            DailySubjectStat.local_date >= start_date,
            DailySubjectStat.subject_type == "DOMAIN",
        )
        .group_by(DailySubjectStat.subject)
        .order_by(func.sum(DailySubjectStat.query_count).desc())
        .limit(10)
        .all()
    )
    total_blocks = (
        db.query(func.coalesce(func.sum(DailySubjectStat.blocked_count), 0))
        .filter(DailySubjectStat.child_id == child_id, DailySubjectStat.local_date >= start_date)
        .scalar()
        or 0
    )

    ledger_rows = (
        db.query(TimeLedger)
        .filter(TimeLedger.child_id == child_id, TimeLedger.local_date >= start_date)
        .order_by(TimeLedger.entry_id.desc())
        .limit(40)
        .all()
    )

    today_row = usage_by_day.get(today.isoformat())
    return {
        "child_id": child_id,
        "today": today.isoformat(),
        "today_summary": {
            "granted_sec": today_row.granted_sec if today_row else 0,
            "bonus_sec": today_row.bonus_sec if today_row else 0,
            "override_sec": today_row.override_sec if today_row else 0,
            "used_sec": today_row.used_sec if today_row else 0,
            "balance_sec": max(0, today_row.balance_sec if today_row else 0),
        },
        "daily_series": daily_series,
        "top_apps": [{"subject": a.subject, "duration_sec": int(a.dur or 0), "blocked_count": int(a.blk or 0)} for a in top_apps],
        "top_domains": [{"subject": d.subject, "query_count": int(d.queries or 0), "blocked_count": int(d.blk or 0)} for d in top_domains],
        "total_blocks": int(total_blocks),
        "ledger_history": [
            {
                "entry_id": le.entry_id,
                "local_date": le.local_date.isoformat(),
                "bucket": le.bucket,
                "entry_type": le.entry_type,
                "delta_sec": le.delta_sec,
                "source_type": le.source_type,
                "note": le.note,
                "created_at": le.created_at.isoformat() if le.created_at else None,
            }
            for le in ledger_rows
        ],
    }


@router.get("/reports/{child_id}")
def get_child_report(
    child_id: str,
    days: int = 7,
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
):
    """Identical dataset returned to both parent and child-view (NT5 two-way transparency)."""
    scoped_child(db, ctx, child_id)
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    tz_name = hh.timezone if hh else "Asia/Ho_Chi_Minh"
    return _build_report_data(db, child_id, tz_name, min(max(days, 1), 90))


@router.get("/reports/{child_id}/export")
def export_child_report(
    child_id: str,
    fmt: str = "csv",
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    child = scoped_child(db, ctx, child_id)
    child_name = dec_col(child.display_name_enc, settings) or child_id
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    data = _build_report_data(db, child_id, hh.timezone if hh else "Asia/Ho_Chi_Minh", 7)

    if fmt.lower() == "pdf":
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        font_name = "Helvetica"
        win_arial = Path(r"C:\Windows\Fonts\arial.ttf")
        if win_arial.exists():
            try:
                pdfmetrics.registerFont(TTFont("ArialUni", str(win_arial)))
                font_name = "ArialUni"
            except Exception:
                pass
        c.setFont(font_name, 15)
        c.drawString(40, 800, f"Bao cao tuan OpenGuard Kids - {child_name}")
        c.setFont(font_name, 10)
        y = 775
        c.drawString(40, y, f"Tong so lan chan trong 7 ngay: {data['total_blocks']}")
        y -= 20
        c.drawString(40, y, "Thoi luong theo ngay (phut):")
        y -= 16
        for day in data["daily_series"]:
            c.drawString(55, y, f"{day['date']}: da dung {day['used_min']}p / cap {day['granted_min']}p (con {day['balance_min']}p)")
            y -= 15
        y -= 10
        c.drawString(40, y, "Top ung dung:")
        y -= 15
        for app in data["top_apps"][:10]:
            c.drawString(55, y, f"- {app['subject']}: {round(app['duration_sec']/60, 1)} phut (chan {app['blocked_count']})")
            y -= 14
        y -= 10
        c.drawString(40, y, "Top ten mien:")
        y -= 15
        for dom in data["top_domains"][:10]:
            c.drawString(55, y, f"- {dom['subject']}: {dom['query_count']} truy van (chan {dom['blocked_count']})")
            y -= 14
        c.save()
        return Response(
            content=buf.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="report_{child_id[:8]}.pdf"'},
        )

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Date", "GrantedMin", "BonusMin", "UsedMin", "BalanceMin"])
    for day in data["daily_series"]:
        writer.writerow([day["date"], day["granted_min"], day["bonus_min"], day["used_min"], day["balance_min"]])
    return Response(
        content=out.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="report_{child_id[:8]}.csv"'},
    )


@router.delete("/children/{child_id}/data")
async def delete_all_child_data(
    child_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    """Delete all child usage data on server, record tombstone, anonymize audit, queue DELETE_DATA."""
    scoped_child(db, ctx, child_id)
    now = datetime.now(timezone.utc)

    deleted_counts = {
        "usage_event": db.query(UsageEvent).filter(UsageEvent.child_id == child_id).delete(synchronize_session=False),
        "time_ledger": db.query(TimeLedger).filter(TimeLedger.child_id == child_id).delete(synchronize_session=False),
        "daily_usage": db.query(DailyUsage).filter(DailyUsage.child_id == child_id).delete(synchronize_session=False),
        "daily_subject_stat": db.query(DailySubjectStat).filter(DailySubjectStat.child_id == child_id).delete(synchronize_session=False),
        "child_request": db.query(ChildRequest).filter(ChildRequest.child_id == child_id).delete(synchronize_session=False),
    }
    devs = db.query(Device).filter(Device.default_child_id == child_id).all()
    for d in devs:
        deleted_counts["system_event"] = (
            deleted_counts.get("system_event", 0)
            + db.query(SystemEvent).filter(SystemEvent.device_id == d.device_id).delete(synchronize_session=False)
        )

    # Tombstone prevents offline agents from re-uploading old events
    tomb = DeletionTombstone(child_id=child_id, deleted_before=now, requested_by=ctx.actor_id, requested_at=now)
    db.add(tomb)

    # Remove adult IP ciphertext on child audit entries while preserving hash chain integrity
    db.query(AuditLog).filter(AuditLog.child_id == child_id).update({"ip_enc": None})
    write_audit(
        db, ctx.role, ctx.actor_id, "DELETE_CHILD_DATA", "child", child_id, settings,
        child_id=child_id, new_val=deleted_counts, ip=client_ip_from_request(request),
    )
    db.commit()

    for d in devs:
        cmd = create_command(
            db, d.device_id, "DELETE_DATA", {"deleted_before": now.isoformat()}, ctx.actor_id, ttl_sec=86400
        )
        await ws_hub.push(d.device_id, serialize_command(cmd))

    return {"status": "deleted", "deleted_before": now.isoformat(), "counts": deleted_counts}


@router.get("/audit")
def list_audit_log(
    child_id: str | None = None,
    limit: int = 50,
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    """Parent sees full audit log; child-view queries v_audit_child (IP column stripped)."""
    lim = min(max(limit, 1), 200)
    if ctx.role == "child-view":
        rows = db.execute(
            text(
                """
                SELECT audit_id, ts, actor_type, actor_id, action, entity, entity_id, child_id, old_json, new_json
                FROM v_audit_child
                WHERE child_id = :cid
                ORDER BY audit_id DESC
                LIMIT :lim
                """
            ),
            {"cid": ctx.child_id, "lim": lim},
        ).mappings().all()
        return {"items": [dict(r) for r in rows]}

    q = db.query(AuditLog)
    if child_id:
        scoped_child(db, ctx, child_id)
        q = q.filter(AuditLog.child_id == child_id)
    else:
        from server.app.models import Child

        cids = [c.child_id for c in db.query(Child).filter(Child.household_id == ctx.household_id).all()]
        q = q.filter((AuditLog.child_id.in_(cids)) | (AuditLog.actor_id == ctx.actor_id))
    rows = q.order_by(AuditLog.audit_id.desc()).limit(lim).all()
    return {
        "items": [
            {
                "audit_id": r.audit_id,
                "ts": r.ts.isoformat() if r.ts else None,
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "action": r.action,
                "entity": r.entity,
                "entity_id": r.entity_id,
                "child_id": r.child_id,
                "old_json": r.old_json,
                "new_json": r.new_json,
                "ip": dec_col(r.ip_enc, settings) if r.ip_enc else None,
            }
            for r in rows
        ]
    }
