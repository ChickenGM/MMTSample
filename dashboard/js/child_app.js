import { apiFetch } from "./api.js";
import { renderDailyBarChart } from "./charts.js";

const $ = (id) => document.getElementById(id);

async function loadForChild(cid, headers = {}) {
  const [{ data: rep }, { data: aud }] = await Promise.all([
    apiFetch(`/api/v1/reports/${cid}`, { headers }),
    apiFetch(`/api/v1/audit?child_id=${cid}`, { headers }),
  ]);
  const ts = rep.today_summary;
  $("kidSummary").innerHTML = `
    <div class="stat"><div class="k">Thời gian hôm nay</div><div class="v">${Math.round(ts.granted_sec / 60)} phút</div></div>
    <div class="stat"><div class="k">Em đã dùng</div><div class="v">${Math.round(ts.used_sec / 60)} phút</div></div>
    <div class="stat"><div class="k">Em còn lại</div><div class="v">${Math.round(ts.balance_sec / 60)} phút</div></div>
    <div class="stat"><div class="k">Lần bảo vệ (chặn)</div><div class="v">${rep.total_blocks}</div></div>
  `;
  renderDailyBarChart($("kidChart"), rep.daily_series);
  $("kidTop").innerHTML = `
    <h4>Ứng dụng em dùng nhiều</h4>
    <ul>${rep.top_apps.map((a) => `<li><b>${a.subject}</b>: ${Math.round(a.duration_sec / 60)} phút</li>`).join("") || "<li>Chưa có</li>"}</ul>
    <h4>Trang web em truy cập</h4>
    <ul>${rep.top_domains.map((d) => `<li><b>${d.subject}</b>: ${d.query_count} lần</li>`).join("") || "<li>Chưa có</li>"}</ul>
  `;
  $("kidLedger").innerHTML = `<tr><th>Ngày</th><th>Loại</th><th>Phút</th><th>Giải thích</th></tr>` +
    rep.ledger_history.map((l) => `<tr><td>${l.local_date}</td><td>${l.entry_type}</td><td>${l.delta_sec >= 0 ? "+" : ""}${Math.round(l.delta_sec / 60)}p</td><td>${l.note}</td></tr>`).join("");
  $("kidAudit").innerHTML = `<tr><th>Thời gian</th><th>Thay đổi</th><th>Chi tiết</th></tr>` +
    (aud.items || []).map((a) => `<tr><td>${(a.ts || "").slice(0, 19)}</td><td>${a.action}</td><td><code>${a.new_json || ""}</code></td></tr>`).join("");
}

async function init() {
  const params = new URLSearchParams(location.search);
  const token = params.get("token");
  const childIdParam = params.get("child_id");
  if (token && childIdParam) {
    $("kidSelectWrap").hidden = true;
    await loadForChild(childIdParam, { Authorization: `Bearer ${token}` });
    return;
  }
  try {
    const { data } = await apiFetch("/api/v1/children");
    const sel = $("kidSelect");
    (data.items || []).forEach((c) => {
      const o = document.createElement("option");
      o.value = c.child_id;
      o.textContent = c.display_name;
      sel.appendChild(o);
    });
    if (sel.value) await loadForChild(sel.value);
    sel.addEventListener("change", () => loadForChild(sel.value));
  } catch {
    $("kidSummary").innerHTML = `<div class="alert">Hãy đăng nhập ở trang phụ huynh hoặc mở trang này từ biểu tượng OpenGuard Kids ở góc màn hình.</div>`;
  }
}

init();
