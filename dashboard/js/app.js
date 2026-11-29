import { apiFetch, setCsrfToken } from "./api.js";
import { renderDailyBarChart } from "./charts.js";
import { renderScheduleGrid } from "./schedule.js";

const CAT_LABELS = {
  education: "Giáo dục",
  kid_entertainment: "Giải trí phù hợp",
  social: "Mạng xã hội",
  games: "Trò chơi",
  age_inappropriate: "Không phù hợp lứa tuổi",
  unclassified: "Chưa phân loại",
};

let state = {
  children: [],
  devices: [],
  currentChildId: null,
  policy: null,
  policyEtag: null,
  scheduleBits: "1".repeat(336),
};

const $ = (id) => document.getElementById(id);

function notify(msg, isErr = false) {
  const box = $("globalNotice");
  box.textContent = msg;
  box.style.background = isErr ? "#fee2e2" : "#dcfce7";
  box.style.borderColor = isErr ? "#b42318" : "#15803d";
  box.hidden = false;
  setTimeout(() => { box.hidden = true; }, 4500);
}

// Auth tabs
document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-auth-tab]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const t = btn.dataset.authTab;
    $("loginForm").hidden = t !== "login";
    $("registerForm").hidden = t !== "register";
  });
});

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const { data } = await apiFetch("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify(Object.fromEntries(fd.entries())),
    });
    setCsrfToken(data.csrf_token);
    await enterApp(data);
  } catch (err) {
    $("authMsg").textContent = err.message;
    $("authMsg").hidden = false;
  }
});

$("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await apiFetch("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify(Object.fromEntries(fd.entries())),
    });
    $("authMsg").textContent = "Đăng ký thành công! Hãy đăng nhập.";
    $("authMsg").hidden = false;
  } catch (err) {
    $("authMsg").textContent = err.message;
    $("authMsg").hidden = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try { await apiFetch("/api/v1/auth/logout", { method: "POST" }); } catch {}
  setCsrfToken("");
  location.reload();
});

// Panel navigation
document.querySelectorAll("#mainNav .nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#mainNav .nav-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    document.querySelectorAll(".panel").forEach((p) => { p.hidden = true; });
    $("panel-" + btn.dataset.panel).hidden = false;
  });
});

async function enterApp(user) {
  $("authSection").hidden = true;
  $("appSection").hidden = false;
  $("userBar").hidden = false;
  $("userLabel").textContent = `${user.display_name} (${user.role})`;
  await refreshAll();
}

async function refreshAll() {
  const [{ data: ch }, { data: dv }] = await Promise.all([
    apiFetch("/api/v1/children"),
    apiFetch("/api/v1/devices"),
  ]);
  state.children = ch.items || [];
  state.devices = dv.items || [];

  const sel = $("childSelect");
  sel.innerHTML = "";
  state.children.forEach((c) => {
    const opt = document.createElement("option");
    opt.value = c.child_id;
    opt.textContent = c.display_name;
    sel.appendChild(opt);
  });
  if (!state.currentChildId && state.children.length) {
    state.currentChildId = state.children[0].child_id;
  }
  sel.value = state.currentChildId || "";
  if (state.currentChildId) await loadChildViews(state.currentChildId);
}

$("childSelect").addEventListener("change", async (e) => {
  state.currentChildId = e.target.value;
  await loadChildViews(state.currentChildId);
});

async function loadChildViews(cid) {
  const [{ data: rep }, { data: pol, etag }, { data: reqs }, { data: tasks }, { data: aud }] =
    await Promise.all([
      apiFetch(`/api/v1/reports/${cid}`),
      apiFetch(`/api/v1/children/${cid}/policy`),
      apiFetch(`/api/v1/requests?child_id=${cid}`),
      apiFetch(`/api/v1/tasks?child_id=${cid}`),
      apiFetch(`/api/v1/audit?child_id=${cid}`),
    ]);

  // Reports
  const ts = rep.today_summary;
  $("todayCards").innerHTML = `
    <div class="stat"><div class="k">Được cấp hôm nay</div><div class="v">${Math.round(ts.granted_sec / 60)}p</div></div>
    <div class="stat"><div class="k">Đã dùng hôm nay</div><div class="v">${Math.round(ts.used_sec / 60)}p</div></div>
    <div class="stat"><div class="k">Còn lại</div><div class="v">${Math.round(ts.balance_sec / 60)}p</div></div>
    <div class="stat"><div class="k">Số lần chặn (7 ngày)</div><div class="v">${rep.total_blocks}</div></div>
  `;
  renderDailyBarChart($("dailyChart"), rep.daily_series);
  $("exportCsv").href = `/api/v1/reports/${cid}/export?fmt=csv`;
  $("exportPdf").href = `/api/v1/reports/${cid}/export?fmt=pdf`;

  $("topLists").innerHTML = `
    <div><h4>Top ứng dụng</h4><ul>${rep.top_apps.map((a) => `<li><b>${a.subject}</b>: ${Math.round(a.duration_sec / 60)}p (chặn ${a.blocked_count})</li>`).join("") || "<li>Chưa có</li>"}</ul></div>
    <div><h4>Top tên miền</h4><ul>${rep.top_domains.map((d) => `<li><b>${d.subject}</b>: ${d.query_count} lượt (chặn ${d.blocked_count})</li>`).join("") || "<li>Chưa có</li>"}</ul></div>
  `;
  $("ledgerTable").innerHTML = `<tr><th>Ngày</th><th>Loại</th><th>Thay đổi</th><th>Ghi chú</th></tr>` +
    rep.ledger_history.map((l) => `<tr><td>${l.local_date}</td><td>${l.entry_type}</td><td>${l.delta_sec >= 0 ? "+" : ""}${Math.round(l.delta_sec / 60)}p</td><td>${l.note}</td></tr>`).join("");

  // Policy
  state.policy = pol.body;
  state.policyEtag = etag || `"${pol.version}"`;
  state.scheduleBits = pol.body.schedule_336 || "1".repeat(336);
  $("polVer").textContent = `v${pol.version}`;
  $("weekdayQuota").value = pol.body.weekday_quota_min;
  $("weekendQuota").value = pol.body.weekend_quota_min;
  $("gamesBudget").value = (pol.body.category_budgets_min && pol.body.category_budgets_min.games) ?? 45;
  $("safeSearchChk").checked = !!pol.body.safesearch_enabled;
  $("dohGuardChk").checked = !!pol.body.doh_guard_enabled;

  const cg = $("categoryGrid");
  cg.innerHTML = "";
  Object.entries(CAT_LABELS).forEach(([k, lbl]) => {
    const v = (pol.body.category_actions && pol.body.category_actions[k]) || "ALLOW";
    cg.innerHTML += `<label>${lbl}<select data-cat="${k}">
      <option value="ALLOW" ${v === "ALLOW" ? "selected" : ""}>Cho phép</option>
      <option value="BLOCK" ${v === "BLOCK" ? "selected" : ""}>Chặn</option>
      <option value="BUDGET" ${v === "BUDGET" ? "selected" : ""}>Theo ngân sách</option>
    </select></label>`;
  });
  $("domainRulesInput").value = (pol.body.domain_rules || []).map((r) => `${r.action}:${r.pattern}`).join("\n");
  $("appRulesInput").value = (pol.body.app_rules || []).map((r) => `${r.action}:${r.name}`).join("\n");
  renderScheduleGrid($("scheduleGrid"), state.scheduleBits, (b) => { state.scheduleBits = b; });

  // Requests & Tasks
  $("requestsList").innerHTML = (reqs.items || []).map((r) => `
    <div class="card">
      <b>${r.kind === "MORE_TIME" ? "Xin thêm giờ" : "Báo chặn nhầm"}</b> · Trạng thái: <b>${r.status}</b><br>
      <small>${r.subject || ""} – ${r.message || ""}</small>
      ${r.status === "PENDING" ? `<div class="row-wrap" style="margin-top:6px">
        <button class="btn btn-success btn-sm" data-decide="${r.request_id}" data-ok="1">Đồng ý (+15p)</button>
        <button class="btn btn-danger btn-sm" data-decide="${r.request_id}" data-ok="0">Từ chối</button>
      </div>` : ""}
    </div>
  `).join("") || "<p>Chưa có yêu cầu nào.</p>";

  document.querySelectorAll("[data-decide]").forEach((b) => {
    b.addEventListener("click", async () => {
      await apiFetch(`/api/v1/requests/${b.dataset.decide}/decide`, {
        method: "POST",
        body: JSON.stringify({ approve: b.dataset.ok === "1", granted_minutes: 15 }),
      });
      notify("Đã phản hồi yêu cầu của trẻ.");
      await loadChildViews(state.currentChildId);
    });
  });

  $("tasksList").innerHTML = (tasks.items || []).map((t) => `
    <div class="card row-wrap" style="justify-content:space-between">
      <span><b>${t.title}</b> (+${t.reward_minutes}p) · ${t.status}</span>
      ${t.status !== "APPROVED" ? `<button class="btn btn-success btn-sm" data-approve-task="${t.task_id}">Duyệt thưởng</button>` : ""}
    </div>
  `).join("") || "<p>Chưa có nhiệm vụ.</p>";

  document.querySelectorAll("[data-approve-task]").forEach((b) => {
    b.addEventListener("click", async () => {
      await apiFetch(`/api/v1/tasks/${b.dataset.approveTask}/approve`, { method: "POST" });
      notify("Đã cộng giờ thưởng vào sổ cái!");
      await loadChildViews(state.currentChildId);
    });
  });

  // Devices & Audit
  const childDevs = state.devices.filter((d) => d.child_id === cid || !d.child_id);
  $("devicesList").innerHTML = `<table><tr><th>Tên máy</th><th>Trạng thái</th><th>Lần cuối</th><th></th></tr>` +
    childDevs.map((d) => `<tr><td>${d.name}</td><td>${d.status}</td><td>${d.last_seen_at || "-"}</td>
      <td>${d.status === "ACTIVE" ? `<button class="btn btn-danger btn-sm" data-rev="${d.device_id}">Thu hồi</button>` : ""}</td></tr>`).join("") +
    `</table>`;
  document.querySelectorAll("[data-rev]").forEach((b) => {
    b.addEventListener("click", async () => {
      await apiFetch(`/api/v1/devices/${b.dataset.rev}/revoke`, { method: "POST" });
      notify("Đã thu hồi thiết bị.");
      await refreshAll();
    });
  });

  $("auditTable").innerHTML = `<tr><th>Thời gian</th><th>Hành động</th><th>Chi tiết</th><th>IP</th></tr>` +
    (aud.items || []).map((a) => `<tr><td>${(a.ts || "").slice(0, 19)}</td><td>${a.action}</td><td><code>${a.new_json || ""}</code></td><td>${a.ip || "-"}</td></tr>`).join("");
}

$("savePolicyBtn").addEventListener("click", async () => {
  const catActions = {};
  document.querySelectorAll("[data-cat]").forEach((s) => { catActions[s.dataset.cat] = s.value; });
  const domRules = $("domainRulesInput").value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const [act, pat] = l.includes(":") ? l.split(":", 2) : ["BLOCK", l];
    return { pattern: pat.trim(), action: act.trim().toUpperCase() === "ALLOW" ? "ALLOW" : "BLOCK", match_type: "SUFFIX" };
  });
  const appRules = $("appRulesInput").value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const [act, name] = l.includes(":") ? l.split(":", 2) : ["BLOCK", l];
    return { name: name.trim(), action: act.trim().toUpperCase() === "ALLOW" ? "ALLOW" : "BLOCK" };
  });
  const updated = {
    ...state.policy,
    weekday_quota_min: Number($("weekdayQuota").value),
    weekend_quota_min: Number($("weekendQuota").value),
    category_budgets_min: { games: Number($("gamesBudget").value) },
    safesearch_enabled: $("safeSearchChk").checked,
    doh_guard_enabled: $("dohGuardChk").checked,
    category_actions: catActions,
    domain_rules: domRules,
    app_rules: appRules,
    schedule_336: state.scheduleBits,
  };
  try {
    await apiFetch(`/api/v1/children/${state.currentChildId}/policy`, {
      method: "PUT",
      headers: { "If-Match": state.policyEtag },
      body: JSON.stringify({ body: updated, change_summary: "Phụ huynh cập nhật từ bảng điều khiển" }),
    });
    notify("Đã lưu và ký chính sách mới!");
    await loadChildViews(state.currentChildId);
  } catch (err) {
    notify(err.status === 409 ? "Chính sách đã bị người khác thay đổi, vui lòng tải lại!" : err.message, true);
  }
});

document.querySelectorAll("#urgentBtns [data-cmd]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const dev = state.devices.find((d) => d.child_id === state.currentChildId && d.status === "ACTIVE");
    if (!dev) return notify("Chưa có thiết bị đang hoạt động cho trẻ này.", true);
    await apiFetch(`/api/v1/devices/${dev.device_id}/commands`, {
      method: "POST",
      body: JSON.stringify({ type: btn.dataset.cmd, minutes: 15 }),
    });
    notify(`Đã phát lệnh khẩn ${btn.dataset.cmd} tới ${dev.name}.`);
    await loadChildViews(state.currentChildId);
  });
});

$("addChildBtn").addEventListener("click", async () => {
  const name = prompt("Tên hiển thị của trẻ:");
  if (!name) return;
  await apiFetch("/api/v1/children", {
    method: "POST",
    body: JSON.stringify({ display_name: name, birth_year: 2017 }),
  });
  await refreshAll();
});

$("enrollBtn").addEventListener("click", () => {
  $("enrollCodeBox").hidden = true;
  $("enrollModal").showModal();
});

$("genEnrollBtn").addEventListener("click", async () => {
  const { data } = await apiFetch("/api/v1/devices/enroll-code", {
    method: "POST",
    body: JSON.stringify({ child_id: state.currentChildId, guardian_consent_accepted: true }),
  });
  $("enrollCodeBox").textContent = data.code;
  $("enrollCodeBox").hidden = false;
});

$("taskForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  await apiFetch("/api/v1/tasks", {
    method: "POST",
    body: JSON.stringify({
      child_id: state.currentChildId,
      title: $("taskTitle").value,
      reward_minutes: Number($("taskReward").value),
    }),
  });
  $("taskTitle").value = "";
  await loadChildViews(state.currentChildId);
});

$("deleteAllBtn").addEventListener("click", async () => {
  if (!confirm("Xóa toàn bộ dữ liệu sử dụng của trẻ trên máy chủ và thiết bị?")) return;
  await apiFetch(`/api/v1/children/${state.currentChildId}/data`, { method: "DELETE" });
  notify("Đã xóa toàn bộ dữ liệu và phát lệnh xóa tới agent.");
  await loadChildViews(state.currentChildId);
});

// Resume existing cookie session on reload
apiFetch("/api/v1/auth/me").then(({ data }) => enterApp(data)).catch(() => {});
