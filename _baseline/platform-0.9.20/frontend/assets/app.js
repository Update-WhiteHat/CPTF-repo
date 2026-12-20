const CHAINS = {
  sql: "SQL 注入", ssrf: "SSRF", xxe: "XXE", command_execution: "命令执行",
  deserialization_jndi: "反序列化 / JNDI", ssti: "模板注入",
  upload_parser: "上传解析", second_stage_execution: "二段执行",
};
const PHASES = {phase_0: "合规确认", phase_1: "资产侦察", phase_2: "静态审计", phase_3: "动态验证", phase_4: "证据闭环", phase_5: "知识沉淀"};
const SEVERITY = {critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息"};
const FINDING_STATUS = {draft: "草稿", poc: "待复现", reproduced: "已复现", reported: "已提交", accepted: "已确认", rejected: "已拒绝", duplicate: "重复"};
const WORKFLOWS = {
  desktop: {title: "客户端工作流", desc: "桌面客户端审计：资产侦察、静态审计、动态验证与证据闭环。", accent: ""},
  web: {title: "Web 工作流", desc: "Web / 小程序 / App 服务端面：越权、业务逻辑、注入与 RCE 链。", accent: "web"},
};
const APP_VERSION = "0.9.20";

// 等待态组件由 wait-tips.js 提供。万一静态资源被旧缓存挡住，这里给安全降级：
// 各渲染点永远拿到一个可调用函数，绝不因组件缺失让整页渲染抛错。
if (typeof cptfWaitHtml !== "function") {
  window.cptfWaitHtml = () => '<span class="typing"><i></i><i></i><i></i></span>';
}
if (typeof cptfLiveFlowHtml !== "function") {
  window.cptfLiveFlowHtml = () => '<p class="muted mini">实时过程组件未加载，刷新页面即可显示。</p>';
}

// 平台内统一弹窗：所有 confirm/alert 都走这里，标题恒为「来自CPTF的提示」，
// 不再用浏览器原生弹窗（pywebview 原生框标题会暴露监听端口）。
// 兜底：若前端资源是旧版 HTML（缺这三个 dialog），现场补建，绝不退回浏览器原生弹窗。
function ensureCptfDialogs() {
  if (document.querySelector("#cptf-confirm") && document.querySelector("#cptf-alert")
      && document.querySelector("#cptf-prompt")) return;
  const holder = document.createElement("div");
  holder.innerHTML = `
    <dialog class="modal" id="cptf-confirm"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自CPTF的提示</h2><p class="muted" id="cptf-confirm-text"></p></div>
      <div class="modal-actions"><button class="btn ghost" value="cancel">取消</button>
      <button class="btn" value="ok" id="cptf-confirm-ok">确定</button></div></form></dialog>
    <dialog class="modal" id="cptf-alert"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自CPTF的提示</h2><p class="muted" id="cptf-alert-text"></p></div>
      <div class="modal-actions"><button class="btn" value="ok">知道了</button></div></form></dialog>
    <dialog class="modal" id="cptf-prompt"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自CPTF的提示</h2><p class="muted" id="cptf-prompt-text"></p>
      <input class="field" id="cptf-prompt-input" type="text" autocomplete="off"></div>
      <div class="modal-actions"><button class="btn ghost" value="cancel">取消</button>
      <button class="btn" value="ok">确定</button></div></form></dialog>`;
  while (holder.firstElementChild) document.body.appendChild(holder.firstElementChild);
}

function cptfConfirm(message, {ok = "确定", danger = false} = {}) {
  ensureCptfDialogs();
  const dialog = document.querySelector("#cptf-confirm");
  const text = document.querySelector("#cptf-confirm-text");
  const okBtn = document.querySelector("#cptf-confirm-ok");
  if (!dialog || !text) return Promise.resolve(false);
  text.textContent = message;
  if (okBtn) {
    okBtn.textContent = ok;
    okBtn.classList.toggle("ghost", false);
    okBtn.style.background = danger ? "var(--danger)" : "";
  }
  dialog.showModal();
  return new Promise((resolve) => {
    const done = (value) => {
      dialog.removeEventListener("close", onClose);
      resolve(value);
    };
    const onClose = () => done(dialog.returnValue === "ok");
    dialog.addEventListener("close", onClose, {once: true});
  });
}

function cptfAlert(message) {
  ensureCptfDialogs();
  const dialog = document.querySelector("#cptf-alert");
  const text = document.querySelector("#cptf-alert-text");
  if (!dialog || !text) return;
  text.textContent = String(message);
  dialog.showModal();
}

function cptfPrompt(message, defaultValue = "") {
  ensureCptfDialogs();
  const dialog = document.querySelector("#cptf-prompt");
  const text = document.querySelector("#cptf-prompt-text");
  const input = document.querySelector("#cptf-prompt-input");
  if (!dialog || !text || !input) return Promise.resolve(null);
  text.textContent = message;
  input.value = defaultValue == null ? "" : String(defaultValue);
  dialog.showModal();
  setTimeout(() => { input.focus(); input.select(); }, 0);
  return new Promise((resolve) => {
    const onClose = () => resolve(dialog.returnValue === "ok" ? input.value : null);
    dialog.addEventListener("close", onClose, {once: true});
  });
}

let BOARD = null;
let runPollTimer = null;

const badge = (text, type = "") => `<span class="badge ${type}">${text}</span>`;
const toolchainOn = () => localStorage.getItem("cptf.autoToolchain") !== "0";
const asLocalDate = (iso) => {
  if (!iso) return null;
  let s = String(iso);
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(s) && !/[zZ]|[+-]\d{2}:?\d{2}$/.test(s)) s += "Z";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
};
const fmtTime = (iso) => {
  const d = asLocalDate(iso);
  if (!d) return iso ? String(iso).replace("T", " ").slice(0, 19) : "";
  const p = (n) => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate())
    + " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
};

// 读取 fetch 流式响应（SSE data: 行），逐事件回调
async function readSSE(response, onEvent) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const {done, value} = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, {stream: true});
    let idx;
    while ((idx = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      for (const line of block.split("\n")) {
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (!payload) continue;
        try { onEvent(JSON.parse(payload)); } catch (e) { /* 忽略坏块 */ }
      }
    }
  }
}


let FULL_ACCESS = false;

function fullAccessChip() {
  return `<button type="button" class="pill full-access-chip" data-full-access="1"
    title="允许完全访问：解除工作区边界，agent 可读写本机任意资源、执行本机命令（全量审计）。与「全放行」（自动批准渗透命令）是两回事。">
    <span class="fa-icon">${FULL_ACCESS ? "🔓" : "🔒"}</span>
    <span class="fa-text">${FULL_ACCESS ? "完全访问已开启" : "允许完全访问"}</span>
  </button>`;
}

function syncFullAccess() {
  document.querySelectorAll("[data-full-access]").forEach((chip) => {
    chip.classList.toggle("on", FULL_ACCESS);
    const icon = chip.querySelector(".fa-icon");
    const text = chip.querySelector(".fa-text");
    if (icon) icon.textContent = FULL_ACCESS ? "🔓" : "🔒";
    if (text) text.textContent = FULL_ACCESS ? "完全访问已开启" : "允许完全访问";
  });
}

// 全局委托：三个对话框共用，开启前显式风险确认，关闭立即收敛
document.addEventListener("click", async (event) => {
  const chip = event.target.closest("[data-full-access]");
  if (!chip) return;
  if (!FULL_ACCESS) {
    const ok = await cptfConfirm("⚠️ 此操作非常危险，可能导致不可逆的数据丢失！\n\n" +
      "开启「允许完全访问」后，agent 将可以：\n" +
      "· 读写本机任意路径文件（含凭据、系统目录）\n" +
      "· 执行任意本机命令 / 运行任意已编译程序\n" +
      "· 一次模型幻觉或提示词注入即可能造成不可逆破坏\n\n" +
      "平台仍保留：网络 scope 白名单、政府类资产拒绝、授权确认，以及全量访问审计。\n\n" +
      "确认开启吗？");
    if (!ok) return;
  }
  const response = await fetch("/api/settings/full-access", {
    method: "PUT", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({enabled: !FULL_ACCESS})});
  if (!response.ok) return cptfAlert((await response.json()).detail || "设置失败");
  FULL_ACCESS = !FULL_ACCESS;
  syncFullAccess();
});

// 会话栏交互（文档级委托：renderHome 重渲染后依然有效）
document.addEventListener("click", async (event) => {
  const t = event.target;
  const toggle = t.closest("#sess-toggle");
  if (toggle) {
    const panel = document.querySelector("#sess-panel");
    if (panel) panel.hidden = !panel.hidden;
    return;
  }
  const archToggle = t.closest("#sess-arch-toggle");
  if (archToggle) {
    const list = document.querySelector("#sess-arch-list");
    if (list) {
      list.hidden = !list.hidden;
      archToggle.textContent = archToggle.textContent.replace(/[▸▾]$/, list.hidden ? "▸" : "▾");
    }
    return;
  }
  const newBtn = t.closest("#sess-new");
  if (newBtn) {
    const response = await fetch("/api/chat/sessions", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({title: "新对话"})});
    const created = await response.json();
    if (!response.ok) return cptfAlert(created.detail || "新开失败");
    CHAT_SESSION_ID = created.id;
    localStorage.setItem("cptf.chatSession", String(created.id));
    render();
    return;
  }
  const rename = t.closest("[data-sess-rename]");
  if (rename) {
    event.stopPropagation();
    const id = rename.dataset.sessRename;
    const title = await cptfPrompt("重命名会话：", rename.textContent.trim());
    if (!title || !title.trim()) return;
    await fetch(`/api/chat/sessions/${id}/rename`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({title: title.trim()})});
    render();
    return;
  }
  const archiveBtn = t.closest("[data-sess-archive]");
  if (archiveBtn) {
    event.stopPropagation();
    const id = archiveBtn.dataset.sessArchive;
    const archived = archiveBtn.dataset.arch === "1";
    await fetch(`/api/chat/sessions/${id}/archive`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({archived: !archived})});
    if (Number(id) === CHAT_SESSION_ID && !archived) {
      const first = (CHAT_SESSIONS || []).find((x) => String(x.id) !== id && !x.archived);
      CHAT_SESSION_ID = first ? first.id : 1;
      localStorage.setItem("cptf.chatSession", String(CHAT_SESSION_ID));
    }
    render();
    return;
  }
  const delBtn = t.closest("[data-sess-del]");
  if (delBtn) {
    event.stopPropagation();
    const id = delBtn.dataset.sessDel;
    if (!await cptfConfirm("删除该会话？会话内的全部消息与附件记录将一并清除（不可恢复）。")) return;
    const response = await fetch(`/api/chat/sessions/${id}`, {method: "DELETE"});
    if (!response.ok) return cptfAlert((await response.json()).detail || "删除失败");
    if (Number(id) === CHAT_SESSION_ID) {
      const remaining = (CHAT_SESSIONS || []).filter((x) => String(x.id) !== id && !x.archived);
      CHAT_SESSION_ID = remaining.length ? remaining[0].id : 1;
      localStorage.setItem("cptf.chatSession", String(CHAT_SESSION_ID));
    }
    render();
    return;
  }
  const row = t.closest("[data-sess-go]");
  if (row && !t.closest("button")) {
    const id = Number(row.dataset.sessGo);
    if (id && id !== CHAT_SESSION_ID) {
      CHAT_SESSION_ID = id;
      localStorage.setItem("cptf.chatSession", String(id));
      render();
    }
  }
});

async function loadFullAccess() {
  try {
    const data = await fetch("/api/settings").then((r) => r.json());
    FULL_ACCESS = !!data.full_access;
    syncFullAccess();
  } catch (e) { /* 忽略 */ }
}

let CHAT_SESSION_ID = 1;
let CHAT_SESSIONS = [];

const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

function when(value) {
  if (!value) return "—";
  const date = asLocalDate(value);
  return date ? date.toLocaleString("zh-CN", {hour12: false}) : esc(value);
}

function fmtShortTime(iso) {
  const d = asLocalDate(iso);
  if (!d) return "";
  const p = (n) => String(n).padStart(2, "0");
  return (d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
}

function fmtShort(n) {
  n = Number(n) || 0;
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + "k";
  return String(Math.round(n));
}
// 上下文档位全集：按模型真实能力列，不设上限（配置值只是默认项）
const CTX_PRESETS = [[32768, "32K"], [65536, "64K"], [131072, "128K"], [200000, "200K"],
  [262144, "256K"], [400000, "400K"], [500000, "500K"], [1048576, "1M"], [2097152, "2M"]];

function donut(percent, center, caption, cls = "") {
  const r = 18, c = 2 * Math.PI * r;
  const p = Math.max(0, Math.min(100, percent));
  const off = c * (1 - p / 100);
  return `<div class="donut ${cls}">
    <svg viewBox="0 0 48 48" width="54" height="54">
      <circle cx="24" cy="24" r="${r}" class="donut-bg"></circle>
      <circle cx="24" cy="24" r="${r}" class="donut-fg" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 24 24)"></circle>
      <text x="24" y="28" text-anchor="middle" class="donut-num">${center}</text>
    </svg>
    <span class="donut-cap">${caption}</span>
  </div>`;
}

function balanceDonut(balance) {
  const b = balance || {};
  if (!b.available) {
    const cap = String(b.note || "余额不可用").replace(/^查询失败[^:]*:\s*/, "").slice(0, 16);
    return donut(0, "—", cap || "余额不可用", "ring-muted");
  }
  if (b.unlimited) return donut(100, "∞", "余额充足");
  const pct = b.total > 0 ? (b.remaining / b.total) * 100 : (b.remaining > 0 ? 100 : 0);
  const cap = b.source === "daycard" ? "日卡剩余" : "剩余余额";
  return donut(pct, "$" + fmtShort(b.remaining), cap, pct < 15 ? "ring-warn" : "");
}

async function loadModelStatus() {
  const host = document.querySelector("#model-status");
  if (!host) return;
  let s;
  try { s = await fetch("/api/model-status").then((r) => r.json()); } catch (e) { return; }
  if (s.provider && s.balance && !s.balance.available) {
    const fresh = await fetch("/api/model-status?refresh=1").then((r) => r.json()).catch(() => null);
    if (fresh) s = fresh;
  }
  if (!s.provider) { host.innerHTML = `<p class="muted mini">未配置模型，点下方「添加模型」</p>`; return; }
  const win = s.context_window || 0;
  const ctxCaption = "上下文窗口" + (s.context_window_source === "heuristic" ? " ·估·改" : " ·改");
  const ctxCircle = donut(win ? 100 : 0, win ? fmtShort(win) : "—", ctxCaption);
  const balTip = (s.balance && s.balance.note)
    ? s.balance.note
    : "点击刷新真实余额；右键配置来源";
  host.innerHTML = `<div class="donut-row"><span class="balance-donut-wrap" title="${esc(balTip)}">${balanceDonut(s.balance)}</span><span id="ctx-circle" title="点击按模型实际窗口设置">${ctxCircle}</span></div>
    <div class="ms-meta muted mini">${esc(s.provider)} · ${esc(s.model)}</div>`;
  const ctx = document.querySelector("#ctx-circle");
  if (ctx && s.provider_id) ctx.onclick = () => openContextWindowDialog(s.provider_id, win);
  const balCircle = host.querySelector(".balance-donut-wrap");
  if (balCircle && s.provider_id) balCircle.style.cursor = "pointer";
  if (balCircle && s.provider_id) {
    balCircle.onclick = async () => {
      // 点一次就强制 curl 一次真实余额（绕过 60s 缓存）
      balCircle.classList.add("busy");
      try {
        const fresh = await fetch("/api/model-status?refresh=1").then((r) => r.json()).catch(() => null);
        if (fresh?.balance) balCircle.innerHTML = balanceDonut(fresh.balance);
      } finally {
        balCircle.classList.remove("busy");
      }
    };
    balCircle.oncontextmenu = (event) => {
      event.preventDefault();
      openBalanceConfigDialog(s.provider_id, s.balance);
    };
  }
}

/* 上下文窗口：给档位让用户选，不再让人手敲数字 */
async function openBalanceConfigDialog(providerId, balance) {
  const status = await fetch("/api/model-status").then((r) => r.json()).catch(() => null);
  // 回填已保存配置（编辑态）
  const saved = await fetch(`/api/providers/${providerId}/balance-config`)
    .then((r) => r.json()).catch(() => null) || {};
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body">
    <div class="modal-head"><h2>余额来源配置</h2>
      <p class="muted">任何中转站通用：选来源并填对应信息。当前显示：${balance?.available ? ("$" + balance.remaining) : (balance?.note || "不可用")}</p></div>
    <label>来源<select id="bal-kind" class="mini-select">
      <option value="profile">站点资料 / 日卡 keys（ntrapi /api/v1/keys 或 user/profile）</option>
      <option value="dashboard">标准计费口（/dashboard/billing，OneAPI/NewAPI 默认）</option>
      <option value="manual">手动填余额</option>
      <option value="">不显示余额</option>
    </select></label>
    <div id="bal-profile-fields">
      <label>查询 URL（完整）<input id="bal-url" class="mini-input" placeholder="日卡：https://ntrapi.cn/api/v1/keys?page=1&page_size=100&status=active　或　/api/v1/subscriptions" value="${esc(saved.url || "")}"></label>
      <label>JWT / 会话 Token<input id="bal-jwt" type="password" class="mini-input" placeholder="${saved.has_jwt ? "已保存（" + esc(saved.jwt_masked) + "）——留空则保持不变" : "F12 网络请求 authorization: Bearer …"}"></label>
      <label>余额字段路径（日卡可留空，平台自动算 日额度−当日用量）<input id="bal-path" class="mini-input" placeholder="日卡留空；钱包填 data.balance" value="${esc(saved.path || "")}"></label>
    </div>
    <div id="bal-manual-fields" hidden>
      <label>余额（USD）<input id="bal-manual" class="mini-input" placeholder="如 20.05" value="${esc(saved.manual || "")}"></label>
    </div>
    <p class="modal-msg" id="bal-msg"></p>
    <div class="modal-actions"><button class="btn ghost" value="cancel" formnovalidate>取消</button>
      <button type="button" class="btn" id="bal-save">保存并测试</button></div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  const kindSel = dialog.querySelector("#bal-kind");
  const profFields = dialog.querySelector("#bal-profile-fields");
  const manualFields = dialog.querySelector("#bal-manual-fields");
  if (saved.kind) kindSel.value = saved.kind;
  const sync = () => {
    profFields.hidden = kindSel.value !== "profile";
    manualFields.hidden = kindSel.value !== "manual";
  };
  kindSel.onchange = sync;
  sync();
  dialog.querySelector("#bal-save").onclick = async () => {
    const jwtInput = dialog.querySelector("#bal-jwt").value.trim();
    const payload = {kind: kindSel.value,
                     url: dialog.querySelector("#bal-url").value.trim(),
                     jwt: jwtInput || (saved.has_jwt ? "__KEEP__" : ""),
                     path: dialog.querySelector("#bal-path").value.trim() || "balance",
                     manual: dialog.querySelector("#bal-manual").value.trim()};
    const response = await fetch(`/api/providers/${providerId}/balance-config`, {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)});
    const body = await response.json();
    if (!response.ok) { dialog.querySelector("#bal-msg").textContent = body.detail || "保存失败"; return; }
    dialog.close();
    loadModelStatus();
    if (body.balance?.available) cptfAlert(`余额读取成功：$${body.balance.remaining}`);
    else cptfAlert("已保存，但当前读取不可用：" + (body.balance?.note || "未知"));
  };
}

async function openContextWindowDialog(providerId, current) {
  // 档位直接映射模型实际能力全集；配置值（max_context）仅作为默认选中项，不作为上限
  const status = await fetch("/api/model-status").then((r) => r.json()).catch(() => null);
  const currentWin = Number(current) || Number(status?.context_window) || 131072;
  const sourceLabel = status?.context_window_source === "manual"
    ? "导入/手动" : status?.context_window_source === "heuristic" ? "模型推断" : "默认";
  const options = CTX_PRESETS.map(([value, label]) => ({value, label}));
  const fmt = (n) => n >= 1000000 ? (n / 1000000).toFixed(n % 1000000 ? 1 : 0) + "M"
    : n >= 1000 ? Math.round(n / 1024) + "k" : String(Math.round(n));
  const isPreset = options.some((o) => Number(o.value) === Number(currentWin));
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body">
    <div class="modal-head">
      <h2>上下文窗口</h2>
      <p class="muted">当前 ${fmt(currentWin)}（来源：${sourceLabel}）——档位以模型实际能力为准，配置值只是默认项，不钳制上限。</p>
    </div>
    <div class="pop-options" style="gap:10px">
      ${options.map((opt) => `<button type="button" class="pop-chip ${Number(opt.value) === Number(currentWin) ? "active" : ""}"
        data-window="${opt.value}" style="padding:10px 16px;font-size:14px">${opt.label}</button>`).join("")}
      ${isPreset ? "" : `<button type="button" class="pop-chip active" data-window="${currentWin}"
        style="padding:10px 16px;font-size:14px">${fmt(currentWin)}（当前）</button>`}
      <button type="button" class="pop-chip" data-window="custom" style="padding:10px 16px;font-size:14px">自定义…</button>
    </div>
    <p class="modal-msg" id="ctx-msg"></p>
    <div class="modal-actions"><button class="btn ghost" value="cancel" formnovalidate>取消</button></div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelectorAll("[data-window]").forEach((chip) => chip.onclick = async () => {
    let value = chip.dataset.window;
    if (value === "custom") {
      const raw = await cptfPrompt("输入上下文窗口 token 数（模型实际支持多少就填多少）：", String(currentWin));
      if (raw === null) return;
      value = String(parseInt(String(raw).replace(/[^0-9]/g, ""), 10) || 0);
      if (!value || Number(value) <= 0) {
        dialog.querySelector("#ctx-msg").textContent = "请输入有效的 token 数";
        return;
      }
    }
    const response = await fetch(`/api/providers/${providerId}/context`, {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({max_context: Number(value)}),
    });
    if (!response.ok) {
      dialog.querySelector("#ctx-msg").textContent = (await response.json()).detail || "设置失败";
      return;
    }
    dialog.close();
    loadModelStatus();
  });
}

function parseHash() {
  const raw = (location.hash || "#/home").replace(/^#\/?/, "");
  const [pathPart, queryPart] = raw.split("?");
  const parts = pathPart.split("/");
  const page = ["home", "overview", "desktop", "web", "agents"].includes(parts[0]) ? parts[0] : "home";
  const runId = parts[1] === "run" ? parts[2] : null;
  const params = {};
  if (queryPart) queryPart.split("&").forEach((kv) => {
    const [key, value] = kv.split("=");
    if (key) params[key] = decodeURIComponent(value || "");
  });
  return {page, runId, params};
}

/* ---------- 主页 ---------- */
function metricCards(items) {
  const waiting = items.filter((item) => ["paused", "blocked"].includes(item.status)).length;
  const verified = items.reduce((sum, item) => sum + item.finding_counts.reproduced, 0);
  const submitted = items.reduce((sum, item) => sum + item.finding_counts.submitted, 0);
  return `<section class="metrics">
    <div class="metric"><span>项目</span><strong>${BOARD.totals.projects}</strong></div>
    <div class="metric"><span>资产</span><strong>${BOARD.totals.assets}</strong></div>
    <div class="metric"><span>任务</span><strong>${BOARD.totals.runs}</strong></div>
    <div class="metric"><span>等待处理</span><strong>${waiting}</strong></div>
    <div class="metric"><span>已复现 / 已提交</span><strong>${verified} / ${submitted}</strong></div>
  </section>`;
}

function nodeLine(group) {
  const node = group.node || {};
  if (group.connected) return `节点 ${esc(node.name || "")} 在线 · 最近心跳 ${when(node.last_seen)}`;
  return node.last_seen
    ? `节点已离线 · 最后心跳 ${when(node.last_seen)}`
    : "节点未上报心跳";
}

function workflowCard(kind) {
  const wf = WORKFLOWS[kind];
  const group = BOARD[kind];
  const items = group.items;
  const verified = items.reduce((sum, item) => sum + item.finding_counts.reproduced, 0);
  const highest = items.reduce((best, item) => {
    const order = {critical: 5, high: 4, medium: 3, low: 2, info: 1};
    return (order[item.highest_severity] || 0) > (order[best] || 0) ? item.highest_severity : best;
  }, "");
  const status = group.connected ? badge("节点在线", "ok") : badge("节点未连接", "offline");
  return `<article class="wf-card ${wf.accent}">
    <div class="card-head"><h2>${wf.title}</h2>${status}</div>
    <p class="wf-desc">${wf.desc}</p>
    <p class="muted">${nodeLine(group)}</p>
    <div class="wf-stats">
      <div><span>项目</span><strong>${workflowProjects(items).length}</strong></div>
      <div><span>已复现</span><strong>${verified}</strong></div>
      <div><span>最高等级</span><strong>${highest ? (SEVERITY[highest] || highest) : "—"}</strong></div>
    </div>
    <div class="wf-actions"><a class="btn" href="#/${kind}">进入工作流</a></div>
  </article>`;
}

function recentTable(items) {
  if (!items.length) return `<div class="empty"><strong>还没有项目</strong><span>在工作流里新建项目后，最近活动会显示在这里。</span></div>`;
  const rows = items.slice(0, 8).map((item) => `<tr data-go="${item.workflow || item._workflow}/${item.run_id}">
    <td>${badge(item._label, item._workflow === "web" ? "low" : "")}</td>
    <td><div class="stack"><strong>${esc(item.project)}</strong><span class="muted">${esc(item.asset)} ${esc(item.version)}</span></div></td>
    <td>${PHASES[item.phase] || esc(item.phase) || "—"}</td>
    <td>${when(item.tested_at)}</td>
    <td>${item.highest_severity ? badge(SEVERITY[item.highest_severity] || item.highest_severity, item.highest_severity) : "—"}</td>
  </tr>`).join("");
  return `<div class="table-wrap"><table><thead><tr><th>工作流</th><th>测试资产</th><th>阶段</th><th>测试时间</th><th>最高发现</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* 弹层以触发元素为锚点：默认向上弹、左对齐；偏右的按钮用 prefer="right" */
function anchorPopover(pop, anchor, prefer = "left", gap = 8) {
  if (!anchor) return;
  pop.style.visibility = "hidden";
  pop.hidden = false;
  const a = anchor.getBoundingClientRect();
  const width = pop.offsetWidth || 232;
  const height = pop.offsetHeight || 0;
  let left = prefer === "right" ? a.right - width : a.left;
  left = Math.max(8, Math.min(left, window.innerWidth - width - 8));
  let top = a.top - height - gap;
  if (top < 8) top = a.bottom + gap;                 // 上面放不下就翻到下面
  top = Math.max(8, Math.min(top, window.innerHeight - height - 8));
  pop.style.position = "fixed";
  pop.style.left = left + "px";
  pop.style.right = "auto";
  pop.style.top = top + "px";
  pop.style.bottom = "auto";
  pop.style.visibility = "";
}

function composerHtml(placeholder) {
  return `<form id="global-chat-form" class="composer-dock-inner">
    <div class="composer-box">
      <textarea name="content" rows="1" placeholder="${esc(placeholder)}"></textarea>
      <span class="attach-chips"></span>
      <div class="composer-bar">
        <button type="button" class="icon-btn attach-btn" data-tip="添加附件">${ICON.attach}</button>
        ${fullAccessChip()}
        <button type="button" class="pill" id="chat-model-pill" data-tip="切换模型">
          <span class="pill-dot"></span><span class="pill-text">默认模型</span><span class="pill-caret">⌄</span>
        </button>
        <button type="button" class="pill" id="chat-effort-pill" data-tip="思考强度">强度 中</button>
        <span class="grow"></span>
        <button type="button" class="ctx-btn" id="chat-ctx" data-tip="上下文用量">
          <svg viewBox="0 0 36 36" width="22" height="22"><circle cx="18" cy="18" r="15" class="ctx-bg"/>
            <circle cx="18" cy="18" r="15" class="ctx-fg" id="ctx-arc" stroke-dasharray="94.2" stroke-dashoffset="94.2" transform="rotate(-90 18 18)"/></svg>
          <span id="ctx-pct">0%</span>
        </button>
        <button type="button" class="icon-btn" id="chat-abort" data-tip="停止生成" hidden>${ICON.stop}</button>
        <button class="icon-btn primary" id="chat-send" data-tip="发送">${ICON.send}</button>
      </div>
    </div>
    <div class="composer-foot"><span class="muted" id="chat-model">使用默认 Agent</span><span class="muted">Enter 发送 · Shift+Enter 换行 · 可拖入文件</span></div>
    <div class="popover" id="ctx-pop" hidden></div>
    <div class="popover" id="model-pop" hidden></div>
    <div class="popover" id="effort-pop" hidden></div>
  </form>`;
}

function refreshHomeSessBar() {
  const bar = document.querySelector(".sess-bar");
  if (!bar) return;
  const wrap = document.createElement("div");
  wrap.innerHTML = renderHome();
  const next = wrap.querySelector(".sess-bar");
  if (next) bar.replaceWith(next);
}

function renderHome() {
  const curSess = (CHAT_SESSIONS || []).find((x) => x.id === CHAT_SESSION_ID);
  const active = (CHAT_SESSIONS || []).filter((x) => !x.archived);
  const archived = (CHAT_SESSIONS || []).filter((x) => x.archived);
  const sessRow = (x) => `
    <div class="sess-row ${x.id === CHAT_SESSION_ID ? "active" : ""}" data-sess-go="${x.id}">
      <span class="sess-name" data-sess-rename="${x.id}" title="点击重命名">${esc(x.title)}</span>
      <span class="muted mini sess-time">${x.last_at ? esc(fmtShortTime(x.last_at)) : ""} · ${x.message_count}条</span>
      <span class="row-actions sess-ops">
        <button class="icon-btn mini" data-sess-archive="${x.id}" data-arch="${x.archived ? 1 : 0}"
          title="${x.archived ? "取消归档" : "归档"}">${x.archived ? "📥" : "🗄"}</button>
        <button class="icon-btn mini danger" data-sess-del="${x.id}" title="删除会话（级联消息与附件记录）">🗑</button>
      </span></div>`;
  return `
      <div class="sess-bar">
        <button type="button" class="sess-new" id="sess-new" title="新开一个主页对话">＋ 新对话</button>
        <button type="button" class="sess-current" id="sess-toggle">
          <span class="sess-cur-name">${esc(curSess ? curSess.title : "当前对话")}</span>
          <span class="muted mini">${curSess && curSess.last_at ? esc(fmtShortTime(curSess.last_at)) : ""}</span> ▾
        </button>
        <div class="sess-panel" id="sess-panel" hidden>
          <div class="sess-group-title">进行中 (${active.length})</div>
          ${active.map(sessRow).join("") || `<p class="muted mini" style="padding:4px 8px">无进行中会话</p>`}
          <div class="sess-group-title sess-arch-toggle" id="sess-arch-toggle">已归档 (${archived.length}) ▸</div>
          <div id="sess-arch-list" hidden>${archived.map(sessRow).join("") || `<p class="muted mini" style="padding:4px 8px">无归档</p>`}</div>
        </div>
      </div>
      <div class="chat-scroll" id="chat-scroll">
      <div class="chat-hero" id="chat-hero">
        <p class="eyebrow">授权 SRC / 众测</p>
        <h1>今天想做什么？</h1>
        <p class="sub">只测已确认授权的范围；政府类资产默认拒绝，危险动作需人工审批。</p>
        <div class="chips-row">
          <button class="chip" data-prompt="当前覆盖链还缺什么，下一步优先验证哪一项？">覆盖缺口</button>
          <button class="chip" data-prompt="按照授权范围，给出最小无害的验证顺序。">最小验证顺序</button>
          <button class="chip" data-prompt="如何区分真实漏洞与 WAF/应用噪声，避免误报？">降低误报</button>
          <a class="chip" href="#/overview">看总览</a>
          <button class="chip" id="chat-copy-all" hidden title="把整段对话复制成文本">复制对话</button>
        </div>
      </div>
      <div class="chat-thread" id="global-messages"></div>
    </div>
    <div class="composer-dock">${composerHtml("今天想做什么？直接问模型，例如：当前覆盖链里 SQL 还没验证，应该从哪个入口开始？")}</div>
  </section>`;
}

function renderOverview() {
  const all = [
    ...BOARD.desktop.items.map((item) => ({...item, _workflow: "desktop", _label: "客户端"})),
    ...BOARD.web.items.map((item) => ({...item, _workflow: "web", _label: "Web"})),
  ].sort((a, b) => String(b.tested_at).localeCompare(String(a.tested_at)));
  return `<div class="page-head">
      <div><p class="eyebrow">总览</p><h1>测试看板</h1>
      <p class="sub">覆盖态势、工作流节点与最近活动。对话入口在<a href="#/home">主页</a>。</p></div>
    </div>
    ${metricCards(all)}
    ${coveragePanel()}
    <div class="cards">${workflowCard("desktop")}${workflowCard("web")}</div>
    <section class="card"><div class="card-head"><h2>最近活动</h2></div>${recentTable(all)}</section>`;
}

function coveragePanel() {
  const overview = BOARD.coverage_overview || [];
  if (!overview.length) return "";
  const cells = overview.map((item) => {
    const state = item.state || "未覆盖";
    return `<div class="cov cov-${COV_CLASS[state] || "none"}"><span class="cov-dot"></span>
      <span class="cov-name">${CHAINS[item.chain] || item.chain}</span>
      <span class="cov-state">${state}</span></div>`;
  }).join("");
  const hit = overview.filter((i) => i.state === "HIT").length;
  return `<section class="card"><div class="card-head"><h2>高危覆盖态势</h2>
      <span class="muted">8 条链取各执行的最强结论 · 已命中 ${hit}</span></div>
    <div class="cov-grid">${cells}</div></section>`;
}

/* ---------- 附件 ---------- */
function bindAttachments(form, uploadUrl) {
  const state = [];
  let dragFrom = -1;
  const input = document.createElement("input");
  input.type = "file";
  input.multiple = true;
  input.hidden = true;
  input.accept = "image/*,.txt,.md,.json,.log,.csv";
  const chips = form.querySelector(".attach-chips");
  const addButton = form.querySelector(".attach-btn");
  form.appendChild(input);

  const renderChips = () => {
    chips.innerHTML = state.map((item, index) => {
      const thumb = item.preview
        ? `<img class="attach-thumb" src="${esc(item.preview)}" alt="">`
        : "";
      return `<span class="attach-chip ${item.preview ? "image" : ""}" draggable="true" data-idx="${index}" title="拖动可调整顺序">
        ${thumb}<span>${esc(item.filename)}</span>
        <button type="button" data-remove="${index}">×</button>
      </span>`;
    }).join("");
    chips.querySelectorAll("[data-remove]").forEach((button) => button.onclick = (event) => {
      event.stopPropagation();
      const item = state[Number(button.dataset.remove)];
      if (item && item.objectUrl) URL.revokeObjectURL(item.objectUrl);
      state.splice(Number(button.dataset.remove), 1);
      renderChips();
    });
    chips.querySelectorAll(".attach-chip").forEach((chip) => {
      chip.ondragstart = (event) => {
        dragFrom = Number(chip.dataset.idx);
        chip.classList.add("dragging");
        event.dataTransfer.effectAllowed = "move";
      };
      chip.ondragend = () => chip.classList.remove("dragging");
      chip.ondragover = (event) => { event.preventDefault(); chip.classList.add("drag-over"); };
      chip.ondragleave = () => chip.classList.remove("drag-over");
      chip.ondrop = (event) => {
        event.preventDefault();
        chip.classList.remove("drag-over");
        const to = Number(chip.dataset.idx);
        if (dragFrom < 0 || to === dragFrom) return;
        const [moved] = state.splice(dragFrom, 1);
        state.splice(to, 0, moved);
        dragFrom = -1;
        renderChips();
      };
    });
  };

  const upload = async (files) => {
    for (const file of files) {
      const localPreview = file.type.startsWith("image/") ? URL.createObjectURL(file) : "";
      const data = new FormData();
      data.append("file", file);
      chips.insertAdjacentHTML("beforeend", `<span class="attach-chip pending image">${localPreview ? `<img class="attach-thumb" src="${localPreview}" alt="">` : ""}${esc(file.name)} 上传中…</span>`);
      const response = await fetch(uploadUrl, {method: "POST", body: data});
      if (!response.ok) {
        if (localPreview) URL.revokeObjectURL(localPreview);
        cptfAlert((await response.json()).detail || `上传失败：${file.name}`);
        renderChips();
        continue;
      }
      const body = await response.json();
      state.push({
        id: body.id,
        filename: body.filename,
        kind: body.kind || (file.type.startsWith("image/") ? "image" : "file"),
        preview: body.kind === "image" || file.type.startsWith("image/")
          ? `/api/attachments/${body.id}` : "",
        objectUrl: localPreview,
      });
      renderChips();
    }
  };

  // 粘贴截图：Ctrl+V 直接上传，不再要求先存文件再选
  form.addEventListener("paste", (event) => {
    const items = [...(event.clipboardData?.items || [])];
    const files = items.filter((item) => item.kind === "file" && (item.type || "").startsWith("image/"))
      .map((item, index) => {
        const file = item.getAsFile();
        if (!file) return null;
        return new File([file], `clipboard-${Date.now()}-${index}.png`,
                        {type: file.type || "image/png"});
      }).filter(Boolean);
    if (files.length) {
      event.preventDefault();
      upload(files);
    }
  });
  addButton.onclick = () => input.click();
  input.onchange = () => { upload([...input.files]); input.value = ""; };
  ["dragenter", "dragover"].forEach((type) => form.addEventListener(type, (event) => {
    event.preventDefault();
    form.classList.add("dragging");
  }));
  ["dragleave", "drop"].forEach((type) => form.addEventListener(type, (event) => {
    event.preventDefault();
    if (type === "dragleave" && form.contains(event.relatedTarget)) return;
    form.classList.remove("dragging");
  }));
  form.addEventListener("drop", (event) => {
    const files = [...(event.dataTransfer?.files || [])];
    if (files.length) upload(files);
  });

  return {
    ids: () => state.map((item) => item.id),
    has: () => state.length > 0,
    clear: () => {
      state.forEach((item) => { if (item.objectUrl) URL.revokeObjectURL(item.objectUrl); });
      state.length = 0;
      renderChips();
    },
  };
}

const EFFORT_LABEL = {off: "关闭", low: "低", medium: "中", high: "高"};
let CHAT_PROFILE_ID = null;

let CHAT_STATUS = null;

function bindOverview() {
  document.querySelectorAll("[data-run]").forEach((row) => row.onclick = () => openRun(row.dataset.workflow || "web", row.dataset.run, false, "peek"));
  document.querySelectorAll("[data-go]").forEach((row) => row.onclick = () => {
    const [kind, id] = row.dataset.go.split("/");
    location.hash = `#/${kind}/run/${id}`;
  });
}

async function bindGlobalChat() {
  const form = document.querySelector("#global-chat-form");
  if (!form) return;
  const list = document.querySelector("#global-messages");
  const hero = document.querySelector("#chat-hero");
  const scroll = document.querySelector("#chat-scroll");
  const button = document.querySelector("#chat-send");
  const abortButton = document.querySelector("#chat-abort");
  const modelPill = document.querySelector("#chat-model-pill");
  const effortPill = document.querySelector("#chat-effort-pill");
  let messages = [];
  let controller = null;
  const attachments = bindAttachments(form, "/api/attachments/upload");

  const renderMessages = (pending) => {
    let humanCursor = -1;
    const humanMsgs = messages.filter((item) => item.role === "user");
    list.innerHTML = messages.map((item, index) => {
      const mine = item.role === "user";
      const think = mine ? "" : htmlHomeThink(item, messages[index - 1]);
      const hid = mine ? (++humanCursor) : "";
      return `<div class="bubble ${mine ? "user" : "assistant"}" ${mine ? `data-hmsg="${hid}"` : ""}>
        ${think}
        <div class="bubble-head">${mine ? `<span class="muted mini">我</span>` : `<span class="avatar">CPTF</span><span class="muted mini">模型</span>`}
          <span class="msg-time">${esc(fmtTime(item.at))}</span>
          <button class="copy-btn" data-copy="${esc(item.content)}" title="复制本条">复制</button></div>
        <div class="bubble-body">${esc(item.content)}</div>
      </div>`;
    }).join("") + (pending ? `<div class="bubble assistant pending"><div class="bubble-head">
        <span class="avatar">CPTF</span><span class="muted mini">执行中</span></div>
        ${htmlMsgThink([], {pending: true})}
        <div class="bubble-body">${cptfWaitHtml({label: "正在推理"})}</div></div>` : "");
    let rail = document.querySelector("#home-jump-rail");
    if (!rail) {
      rail = document.createElement("aside");
      rail.id = "home-jump-rail";
      rail.className = "jump-rail";
      (scroll || list.parentElement).appendChild(rail);
    }
    rail.innerHTML = humanMsgs.map((item, index) =>
      `<button type="button" class="jump-dot" data-jump="${index}" title="${esc((item.content || "").slice(0, 80))}"></button>`).join("");
    rail.hidden = humanMsgs.length === 0;
    rail.querySelectorAll("[data-jump]").forEach((node) => node.onclick = () => {
      const target = document.querySelector(`[data-hmsg="${node.dataset.jump}"]`);
      if (target) {
        target.scrollIntoView({behavior: "smooth", block: "center"});
        target.classList.add("flash");
        setTimeout(() => target.classList.remove("flash"), 1200);
      }
    });
    if (hero) hero.hidden = messages.length > 0;
    const copyAll = document.querySelector("#chat-copy-all");
    if (copyAll) {
      copyAll.hidden = messages.length === 0;
      copyAll.onclick = () => writeClipboard(copyAll, threadToText(messages));
    }
    scroll.scrollTop = scroll.scrollHeight;
  };

  const refreshControls = async () => {
    try { CHAT_STATUS = await fetch("/api/model-status").then((r) => r.json()); } catch (e) { return; }
    const text = modelPill.querySelector(".pill-text");
    if (text) text.textContent = CHAT_STATUS.provider ? CHAT_STATUS.model : "未配置模型";
    const effort = CHAT_STATUS.thinking_effort || "medium";
    effortPill.textContent = "强度 " + (EFFORT_LABEL[effort] || effort);
    // 上下文环
    const usage = await fetch("/api/context-usage?session_id=" + CHAT_SESSION_ID).then((r) => r.json()).catch(() => null);
    const pct = usage ? Math.min(100, Math.round(usage.percent)) : 0;
    const arc = document.querySelector("#ctx-arc");
    const label = document.querySelector("#ctx-pct");
    if (arc) arc.setAttribute("stroke-dashoffset", String(94.2 * (1 - pct / 100)));
    if (label) label.textContent = pct + "%";
  };

  try {
    const history = await fetch("/api/chat/history?session_id=" + CHAT_SESSION_ID).then((response) => response.json());
    messages = history.messages || [];
    CHAT_SESSION_ID = history.session_id || CHAT_SESSION_ID;
  } catch (error) { /* 历史失败不阻塞 */ }
  renderMessages(false);
  refreshControls();

  // 会话列表拉取（异步不阻塞首屏；有变化才重渲染，避免闪烁）
  fetch("/api/chat/sessions").then((r) => r.json()).then((data) => {
    const prev = JSON.stringify(CHAT_SESSIONS);
    CHAT_SESSIONS = data.items || [];
    if (JSON.stringify(CHAT_SESSIONS) !== prev) refreshHomeSessBar();
  }).catch(() => {});

  document.querySelectorAll("[data-prompt]").forEach((chip) => chip.onclick = () => {
    form.content.value = chip.dataset.prompt;
    form.content.focus();
  });

  form.content.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });
  form.content.addEventListener("input", () => {
    form.content.style.height = "auto";
    form.content.style.height = Math.min(200, form.content.scrollHeight) + "px";
  });

  const POP_SELECTORS = ["#ctx-pop", "#model-pop", "#effort-pop"];
  const POP_TRIGGERS = ["#chat-model-pill", "#chat-effort-pill", "#chat-ctx"];
  const closePops = () => {
    POP_SELECTORS.forEach((sel) => {
      const node = document.querySelector(sel);
      if (node) node.hidden = true;
    });
    POP_TRIGGERS.forEach((sel) => {
      const node = document.querySelector(sel);
      if (node) node.classList.remove("open");
    });
  };

  // 点任意地方关闭：捕获阶段判断，点在弹层内部或触发器上都不关（触发器自己 toggle）
  if (window.__cptfPopClick) document.removeEventListener("click", window.__cptfPopClick, true);
  if (window.__cptfPopKey) document.removeEventListener("keydown", window.__cptfPopKey);
  window.__cptfPopClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    if (target.closest(".popover")) return;
    if (POP_TRIGGERS.some((sel) => target.closest(sel))) return;
    closePops();
  };
  window.__cptfPopKey = (event) => {
    if (event.key === "Escape") closePops();
  };
  document.addEventListener("click", window.__cptfPopClick, true);
  document.addEventListener("keydown", window.__cptfPopKey);

  abortButton.onclick = () => { if (controller) controller.abort(); };

  // —— 模型选择 ——
  modelPill.onclick = async () => {
    const pop = document.querySelector("#model-pop");
    const others = ["#ctx-pop", "#effort-pop"].map((s) => document.querySelector(s));
    others.forEach((node) => { if (node) node.hidden = true; });
    if (!pop.hidden) { pop.hidden = true; return; }
    const profiles = await fetch("/api/agent-profiles").then((r) => r.json()).catch(() => []);
    pop.classList.add("small");
    pop.innerHTML = `<div class="pop-title">选择模型<span class="muted mini">${profiles.length} 个配置档</span></div>` +
      profiles.map((p) => `<button type="button" class="pop-row ${p.id === CHAT_PROFILE_ID ? "active" : ""}" data-profile="${p.id}">
        <span class="pop-main">${esc(p.model)}</span><span class="muted mini">${esc(p.provider)}</span></button>`).join("") +
      `<button type="button" class="pop-row ghost" data-open-provider>＋ 添加模型…</button>`;
    anchorPopover(pop, modelPill, "left");
    modelPill.classList.add("open");
    pop.querySelectorAll("[data-profile]").forEach((row) => row.onclick = () => {
      CHAT_PROFILE_ID = Number(row.dataset.profile);
      const picked = profiles.find((p) => p.id === CHAT_PROFILE_ID);
      if (picked) modelPill.querySelector(".pill-text").textContent = picked.model;
      const foot = document.querySelector("#chat-model");
      if (foot) foot.textContent = picked ? `${picked.provider} · ${picked.model}` : "";
      closePops();
    });
    const addBtn = pop.querySelector("[data-open-provider]");
    if (addBtn) addBtn.onclick = () => { closePops(); document.querySelector("#add-provider").click(); };
  };

  // —— 思考强度 ——
  effortPill.onclick = () => {
    const pop = document.querySelector("#effort-pop");
    const others = ["#ctx-pop", "#model-pop"].map((s) => document.querySelector(s));
    others.forEach((node) => { if (node) node.hidden = true; });
    if (!pop.hidden) { pop.hidden = true; return; }
    const current = (CHAT_STATUS && CHAT_STATUS.thinking_effort) || "medium";
    pop.innerHTML = `<div class="pop-title">思考强度<span class="muted mini">${CHAT_STATUS && CHAT_STATUS.supports_reasoning ? "走推理档位" : "按输出长度近似"}</span></div>` +
      Object.entries(EFFORT_LABEL).map(([value, label]) =>
        `<button type="button" class="pop-row ${value === current ? "active" : ""}" data-effort="${value}">
          <span class="pop-main">${label}</span></button>`).join("");
    pop.classList.add("small");
    anchorPopover(pop, effortPill, "left");
    effortPill.classList.add("open");
    pop.querySelectorAll("[data-effort]").forEach((row) => row.onclick = async () => {
      const level = row.dataset.effort;
      await fetch("/api/settings/thinking-effort", {
        method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({level}),
      });
      effortPill.textContent = "强度 " + EFFORT_LABEL[level];
      const select = document.querySelector("#thinking-mode");
      if (select) select.value = level;
      closePops();
      refreshControls();
    });
  };

  // —— 上下文用量 + 窗口设置 ——
  document.querySelector("#chat-ctx").onclick = async () => {
    if (window.__ctxBusy) return;  // 连点保护
    window.__ctxBusy = true;
    try {
    const pop = document.querySelector("#ctx-pop");
    const others = ["#model-pop", "#effort-pop"].map((s) => document.querySelector(s));
    others.forEach((node) => { if (node) node.hidden = true; });
    if (!pop.hidden) { pop.hidden = true; return; }
    const usage = await fetch("/api/context-usage?session_id=" + CHAT_SESSION_ID).then((r) => r.json()).catch(() => null);
    if (!usage) { pop.innerHTML = `<div class="pop-title">上下文用量</div><p class="muted mini">读取失败</p>`; pop.hidden = false; return; }
    const parts = (usage.parts || []).map((part) =>
      `<div class="usage-row"><span class="dot-color" style="background:${part.color}"></span>
        <span>${esc(part.name)}</span><span class="usage-pct">${part.percent.toFixed(1)}%</span></div>`).join("");
    pop.innerHTML = `<div class="pop-title">上下文用量<span class="muted mini">${esc(usage.model || "")}</span></div>
      <div class="usage-head"><strong>${usage.percent.toFixed(1)}%</strong><span class="muted mini">已使用 ${fmtShort(usage.used)} / ${fmtShort(usage.window)}</span></div>
      <div class="usage-bar">${(usage.parts || []).map((part) => `<span style="width:${Math.max(part.percent, 0.4)}%;background:${part.color}"></span>`).join("")}</div>
      <div class="usage-list">${parts}</div>
      ${usage.model_max && Number(usage.window) > Number(usage.model_max)
        ? `<div class="usage-note warn">窗口 ${fmtShort(usage.window)} 超过该模型实际能力 ${fmtShort(usage.model_max)}，超长请求会被上游拒绝</div>` : ""}
      <div class="pop-title">上下文窗口<span class="muted mini">${usage.local ? "本地部署 · 真实档位" : "档位直接映射模型实际能力，配置值仅作默认"}</span></div>
      <div class="pop-options">
        ${CTX_PRESETS.map(([value, label]) =>
        `<button type="button" class="pop-chip ${Number(value) === Number(usage.window) ? "active" : ""}" data-window="${value}">${label}</button>`).join("")}
        ${!CTX_PRESETS.some(([value]) => Number(value) === Number(usage.window))
        ? `<button type="button" class="pop-chip active" data-window="${usage.window}">当前 ${fmtShort(usage.window)}</button>` : ""}
        <button type="button" class="pop-chip" data-window="custom">自定义…</button>
        <button type="button" class="pop-chip" id="ctx-compact">🗜 压缩为新对话</button></div>`;
    anchorPopover(pop, document.querySelector("#chat-ctx"), "right");
    document.querySelector("#chat-ctx").classList.add("open");
    const compactBtn = pop.querySelector("#ctx-compact");
    if (compactBtn) compactBtn.onclick = async () => {
      if (!await cptfConfirm("把当前全局对话压缩成会话纪要并开启新对话？纪要会作为新对话的背景。")) return;
      const response = await fetch("/api/global/compact", {method: "POST"});
      const body = await response.json();
      if (!response.ok || !body.compacted) return cptfAlert(body.detail || body.note || "压缩失败");
      cptfAlert("已压缩为新对话：" + (body.summary || "").slice(0, 120));
      closePops();
      render();
    };
    pop.querySelectorAll("[data-window]").forEach((chip) => chip.onclick = async () => {
      let value = chip.dataset.window;
      if (value === "custom") {
        const raw = await cptfPrompt("输入上下文窗口 token 数（模型实际支持多少就填多少）：", String(usage.window || 131072));
        if (raw === null) return;
        value = String(parseInt(String(raw).replace(/[^0-9]/g, ""), 10) || 0);
        if (!value || Number(value) <= 0) return cptfAlert("请输入有效的 token 数");
      }
      const response = await fetch(`/api/providers/${usage.provider_id}/context`, {
        method: "PUT", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({max_context: Number(value)}),
      });
      if (!response.ok) return cptfAlert((await response.json()).detail || "设置失败");
      closePops();
      refreshControls();
      loadModelStatus();
    });
    } finally { window.__ctxBusy = false; }
  };

  window.addEventListener("resize", closePops);
  scroll.addEventListener("scroll", closePops, {passive: true});

  form.onsubmit = async (event) => {
    event.preventDefault();
    const content = form.content.value.trim();
    if ((!content && !attachments.has()) || button.disabled) return;
    const attachmentIds = attachments.ids();
    const sent = content || (attachmentIds.length ? "（附图）" : "");
    messages = [...messages, {role: "user", content: sent, at: new Date().toISOString()}];
    form.content.value = "";
    form.content.style.height = "auto";
    attachments.clear();
    button.disabled = true;
    button.classList.add("loading");
    abortButton.hidden = false;
    controller = new AbortController();
    renderMessages(true);
    try {
      const response = await fetch("/api/chat", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({content, attachment_ids: attachmentIds, profile_id: CHAT_PROFILE_ID, stream: true, session_id: CHAT_SESSION_ID}),
        signal: controller.signal,
      });
      if (!response.ok) {
        const error = await response.json();
        messages = messages.slice(0, -1);
        messages = [...messages, {role: "assistant", content: "模型调用失败：" + (error.detail || "未知错误")}];
        renderMessages(false);
        return;
      }
      attachments.clear();
      if (response.headers.get("content-type")?.includes("event-stream")) {
        messages = [...messages, {role: "assistant", content: "", at: new Date().toISOString()}];
        renderMessages(false);
        let acc = "";
        const bubbleNode = list.lastElementChild?.querySelector(".bubble-body");
        await readSSE(response, (evt) => {
          if (evt.type === "model_refusal") {
            messages = [...messages, {role: "assistant", content: `[模型策略] ${esc(evt.provider || "")} 拒绝了当前任务形态，平台正以结构化任务重试 / 在其他强模型间轮换…`}];
            renderMessages(false);
          } else if (evt.type === "model_switched") {
            messages = [...messages, {role: "assistant", content: `[模型策略] 已轮换到 ${esc(evt.provider || "")} · ${esc(evt.model || "")}`}];
            renderMessages(false);
          } else if (evt.type === "delta") {
            acc += evt.text;
            messages[messages.length - 1].content = acc;
            if (bubbleNode) { bubbleNode.textContent = acc; scroll.scrollTop = scroll.scrollHeight; }
          } else if (evt.type === "done") {
            const hint = evt.refused ? ["", "", "———", "[平台] 该模型拒绝执行（已结构化重试并尝试强模型轮换，当前无可用备选）。可切换执行模型（如本地 qwen）或改用工作流——工具执行不依赖模型意愿。"].join(String.fromCharCode(10)) : "";
            messages[messages.length - 1] = {role: "assistant", content: evt.reply + hint, at: evt.at, usage: evt.usage || {}};
            renderMessages(false);
          } else if (evt.type === "error") {
            messages[messages.length - 1] = {role: "assistant", content: "模型调用失败：" + evt.detail};
            renderMessages(false);
          }
        });
      } else {
        const body = await response.json();
        messages = [...messages, {role: "assistant", content: body.reply, at: new Date().toISOString()}];
        renderMessages(false);
      }
      refreshControls();
    } catch (error) {
      messages = messages.slice(0, -1);
      if (error.name === "AbortError") {
        messages = [...messages, {role: "assistant", content: "已停止本次模型调用。"}];
      }
      if (error.name !== "AbortError") {
        messages = [...messages, {role: "assistant", content: "请求失败，请检查网络或模型配置"}];
      }
      renderMessages(false);
    } finally {
      controller = null;
      abortButton.hidden = true;
      button.disabled = false;
      button.classList.remove("loading");
    }
  };
}

/* ---------- 工作流页面 ---------- */
const TRASH_ICON = "<svg viewBox='0 0 24 24' width='14' height='14' fill='none' stroke='currentColor' stroke-width='2'><path d='M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14'/></svg>";

function workflowProjects(items) {
  const groups = new Map();
  (items || []).forEach((item) => {
    const pid = item.project_id;
    if (!groups.has(pid)) {
      groups.set(pid, {
        project_id: pid,
        project: item.project,
        src: item.src_platform || "—",
        workflow: item.workflow || item._workflow,
        rows: [],
      });
    }
    groups.get(pid).rows.push(item);
  });
  return [...groups.values()].map((grp) => {
    const latest = grp.rows.slice().sort((a, b) => Number(b.run_id) - Number(a.run_id))[0];
    const reproduced = grp.rows.reduce((sum, row) => sum + ((row.finding_counts || {}).reproduced || 0), 0);
    const draft = grp.rows.reduce((sum, row) => sum + ((row.finding_counts || {}).draft || 0), 0);
    return {...grp, latest, reproduced, draft};
  });
}

function workflowTable(items, total, kind) {
  if (!items.length) {
    return total
      ? `<div class="empty"><strong>没有匹配的项目</strong><span>调整搜索后再看看。</span></div>`
      : `<div class="empty"><strong>还没有项目</strong><span>点右上「＋ 新建项目」，或直接在对话里丢一个目标开工。</span></div>`;
  }
  const projects = workflowProjects(items);
  const cards = projects.map((grp) => {
    const latest = grp.latest;
    const status = latest ? latest.status : "imported";
    const asset = latest ? `${latest.asset} ${latest.version || ""}`.trim() : "";
    return `<article class="proj-card" data-open-project="${latest.run_id}" data-workflow="${esc(kind)}">
      <div class="proj-card-head">
        <h3>${esc(grp.project)}</h3>
        ${badge(status === "running" ? "进行中" : status === "paused" ? "已暂停" : status === "blocked" ? "待审批" : "就绪",
                status === "running" ? "ok" : status === "paused" ? "low" : "")}
      </div>
      <p class="muted mini">${esc(grp.src)} · ${esc(asset)}</p>
      <div class="proj-card-meta">
        <span>复现 ${grp.reproduced}</span>
        <span>草稿 ${grp.draft}</span>
        <span>${latest && latest.tested_at ? esc(fmtTime(latest.tested_at)) : "尚未开始"}</span>
      </div>
      <div class="proj-card-actions">
        <button type="button" class="btn mini" data-open-project="${latest.run_id}">打开对话</button>
        <button type="button" class="btn ghost mini" data-arch-proj="${grp.project_id}" title="归档项目（可恢复）" onclick="event.stopPropagation()">归档</button>
        <button type="button" class="icon-btn mini danger" data-del-proj="${grp.project_id}" title="删除项目" onclick="event.stopPropagation()">🗑</button>
      </div>
    </article>`;
  }).join("");
  return `<div class="proj-grid">${cards}</div>`;
}

function projectOptions(items) {
  const seen = new Map();
  items.forEach((item) => { if (!seen.has(item.project_id)) seen.set(item.project_id, item.project); });
  return `<option value="">全部项目</option>` +
    [...seen].map(([id, name]) => `<option value="${id}">${esc(name)}（#${id}）</option>`).join("");
}

function filteredRuns(kind) {
  const items = BOARD[kind].items;
  const query = (document.querySelector("#run-search")?.value || "").trim().toLowerCase();
  const project = document.querySelector("#run-project")?.value || "";
  return items.filter((item) => {
    if (project && String(item.project_id) !== project) return false;
    if (query) {
      const hay = `${item.project} ${item.src_platform} ${item.asset} ${item.version}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });
}

function renderRunsTable(kind) {
  const host = document.querySelector("#runs-table");
  if (!host) return;
  const total = BOARD[kind].items.length;
  host.innerHTML = workflowTable(filteredRuns(kind), total, kind);
  const selBtn = document.querySelector("#runs-del-selected");
  if (selBtn) {
    const n = host.querySelectorAll(".run-sel:checked").length;
    selBtn.hidden = n === 0;
    selBtn.textContent = `🗑 删除所选(${n})`;
  }
  host.querySelectorAll(".run-sel").forEach((box) => box.onchange = () => {
    const n = host.querySelectorAll(".run-sel:checked").length;
    const selBtn = document.querySelector("#runs-del-selected");
    if (selBtn) { selBtn.hidden = n === 0; selBtn.textContent = `🗑 删除所选(${n})`; }
    const all = document.querySelector("#runs-sel-all");
    if (all) all.checked = host.querySelectorAll(".run-sel:checked").length === host.querySelectorAll(".run-sel").length && n > 0;
  });
document.addEventListener("click", async (event) => {
  if (event.target && event.target.id === "toml-import-btn") {
    const text = document.querySelector("#toml-import").value.trim();
    if (!text) return cptfAlert("先粘贴 TOML 配置");
    const response = await fetch("/api/providers/import", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({text, set_default: true}),
    });
    const body = await response.json();
    if (!response.ok) return cptfAlert(body.detail || "导入失败");
    const created = (body.created || []).map((c) => c.provider).join("、");
    cptfAlert(`导入完成：${created || "无"}（api_style 已按 api_backend 自动识别）`);
    location.reload();
  }
});

  const selAll = document.querySelector("#runs-sel-all");
  if (selAll) selAll.onchange = () => {
    host.querySelectorAll(".run-sel").forEach((box) => { box.checked = selAll.checked; });
    renderRunsTable(kind);
  };
  host.querySelectorAll("[data-open-project]").forEach((el) => el.onclick = (event) => {
    event.stopPropagation();
    const id = el.dataset.openProject;
    if (id) location.hash = `#/${kind}/run/${id}`;
  });
  host.querySelectorAll("[data-run]").forEach((row) => row.onclick = () => openRun(kind, row.dataset.run, false, "peek"));
  host.querySelectorAll("[data-grp]").forEach((head) => head.onclick = () => {
    const pid = head.dataset.grp;
    const collapsed = new Set(JSON.parse(localStorage.getItem("cptf.grp-collapse-" + kind) || "[]"));
    if (collapsed.has(pid)) collapsed.delete(pid); else collapsed.add(pid);
    localStorage.setItem("cptf.grp-collapse-" + kind, JSON.stringify([...collapsed]));
    renderRunsTable(kind);
  });
  host.querySelectorAll("[data-arch-proj]").forEach((btn) => btn.onclick = async (event) => {
    event.stopPropagation();
    const pid = btn.dataset.archProj;
    if (!await cptfConfirm("归档该项目？会从工作流列表收起，可在下方「已归档项目」恢复。")) return;
    const response = await fetch(`/api/projects/${pid}/archive`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({archived: true})});
    if (!response.ok) return cptfAlert((await response.json()).detail || "归档失败");
    BOARD = await fetch("/api/board").then((r) => r.json());
    renderRunsTable(kind);
  });
  host.querySelectorAll("[data-del-proj]").forEach((btn) => btn.onclick = async (event) => {
    event.stopPropagation();
    const pid = btn.dataset.delProj;
    if (!await cptfConfirm("删除该项目？会把项目下的任务移入废纸篓（7 天内可恢复），项目从列表消失。")) return;
    const response = await fetch(`/api/projects/${pid}/archive`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({archived: true})});
    if (!response.ok) return cptfAlert((await response.json()).detail || "删除失败");
    const runs = (BOARD[kind].items || []).filter((item) => String(item.project_id) === String(pid));
    for (const item of runs) {
      await fetch(`/api/runs/${item.run_id}`, {method: "DELETE"}).catch(() => {});
    }
    BOARD = await fetch("/api/board").then((r) => r.json());
    renderRunsTable(kind);
  });
  const archZone = document.querySelector("#archived-projects");
  if (archZone) {
    fetch("/api/projects/archived").then((r) => r.json()).then((data) => {
      const items = data.items || [];
      const countEl = document.querySelector("#archived-count");
      if (countEl) countEl.textContent = String(items.length);
      archZone.innerHTML = items.length ? `
        <div class="arch-head">🗄 已归档项目 <span class="muted mini">(${items.length})</span></div>` +
        items.map((it) => `
        <div class="arch-row">
          <span class="arch-name">${esc(it.name)}</span>
          <span class="muted mini">${it.runs} 条记录 · 归档于 ${esc(fmtShortTime(it.archived_at))}</span>
          <span class="row-actions"><button type="button" class="btn ghost mini" data-unarch="${it.id}">恢复</button></span>
        </div>`).join("")
        : `<p class="muted mini">暂无归档项目。</p>`;
      archZone.querySelectorAll("[data-unarch]").forEach((btn) => btn.onclick = async () => {
        const response = await fetch(`/api/projects/${btn.dataset.unarch}/archive`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({archived: false})});
        if (!response.ok) return cptfAlert((await response.json()).detail || "恢复失败");
        BOARD = await fetch("/api/board").then((r) => r.json());
        renderRunsTable(kind);
      });
    }).catch(() => {});
  }
  host.querySelectorAll("[data-del-run]").forEach((button) => button.onclick = async (event) => {
    event.stopPropagation();
    const id = button.dataset.delRun;
    if (!await cptfConfirm(`确认把执行记录 #${id} 移入废纸篓？7 天内可恢复，到期自动彻底删除（产物进系统回收站）。`)) return;
    const response = await fetch(`/api/runs/${id}`, {method: "DELETE"});
    if (!response.ok) return cptfAlert((await response.json()).detail || "删除失败");
    BOARD = await fetch("/api/board").then((res) => res.json());
    if (parseHash().runId === id) { location.hash = `#/${kind}`; }
    render();
  });
  const delSel = document.querySelector("#runs-del-selected");
  if (delSel) delSel.onclick = async () => {
    const ids = [...host.querySelectorAll(".run-sel:checked")].map((b) => b.dataset.sel);
    if (!ids.length) return;
    if (!await cptfConfirm(`确认把选中的 ${ids.length} 条执行记录移入废纸篓？7 天内可恢复。`)) return;
    for (const id of ids) {
      const response = await fetch(`/api/runs/${id}`, {method: "DELETE"});
      if (!response.ok) { cptfAlert(`#${id} 移入失败：` + ((await response.json()).detail || "未知")); break; }
    }
    BOARD = await fetch("/api/board").then((res) => res.json());
    render();
  };
  const trashBtn = document.querySelector("#trash-toggle");
  const trashPanel = document.querySelector("#trash-panel");
  if (trashBtn && trashPanel) trashBtn.onclick = async () => {
    trashPanel.hidden = !trashPanel.hidden;
    if (trashPanel.hidden) return;
    const data = await fetch("/api/trash").then((r) => r.json()).catch(() => ({items: []}));
    const countEl = document.querySelector("#trash-count");
    if (countEl) countEl.textContent = (data.items || []).length;
    trashPanel.innerHTML = (data.items || []).length ? `
      <div class="trash-row trash-head"><span>项目</span><span>资产</span><span>移入时间</span><span>剩余</span><span>操作</span></div>` +
      data.items.map((it) => `
      <div class="trash-row">
        <span>[${it.workflow === "web" ? "Web" : "客户端"}] ${esc(it.project)}</span>
        <span>${esc(it.asset)}</span>
        <span>${esc(fmtTime(it.trashed_at))}</span>
        <span class="muted mini">${it.days_left}天${it.hours_left % 24}时</span>
        <span class="row-actions">
          <button type="button" class="btn ghost mini" data-restore="${it.run_id}">恢复</button>
          <button type="button" class="btn danger mini" data-purge="${it.run_id}">彻底删除</button>
        </span></div>`).join("")
      : `<p class="muted mini">废纸篓为空。删除的执行记录在此保留 7 天，可随时恢复。</p>`;
    trashPanel.querySelectorAll("[data-restore]").forEach((btn) => btn.onclick = async () => {
      const response = await fetch(`/api/runs/${btn.dataset.restore}/restore`, {method: "POST"});
      if (!response.ok) return cptfAlert((await response.json()).detail || "恢复失败");
      BOARD = await fetch("/api/board").then((res) => res.json());
      trashPanel.hidden = true;
      render();
    });
    trashPanel.querySelectorAll("[data-purge]").forEach((btn) => btn.onclick = async () => {
      if (!await cptfConfirm("彻底删除：工作区产物将移入系统回收站（仍可从系统回收站二次找回），执行记录与事件清除。继续？")) return;
      const response = await fetch(`/api/runs/${btn.dataset.purge}/purge`, {method: "DELETE"});
      if (!response.ok) return cptfAlert((await response.json()).detail || "彻底删除失败");
      BOARD = await fetch("/api/board").then((res) => res.json());
      trashPanel.hidden = true;
      render();
    });
  };
}

function initRunModelSelect() {
  const runSel = document.querySelector("#run-model-select");
  if (!runSel || runSel.dataset.bound) return;
  runSel.dataset.bound = "1";
  fetch("/api/agent-profiles").then((r) => r.json()).then((profiles) => {
      const all = Array.isArray(profiles) ? profiles : (profiles.items || []);
      const wf = runSel.dataset.workflow || "";
      const list = wf ? all.filter((p) => p.workflow === wf) : all;
      const currentName = (runSel.options[0]?.textContent || "").replace("（当前）", "");
      list.forEach((p) => {
        const label = p.name + (p.context_window ? " · " + fmtShort(p.context_window) : "");
        if (label === currentName) return;
        const opt = document.createElement("option");
        opt.value = String(p.id);
        opt.textContent = label;
        runSel.appendChild(opt);
      });
      runSel.onchange = async () => {
        const id = runSel.value;
        if (!id) return;
        const runId = runSel.dataset.runId || parseHash().runId || "";
        if (!runId) return cptfAlert("无法定位当前项目，请先打开对话页再切换模型");
        const response = await fetch(`/api/runs/${runId}/model`, {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({profile_id: Number(id)})});
        const body = await response.json();
        if (!response.ok) return cptfAlert(body.detail || "切换失败");
        cptfAlert(`已切换到 ${body.provider} · ${body.model}，下一步执行生效`);
        openRun(parseHash().page, runId, false, parseHash().runId ? "page" : "peek");
      };
    }).catch(() => {});
}

function bindRunTools(kind) {
  const search = document.querySelector("#run-search");
  const project = document.querySelector("#run-project");
  if (search) search.oninput = () => renderRunsTable(kind);
  if (project) project.onchange = () => renderRunsTable(kind);
  renderRunsTable(kind);
  const newBtn = document.querySelector("#wf-new-task");
  if (newBtn) newBtn.onclick = () => openWfNewTaskDialog(kind, (created) => {
    if (created && created.run_id) location.hash = `#/${kind}/run/${created.run_id}`;
  });
}

function renderWorkflow(kind) {
  const wf = WORKFLOWS[kind];
  const group = BOARD[kind];
  const projects = workflowProjects(group.items);
  const verified = group.items.reduce((sum, item) => sum + item.finding_counts.reproduced, 0);
  const status = group.connected ? badge("节点在线", "ok") : badge("节点未连接", "offline");
  return `<section class="chat-shell wf-shell wf-projects">
    <div class="wf-scroll">
    <div class="page-head">
      <div><p class="eyebrow"><a href="#/home">主页</a> / ${wf.title}</p><h1>${wf.title}</h1>
      <p class="sub">这里是项目列表。点开一个项目就是对话，不用看执行记录表。</p>
      <p class="sub">${nodeLine(group)}</p></div>
      <div class="page-head-actions">${status}
        <button type="button" class="btn mini" id="wf-new-task">＋ 新建项目</button>
      </div>
    </div>
    <section class="metrics" style="grid-template-columns:repeat(3,1fr)">
      <div class="metric"><span>项目</span><strong>${projects.length}</strong></div>
      <div class="metric"><span>已复现漏洞</span><strong>${verified}</strong></div>
      <div class="metric"><span>进行中</span><strong>${group.items.filter((i) => i.status === "running").length}</strong></div>
    </section>
    <div class="runs-tools">
      <input type="search" id="run-search" class="mini-input" placeholder="搜索项目 / 资产" autocomplete="off">
      <button type="button" class="btn ghost mini" id="trash-toggle">废纸篓(<span id="trash-count">0</span>)</button>
      <div id="trash-panel" class="trash-panel" hidden></div>
    </div>
    <div id="runs-table"></div>
    <div id="archived-projects" class="arch-zone"></div>
    </div>
  </section>`;
}

/* ---------- 工作流页：一键开工 + 任务对话（可折叠） ---------- */
let WF_RUN = {};
let RUN_GROUPS = {groups: []};

function wfItems(kind) {
  return (BOARD && BOARD[kind] && BOARD[kind].items) || [];
}

function wfCurrentRun(kind) {
  const items = wfItems(kind);
  if (!items.length) return null;
  const saved = Number(WF_RUN[kind] || localStorage.getItem("cptf.wfRun." + kind) || 0);
  return items.find((item) => item.run_id === saved) || items[0];
}

function renderWfChat(kind) {
  const items = wfItems(kind);
  const current = wfCurrentRun(kind);
  const busy = current && ["running", "blocked"].includes(current.status);
  const options = items.map((item) => `<option value="${item.run_id}" ${current && item.run_id === current.run_id ? "selected" : ""}>
    ${esc(item.project)} · ${esc(item.asset)} ${esc(item.version)}（${item.status}）</option>`).join("");
  return `<details class="wf-chat" open>
    <summary>
      <span class="wf-chat-title">任务对话</span>
      <span class="live-dot" id="wf-live" hidden title="挖掘进行中"></span>
      ${items.length ? `<select id="wf-run-select" class="mini-select" onclick="event.stopPropagation()">${options}</select>
        <span class="muted mini" id="wf-run-meta">${current ? `${current.status} · ${current.finding_counts.reproduced} 已复现` : ""}</span>` : ""}
      <select id="wf-model-select" class="mini-select" onclick="event.stopPropagation()"
        title="选择本工作流的执行模型（当前任务立即生效；新建任务自动套用）">
        <option value="">模型：默认</option>
      </select>
      <span class="grow"></span>
      <label class="check-row" style="margin:0" title="开启后需审批的动作自动批准；scope/政府类仍硬拦">
        <input type="checkbox" id="wf-approve-toggle" onclick="event.stopPropagation()">全放行</label>
      <label class="check-row" style="margin:0" title="启动时检测 Burp/Chrome/Edge 离线节点并自动拉起锁定工具链（含 8 外置扩展）">
        <input type="checkbox" id="wf-toolchain-toggle" onclick="event.stopPropagation()">工具链</label>
      <button type="button" class="btn ghost mini" id="wf-agents" onclick="event.stopPropagation()" title="打开 Agent 组编排">Agent 组</button>
      <button type="button" class="btn ghost mini" id="wf-copy-chat" onclick="event.stopPropagation()">复制对话</button>
      <button type="button" class="btn ghost mini" id="wf-gen-report" onclick="event.stopPropagation()">报告</button>
      <button type="button" class="btn ghost mini" id="wf-new-task" onclick="event.stopPropagation()">＋ 新建渗透任务</button>
      <span id="wf-running-cluster" hidden>
        <button type="button" class="btn mini" id="wf-pause" onclick="event.stopPropagation()" title="暂停：保留进度，可继续">⏸ 暂停</button>
        <button type="button" class="btn mini danger" id="wf-stop" onclick="event.stopPropagation()" title="停止：需要手动恢复">⏹ 停止</button>
      </span>
      <button type="button" class="btn mini" id="wf-resume" onclick="event.stopPropagation()" hidden>▶ 继续挖掘</button>
      <button type="button" class="btn mini" id="wf-auto-start" onclick="event.stopPropagation()"
        title="对当前选中的任务一键启动 planner/worker 自动挖掘">▶ 一键启动自动挖掘</button>
    </summary>
    <div class="wf-chat-body">
      <div class="wf-thread" id="wf-messages"></div>
      <details class="wf-flow" id="wf-flow" open>
        <summary><span class="wf-flow-title">自动挖掘过程流</span>
          <span class="muted mini" id="wf-flow-meta">思考 / 命令 / 结果实时落这里</span>
          <span class="wf-flow-toggle">收起</span></summary>
        <div class="wf-flow-body" id="wf-flow-body"></div>
      </details>
      <form id="wf-chat-form" class="composer-dock-inner wf-composer">
        <div class="composer-box">
          <textarea name="content" rows="1" placeholder="${items.length
            ? "对这条任务下指令：例如「先验 SQL 注入，走 Burp 重放并截图」"
            : "没有任务也可以直接开工：输入目标，例如「对 http://127.0.0.1:8088 做渗透测试」"}"></textarea>
          <span class="attach-chips"></span>
          <div class="composer-bar">
            <button type="button" class="icon-btn attach-btn" data-tip="添加附件">${ICON.attach}</button>
            ${fullAccessChip()}
            <span class="muted mini">Enter 发送 · 支持指令：「启动 3 个 agent 组（打点+越权+ssrf）」并发分发</span>
            <span class="grow"></span>
            <button type="button" class="icon-btn" id="wf-chat-abort" hidden>${ICON.stop}</button>
            <button class="icon-btn primary" id="wf-chat-send" data-tip="发送">${ICON.send}</button>
          </div>
        </div>
      </form>
    </div>
  </details>`;
}

function extractTarget(text) {
  const url = text.match(/https?:\/\/[^\s，。；、"']+/i);
  if (url) return url[0];
  const host = text.match(/\b(?:[\w-]+\.)+(?:com|net|org|cn|io|dev|local|test|vip|top|me|cc)\b(?::\d+)?/i);
  return host ? host[0] : "";
}

async function wfCreateTask(kind, target, autoStart) {
  const payload = {
    target, workflow: kind, name: "",
    src_platform: kind === "web" ? "自定义" : "桌面自定义",
    authorized: true, auto_start: !!autoStart,
  };
  const response = await fetch("/api/tasks/from-target", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload),
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.detail || "创建失败");
  const preferModel = localStorage.getItem("cptf.wfModel." + kind);
  if (preferModel) {
    await fetch(`/api/runs/${body.run_id}/model`, {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({profile_id: Number(preferModel)})}).catch(() => {});
  }
  BOARD = await fetch("/api/board").then((r) => r.json());
  WF_RUN[kind] = body.run_id;
  localStorage.setItem("cptf.wfRun." + kind, String(body.run_id));
  render();
  return body;
}

async function bindWorkflowChat(kind) {
  const thread = document.querySelector("#wf-messages");
  if (!thread) return;
  // 工作流对话框模型下拉（Web / 客户端共用）
  const wfModelSel = document.querySelector("#wf-model-select");
  if (wfModelSel) {
    const preferKey = "cptf.wfModel." + kind;
    fetch("/api/agent-profiles").then((r) => r.json()).then((profiles) => {
      const list = (Array.isArray(profiles) ? profiles : (profiles.items || []))
        .filter((p) => p.workflow === kind);
      const saved = localStorage.getItem(preferKey) || "";
      wfModelSel.innerHTML = `<option value="">模型：默认</option>` + list.map((p) =>
        `<option value="${p.id}" ${String(p.id) === saved ? "selected" : ""}>${esc(p.name)}</option>`).join("");
      wfModelSel.onchange = async () => {
        const id = wfModelSel.value;
        localStorage.setItem(preferKey, id);
        const current = wfCurrentRun(kind);
        if (!id || !current) return;
        const response = await fetch(`/api/runs/${current.run_id}/model`, {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({profile_id: Number(id)})});
        const body = await response.json();
        if (!response.ok) return cptfAlert(body.detail || "切换失败");
        BOARD = await fetch("/api/board").then((r) => r.json());
        render();
      };
    }).catch(() => {});
  }
  let current = wfCurrentRun(kind);
  let controller = null;
  let lastThread = [];
  const select = document.querySelector("#wf-run-select");

  const render = (messages, pending) => {
    lastThread = messages || [];
    thread.innerHTML = (messages || []).map((item) => {
      const mine = item.role === "user";
      return `<div class="bubble ${mine ? "user" : "assistant"}">
        <div class="bubble-head">${mine ? `<span class="muted mini">我</span>` : `<span class="avatar">CPTF</span><span class="muted mini">模型</span>`}
          <span class="msg-time">${esc(fmtTime(item.at))}</span>
          <button class="copy-btn" data-copy="${esc(item.content)}" title="复制本条">复制</button></div>
        <div class="bubble-body">${esc(item.content)}</div></div>`;
    }).join("") + (pending ? `<div class="bubble assistant pending"><div class="bubble-head">
        <span class="avatar">CPTF</span><span class="muted mini">执行中</span></div>
        <div class="bubble-body">${cptfWaitHtml({label: "正在推理"})}</div></div>` : "");
    thread.scrollTop = thread.scrollHeight;
  };

  const wfCopy = document.querySelector("#wf-copy-chat");
  if (wfCopy) wfCopy.onclick = () => writeClipboard(wfCopy, threadToText(lastThread));

  // 状态 + 过程流的统一刷新口；点击按钮时先本地乐观更新，再由这里对齐后端真实状态。
  const applyWfState = (detail) => {
    const running = detail.status === "running";
    const paused = detail.status === "paused";
    const blocked = detail.status === "blocked";
    const autoBtn = document.querySelector("#wf-auto-start");
    if (autoBtn) {
      // stopped / failed / completed 一律回初始态：可点的「▶ 一键启动自动挖掘」。
      autoBtn.hidden = running || paused || blocked || !current;
      autoBtn.disabled = false;
      autoBtn.textContent = "▶ 一键启动自动挖掘";
    }
    const runCluster = document.querySelector("#wf-running-cluster");
    if (runCluster) runCluster.hidden = !running;
    const wfLive = document.querySelector("#wf-live");
    if (wfLive) wfLive.hidden = !running;
    const resumeBtn = document.querySelector("#wf-resume");
    if (resumeBtn) resumeBtn.hidden = !paused;
    const meta = document.querySelector("#wf-run-meta");
    if (meta) meta.textContent = detail.status + " · " + (detail.findings || []).filter((f) => f.status === "reproduced").length + " 已复现";
    const wfApprove = document.querySelector("#wf-approve-toggle");
    if (wfApprove) wfApprove.checked = !!detail.auto_approve;
    const wfTool = document.querySelector("#wf-toolchain-toggle");
    if (wfTool) wfTool.checked = localStorage.getItem("cptf.autoToolchain") !== "0";
    const flowBody = document.querySelector("#wf-flow-body");
    if (flowBody) {
      const keep = flowBody.scrollTop;
      flowBody.innerHTML = wfFlowHtml(detail, running);
      flowBody.scrollTop = keep;
    }
    const flowMeta = document.querySelector("#wf-flow-meta");
    if (flowMeta) flowMeta.textContent = `${detail.status} · 步骤 #${detail.event_seq || 0} · ${(detail.events || []).length} 条事件`;
    startThinkTicker();
    return {running, paused, blocked};
  };

  const load = async () => {
    if (!current) {
      render([{role: "assistant", content:
        "这个工作流还没有任务。两种开工方式：\n① 点右上「＋ 新建渗透任务」填目标；\n② 直接在下面输入目标（如「对 http://127.0.0.1:8088 做渗透测试」），会自动建项目并开聊。"}]);
      return;
    }
    try {
      const detail = await fetch("/api/runs/" + current.run_id).then((r) => r.json());
      current.auto_approve = detail.auto_approve;
      render(detail.messages || []);
      applyWfState(detail);
    } catch (error) { render([{role: "assistant", content: "读取任务失败：" + error.message}]); }
  };

  // 过程流 2s 自动跟新：running/blocked 时持续刷，进入终态自动停。全局单定时器，切工作流不残留。
  if (window.__wfPollTimer) { clearInterval(window.__wfPollTimer); window.__wfPollTimer = null; }
  window.__wfPollTimer = setInterval(async () => {
    if (!current || !document.querySelector("#wf-flow-body")) {
      clearInterval(window.__wfPollTimer); window.__wfPollTimer = null; return;
    }
    try {
      const fresh = await fetch("/api/runs/" + current.run_id).then((r) => r.json());
      const state = applyWfState(fresh);
      if (!state.running && !state.blocked) {
        clearInterval(window.__wfPollTimer); window.__wfPollTimer = null;
      }
    } catch (e) { /* 网络抖动下一拍再试 */ }
  }, 4000);

  const wfApprove = document.querySelector("#wf-approve-toggle");
  if (wfApprove) wfApprove.onchange = async () => {
    if (!current) { wfApprove.checked = false; return; }
    const response = await fetch("/api/runs/" + current.run_id + "/auto-approve", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({enabled: wfApprove.checked}),
    });
    if (!response.ok) {
      wfApprove.checked = !wfApprove.checked;
      return cptfAlert((await response.json()).detail || "设置失败");
    }
    if (current) current.auto_approve = wfApprove.checked;
  };
  const wfReport = document.querySelector("#wf-gen-report");
  if (wfReport) wfReport.onclick = async () => {
    if (!current) return cptfAlert("先创建或选择一个任务");
    wfReport.disabled = true;
    wfReport.textContent = "生成中…";
    try {
      const response = await fetch("/api/runs/" + current.run_id + "/report", {method: "POST"});
      const body = await response.json();
      if (!response.ok) return cptfAlert(body.detail || "生成失败");
      const NL = String.fromCharCode(10);
      thread.insertAdjacentHTML("afterbegin", `<div class="bubble assistant"><div class="bubble-head">
        <span class="avatar">CPTF</span><span class="muted mini">报告</span></div>
        <div class="bubble-body">SRC 报告已生成（发现 ${body.findings} 条 · 思考 ${body.think_seconds}s）：<br>
        <code>${esc(body.path)}</code></div></div>`);
    } finally {
      wfReport.disabled = false;
      wfReport.textContent = "报告";
    }
  };

  setTimeout(fitChatShell, 300);
  if (select) select.onchange = async () => {
    const items = wfItems(kind);
    current = items.find((item) => String(item.run_id) === String(select.value).split("|")[1]) || items[0];
    WF_RUN[kind] = current ? current.run_id : 0;
    localStorage.setItem("cptf.wfRun." + kind, String(WF_RUN[kind]));
    await load();
  };

  const newBtn = document.querySelector("#wf-new-task");
  if (newBtn) newBtn.onclick = () => openWfNewTaskDialog(kind, async (created) => {
    BOARD = await fetch("/api/board").then((r) => r.json());
    WF_RUN[kind] = created.run_id;
    localStorage.setItem("cptf.wfRun." + kind, String(created.run_id));
    render();
    if (created.auto_started) {
      thread.innerHTML = `<div class="bubble assistant"><div class="bubble-head">
        <span class="avatar">CPTF</span><span class="muted mini">自动挖掘</span></div>
        <div class="bubble-body">已创建任务并启动自动挖掘（run ${created.run_id}）。
        进度看左侧「任务执行」，思考过程在「深度思考」面板。</div></div>`;
    } else { await load(); }
  });

  // 按钮态乐观更新：点下去当帧就变，不等后端往返（避免「点了半天没反应」）。
  const wfOptimistic = (status) => {
    const running = status === "running";
    const paused = status === "paused";
    const autoBtn = document.querySelector("#wf-auto-start");
    if (autoBtn) {
      autoBtn.hidden = running || paused;
      autoBtn.disabled = false;
      autoBtn.textContent = "▶ 一键启动自动挖掘";
    }
    const cluster = document.querySelector("#wf-running-cluster");
    if (cluster) cluster.hidden = !running;
    const live = document.querySelector("#wf-live");
    if (live) live.hidden = !running;
    const resume = document.querySelector("#wf-resume");
    if (resume) resume.hidden = !paused;
    const meta = document.querySelector("#wf-run-meta");
    if (meta) meta.textContent = status + " · …";
  };

  const autoBtn = document.querySelector("#wf-auto-start");
  if (autoBtn) autoBtn.onclick = async () => {
    if (!current) return;
    autoBtn.disabled = true;
    autoBtn.textContent = "启动中…";
    // 当帧切运行态 + 刷占位过程流，不等模型首轮输出（30-90s）
    wfOptimistic("running");
    const flowBody = document.querySelector("#wf-flow-body");
    if (flowBody) flowBody.innerHTML = cptfWaitHtml({label: "正在启动自动挖掘"}) +
      `<p class="muted mini">思考 / 命令事件会实时落在下面的过程流里。</p>`;
    const response = await fetch("/api/runs/" + current.run_id + "/auto", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({max_iters: 2, max_rounds: 2,
        auto_toolchain: document.querySelector("#wf-toolchain-toggle")?.checked ?? toolchainOn()}),
    });
    const body = await response.json();
    if (!response.ok) { wfOptimistic("stopped"); return cptfAlert(body.detail || "启动失败"); }
    await load();
    thread.insertAdjacentHTML("afterbegin", `<div class="bubble assistant"><div class="bubble-head">
      <span class="avatar">CPTF</span><span class="muted mini">自动挖掘</span></div>
      <div class="bubble-body">${esc(body.note || "已启动")}（run ${current.run_id} · 步骤 #${body.event_seq ?? 0}）</div></div>`);
  };

  const wfInterrupt = async (action) => {
    if (!current) return;
    const before = (document.querySelector("#wf-run-meta")?.textContent || "stopped").split(" · ")[0];
    wfOptimistic(action === "resume" ? "running" : action);
    const pauseBtn = document.querySelector("#wf-pause");
    const stopBtn = document.querySelector("#wf-stop");
    if (pauseBtn) pauseBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = true;
    const response = await fetch("/api/runs/" + current.run_id + "/interrupt", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action}),
    });
    const body = await response.json();
    if (!response.ok) { wfOptimistic(before); return cptfAlert(body.detail || "操作失败"); }
    await load();
    thread.insertAdjacentHTML("afterbegin", `<div class="bubble assistant"><div class="bubble-head">
      <span class="avatar">CPTF</span><span class="muted mini">任务控制</span></div>
      <div class="bubble-body">${action === "pause" ? "已暂停（进度保留，点「▶ 继续挖掘」接着跑）"
        : action === "resume" ? "已恢复执行"
        : "已停止（按钮已回到初始态，可重新点「▶ 一键启动自动挖掘」）"}（run ${current.run_id}）</div></div>`);
  };
  const wfPause = document.querySelector("#wf-pause");
  if (wfPause) wfPause.onclick = () => wfInterrupt("pause");
  const wfStop = document.querySelector("#wf-stop");
  if (wfStop) wfStop.onclick = () => {
    cptfConfirm("停止后按钮会回到初始态，需要重新点「▶ 一键启动自动挖掘」才能恢复。确认停止？", {ok: "停止", danger: true})
      .then((ok) => { if (ok) wfInterrupt("stop"); });
  };
  const wfResume = document.querySelector("#wf-resume");
  if (wfResume) wfResume.onclick = () => wfInterrupt("resume");

  const form = document.querySelector("#wf-chat-form");
  const send = document.querySelector("#wf-chat-send");
  const abort = document.querySelector("#wf-chat-abort");
  if (!form) return;
  const attachments = bindAttachments(form, current ? "/api/runs/" + current.run_id + "/attachments" : "");

  form.content.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });
  if (abort) abort.onclick = () => { if (controller) controller.abort(); };

  form.onsubmit = async (event) => {
    event.preventDefault();
    const content = form.content.value.trim();
    if (!content || send.disabled) return;
    // 指令分支：启动 N 个 agent 组（前端结构化解析，不经过模型）
    if (!window.__fpCatalog) {
      try { window.__fpCatalog = await fetch("/api/function-points").then((r) => r.json()).then((d) => d.function_points || []); } catch (e) {}
    }
    const groupCmd = parseGroupCommand(content, window.__fpCatalog || []);
    if (groupCmd) {
      let runCreated = false;
      if (!current) {
        const target = extractTarget(content);
        if (!target) {
          render([{role: "assistant", content: "要并发组，请给目标 + 组成。例：「启动 3 个 agent 组（打点+越权+ssrf）对 http://127.0.0.1/dvwa/login.php」"}]);
          return;
        }
        send.disabled = true;
        try {
          await wfCreateTask(kind, target, false);
          current = wfCurrentRun(kind);
          runCreated = true;
          location.hash = `#/${kind}/run/${current.run_id}`;  // 交互约定：建任务即跳执行记录
          render();
        } catch (error) {
          send.disabled = false;
          return render([{role: "assistant", content: "创建任务失败：" + error.message}]);
        }
        send.disabled = false;
      }
      send.disabled = true;
      try {
        window.__fpCatalog = await fetch("/api/function-points").then((r) => r.json()).then((d) => d.function_points || []);
        const cmdGroups = parseGroupCommand(content, window.__fpCatalog).groups;
        const result = await launchGroupCommand(current.run_id, cmdGroups);
        BOARD = await fetch("/api/board").then((r) => r.json());
        const NL = String.fromCharCode(10);
        const bubble = `<div class="bubble assistant"><div class="bubble-head">
          <span class="avatar">CPTF</span><span class="muted mini">组并发</span></div>
          <div class="bubble-body">已启动 ${result.lanes.length} 条 lane 并行，任务按编制分发：<br>${esc(result.summary)}<br>
          <span class="muted mini">进度看运行页 Agent 组卡片与深度思考面板；覆盖/发现共享落本任务。</span></div></div>`;
        // 交互约定：组并发启动后跳转到对应执行记录页（气泡文案随跳转展示在运行页任务对话）
        BOARD = await fetch("/api/board").then((res) => res.json());
        location.hash = `#/${kind}/run/${current.run_id}`;
        render();
        setTimeout(() => { document.querySelector("#wf-messages")?.insertAdjacentHTML("afterbegin", bubble); }, 900);
      } catch (error) {
        render([{role: "assistant", content: "组并发启动失败：" + error.message}]);
      } finally {
        send.disabled = false;
      }
      return;
    }
    if (!current) {
      const target = extractTarget(content);
      if (!target) {
        render([{role: "assistant", content: "还没有任务，而且这句话里没找到目标地址。\n给我一个 URL 或域名，例如「对 http://127.0.0.1:8088 做渗透测试」，我来自动建项目。"}]);
        return;
      }
      send.disabled = true;
      try {
        const created = await wfCreateTask(kind, target, false);
        current = wfCurrentRun(kind);
        send.disabled = false;
        thread.innerHTML = "";
        thread.insertAdjacentHTML("afterbegin", `<div class="bubble assistant"><div class="bubble-head">
          <span class="avatar">CPTF</span><span class="muted mini">已开工</span></div>
          <div class="bubble-body">已创建项目「${esc(created.name)}」并绑定目标 ${esc(created.base_url)}（run ${created.run_id}）。
          现在可以直接下指令；要自动挖掘点右上「▶ 一键启动」。</div></div>`);
        form.content.value = "";
        return;
      } catch (error) {
        send.disabled = false;
        return render([{role: "assistant", content: "创建任务失败：" + error.message}]);
      }
    }
    const attachmentIds = attachments.ids();
    const detail = await fetch("/api/runs/" + current.run_id).then((r) => r.json());
    let messages = [...(detail.messages || []), {role: "user", content, at: new Date().toISOString()}];
    form.content.value = "";
    form.content.style.height = "auto";
    send.disabled = true;
    send.classList.add("loading");
    if (abort) abort.hidden = false;
    controller = new AbortController();
    render(messages, true);
    try {
      const response = await fetch("/api/runs/" + current.run_id + "/chat", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({content, attachment_ids: attachmentIds, stream: true}), signal: controller.signal,
      });
      if (!response.ok) {
        const error = await response.json();
        render([...messages, {role: "assistant", content: "模型调用失败：" + (error.detail || "未知错误")}]);
        return;
      }
      attachments.clear();
      if (response.headers.get("content-type")?.includes("event-stream")) {
        messages = [...messages, {role: "assistant", content: "", at: new Date().toISOString()}];
        render(messages, false);
        let acc = "";
        const bubbleNode = thread.lastElementChild?.querySelector(".bubble-body");
        await readSSE(response, (evt) => {
          if (evt.type === "delta") {
            acc += evt.text;
            messages[messages.length - 1].content = acc;
            if (bubbleNode) { bubbleNode.textContent = acc; thread.scrollTop = thread.scrollHeight; }
          } else if (evt.type === "done") {
            const hint = evt.refused ? ["", "", "———", "[平台] 该模型拒绝执行（已结构化重试并尝试强模型轮换，当前无可用备选）。可切换执行模型（如本地 qwen）或改用工作流——工具执行不依赖模型意愿。"].join(String.fromCharCode(10)) : "";
            messages[messages.length - 1] = {role: "assistant", content: evt.reply + hint, at: evt.at};
            render(messages, false);
          } else if (evt.type === "error") {
            messages[messages.length - 1] = {role: "assistant", content: "模型调用失败：" + evt.detail};
            render(messages, false);
          }
        });
      } else {
        const body = await response.json();
        render([...messages, {role: "assistant", content: body.reply, at: new Date().toISOString()}]);
      }
    } catch (error) {
      if (error.name === "AbortError") render([...messages, {role: "assistant", content: "已停止本次生成。"}]);
      else render([...messages, {role: "assistant", content: "请求失败：" + error.message}]);
    } finally {
      controller = null;
      if (abort) abort.hidden = true;
      send.disabled = false;
      send.classList.remove("loading");
    }
  };
}

function openWfNewTaskDialog(kind, onCreated) {
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body" id="wf-new-task-form">
    <div class="modal-head">
      <h2>新建项目</h2>
      <p class="muted">给一个目标就自动建项目。创建后直接进入对话，不用再翻执行记录。</p>
    </div>
    <div class="form-grid">
      <label class="full">目标（URL 或域名）<input name="target" type="text" required
        placeholder="http://127.0.0.1:8088 或 target.example.com"></label>
      <label>项目名称（可选）<input name="name" type="text" placeholder="默认用域名"></label>
      <label>SRC / 来源<input name="src" type="text" placeholder="例如 hehescr / 自定义"></label>
    </div>
    <label class="check-row"><input type="checkbox" name="authorized" checked>
      我确认已获得对该目标的测试授权（本地/自建靶场同样需要勾选，作为开工记录）</label>
    <label class="check-row"><input type="checkbox" name="auto" checked> 创建后立即启动自动挖掘（planner/worker）</label>
    <p class="modal-msg" id="wf-new-task-msg"></p>
    <div class="modal-actions">
      <button class="btn ghost" value="cancel" formnovalidate>取消</button>
      <button class="btn" value="save">创建</button>
    </div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("#wf-new-task-form").onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    const msg = dialog.querySelector("#wf-new-task-msg");
    if (!form.authorized.checked) { msg.textContent = "需要勾选授权确认（这是开工记录，不是限制本地靶场）"; return; }
    const save = form.querySelector('[value="save"]');
    save.disabled = true;
    try {
      const response = await fetch("/api/tasks/from-target", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          target: form.target.value.trim(), name: form.name.value.trim(),
          workflow: kind, src_platform: form.src.value.trim() || "自定义",
          authorized: true, auto_start: form.auto.checked,
        }),
      });
      const body = await response.json();
      if (!response.ok) { msg.textContent = body.detail || "创建失败"; save.disabled = false; return; }
      dialog.close();
      if (typeof onCreated === "function") onCreated(body);
      else if (body && body.run_id) location.hash = `#/${kind}/run/${body.run_id}`;
    } catch (error) {
      msg.textContent = "请求失败：" + error.message;
      save.disabled = false;
    }
  };
}

/* ---------- Agent 组编排中心（双工作流共用，布局继承单 agent 运行页） ---------- */
/* ---------- 系统日志 ----------
 * 与 run 事件流分开：run 是「挖洞在干什么」，这里是「软件本身健不健康」。
 * 重点回答三件事：什么时候在工作、跑了哪些项目、有没有崩溃/崩在哪。
 */
let SYSLOG_FILTER = {level: "", category: "", keyword: ""};

function renderSyslogPage() {
  return `
  <section class="panel syslog-panel">
    <header class="panel-head">
      <h2>系统日志</h2>
      <div class="syslog-actions">
        <select id="syslog-level">
          <option value="">全部级别</option>
          <option value="crash">仅崩溃 / 错误</option>
          <option value="warn">仅警告</option>
          <option value="info">仅信息</option>
        </select>
        <select id="syslog-cat">
          <option value="">全部分类</option>
          <option value="lifecycle">生命周期</option>
          <option value="work">工作记录</option>
          <option value="crash">崩溃</option>
          <option value="model">模型</option>
          <option value="tool">工具</option>
        </select>
        <input id="syslog-kw" placeholder="搜索事件/详情…" />
        <button class="btn" id="syslog-refresh">刷新</button>
      </div>
    </header>
    <div id="syslog-stats" class="syslog-stats"></div>
    <div id="syslog-list" class="syslog-list"><p class="muted">加载中…</p></div>
  </section>`;
}

function bindSyslogPage() {
  const $ = (id) => document.getElementById(id);
  const reload = async () => {
    const list = $("syslog-list"), stats = $("syslog-stats");
    if (!list) return;
    const q = new URLSearchParams({limit: "300"});
    if (SYSLOG_FILTER.level) q.set("level", SYSLOG_FILTER.level);
    if (SYSLOG_FILTER.category) q.set("category", SYSLOG_FILTER.category);
    if (SYSLOG_FILTER.keyword) q.set("keyword", SYSLOG_FILTER.keyword);
    try {
      const data = await fetch("/api/syslog?" + q.toString()).then((r) => r.json());
      const items = data.items || [];
      const st = data.stats || {};
      if (stats) {
        stats.innerHTML = `
          <span class="stat">总计 <b>${st.total ?? 0}</b></span>
          <span class="stat crash">崩溃 <b>${st.crash ?? 0}</b></span>
          <span class="stat err">错误 <b>${st.error ?? 0}</b></span>
          <span class="stat warn">警告 <b>${st.warn ?? 0}</b></span>`;
      }
      if (!items.length) { list.innerHTML = `<p class="muted">没有匹配的记录</p>`; return; }
      list.innerHTML = items.map((it) => {
        const lv = (it.level || "info").toLowerCase();
        const badge = lv === "crash" ? "崩溃" : lv === "error" ? "错误" : lv === "warn" ? "警告" : "信息";
        const tb = it.traceback
          ? `<details class="syslog-tb"><summary>查看堆栈</summary><pre>${esc(it.traceback)}</pre></details>` : "";
        const dt = it.detail
          ? `<div class="syslog-detail">${esc(String(it.detail).slice(0, 600))}</div>` : "";
        const proj = it.project_name
          ? `<span class="tag">${esc(it.project_name)}</span>` : "";
        const rid = it.run_id ? `<span class="tag">run ${it.run_id}</span>` : "";
        return `<article class="syslog-row lv-${lv}">
            <div class="syslog-line">
              <span class="lv-badge">${badge}</span>
              <time>${esc(fmtTime(it.at))}</time>
              <strong>${esc(it.event || "")}</strong>
              ${proj}${rid}
              <span class="muted role">${esc(it.role || "")} · pid ${it.pid ?? "-"}</span>
            </div>
            ${dt}${tb}
          </article>`;
      }).join("");
    } catch (err) {
      list.innerHTML = `<p class="error">加载失败：${esc(String(err))}</p>`;
    }
  };
  $("syslog-level").onchange = (e) => { SYSLOG_FILTER.level = e.target.value; reload(); };
  $("syslog-cat").onchange = (e) => { SYSLOG_FILTER.category = e.target.value; reload(); };
  $("syslog-kw").oninput = (e) => {
    clearTimeout(window.__syslogKwT);
    window.__syslogKwT = setTimeout(() => { SYSLOG_FILTER.keyword = e.target.value.trim(); reload(); }, 350);
  };
  $("syslog-refresh").onclick = reload;
  reload();
  // 自动刷新：崩溃要能马上看到
  clearInterval(window.__syslogTimer);
  window.__syslogTimer = setInterval(() => {
    if (location.hash.includes("syslog")) reload(); else clearInterval(window.__syslogTimer);
  }, 8000);
}

/* ---------- 自主编排 ----------
 * 平台用打分模型自己决定该打谁、该停谁、下一步干什么，
 * 不再依赖人反复指挥。这里把人可复核的依据全部摊开。
 */
function renderOrchestratePage() {
  return `
  <section class="panel orch-panel">
    <header class="panel-head">
      <h2>自主编排</h2>
      <div class="orch-actions">
        <label class="orch-slots">并行槽位
          <input id="orch-slots" type="number" min="1" max="12" value="6" />
        </label>
        <button class="btn" id="orch-preview">重新评估</button>
        <button class="btn primary" id="orch-apply">按此执行</button>
      </div>
    </header>
    <p class="muted orch-hint">
      打分依据：攻击面结构 · 已握实锤线索 · 推进状态 · token 效率 · 沉没成本 · 工具受阻。
      分数越高越该优先投入；执行会同时下发定向指令，并把低分的暂停。
    </p>
    <div id="orch-list" class="orch-list"><p class="muted">评估中…</p></div>
  </section>`;
}

function bindOrchestratePage() {
  const list = document.getElementById("orch-list");
  const slots = document.getElementById("orch-slots");
  const load = async () => {
    if (!list) return;
    list.innerHTML = `<p class="muted">评估中…</p>`;
    try {
      const n = Math.max(1, Math.min(12, parseInt(slots.value || "6", 10)));
      const data = await fetch(`/api/orchestrate/plan?slots=${n}`).then((r) => r.json());
      const plan = data.plan || [];
      if (!plan.length) { list.innerHTML = `<p class="muted">没有可编排的授权任务</p>`; return; }
      const keep = new Set(data.run || []);
      list.innerHTML = plan.map((p, i) => {
        const on = keep.has(p.run_id);
        const clues = (p.clues || []).length
          ? `<div class="orch-clues">${p.clues.map((c) => `<span class="orch-clue">${esc(String(c).slice(0, 90))}</span>`).join("")}</div>`
          : "";
        return `<article class="orch-row ${on ? "on" : "off"}">
          <div class="orch-head">
            <span class="orch-rank">${i + 1}</span>
            <span class="orch-score">${p.score}</span>
            <strong>${esc(p.project || "")}</strong>
            <span class="tag">${esc(p.surface)}</span>
            <span class="tag">${esc(p.coverage || "")}</span>
            <span class="orch-state">${on ? "投入" : "暂停"}</span>
            <span class="muted">run ${p.run_id}</span>
          </div>
          <ul class="orch-reasons">${(p.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
          ${clues}
        </article>`;
      }).join("");
    } catch (err) {
      list.innerHTML = `<p class="error">评估失败：${esc(String(err))}</p>`;
    }
  };
  document.getElementById("orch-preview").onclick = load;
  document.getElementById("orch-apply").onclick = async () => {
    const n = Math.max(1, Math.min(12, parseInt(slots.value || "6", 10)));
    if (!confirm(`按当前评分执行：启动前 ${n} 个、暂停其余，并下发定向指令？`)) return;
    list.innerHTML = `<p class="muted">执行中…</p>`;
    try {
      const res = await fetch(`/api/orchestrate/apply?slots=${n}`, {method: "POST"}).then((r) => r.json());
      alert(`已启动 ${res.started.length} 个，已暂停 ${res.paused.length} 个，已下发指令 ${res.guided.length} 个`);
      await load();
    } catch (err) {
      alert("执行失败：" + err);
    }
  };
  load();
}

function renderAgentsPage(params) {
  const allRuns = [...(BOARD.web ? BOARD.web.items : []), ...(BOARD.desktop ? BOARD.desktop.items : [])]
    .filter((item) => ["imported", "paused", "failed"].includes(item.status));
  const preRun = params.run || "";
  const options = allRuns.map((item) =>
    `<option value="${item.workflow}|${item.run_id}" ${String(item.run_id) === String(preRun) ? "selected" : ""}>
      [${item.workflow === "web" ? "Web" : "客户端"}] ${esc(item.project)} · ${esc(item.asset)}（${item.status}）</option>`).join("");
  return `<section class="agents-page">
    <div class="page-head">
      <div><p class="eyebrow"><a href="#/home">主页</a> / Agent 组编排</p>
        <h1>Agent 组并发</h1>
        <p class="sub">按<b>功能点</b>组队：勾选功能点即生成组（一个功能点一组）。功能点随链目录动态增删；
        编制由平台结构化锁定，提示词只负责触发。覆盖链/发现/证据共享落库，发现 ID 按组隔离。</p></div>
    </div>
    <section class="card"><div class="card-head"><h2>目标任务</h2>
        <span class="muted">仅列出可启动状态（已导入/已暂停/已失败）</span></div>
      <div class="inline-form"><select id="agents-run" class="mini-select">${options || "<option value=''>无可启动任务</option>"}</select></div>
    </section>
    <section class="card"><div class="card-head"><h2>功能点目录</h2>
        <span class="muted">勾选即组队；每行模式/停止条件/预算可调；自定义功能点随链落库</span></div>
      <div id="fp-catalog" class="fp-catalog"><p class="muted">加载中…</p></div>
      <div class="inline-form" style="margin-top:8px">
        <input type="text" id="fp-custom" class="mini-input" placeholder="自定义功能点（=新链名，如 auth_bypass）">
        <button type="button" class="btn ghost mini" id="fp-add">添加功能点</button>
      </div>
    </section>
    <section class="card"><div class="card-head"><h2>生成的编制</h2>
        <span class="muted mini" id="fp-gen-note">勾选功能点后自动生成</span></div>
      <div id="fp-groups" class="group-grid"><p class="muted mini">暂无</p></div>
    </section>
    <div class="agents-launch">
      <button class="btn" id="agents-launch">🚀 启动组并发</button>
      <span class="muted mini" id="agents-launch-note">并发上限 4 组；active 验证组内仍串行（反误报纪律）；组预算独立，单组超支不影响别组</span>
    </div>
  </section>`;
}

const GROUP_ALIAS = {
  "打点": ["__recon__"], "侦察": ["__recon__"],
  "越权": ["越权"], "接管": ["越权"], "横向": ["越权"],
  "ssrf": ["ssrf"], "sql": ["sql"], "注入": ["sql"],
  "rce": ["command_execution"], "命令执行": ["command_execution"],
  "反序列化": ["deserialization_jndi"], "jndi": ["deserialization_jndi"],
  "ssti": ["ssti"], "模板注入": ["ssti"], "上传": ["upload_parser"],
  "二阶段": ["second_stage_execution"], "竞态": ["race_condition"],
};

// 解析「启动 N 个 agent 组（功能点…）」类指令 → 结构化编制；非指令返回 null
function parseGroupCommand(text, catalog) {
  const lower = text.toLowerCase();
  const isCmd = (lower.includes("agent") && lower.includes("组")) ||
    lower.includes("组并发") ||
    (lower.includes("并发") && lower.includes("组") && (lower.includes("启动") || lower.includes("开")));
  if (!isCmd) return null;
  const countMatch = text.match(/(\d+)\s*个/);
  const count = countMatch ? Math.max(1, Math.min(parseInt(countMatch[1], 10), 4)) : null;
  const picked = [];
  const push = (key) => {
    const point = catalog.find((item) => item.key === key);
    if (point && !picked.some((item) => item.key === key)) picked.push(point);
  };
  catalog.forEach((point) => {
    if (point.key === "__recon__") {
      if (lower.includes("打点") || lower.includes("侦察")) push("__recon__");
      return;
    }
    for (const alias of Object.keys(GROUP_ALIAS)) {
      if (lower.includes(alias) && GROUP_ALIAS[alias].includes(point.key)) { push(point.key); return; }
    }
    if (lower.includes(point.key.toLowerCase())) push(point.key);
  });
  const ordered = picked.length ? picked : catalog.slice();
  const final = ordered.slice(0, count || ordered.length);
  return {groups: final, count: count || final.length, mentioned: picked.length > 0};
}

// 定义编制并并发拉起；打点组 chains 传 null 由后端补全为全部链
async function launchGroupCommand(runId, groups) {
  const allChains = (window.__fpCatalog || []).filter((point) => point.key !== "__recon__")
    .map((point) => point.key);
  const normalized = groups.map((group) => {
    const isRecon = group.key === "__recon__" || group.chains === "ALL";
    return {
      name: group.name || (isRecon ? "打点组" : String(group.key).toUpperCase() + " 组"),
      chains: isRecon ? allChains : (group.chains || [group.key]),
      mode: group.mode, stop_condition: group.stop_condition, budget: group.budget};
  });
  const define = await fetch(`/api/runs/${runId}/groups`, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({groups: normalized}),
  });
  if (!define.ok) {
    const detail = (await define.json()).detail;
    throw new Error(typeof detail === "string" ? detail : "编制定义失败：" + JSON.stringify(detail));
  }
  const launch = await fetch(`/api/runs/${runId}/groups/launch`, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({max_iters: 3, max_rounds: 4}),
  });
  const body = await launch.json();
  if (!launch.ok) throw new Error(typeof body.detail === "string" ? body.detail : "启动失败：" + JSON.stringify(body.detail));
  const summary = normalized.map((group) =>
    `${group.name}（${group.chains === allChains ? "全链侦察" : group.chains.join("/")}）`).join("；");
  return {lanes: body.lanes || [], summary};
}

async function bindAgentsPage(params) {
  const launchBtn = document.querySelector("#agents-launch");
  if (!launchBtn) return;
  catalog = [];
  window.__fpCatalog = catalog;
  const catHost = document.querySelector("#fp-catalog");
  const genHost = document.querySelector("#fp-groups");
  let lastGroups = [];

  const renderCatalog = () => {
    catHost.innerHTML = catalog.map((point, index) => `
      <div class="fp-row" data-key="${esc(point.key)}">
        <label class="check-row"><input type="checkbox" class="fp-check" data-index="${index}">
          <strong>${esc(point.label)}</strong></label>
        <span class="muted mini">${esc(point.desc || "")}</span>
        <span class="fp-ops">
          <select class="mini-select fp-mode" data-index="${index}">
            <option value="both" ${point.mode === "both" ? "selected" : ""}>侦察+验证</option>
            <option value="recon" ${point.mode === "recon" ? "selected" : ""}>仅侦察</option>
          </select>
          <select class="mini-select fp-stop" data-index="${index}">
            <option value="budget_or_done" ${point.stop_condition === "budget_or_done" ? "selected" : ""}>预算/完成收兵</option>
            <option value="recon_done" ${point.stop_condition === "recon_done" ? "selected" : ""}>一轮侦察即收兵</option>
          </select>
          <input type="number" class="mini-input fp-budget" data-index="${index}" value="${point.budget}" min="2000" step="1000" title="组预算 tok">
        </span>
      </div>`).join("");
    catHost.querySelectorAll(".fp-check").forEach((box) => box.onchange = renderGroups);
    catHost.querySelectorAll(".fp-mode, .fp-stop, .fp-budget").forEach((input) => input.onchange = () => {
      const index = Number(input.dataset.index);
      if (input.classList.contains("fp-mode")) catalog[index].mode = input.value;
      if (input.classList.contains("fp-stop")) catalog[index].stop_condition = input.value;
      if (input.classList.contains("fp-budget")) catalog[index].budget = parseInt(input.value, 10) || catalog[index].budget;
      renderGroups();
    });
  };

  const renderGroups = () => {
    const selected = catalog.filter((point, index) =>
      catHost.querySelector(`.fp-check[data-index="${index}"]`)?.checked);
    if (!selected.length) {
      genHost.innerHTML = `<p class="muted mini">暂无</p>`;
      document.querySelector("#fp-gen-note").textContent = "勾选功能点后自动生成";
      lastGroups = [];
      return;
    }
    const groups = [];
    const recon = selected.find((point) => point.key === "__recon__");
    if (recon) groups.push({...recon, name: "打点组", chains: "ALL"});
    selected.filter((point) => point.key !== "__recon__").forEach((point) => {
      groups.push({...point, name: point.key === "越权" ? "越权组" : point.key.toUpperCase() + " 组",
                   chains: [point.key]});
    });
    genHost.innerHTML = groups.map((group) => `
      <div class="group-card">
        <div class="group-card-head"><strong>${esc(group.name)}</strong>
          <span class="badge">${group.mode === "recon" ? "仅侦察" : "侦察+验证"}</span></div>
        <div class="group-meta"><span class="muted mini">收兵</span>
          <span>${group.stop_condition === "recon_done" ? "一轮侦察即收兵" : "预算/完成即收兵"}</span>
          <span class="muted mini">预算</span><strong>${group.budget} tok</strong></div>
        <div class="group-chains">${group.chains === "ALL" ? `<span class="badge">全部链（recon）</span>`
          : group.chains.map((chain) => `<span class="badge">${esc(chain)}</span>`).join("")}</div>
      </div>`).join("");
    document.querySelector("#fp-gen-note").textContent = `将并发 ${groups.length} 组`;
    lastGroups = groups;
  };

  const loadCatalog = async () => {
    try {
      const data = await fetch("/api/function-points").then((r) => r.json());
      catalog = data.function_points || [];
      window.__fpCatalog = catalog;
    } catch (error) { catalog = []; }
    renderCatalog();
    renderGroups();
  };

  document.querySelector("#fp-add").onclick = async () => {
    const input = document.querySelector("#fp-custom");
    const name = (input.value || "").trim();
    if (!name) return cptfAlert("先填功能点（链）名");
    const response = await fetch("/api/chains", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name}),
    });
    if (!response.ok) return cptfAlert((await response.json()).detail || "添加失败");
    input.value = "";
    await loadCatalog();
  };

  launchBtn.onclick = async () => {
    const select = document.querySelector("#agents-run");
    if (!select || !select.value) return cptfAlert("先选择目标任务");
    if (!lastGroups.length) return cptfAlert("先勾选功能点生成编制");
    const [workflow, runId] = select.value.split("|");
    const define = await fetch(`/api/runs/${runId}/groups`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({groups: lastGroups.map((group) => ({
        name: group.name,
        chains: group.chains === "ALL"
          ? catalog.filter((point) => point.key !== "__recon__").map((point) => point.key)
          : group.chains,
        mode: group.mode, stop_condition: group.stop_condition, budget: group.budget}))}),
    });
    if (!define.ok) return cptfAlert((await define.json()).detail || "编制定义失败");
    const launch = await fetch(`/api/runs/${runId}/groups/launch`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({max_iters: 3, max_rounds: 4}),
    });
    const body = await launch.json();
    if (!launch.ok) return cptfAlert(body.detail || "启动失败");
    cptfAlert(`组并发已启动：${body.lanes.length} 条 lane 并行`);
    BOARD = await fetch("/api/board").then((r) => r.json());
    location.hash = `#/${workflow}/run/${runId}`;
    render();
  };

  await loadCatalog();
  renderGroups();
}

/* ---------- 左侧工具入口（MCP + 内置 skill） ---------- */
const MCP_STATUS = {
  connected: ["已连接", "ok"], disconnected: ["未连接", "offline"], error: ["失败", "high"],
};
const SCOPE_LABEL = {global: "全局", web: "Web", desktop: "客户端"};
const TRANSPORT_LABEL = {stdio: "stdio 进程", sse: "SSE 端点", http: "HTTP 端点"};

function mcpMini(kind, server) {
  const isScript = server.kind === "script";
  const isBuiltin = server.kind === "builtin";
  const badge = isBuiltin
    ? `<span class="kind-badge script">内置</span>`
    : isScript
    ? `<span class="kind-badge script">脚本</span>`
    : `<span class="kind-badge mcp">MCP</span>`;
  const count = (isScript && !isBuiltin) ? "" : `<span class="tool-count" title="${server.tool_count || 0} 个工具">${server.tool_count || 0}</span>`;
  return `<div class="mcp-mini" data-mcp-open="${server.id}" title="${esc(server.detail || "")}">
    <span class="dot ${server.status}"></span>
    <span class="name">${esc(server.name)}</span>
    ${badge}${count}
  </div>`;
}

async function loadSidebarMcp(page) {
  let servers = [];
  try { servers = await fetch("/api/mcp").then((response) => response.json()); } catch (e) { servers = []; }
  const mcpOnly = servers.filter((s) => s.kind !== "script");
  const enabled = mcpOnly.filter((s) => s.enabled).length;
  const toolTotal = servers.reduce((sum, s) => sum + (s.tool_count || 0), 0);
  const counter = document.querySelector("#mcp-count");
  if (counter) {
    const total = servers.reduce((sum, s) => sum + (s.tool_count || 0), 0);
    counter.textContent = `${enabled}/${mcpOnly.length} · ${total} 工具`;
    counter.title = `${servers.length} 个入口 / ${total} 个工具`;
  }

  // 标题右侧的小按钮：添加 / 导入
  const title = counter ? counter.parentElement : null;
  if (title && !title.querySelector(".mcp-actions")) {
    title.insertAdjacentHTML("beforeend",
      `<span class="mcp-actions"><button class="mini-btn" id="mcp-add" title="添加工具入口">＋</button>
       <button class="mini-btn" id="mcp-import" title="导入 MCP 配置">⇩</button></span>`);
    document.querySelector("#mcp-add").onclick = () => openMcpEditor(null, page);
    document.querySelector("#mcp-import").onclick = () => openMcpImport(page);
  }

  const groups = ["global", "desktop", "web"].map((scope) => ({
    scope,
    items: servers.filter((s) => (s.scope || s.workflow) === scope),
  })).filter((group) => group.items.length);
  document.querySelector("#sidebar-mcp").innerHTML = groups.length
    ? groups.map((group) => `<div class="mcp-group">
        <div class="mcp-group-title">${SCOPE_LABEL[group.scope] || group.scope}</div>
        ${group.items.map((server) => mcpMini(server.workflow, server)).join("")}
      </div>`).join("")
    : `<div class="mcp-empty">还没有工具入口，点标题右侧 ＋ 添加</div>`;

  document.querySelectorAll("[data-mcp-open]").forEach((row) => row.onclick = () =>
    openToolDialog(Number(row.dataset.mcpOpen), page));
}

function toolCountLabel(servers) {
  const total = servers.reduce((sum, s) => sum + (s.tool_count || 0), 0);
  return `${servers.length} 入口 · ${total} 工具`;
}

async function openToolDialog(serverId, page) {
  const servers = await fetch("/api/mcp").then((response) => response.json());
  const server = servers.find((item) => item.id === serverId);
  if (!server) return;
  const isScript = server.kind === "script";
  const isBuiltin = server.kind === "builtin";
  const kindLabel = isBuiltin ? "内置工具" : isScript ? "脚本形态" : "MCP";
  const dialog = document.createElement("dialog");
  dialog.className = "modal tool-modal";
  dialog.innerHTML = `<div class="modal-body">
    <div class="modal-head">
      <h2>${esc(server.name)}
        <span class="kind-badge ${isScript || isBuiltin ? "script" : "mcp"}">${kindLabel}</span>
        <span class="kind-badge mcp">${SCOPE_LABEL[server.scope] || server.scope || ""}</span></h2>
      <p class="muted">${esc(server.detail || "")}</p>
    </div>
    <div class="tool-meta">
      <span>状态：${(MCP_STATUS[server.status] || ["未知"])[0]}</span>
      <span>工具数：${server.tool_count || 0}</span>
      ${isScript || isBuiltin ? `<span>skill：${esc(server.skill || "")}</span>`
                 : `<span>传输：${TRANSPORT_LABEL[server.transport] || server.transport}</span>`}
    </div>
    ${server.command ? `<pre class="tool-cmd">${esc(server.command)}</pre>` : ""}
    ${server.endpoint ? `<pre class="tool-cmd">${esc(server.endpoint)}</pre>` : ""}
    <div class="tool-list" id="tool-list">${(server.tools || []).length
      ? server.tools.map((t) => `<div class="tool-row"><code>${esc(t.name)}</code><span>${esc(t.description || "")}</span></div>`).join("")
      : `<div class="mcp-empty">还没有工具清单，点「探活」拉一次。</div>`}</div>
    <div class="modal-actions">
      <button class="btn ghost" data-close-dialog>关闭</button>
      ${isScript || isBuiltin ? `<button class="btn ghost" data-probe>探活</button>` : `<button class="btn ghost" data-edit>编辑</button>
      <button class="btn ghost danger" data-delete>删除</button>
      <button class="btn ghost" data-probe>真握手探活</button>`}
      <button class="btn" data-toggle>${server.enabled ? "断开" : "启用"}</button>
    </div>
  </div>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.querySelector("[data-close-dialog]").onclick = () => dialog.close();
  dialog.addEventListener("close", () => dialog.remove());

  const probeBtn = dialog.querySelector("[data-probe]");
  if (probeBtn) probeBtn.onclick = async () => {
    probeBtn.disabled = true;
    probeBtn.textContent = "握手…";
    const response = await fetch(`/api/mcp/${server.id}/probe`);
    const data = await response.json();
    const list = dialog.querySelector("#tool-list");
    list.innerHTML = (data.tools || []).length
      ? data.tools.map((t) => `<div class="tool-row"><code>${esc(t.name)}</code><span>${esc(t.description || "")}</span></div>`).join("")
      : `<div class="mcp-empty">${esc(data.detail || "没有工具")}</div>`;
    dialog.querySelector(".tool-meta").insertAdjacentHTML("beforeend", `<span>最近：${esc(data.detail || "")}</span>`);
    probeBtn.disabled = false;
    probeBtn.textContent = "再探一次";
    loadSidebarMcp(page);
  };
  dialog.querySelector("[data-toggle]").onclick = async () => {
    const response = await fetch(`/api/mcp/${server.id}/toggle?enabled=${server.enabled ? "false" : "true"}`, {method: "POST"});
    if (!response.ok) return cptfAlert((await response.json()).detail);
    dialog.close();
    loadSidebarMcp(page);
  };
  const editBtn = dialog.querySelector("[data-edit]");
  if (editBtn) editBtn.onclick = () => { dialog.close(); openMcpEditor(server, page); };
  const delBtn = dialog.querySelector("[data-delete]");
  if (delBtn) delBtn.onclick = async () => {
    if (!await cptfConfirm(`删除「${server.name}」？只删这条配置，不动 Burp/浏览器本体。`)) return;
    const response = await fetch(`/api/mcp/${server.id}`, {method: "DELETE"});
    if (!response.ok) return cptfAlert((await response.json()).detail);
    dialog.close();
    loadSidebarMcp(page);
  };
}

function openMcpEditor(server, page) {
  const isNew = !server;
  const data = server || {name: "", scope: "web", transport: "stdio", command: "", endpoint: "", env: {}};
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body" id="mcp-editor-form">
    <div class="modal-head">
      <h2>${isNew ? "添加工具入口" : "编辑 " + esc(data.name)}</h2>
      <p class="muted">stdio 填启动命令（支持 {node} {python} {root} 占位符）；SSE / HTTP 填端点地址。</p>
    </div>
    <div class="form-grid">
      <label>名称<input name="name" type="text" required value="${esc(data.name)}" placeholder="例如 Burp MCP"></label>
      <label>归属
        <select name="scope">
          <option value="global" ${data.scope === "global" ? "selected" : ""}>全局（两条工作流共用）</option>
          <option value="web" ${data.scope === "web" ? "selected" : ""}>Web</option>
          <option value="desktop" ${data.scope === "desktop" ? "selected" : ""}>客户端</option>
        </select>
      </label>
      <label>传输
        <select name="transport">
          <option value="stdio" ${data.transport === "stdio" ? "selected" : ""}>stdio（本地进程）</option>
          <option value="sse" ${data.transport === "sse" ? "selected" : ""}>SSE（HTTP+SSE）</option>
          <option value="http" ${data.transport === "http" ? "selected" : ""}>HTTP（streamable）</option>
        </select>
      </label>
      <label>工作流默认挂载
        <select name="workflow">
          <option value="web" ${(data.workflow || "web") === "web" ? "selected" : ""}>Web</option>
          <option value="desktop" ${data.workflow === "desktop" ? "selected" : ""}>客户端</option>
        </select>
      </label>
      <label class="full">启动命令（stdio）
        <input name="command" type="text" value="${esc(data.command || "")}" placeholder='{node} "{root}/mcp-servers/cdp_mcp_server.js"'></label>
      <label class="full">端点地址（sse / http）
        <input name="endpoint" type="text" value="${esc(data.endpoint || "")}" placeholder="http://127.0.0.1:9876"></label>
      <label class="full">环境变量（JSON）
        <textarea name="env" placeholder='{"CDP_PORT": "9222"}'></textarea></label>
    </div>
    <p class="modal-msg" id="mcp-editor-msg"></p>
    <div class="modal-actions">
      <button class="btn ghost" value="cancel" formnovalidate>取消</button>
      <button class="btn" value="save">${isNew ? "添加" : "保存"}</button>
    </div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.querySelector("[name=env]").value = JSON.stringify(data.env || {}, null, 1);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("#mcp-editor-form").onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    const msg = dialog.querySelector("#mcp-editor-msg");
    let env = {};
    try {
      env = form.env.value.trim() ? JSON.parse(form.env.value) : {};
    } catch (error) {
      msg.textContent = "环境变量不是合法 JSON";
      return;
    }
    const payload = {
      name: form.name.value.trim(), scope: form.scope.value,
      transport: form.transport.value, workflow: form.workflow.value,
      command: form.command.value.trim(), endpoint: form.endpoint.value.trim(), env,
    };
    const response = await fetch(isNew ? "/api/mcp" : `/api/mcp/${server.id}`, {
      method: isNew ? "POST" : "PUT",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
    });
    if (!response.ok) { msg.textContent = (await response.json()).detail || "保存失败"; return; }
    dialog.close();
    loadSidebarMcp(page);
    if (!isNew) cptfAlert("已保存。状态已重置，点该入口的「真握手探活」重新连。");
  };
}

function openMcpImport(page) {
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body" id="mcp-import-form">
    <div class="modal-head">
      <h2>导入 MCP 配置</h2>
      <p class="muted">直接粘 Claude / Cursor 的 mcpServers 片段，或单个 <code>{"url": "http://127.0.0.1:9876", "type": "sse"}</code>。同名覆盖。</p>
    </div>
    <div class="form-grid">
      <label>归属
        <select name="scope">
          <option value="global">全局（两条工作流共用）</option>
          <option value="web" selected>Web</option>
          <option value="desktop">客户端</option>
        </select>
      </label>
      <label>工作流默认挂载
        <select name="workflow"><option value="web" selected>Web</option><option value="desktop">客户端</option></select>
      </label>
      <label class="full">JSON
        <textarea name="payload" placeholder='{"mcpServers": {"Burp MCP": {"url": "http://127.0.0.1:9876", "type": "sse"}}}'></textarea>
      </label>
    </div>
    <p class="modal-msg" id="mcp-import-msg"></p>
    <div class="modal-actions">
      <button class="btn ghost" value="cancel" formnovalidate>取消</button>
      <button class="btn" value="save">导入</button>
    </div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("#mcp-import-form").onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    const msg = dialog.querySelector("#mcp-import-msg");
    let parsed;
    try {
      parsed = JSON.parse(form.payload.value);
    } catch (error) {
      msg.textContent = "JSON 解析失败";
      return;
    }
    const servers = parsed.mcpServers || parsed.servers || parsed;
    if (typeof servers !== "object" || Array.isArray(servers)) {
      msg.textContent = "需要一个对象：{名字: {command/args 或 url}}";
      return;
    }
    const response = await fetch("/api/mcp/import", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({servers, scope: form.scope.value, workflow: form.workflow.value}),
    });
    const data = await response.json();
    if (!response.ok) { msg.textContent = data.detail || "导入失败"; return; }
    dialog.close();
    loadSidebarMcp(page);
    cptfAlert(`导入完成：新增 ${data.created}，覆盖 ${data.updated}` +
      ((data.skipped || []).length ? `\n跳过：\n${data.skipped.join("\n")}` : ""));
  };
}

/* ---------- 工作流面板 ---------- */
async function bindWorkflowPanels(kind) {
  const settings = await fetch("/api/settings").then((response) => response.json());
  const root = document.querySelector("#report-root");
  if (root) root.value = settings.report_root;

  const form = document.querySelector("#mcp-form");
  if (form) form.onsubmit = async (event) => {
    event.preventDefault();
    const data = new FormData(event.target);
    const body = {name: data.get("name"), workflow: kind, transport: data.get("transport"),
                  command: data.get("command"), endpoint: data.get("endpoint")};
    const response = await fetch("/api/mcp", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!response.ok) return cptfAlert((await response.json()).detail);
    event.target.reset();
    loadSidebarMcp(kind);
  };

  const reportForm = document.querySelector("#report-form");
  if (reportForm) reportForm.onsubmit = async (event) => {
    event.preventDefault();
    const path = new FormData(event.target).get("path");
    const response = await fetch("/api/settings/report-root", {method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({path})});
    if (!response.ok) return cptfAlert((await response.json()).detail);
    bindWorkflowPanels(kind);
  };
}

const EVENT_LABELS = {
  reasoning: "推理", coverage: "覆盖更新", approval: "审批请求",
  approval_decision: "审批决定", guidance: "人工调教", chat: "模型对话",
  resume: "恢复执行", stop: "停止", pause: "暂停", rollback: "回滚",
  auto_queued: "自动挖掘已启动", auto_start: "自动挖掘开始", auto_paused: "自动暂停",
  llm_start: "模型思考", llm: "模型返回", tool_call: "命令下发", tool_result: "命令结果",
  intent: "意图分派", intent_mapped: "意图映射", fact: "事实记录", evidence: "证据落盘",
  finding: "发现", finding_verify: "发现复核", hypothesis: "假设", hypothesis_update: "假设更新",
  todolist: "待办清单", context_rotated: "上下文轮换", artifacts: "产物落点",
  lane_done: "分组收兵", lane_blocked: "分组阻塞", model_switched: "模型切换",
  skill: "技能执行", error: "异常", toolchain: "工具链", auto_approve: "全放行",
};
const COV_CLASS = {"未覆盖": "none", "无入口": "none", "VERIFYING": "verify", "OOB-PARTIAL": "verify", "HIT": "hit", "MISS": "miss"};
const ICON = {
  pause: "<svg viewBox='0 0 24 24' width='16' height='16'><rect x='6' y='5' width='4' height='14' rx='1'/><rect x='14' y='5' width='4' height='14' rx='1'/></svg>",
  play: "<svg viewBox='0 0 24 24' width='16' height='16'><path d='M7 5l12 7-12 7z'/></svg>",
  stop: "<svg viewBox='0 0 24 24' width='16' height='16'><rect x='6' y='6' width='12' height='12' rx='2'/></svg>",
  rollback: "<svg viewBox='0 0 24 24' width='16' height='16' fill='none' stroke='currentColor' stroke-width='2'><path d='M9 14L4 9l5-5'/><path d='M4 9h11a5 5 0 0 1 0 10h-3'/></svg>",
  attach: "<svg viewBox='0 0 24 24' width='18' height='18' fill='none' stroke='currentColor' stroke-width='2'><path d='M21 11.5l-8.5 8.5a5 5 0 0 1-7-7l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7L10 18'/></svg>",
  send: "<svg viewBox='0 0 24 24' width='18' height='18'><path d='M4 11l15-7-7 15-2-6z'/></svg>",
};

function eventDetail(event) {
  const p = event.payload || {};
  if (event.kind === "reasoning") {
    return `<h4>${esc(p.stage || event.step || "推理")}</h4>
      <p class="thought">${esc(p.thought || "")}</p>
      ${p.action ? `<p class="meta">动作：${esc(p.action)}</p>` : ""}
      ${p.result ? `<p class="meta">结果：${esc(p.result)}</p>` : ""}
      ${p.finding_ref ? `<p class="meta">关联发现：${esc(p.finding_ref)}</p>` : ""}`;
  }
  if (event.kind === "coverage") {
    return `<h4>覆盖链更新</h4><p class="meta">${esc(CHAINS[event.step] || event.step)} → ${esc(p.state || "")}</p>
      ${p.evidence_ref ? `<p class="meta">证据：${esc(p.evidence_ref)}</p>` : ""}`;
  }
  if (event.kind === "approval") {
    return `<h4>工具审批</h4><p class="meta">${esc(event.step)} · ${esc(p.target || "")}</p>
      <p class="meta">${p.decision === "pending" ? "等待人工确认" : esc(p.decision)}</p>`;
  }
  if (event.kind === "approval_decision") {
    return `<h4>审批决定</h4><p class="meta">${esc(event.step)} · ${p.decision === "approved" ? "已放行" : "已拒绝"}</p>
      <p class="meta">${esc(p.operator || "")}${p.reason ? " · " + esc(p.reason) : ""}</p>`;
  }
  if (event.kind === "chat") {
    return `<h4>历史模型调用</h4><p class="meta">${esc(p.provider || "")} · ${esc(p.model || "")}（该步发生时的模型）</p>`;
  }
  if (event.kind === "rollback") {
    return `<h4>回滚</h4><p class="meta">从执行 #${esc(String(p.from_run || ""))} 回滚到步骤 ${esc(String(p.to_seq ?? ""))}</p>`;
  }
  return `<h4>${EVENT_LABELS[event.kind] || esc(event.kind)}</h4><p class="meta">${esc(event.step || "")}</p>`;
}

function eventPreview(event) {
  const p = event.payload || {};
  if (event.kind === "reasoning") return (p.thought || "").slice(0, 120);
  if (event.kind === "coverage") return `${CHAINS[event.step] || event.step} → ${p.state || ""}`;
  if (event.kind === "approval") return `${event.step} · ${p.target || ""}`;
  if (event.kind === "approval_decision") return `${event.step} · ${p.decision || ""}`;
  return event.step || EVENT_LABELS[event.kind] || event.kind;
}

/* ---------- 深度思考面板 ----------
   数据全部来自事件流（后端埋点），不靠模型自述：
     llm_start / llm        → 每一步的耗时、输入输出 token、tok/s
     tool_call / tool_result → 执行了哪些命令、参数、结果摘要
     reasoning / fact       → 模型当时给出的判断
     artifacts              → 结束后的产物落点
*/
function collectThinkSteps(events) {
  const steps = [];
  let artifacts = null;
  let pendingStart = null;
  (events || []).slice().sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0)).forEach((event) => {
    const payload = event.payload || {};
    if (event.kind === "llm_start") {
      pendingStart = {stage: event.step || "worker", lane: payload.lane || "", model: payload.model || "",
                      startedAt: payload.at || "", ms: 0, prompt: 0, out: 0, tps: 0, tools: [], thoughts: [], done: false};
      steps.push(pendingStart);
    } else if (event.kind === "llm") {
      if (pendingStart) {
        pendingStart.ms = Number(payload.duration_ms) || 0;
        pendingStart.prompt = Number(payload.prompt_tokens) || 0;
        pendingStart.out = Number(payload.completion_tokens) || 0;
        pendingStart.tps = Number(payload.tokens_per_s) || 0;
        pendingStart.done = true;
      }
    } else if (event.kind === "tool_call") {
      if (pendingStart) pendingStart.tools.push({name: event.step, args: payload.arguments || {}, ok: payload.ok});
    } else if (event.kind === "tool_result") {
      if (pendingStart && pendingStart.tools.length) {
        const last = pendingStart.tools[pendingStart.tools.length - 1];
        last.result = Object.entries(payload)
          .filter(([key]) => !["arguments", "ok"].includes(key))
          .map(([key, value]) => `${key}=${typeof value === "object" ? JSON.stringify(value) : value}`)
          .join(" · ").slice(0, 220);
      }
    } else if (event.kind === "reasoning" || event.kind === "fact") {
      const text = String(payload.thought || "").trim();
      if (pendingStart && text) pendingStart.thoughts.push(text.slice(0, 280));
    } else if (event.kind === "artifacts") {
      artifacts = payload;
    }
  });
  return {steps, artifacts};
}

function wfFlowHtml(detail, running) {
  // 交给独立组件：当前挖掘面 + 思考/命令过程 + 事件轨（零依赖、可单测）。
  return cptfLiveFlowHtml(detail, RUN_GROUPS, running);
}

function thinkSlicesByTurn(events) {
  const sorted = (events || []).slice().sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
  const slices = [];
  let buf = [];
  sorted.forEach((event) => {
    if (event.kind === "chat" || event.kind === "guidance") {
      if (buf.length) slices.push(buf);
      buf = [];
    } else buf.push(event);
  });
  if (buf.length) slices.push(buf);
  return slices;
}

function htmlThinkStep(step, running) {
  const head = `<span class="think-stage ${step.stage}">${step.stage === "planner" ? "规划" : "执行"}</span>
    ${step.lane ? `<span class="lane-tag">${esc(step.lane)}</span>` : ""}
    <span class="think-meta">${step.done
      ? `${(step.ms / 1000).toFixed(1)}s · 输入 ${fmtShort(step.prompt)} → 输出 ${step.out} tok · ${step.tps} tok/s`
      : `<span class="tick" data-tick="${esc(step.startedAt)}">执行中…</span>${cptfWaitHtml({compact: true})}`}</span>`;
  const thoughts = step.thoughts.length
    ? `<div class="think-why">${step.thoughts.map((text) => `<p>${esc(text)}</p>`).join("")}</div>` : "";
  const tools = step.tools.length
    ? step.tools.map((tool) => `<details class="think-cmd" ${running && !step.done ? "open" : ""}>
        <summary><code>${esc(tool.name)}</code>
          ${tool.ok === false ? `<span class="tag bad">被拒</span>` : `<span class="tag ok">已执行</span>`}
          <span class="tool-args">${esc(compactArgs(tool.args))}</span></summary>
        ${tool.result ? `<div class="think-cmd-body"><span class="tool-result">${esc(tool.result)}</span></div>` : ""}
      </details>`).join("")
    : "";
  return `<div class="think-step">${head}${thoughts}${tools}</div>`;
}

function htmlMsgThink(steps, opts = {}) {
  const list = steps || [];
  if (!list.length && !opts.pending) {
    return `<details class="msg-think">
      <summary><span class="think-title">深度思考</span>
        <span class="think-toggle">展开</span>
        <span class="think-stats">${esc(opts.stats || "本轮对话")}</span></summary>
      <div class="think-body"><p class="muted mini">${esc(opts.empty || "本轮已回复。没有工具调用时，这里记录这一次对话。")}</p></div>
    </details>`;
  }
  const running = !!opts.pending || list.some((step) => !step.done);
  const totalMs = list.reduce((sum, step) => sum + (Number(step.ms) || 0), 0);
  const totalOut = list.reduce((sum, step) => sum + (Number(step.out) || 0), 0);
  const stats = opts.stats
    || (list.length
      ? `${list.length} 步 · ${(totalMs / 1000).toFixed(1)}s${totalOut ? " · 输出 " + totalOut + " tok" : ""}`
      : "执行中…");
  const body = opts.pending && !list.length
    ? cptfWaitHtml({label: "正在推理", tips: opts.tips || [], compact: true})
    : list.map((step) => htmlThinkStep(step, running)).join("");
  return `<details class="msg-think" ${running ? "open" : ""}>
    <summary><span class="think-title">深度思考</span>
      <span class="think-toggle">展开</span>
      <span class="think-stats">${esc(stats)}</span>
      ${running ? `<span class="live-dot" title="执行中"></span>` : ""}</summary>
    <div class="think-body">${body}</div>
  </details>`;
}

function htmlHomeThink(item, prev) {
  if (!item || item.role === "user") return "";
  const usage = item.usage || item.meta || {};
  const ms = Number(usage.duration_ms || usage.ms || 0)
    || (item.at && prev && prev.at ? Math.max(0, Date.parse(item.at) - Date.parse(prev.at)) : 0);
  const prompt = Number(usage.prompt_tokens || usage.prompt || 0);
  const out = Number(usage.completion_tokens || usage.completion || 0);
  const tps = Number(usage.tokens_per_s || usage.tps || 0);
  if (item.pending) return htmlMsgThink([], {pending: true});
  if (!ms && !prompt && !out) {
    return htmlMsgThink([{
      stage: "worker", lane: "", startedAt: "", ms: 0, prompt: 0, out: 0, tps: 0, done: true,
      tools: [], thoughts: ["本轮已生成回复。模型未返回用量明细时，只记录这一次对话。"],
    }], {stats: "本轮对话"});
  }
  const stats = `${(ms / 1000).toFixed(1)}s`
    + (prompt || out ? ` · 输入 ${fmtShort(prompt)} → 输出 ${out} tok` : "")
    + (tps ? ` · ${tps} tok/s` : "");
  return htmlMsgThink([{
    stage: "worker", lane: "", startedAt: item.at || "", ms, prompt, out, tps, done: true,
    tools: [], thoughts: [`主页对话本轮耗时 ${(ms / 1000).toFixed(1)} 秒。`],
  }], {stats});
}

function deepThinkPanel(events, detail) {
  const {steps} = collectThinkSteps(events || []);
  const running = detail && ["running", "blocked"].includes(detail.status);
  return htmlMsgThink(steps, {pending: running && steps.some((step) => !step.done)});
}

function compactArgs(args) {
  const entries = Object.entries(args || {});
  if (!entries.length) return "（无参数）";
  return entries.map(([key, value]) => {
    const text = typeof value === "object" ? JSON.stringify(value) : String(value);
    return `${key}=${text.length > 70 ? text.slice(0, 70) + "…" : text}`;
  }).join(" ");
}

/* 实时计时：模型调用进行中时，每 0.5s 刷新「执行中 X.Xs」 */
function startThinkTicker() {
  clearInterval(window.__thinkTicker);
  const tick = () => {
    document.querySelectorAll("[data-tick]").forEach((node) => {
      const started = Date.parse(node.dataset.tick || "");
      if (Number.isNaN(started)) { node.textContent = "执行中…"; return; }
      const seconds = Math.max(0, (Date.now() - started) / 1000);
      node.textContent = `执行中 ${seconds.toFixed(1)}s`;
    });
  };
  if (document.querySelector("[data-tick]")) {
    tick();
    window.__thinkTicker = setInterval(tick, 500);
  }
}

/* 产物路径点一下就复制 */
document.addEventListener("click", (event) => {
  const node = event.target.closest && event.target.closest(".artifact-path");
  if (!node) return;
  const text = node.textContent || "";
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      node.classList.add("copied");
      setTimeout(() => node.classList.remove("copied"), 900);
    }).catch(() => {});
  }
});

/* 对话复制：单条（data-copy）+ 整段（data-copy-thread） */
function threadToText(items) {
  return (items || []).map((item) => {
    const who = item.role === "user" || item.role === "human" ? "我" : "CPTF";
    return who + ": " + (item.content || "");
  }).join(String.fromCharCode(10) + String.fromCharCode(10));
}

async function writeClipboard(button, text) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (button) {
      const old = button.textContent;
      button.textContent = "已复制";
      button.classList.add("copied");
      setTimeout(() => { button.textContent = old; button.classList.remove("copied"); }, 1200);
    }
  } catch (error) {
    const area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
    if (button) { const old = button.textContent; button.textContent = "已复制";
      setTimeout(() => { button.textContent = old; }, 1200); }
  }
}

document.addEventListener("click", async (event) => {
  const stopBtn = event.target.closest && event.target.closest(".lane-stop");
  if (stopBtn) {
    const groupId = Number(stopBtn.dataset.group);
    if (!await cptfConfirm("停止该组？其余组继续。")) return;
    const response = await fetch(`/api/groups/${groupId}/stop`, {method: "POST"});
    if (!response.ok) return cptfAlert((await response.json()).detail || "停止失败");
    render();
    return;
  }
  const button = event.target.closest && event.target.closest("[data-copy]");
  if (!button) return;
  event.preventDefault();
  writeClipboard(button, button.dataset.copy || "");
});

function renderDrawer(detail, mode = "peek") {
  const events = (detail.events || []).slice().reverse();
  const chatEvents = events.filter((event) => ["chat", "guidance"].includes(event.kind));
  const taskEvents = events.filter((event) => !["chat", "guidance"].includes(event.kind));
  const taskList = taskEvents.length
    ? taskEvents.map((event) => {
        const preview = eventPreview(event);
        return `<li><button class="progress-item" data-seq="${event.seq}" title="${esc(preview)}">
          <span class="label">${EVENT_LABELS[event.kind] || esc(event.kind)}</span>
          ${event.payload?.lane ? `<span class="lane-tag">${esc(event.payload.lane)}</span>` : ""}
          <span class="step">${esc(CHAINS[event.step] || event.step || "")}</span>
        </button></li>`;
      }).join("")
    : `<li class="muted">暂无步骤</li>`;
  const latest = events[0];

  const humanMsgs = (detail.messages || []).filter((item) => item.role === "human");
  const historyRail = humanMsgs.length
    ? `<div class="hist-rail">
        <div class="hist-bars">${humanMsgs.map((_, index) => `<span class="hist-bar" data-jump="${index}"></span>`).join("")}</div>
        <div class="hist-pop"><h4>对话历史</h4><ol>${humanMsgs.map((item, index) =>
          `<li data-jump="${index}" title="${esc(item.content)}">${esc(item.content)}</li>`).join("")}</ol></div>
      </div>`
    : `<div class="hist-rail empty"><span class="muted">暂无对话</span></div>`;

  // 当前执行模型优先：切换模型后不应显示历史事件的旧模型
  const currentModel = (detail.frozen_profile && detail.frozen_profile.model)
    || (detail.frozen_profile && detail.frozen_profile.name) || "";
  const modelName = currentModel
    || (chatEvents.find((event) => event.kind === "chat")?.payload?.model) || "模型";
  const msgs = detail.messages || [];
  const lastHumanIndex = msgs.map((item) => item.role).lastIndexOf("human");
  const lastAssistantIndex = msgs.map((item) => item.role).lastIndexOf("assistant");
  const canInterrupt = ["running", "paused", "blocked"].includes(detail.status);
  const paused = detail.status === "paused";
  const running = detail.status === "running";
  const thinkSlices = thinkSlicesByTurn(detail.events || []);
  let thinkCursor = 0;
  let humanCursor = -1;
  const messages = msgs.length ? msgs.map((item, index) => {
    if (item.role === "human") {
      humanCursor += 1;
      const hid = humanCursor;
      const isLast = index === lastHumanIndex;
      return `<div class="msg user" data-hmsg="${hid}">
        <div class="msg-head"><span class="msg-time">${esc(fmtTime(item.at))}</span></div>
        <p>${esc(item.content)}</p>
        <div class="msg-actions">
          <button type="button" class="copy-btn" data-copy="${esc(item.content)}" title="复制本条">复制</button>
          <button type="button" class="icon-btn mini" data-msg-rollback="${index}" data-tip="从这里回滚">${ICON.rollback}</button>
          ${isLast ? `<button type="button" class="icon-btn mini" id="chat-pause" data-tip="${paused ? "继续" : "暂停"}" ${canInterrupt ? "" : "disabled"}>${paused ? ICON.play : ICON.pause}</button>
          <button type="button" class="icon-btn mini" id="chat-stop" data-tip="停止" ${canInterrupt ? "" : "disabled"}>${ICON.stop}</button>` : ""}
        </div>
      </div>`;
    }
    const slice = thinkSlices[thinkCursor++] || [];
    const {steps} = collectThinkSteps(slice);
    const pending = running && index === lastAssistantIndex;
    return `<div class="msg assistant">
      ${htmlMsgThink(steps, {pending})}
      <div class="msg-head"><span class="who">模型</span><span class="model-tag">${esc(modelName)}</span>
        <span class="msg-time">${esc(fmtTime(item.at))}</span>
        <button type="button" class="copy-btn" data-copy="${esc(item.content)}" title="复制本条">复制</button></div>
      <p>${esc(item.content)}</p>
    </div>`;
  }).join("") : "<p class='muted'>对这个项目说话，下面会出现这一轮的深度思考。</p>";
  const leftover = thinkSlices.slice(thinkCursor).flat();
  const leftoverThink = leftover.length ? htmlMsgThink(collectThinkSteps(leftover).steps, {pending: running}) : (running && !msgs.length ? htmlMsgThink([], {pending: true}) : "");
  const jumpRail = humanMsgs.length
    ? `<aside class="jump-rail" title="对话快速定位">
        ${humanMsgs.map((item, index) => `<button type="button" class="jump-dot" data-jump="${index}" title="${esc((item.content || "").slice(0, 80))}"></button>`).join("")}
      </aside>`
    : "";

  const coverage = Object.entries(CHAINS).map(([key, label]) => {
    const state = detail.coverage[key]?.state || "未覆盖";
    return `<div class="cov cov-${COV_CLASS[state] || "none"}"><span class="cov-dot"></span><span class="cov-name">${label}</span><span class="cov-state">${state}</span></div>`;
  }).join("");
  const findings = detail.findings.length
    ? detail.findings.map((item) => `<li class="finding sev-${esc(item.severity)}"><div class="finding-main"><strong>${esc(item.id)} ${esc(item.title || "未命名")}</strong></div>
        <span class="finding-tags">${badge(SEVERITY[item.severity] || esc(item.severity), item.severity)}${badge(FINDING_STATUS[item.status] || esc(item.status), "low")}</span></li>`).join("")
    : "<li class='finding empty-finding'>暂无发现</li>";
  const laneGroups = RUN_GROUPS.groups || [];
  const laneCards = laneGroups.length ? `<div class="lane-panel" id="lane-panel">
    <div class="lane-panel-head"><strong>Agent 组</strong><span class="muted mini">${laneGroups.length} 组并发 · 编制由 Agent 组页管理</span></div>
    ${laneGroups.map((group) => {
      const pct = Math.min(100, Math.round((group.tokens_used || 0) * 100 / (group.budget || 1)));
      const st = group.status === "running" ? '<span class="live-dot"></span>' : "";
      return `<div class="lane-card" data-group="${group.id}">
        <div class="lane-card-head"><strong>${esc(group.name)}</strong>${st}
          <span class="badge ${group.status === "running" ? "ok" : ""}">${group.status}</span>
          ${group.status === "running" ? `<button type="button" class="mini-btn lane-stop" data-group="${group.id}" title="停止本组">停</button>` : ""}
        </div>
        <div class="lane-budget"><div class="lane-budget-bar"><span style="width:${Math.min(pct, 100)}%"></span></div>
          <span class="muted mini">${group.tokens_used || 0} tok · ${group.rotation_count || 0} 次轮换</span></div>
        <div class="group-chains">${(group.chains || []).map((chain) => `<span class="badge">${esc(chain)}</span>`).join("")}</div>
      </div>`;
    }).join("")}
  </div>` : "";
  // 只有 running 才算「进行中」：blocked(待审批) / stopped / paused / failed 一律回初始态，按钮可点。
  const autoBusy = detail.status === "running";
  const autoDone = detail.status === "completed";
  const autoPaused = detail.status === "paused";
  const budget = detail.budget_used ? ` · token ${detail.budget_used}${detail.budget_limit ? "/" + detail.budget_limit : ""}` : "";
  const autoBar = `<div class="auto-bar">
      <button class="btn ${autoBusy ? "ghost" : ""}" id="auto-start" ${autoBusy || autoDone ? "disabled" : ""} title="${autoBusy ? "运行中，可点暂停/停止" : ""}">${autoBusy ? "自动挖掘进行中…" : autoPaused ? "继续挖掘" : "启动自动挖掘"}</button>
      ${autoDone ? `<button class="btn" id="bar-rollback" title="从当前状态新建一条续跑执行（原记录保留）">⟲ 回滚续跑</button>` : ""}
      ${autoBusy ? `<button class="btn ghost" id="bar-pause" title="暂停：保留进度，可继续">⏸ 暂停</button>
      <button class="btn ghost" id="bar-stop" title="停止：按钮回到初始态">⏹ 停止</button>` : ""}
      ${autoPaused ? `<button class="btn ghost" id="bar-resume" title="从暂停点继续">▶ 继续挖掘</button>` : ""}
      <span class="muted">${detail.authorized ? "已授权" : "未授权"} · 状态 ${detail.status} · 步骤 ${detail.event_seq}${budget}</span>
      <label class="switch" id="approve-wrap" title="开启后需审批的危险动作自动批准并执行；scope_hosts/授权/政府类仍被代码闸门硬拦">
        <input type="checkbox" id="auto-approve-toggle" ${detail.auto_approve ? "checked" : ""}>
        <span>全放行（无人值守）</span>
      </label>
      <button class="btn ghost" id="gen-report">生成 SRC 报告</button>
      <button class="btn ghost" id="copy-thread">复制对话</button>
      <button class="btn ghost" id="bar-agents" title="打开 Agent 组编排中心">Agent 组</button>
      ${autoBusy ? `<span class="live-dot" title="实时刷新中"></span>` : ""}
    </div>`;
  const pendingApprovals = (detail.approvals || []).filter((a) => a.decision === "pending");
  const approvalCards = pendingApprovals.length
    ? `<div class="approvals">${pendingApprovals.map((a) => `
        <div class="approval-card" data-approval="${a.id}">
          <div class="approval-info"><strong>待审批 · ${esc(a.tool_name)}</strong>
            <span class="muted">${esc(a.target)} · 风险 ${esc(a.risk)}</span></div>
          <div class="approval-actions">
            <button type="button" class="btn" data-approve="${a.id}">批准</button>
            <button type="button" class="btn ghost" data-deny="${a.id}">拒绝</button>
          </div>
        </div>`).join("")}</div>`
    : "";
  const pctCtx = detail.budget_limit ? Math.min(100, (detail.budget_used / detail.budget_limit) * 100) : (detail.budget_used ? 12 : 0);
  const projCircles = mode === "page"
    ? `<div class="donut-row proj-circles">
        ${donut(pctCtx, fmtShort(detail.budget_used || 0), "本次 token")}
        ${donut(detail.event_seq ? 100 : 0, String(detail.event_seq || 0), "执行步骤")}
        ${donut(100, (detail.findings || []).filter((f) => f.status === "reproduced").length + "", "已复现")}
      </div>` : "";
  const wfName = detail.workflow === "desktop" ? "客户端工作流" : "Web 工作流";
  const headHtml = mode === "page"
    ? `<div class="drawer-head page-head-run">
        <div><p class="eyebrow"><a href="#/${detail.workflow}">${wfName}</a> / 项目</p>
        <h2>${esc(detail.project.name || detail.asset.name)}</h2>
        <p class="muted mini">${esc(detail.asset.name)} ${esc(detail.asset.version)} · ${detail.status}</p></div>
        <button class="btn ghost" data-back="1">返回项目</button>
      </div>`
    : `<div class="drawer-head">
        <div><p class="eyebrow">${wfName}</p>
        <h2>${esc(detail.project.name || detail.asset.name)}</h2></div>
        <div class="run-head-actions">
          <button class="btn" data-openfull="1">打开对话</button>
          <button class="btn ghost" data-close="1">关闭</button>
        </div>
      </div>`;
  return `${headHtml}
    <div class="run-meta">
      <span class="muted">${esc(detail.project.src_platform)} · ${PHASES[detail.phase] || esc(detail.phase)} · ${detail.status}</span>
      <span class="run-model-switch">
        <label class="muted mini">执行模型</label>
        <select id="run-model-select" class="mini-select" data-run-id="${detail.run_id || ""}"
          data-workflow="${esc(detail.workflow || "")}"
          title="切换这个项目的执行模型">
          <option value="">${esc((detail.frozen_profile && detail.frozen_profile.name) || esc(modelName))}（当前）</option>
        </select>
      </span>
    </div>
    ${autoBar}
    <details class="cptf-live-panel" id="run-live-panel" open>
      <summary><strong>实时挖掘过程</strong>
        <span class="muted mini">当前在挖哪些面 / 思考 / 命令 / 事件轨</span></summary>
      <div id="run-live-body">${cptfLiveFlowHtml(detail, RUN_GROUPS, detail.status === "running")}</div>
    </details>
    ${approvalCards}
    <details class="workspace-bar compact">
      <summary>工作区 · ${esc(detail.project.workspace_path || "未设置")}</summary>
      <label>路径<input type="text" id="workspace-input" value="${esc(detail.project.workspace_path || "")}"></label>
      <button class="btn ghost mini" id="workspace-save">保存</button>
      <label class="switch"><input type="checkbox" id="auto-run" ${detail.project.auto_run ? "checked" : ""}>
        <span>自动执行工具${detail.project.auto_run ? "（已开启）" : "（默认关闭）"}</span></label>
    </details>
    <div class="run-layout run-chat-full" id="run-layout">
      <div class="run-main">
        ${laneCards}
        <section class="run-chat">
        ${jumpRail}
        <div class="messages" id="run-messages">${messages}${leftoverThink}</div>
        <form id="guidance-form" class="chat composer-box">
          <textarea name="content" placeholder="对这个项目说话：回车发送，Shift+回车换行"></textarea>
          <span class="attach-chips"></span>
          <div class="composer-inline">
            <button type="button" class="icon-btn attach-btn" data-tip="添加附件">${ICON.attach}</button>
            <button class="icon-btn primary" id="chat-send" data-tip="发送">${ICON.send}</button>
          </div>
          <div class="composer-foot">${fullAccessChip()}
            <button type="button" class="muted mini" id="run-ctx" title="任务上下文用量与窗口设置"></button>
            <div class="popover" id="run-ctx-pop" hidden></div></div>
        </form>
      </section>
      </div>
    </div>
    <details class="run-extra">
      <summary>覆盖链与发现</summary>
      <section><h3>高危覆盖链</h3><div class="cov-grid">${coverage}</div></section>
      <section><h3>漏洞发现</h3><ul class="finding-list">${findings}</ul></section>
    </details>`;
}

// 自动挖掘进行中：只刷新过程面板，绝不重绘整页。
// 整页 innerHTML 会把滚动条弹回顶部、抢走焦点，表现为「抽搐 / 滑条拉不动」。
function patchLivePanel(detail, groups) {
  const body = document.querySelector("#run-live-body") || document.querySelector("#wf-flow-body");
  if (!body || !detail) return false;
  const scroller = body.closest("#run-live-body, .wf-flow-body, .cptf-live-panel") || body;
  const keepTop = scroller.scrollTop;
  const keepView = document.querySelector("#view")?.scrollTop || 0;
  const keepPage = document.querySelector(".run-page")?.scrollTop || 0;
  body.innerHTML = cptfLiveFlowHtml(detail, groups || RUN_GROUPS, detail.status === "running");
  scroller.scrollTop = keepTop;
  const view = document.querySelector("#view");
  if (view) view.scrollTop = keepView;
  const page = document.querySelector(".run-page");
  if (page) page.scrollTop = keepPage;
  const muted = document.querySelector(".auto-bar .muted");
  if (muted) {
    const budget = detail.budget_used
      ? ` · token ${detail.budget_used}${detail.budget_limit ? "/" + detail.budget_limit : ""}` : "";
    muted.textContent = `${detail.authorized ? "已授权" : "未授权"} · 状态 ${detail.status} · 步骤 ${detail.event_seq}${budget}`;
  }
  const flowMeta = document.querySelector("#wf-flow-meta");
  if (flowMeta) {
    flowMeta.textContent = `${detail.status} · 步骤 #${detail.event_seq || 0} · ${(detail.events || []).length} 条事件`;
  }
  return true;
}

let livePatchTimer = null;
function scheduleLivePatch(id) {
  if (livePatchTimer) return;
  livePatchTimer = setTimeout(async () => {
    livePatchTimer = null;
    try {
      const [detail, groups] = await Promise.all([
        fetch(`/api/runs/${id}`).then((r) => r.json()),
        fetch(`/api/runs/${id}/groups`).then((r) => r.json()).catch(() => ({groups: []})),
      ]);
      RUN_GROUPS = groups;
      window.__runLiveSeq = detail.event_seq;
      window.__runSseStatus = detail.status;
      patchLivePanel(detail, groups);
    } catch (e) { /* 下一拍再刷 */ }
  }, 1200);
}

async function openRun(kind, id, push = true, mode = "peek") {
  const detailResponse = await fetch(`/api/runs/${id}`);
  if (!detailResponse.ok) {
    // run 不存在/已彻底删除：回工作流列表，避免空数据渲染与事件流循环
    const err = await detailResponse.json().catch(() => ({}));
    console.warn("openRun 失败:", err.detail || detailResponse.status);
    if (mode === "page") { location.hash = `#/${kind}`; }
    return;
  }
  const detail = await detailResponse.json();
  RUN_GROUPS = await fetch(`/api/runs/${id}/groups`).then((r) => r.json()).catch(() => ({groups: []}));
  const drawer = document.querySelector("#drawer");
  if (mode === "page") {
    drawer.hidden = true;
    const view = document.querySelector("#view");
    view.classList.add("chat-mode");
    view.innerHTML = `<div class="run-page chat-shell">${renderDrawer(detail, "page")}</div>`;
    initRunModelSelect();
    loadFullAccess();
    startThinkTicker();
  } else {
    drawer.hidden = false;
    document.querySelector("#drawer-body").innerHTML = renderDrawer(detail, "peek");
    initRunModelSelect();
    loadFullAccess();
    startThinkTicker();
  }
  document.querySelectorAll("[data-close]").forEach((el) => el.onclick = closeDrawer);
  document.querySelectorAll("[data-openfull]").forEach((el) => el.onclick = () => {
    closeDrawer();
    location.hash = `#/${kind}/run/${id}`;
  });
  document.querySelectorAll("[data-back]").forEach((el) => el.onclick = () => { location.hash = `#/${kind}`; });

  let selectedSeq = detail.events.length ? detail.events[detail.events.length - 1].seq : null;
  const bySeq = new Map(detail.events.map((event) => [event.seq, event]));
  document.querySelectorAll("[data-seq]").forEach((button) => button.onclick = () => {
    selectedSeq = Number(button.dataset.seq);
    document.querySelectorAll("[data-seq]").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    const event = bySeq.get(selectedSeq);
    const detailBox = document.querySelector("#progress-detail");
    if (event && detailBox) detailBox.innerHTML = eventDetail(event);
  });
  const first = document.querySelector("[data-seq]");
  if (first) first.classList.add("active");

  document.querySelectorAll("[data-jump]").forEach((node) => node.onclick = () => {
    const target = document.querySelector(`[data-hmsg="${node.dataset.jump}"]`);
    if (target) {
      target.scrollIntoView({behavior: "smooth", block: "center"});
      target.classList.add("flash");
      setTimeout(() => target.classList.remove("flash"), 1200);
    }
  });

  const form = document.querySelector("#guidance-form");
  const textarea = form.content;
  const attachments = bindAttachments(form, `/api/runs/${id}/attachments`);
  // 自动挖掘刷新时不要抢输入框焦点，否则滑条一动就被弹回底部。
  if (!["running", "blocked"].includes(detail.status)) textarea.focus();
  textarea.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });
  let sending = false;
  let controller = null;
  form.onsubmit = async (event) => {
    event.preventDefault();
    const button = document.querySelector("#chat-send");
    if (sending) {
      if (controller) controller.abort();
      try {
        await fetch(`/api/runs/${id}/interrupt`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({action: "pause"}),
        });
      } catch (error) { /* 暂停失败不影响中断 */ }
      return;
    }
    const content = textarea.value.trim();
    if (!content && !attachments.has()) return;
    const attachmentIds = attachments.ids();
    const sent = content || "（附图）";
    textarea.value = "";
    textarea.style.height = "auto";
    attachments.clear();
    sending = true;
    button.innerHTML = ICON.stop;
    button.dataset.tip = "停止生成";
    controller = new AbortController();
    const threadEl = form.closest(".run-chat") ? form.closest(".run-chat").querySelector(".messages") : null;
    if (threadEl) {
      threadEl.insertAdjacentHTML("beforeend",
        `<div class="msg user" data-optimistic="1"><div class="msg-head"><span class="msg-time">${esc(fmtTime(new Date().toISOString()))}</span></div><p>${esc(sent)}</p>${htmlMsgThink([], {pending: true})}</div>
         <div class="msg assistant pending" data-optimistic="1">${htmlMsgThink([], {pending: true})}<div class="msg-head"><span class="who">模型</span><span class="muted mini">执行中</span></div><p class="cptf-stream-body"><span class="typing"><i></i><i></i><i></i></span></p>${cptfWaitHtml({label: "正在推理", compact: true})}</div>`);
      threadEl.scrollTop = threadEl.scrollHeight;
    }
    try {
      const response = await fetch(`/api/runs/${id}/chat`, {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({content, attachment_ids: attachmentIds, stream: true}), signal: controller.signal,
      });
      if (!response.ok) {
        const error = await response.json();
        cptfAlert(error.detail || "模型调用失败");
        return;
      }
      attachments.clear();
      const threadEl = form.closest(".run-chat") ? form.closest(".run-chat").querySelector(".messages") : null;
      if (response.headers.get("content-type")?.includes("event-stream") && threadEl) {
        const pendingNodes = [...threadEl.querySelectorAll("[data-optimistic]")];
        const pendingAssistant = pendingNodes.find((node) => node.classList.contains("assistant"));
        let acc = "";
        await readSSE(response, (evt) => {
          if (evt.type === "delta" && pendingAssistant) {
            acc += evt.text;
            const body = pendingAssistant.querySelector(".bubble-body, p");
            if (body) body.textContent = acc;
          }
        });
      }
      await openRun(kind, id, false, mode);
    } catch (error) {
      if (error.name !== "AbortError") cptfAlert("请求失败，请检查网络或模型配置");
    } finally {
      sending = false;
      controller = null;
      const current = document.querySelector("#chat-send");
      if (current) { current.innerHTML = ICON.send; current.dataset.tip = "发送"; current.disabled = false; }
    }
  };

  const layout = document.querySelector("#run-layout");
  const saved = localStorage.getItem("cptf.progressWidth");
  if (saved && layout) layout.style.setProperty("--progress-w", `${Math.max(220, Math.min(720, parseInt(saved, 10) || 300))}px`);
  const splitter = document.querySelector("#splitter");
  if (splitter && layout) {
    const current = () => Math.round(document.querySelector(".run-progress").getBoundingClientRect().width);
    splitter.addEventListener("pointerdown", (event) => startColumnDrag(event, {
      min: 220, max: 720,
      getWidth: current,
      apply: (width) => {
        layout.style.setProperty("--progress-w", `${width}px`);
        localStorage.setItem("cptf.progressWidth", String(width));  // 轮询重渲染时按最新值恢复
      },
      onEnd: () => localStorage.setItem("cptf.progressWidth", String(current())),
    }));
    splitter.addEventListener("dblclick", () => {
      layout.style.setProperty("--progress-w", "300px");
      localStorage.removeItem("cptf.progressWidth");
    });
  }

  const interrupt = async (action, toSeq) => {
    // 乐观更新：点击当帧就把按钮切到目标态，不等后端往返；失败再由 openRun 拉回真实状态。
    if (action !== "rollback") {
      const startEl = document.querySelector("#auto-start");
      if (startEl) {
        startEl.textContent = action === "resume" ? "自动挖掘进行中…"
          : action === "pause" ? "继续挖掘" : "启动自动挖掘";
        startEl.disabled = action === "resume";
      }
      document.querySelectorAll("#bar-pause, #bar-stop, #chat-pause, #chat-stop")
        .forEach((btn) => { btn.disabled = true; });
      const bar = document.querySelector(".auto-bar");
      if (bar) {
        const live = bar.querySelector(".live-dot");
        if (live && action !== "resume") live.remove();
      }
    }
    const response = await fetch(`/api/runs/${id}/interrupt`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action, to_seq: toSeq}),
    });
    const body = await response.json();
    if (!response.ok) { cptfAlert(body.detail || "操作失败"); openRun(kind, id, false, mode); return; }
    if (body.new_run_id) {
      history.replaceState({}, "", `#/${kind}/run/${body.new_run_id}`);
      return openRun(kind, body.new_run_id, false, mode);
    }
    openRun(kind, id, false, mode);
  };
  const pauseBtn = document.querySelector("#chat-pause");
  if (pauseBtn) pauseBtn.onclick = () => interrupt(detail.status === "paused" ? "resume" : "pause");
  const stopBtn = document.querySelector("#chat-stop");
  if (stopBtn) stopBtn.onclick = () => {
    cptfConfirm("停止后按钮会回到初始态，需要重新点「启动自动挖掘」才能恢复。确认停止？", {ok: "停止", danger: true})
      .then((ok) => { if (ok) interrupt("stop"); });
  };
  document.querySelectorAll("[data-msg-rollback]").forEach((button) => button.onclick = async () => {
    if (selectedSeq === null) selectedSeq = Math.max(detail.event_seq - 1, 0);
    if (await cptfConfirm(`回滚到步骤 #${selectedSeq}？将创建一个从该步骤继续的新执行。`)) interrupt("rollback", selectedSeq);
  });

  document.querySelector("#workspace-save").onclick = async () => {
    const path = document.querySelector("#workspace-input").value.trim();
    const response = await fetch(`/api/projects/${detail.project.id}/workspace`, {
      method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({path}),
    });
    const body = await response.json();
    if (!response.ok) return cptfAlert(body.detail || "保存失败");
    openRun(kind, id, false, mode);
  };
  document.querySelector("#auto-run").onchange = async (event) => {
    const response = await fetch(`/api/projects/${detail.project.id}/auto-run`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({enabled: event.target.checked}),
    });
    if (!response.ok) return cptfAlert((await response.json()).detail);
    openRun(kind, id, false, mode);
  };

  const autoStart = document.querySelector("#auto-start");
  if (autoStart) autoStart.onclick = async () => {
    autoStart.disabled = true;
    autoStart.textContent = "启动中…";
    const response = await fetch(`/api/runs/${id}/auto`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({max_iters: 3, max_rounds: 4,
        auto_toolchain: localStorage.getItem("cptf.autoToolchain") !== "0"}),
    });
    const body = await response.json();
    if (!response.ok) { autoStart.disabled = false; autoStart.textContent = "启动自动挖掘"; return cptfAlert(body.detail || "启动失败"); }
    openRun(kind, id, false, mode);
  };
  const barRollback = document.querySelector("#bar-rollback");
  if (barRollback) barRollback.onclick = async () => {
    if (!await cptfConfirm("回滚续跑：将新建一条从当前步骤继续的执行，原记录保留。继续？")) return;
    barRollback.disabled = true;
    barRollback.textContent = "回滚中…";
    interrupt("rollback", detail.event_seq);
  };

  const approveToggle = document.querySelector("#auto-approve-toggle");
  if (approveToggle) approveToggle.onchange = async () => {
    const response = await fetch(`/api/runs/${id}/auto-approve`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({enabled: approveToggle.checked}),
    });
    if (!response.ok) {
      approveToggle.checked = !approveToggle.checked;
      return cptfAlert((await response.json()).detail || "设置失败");
    }
  };
  const genReport = document.querySelector("#gen-report");
  if (genReport) genReport.onclick = async () => {
    genReport.disabled = true;
    genReport.textContent = "生成中…";
    try {
      const response = await fetch(`/api/runs/${id}/report`, {method: "POST"});
      const body = await response.json();
      if (!response.ok) return cptfAlert(body.detail || "生成失败");
      cptfAlert("报告已生成：" + body.path);
      openRun(kind, id, false, mode);
    } finally {
      genReport.disabled = false;
      genReport.textContent = "生成 SRC 报告";
    }
  };

  const barPause = document.querySelector("#bar-pause");
  if (barPause) barPause.onclick = () => interrupt("pause");
  const copyThreadBtn = document.querySelector("#copy-thread");
  if (copyThreadBtn) copyThreadBtn.onclick = () => writeClipboard(copyThreadBtn, threadToText(detail.messages));
  const barStop = document.querySelector("#bar-stop");
  if (barStop) barStop.onclick = () => {
    cptfConfirm("停止后按钮会回到初始态，需要重新点「启动自动挖掘」才能恢复。确认停止？", {ok: "停止", danger: true})
      .then((ok) => { if (ok) interrupt("stop"); });
  };
  const barResume = document.querySelector("#bar-resume");
  if (barResume) barResume.onclick = () => interrupt("resume");
  const barAgents = document.querySelector("#bar-agents");
  if (barAgents) barAgents.onclick = () => { location.hash = `#/agents?run=${id}&wf=${kind}`; render(); };
  const wfAgents = document.querySelector("#wf-agents");
  if (wfAgents) wfAgents.onclick = () => { location.hash = `#/agents?run=${current ? current.run_id : ""}&wf=${kind}`; render(); };
  const runCtxBtn = document.querySelector("#run-ctx");
  const runCtxPop = document.querySelector("#run-ctx-pop");
  if (runCtxBtn && detail.context) {
    const ctx = detail.context;
    runCtxBtn.textContent = "任务上下文 ≈" + fmtShort(ctx.used) + " / " + fmtShort(ctx.window) + " · " + ctx.pct + "%";
    runCtxBtn.onclick = () => {
      if (!runCtxPop) return;
      runCtxPop.hidden = !runCtxPop.hidden;
      if (runCtxPop.hidden) return;
      // 与全局对话共用 context_meter 口径：总量=最近一次真实调用的 usage，分段由后端给出
      const parts = ctx.parts || [];
      const stageName = ctx.stage === "planner" ? "规划" : ctx.stage === "conversation" ? "对话" : "执行";
      const srcNote = ctx.source === "real"
        ? `真实 usage · 最近一次${stageName}调用`
        : "估算 · 该任务还没有模型调用";
      runCtxPop.innerHTML = `<div class="pop-title">任务上下文<span class="muted mini">${ctx.provider_id ? "可调窗口" : "未绑定模型"}</span></div>
        <div class="usage-head"><strong>${ctx.pct}%</strong><span class="muted mini">已使用 ${fmtShort(ctx.used)} / ${fmtShort(ctx.window)}</span></div>
        <div class="usage-bar">${parts.map((part) => `<span style="width:${Math.max(Number(part.percent) || 0, 0.4)}%;background:${part.color}"></span>`).join("")}</div>
        <div class="usage-list">${parts.map((part) =>
        `<div class="usage-row"><span class="dot-color" style="background:${part.color}"></span>
          <span>${esc(part.name)}</span><span class="usage-pct">${(Number(part.percent) || 0).toFixed(1)}%</span></div>`).join("")}</div>
        <div class="usage-note">${srcNote}${ctx.calls ? ` · 共 ${ctx.calls} 次调用` : ""}</div>
        <div class="usage-note">累计消耗 ${fmtShort(ctx.spent || 0)} tok（计费口径，不计入上下文）</div>
        <div class="usage-note">任务对话线程 ≈${fmtShort(ctx.thread || 0)} tok（下一次对话发送）</div>
        ${ctx.model_max && Number(ctx.window) > Number(ctx.model_max)
          ? `<div class="usage-note warn">窗口 ${fmtShort(ctx.window)} 超过该模型实际能力 ${fmtShort(ctx.model_max)}，超长请求会被上游拒绝</div>` : ""}
        <div class="pop-title">上下文窗口<span class="muted mini">${ctx.local ? "本地部署 · 真实档位" : "按模型实际能力选"}</span></div>
        <div class="pop-options">
          ${CTX_PRESETS.map(([value, label]) => `<button type="button" class="pop-chip ${Number(value) === Number(ctx.window) ? "active" : ""}" data-window="${value}">${label}</button>`).join("")}
          ${CTX_PRESETS.some(([value]) => Number(value) === Number(ctx.window)) ? "" : `<button type="button" class="pop-chip active" data-window="${ctx.window}">当前 ${fmtShort(ctx.window)}</button>`}
          <button type="button" class="pop-chip" data-window="custom">自定义…</button>
          ${ctx.model_max ? `<button type="button" class="pop-chip" data-window="${ctx.model_max}">模型推断 ${fmtShort(ctx.model_max)}</button>` : `<span class="muted mini">模型未识别，可自定义</span>`}
        </div>`;
      anchorPopover(runCtxPop, runCtxBtn, "top");
      // 档位 chips（与全局对话一致，不再用被 model_max 卡住的滑条）
      const saveWindow = async (value) => {
        if (!ctx.provider_id) return cptfAlert("任务未绑定模型供应商");
        const response = await fetch(`/api/providers/${ctx.provider_id}/context`, {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({max_context: Number(value)}),
        });
        if (!response.ok) return cptfAlert((await response.json()).detail || "设置失败");
        runCtxPop.hidden = true;
        openRun(kind, id, false, mode);
      };
      runCtxPop.querySelectorAll("[data-window]").forEach((chip) => chip.onclick = async () => {
        let value = chip.dataset.window;
        if (value === "custom") {
          const raw = await cptfPrompt("输入上下文窗口 token 数（模型实际支持多少就填多少）：", String(ctx.window || 32768));
          if (raw === null) return;
          value = parseInt(String(raw).replace(/[^0-9]/g, ""), 10) || 0;
          if (!value) return cptfAlert("请输入有效的 token 数");
        }
        saveWindow(Number(value));
      });
    };
  }

  const decide = async (approvalId, decision) => {
    let reason = "人工在平台确认";
    if (decision === "approved") {
      reason = await cptfPrompt("放行该动作的授权依据（必填）：", "已核对授权范围，确认可执行");
      if (!reason || !reason.trim()) return;
    }
    const response = await fetch(`/api/approvals/${approvalId}/decision`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({decision, operator: "web", reason}),
    });
    if (!response.ok) return cptfAlert((await response.json()).detail || "审批失败");
    openRun(kind, id, false, mode);
  };
  document.querySelectorAll("[data-approve]").forEach((b) => b.onclick = () => decide(b.dataset.approve, "approved"));
  document.querySelectorAll("[data-deny]").forEach((b) => b.onclick = () => decide(b.dataset.deny, "denied"));

  // 实时刷新：running 时只局部刷过程面板（1.2s 合并），终态才整页重绘一次。
  stopRunPoll();
  if (window.runES) { window.runES.close(); window.runES = null; }
  window.__runSseStatus = detail.status;
  window.__runLiveSeq = detail.event_seq;
  if (["running", "blocked"].includes(detail.status) && typeof EventSource !== "undefined") {
    window.runES = new EventSource(`/api/runs/${id}/events/stream?last_seq=${detail.event_seq}`);
    window.runES.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.seq && msg.seq > (window.__runLiveSeq || 0)) {
          window.__runLiveSeq = msg.seq;
          scheduleLivePatch(id);
        }
        if (msg.type === "status" && ["paused", "blocked", "failed", "stopped"].includes(msg.status)
            && msg.status !== window.__runSseStatus) {
          window.__runSseStatus = msg.status;
          openRun(kind, id, false, mode);
        }
      } catch (e) { /* 忽略坏块 */ }
    };
    window.runES.onerror = () => { /* EventSource 自动重连 */ };
  } else if (["running", "blocked"].includes(detail.status)) {
    runPollTimer = setInterval(async () => {
      if (parseHash().runId !== String(id)) return stopRunPoll();
      if (sending || (textarea.value && textarea.value.trim())) return;
      let latestDetail;
      try { latestDetail = await fetch(`/api/runs/${id}`).then((r) => r.json()); }
      catch (error) { return; }
      if (latestDetail.status !== detail.status && !["running", "blocked"].includes(latestDetail.status)) {
        openRun(kind, id, false, mode);
        return;
      }
      if (latestDetail.event_seq !== window.__runLiveSeq) {
        window.__runLiveSeq = latestDetail.event_seq;
        scheduleLivePatch(id);
      }
    }, 4000);
  }

  if (push) history.pushState({}, "", `#/${kind}/run/${id}`);
  document.querySelectorAll("[data-run]").forEach((row) => row.classList.toggle("selected", row.dataset.run === String(id)));
}

function stopRunPoll() {
  if (runPollTimer) { clearInterval(runPollTimer); runPollTimer = null; }
  if (window.runES) { window.runES.close(); window.runES = null; }
}

function closeDrawer() {
  stopRunPoll();
  document.querySelector("#drawer").hidden = true;
  document.querySelector("#drawer-body").innerHTML = "";
  const {page} = parseHash();
  history.pushState({}, "", `#/${page}`);
  document.querySelectorAll("[data-run]").forEach((row) => row.classList.remove("selected"));
}

/* ---------- 路由与加载 ---------- */
function render() {
  if (!BOARD) return;
  const {page, runId, params} = parseHash();
  document.querySelectorAll("#nav a").forEach((link) => link.classList.toggle("active", link.dataset.page === page));
  if (runId && page !== "home") {
    // 整页详情：列表不渲染，直接把详情铺进主区
    openRun(page, runId, false, "page");
    loadSidebarMcp(page);
    return;
  }
  const view = document.querySelector("#view");
  view.classList.toggle("chat-mode", page === "home" || page === "desktop" || page === "web");
  if (page === "agents") {
    view.innerHTML = renderAgentsPage(params);
    bindAgentsPage(params);
    loadSidebarMcp("agents");
    closeDrawerIfOpen();
    return;
  }
  if (page === "orchestrate") {
    view.innerHTML = renderOrchestratePage();
    bindOrchestratePage();
    closeDrawerIfOpen();
    return;
  }
  if (page === "syslog") {
    view.innerHTML = renderSyslogPage();
    bindSyslogPage();
    closeDrawerIfOpen();
    return;
  }
  view.innerHTML = page === "home" ? renderHome()
    : page === "overview" ? renderOverview() : renderWorkflow(page);
  document.querySelectorAll("[data-run]").forEach((row) => row.onclick = () => {
    location.hash = `#/${page}/run/${row.dataset.run}`;
  });
  document.querySelectorAll("[data-go]").forEach((row) => row.onclick = () => {
    const [kind, id] = row.dataset.go.split("/");
    location.hash = `#/${kind}/run/${id}`;  // 从主页最近活动直接进整页
  });
  closeDrawerIfOpen();
  loadSidebarMcp(page);
  if (page === "home") bindGlobalChat();
  else if (page === "overview") { bindOverview(); loadSidebarMcp("home"); }
  else { bindWorkflowPanels(page); bindRunTools(page); }
  initRunModelSelect();
}

function closeDrawerIfOpen() {
  stopRunPoll();
  const drawer = document.querySelector("#drawer");
  if (!drawer.hidden) { drawer.hidden = true; document.querySelector("#drawer-body").innerHTML = ""; }
}

const THINKING_LABEL = {off: "关闭", low: "低", medium: "中", high: "高"};

function paintVersion(version) {
  const el = document.querySelector("#app-version");
  if (el) el.textContent = "v" + String(version || APP_VERSION).replace(/^v/i, "");
}

async function bindThinking() {
  const select = document.querySelector("#thinking-mode");
  const hint = document.querySelector("#thinking-hint");
  if (!select) return;
  const settings = await fetch("/api/settings").then((r) => r.json());
  if (settings && settings.version) paintVersion(settings.version);
  const legacy = {fast: "low", balanced: "medium", deep: "high"};
  const current = legacy[settings.thinking_effort] || settings.thinking_effort || "medium";
  select.value = current in THINKING_LABEL ? current : "medium";
  // 兼容性提示：支持推理档位的模型走 reasoning_effort，否则按输出长度近似——避免拉条式一刀切。
  try {
    const ms = await fetch("/api/model-status").then((r) => r.json());
    if (hint) hint.textContent = ms.provider
      ? (ms.supports_reasoning ? "当前模型支持推理档位" : "当前模型按输出长度近似")
      : "";
  } catch (e) { /* ignore */ }
  select.onchange = async () => {
    const response = await fetch("/api/settings/thinking-effort", {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({level: select.value}),
    });
    if (!response.ok) return cptfAlert((await response.json()).detail);
  };
}

async function loadProfiles() {
  const profiles = await fetch("/api/agent-profiles").then((response) => response.json());
  const select = document.querySelector("#agent-profile");
  select.innerHTML = profiles.map((item) => `<option value="${item.id}" ${item.is_default ? "selected" : ""}>${esc(item.name)} · ${esc(item.model)}</option>`).join("");
  select.onchange = async () => { await fetch(`/api/agent-profiles/${select.value}/default`, {method: "POST"}); loadModelStatus(); };
  const dialog = document.querySelector("#provider-dialog");
  const providerForm = document.querySelector("#provider-form");
  document.querySelector("#add-provider").onclick = () => {
    providerForm.reset();
    document.querySelector("#provider-msg").textContent = "";
    dialog.showModal();
    providerForm.querySelector('input[name="name"]').focus();
  };
  const listHost = document.querySelector("#provider-current");
  if (listHost) {
    const providers = await fetch("/api/providers").then((r) => r.json()).catch(() => []);
    listHost.innerHTML = `<div class="pop-title">已配置<span class="muted mini">${providers.length} 个</span></div>` +
      (providers.length ? providers.map((p) => `<div class="provider-row">
        <div class="provider-main"><strong>${esc(p.name)}</strong>
          <span class="muted mini">${esc(p.model)} · ${esc(p.base_url || "默认端点")}</span></div>
        ${p.context_window ? `<span class="badge" title="实际使用窗口">窗口 ${fmtShort(p.context_window)}</span>` : `<span class="badge">窗口未知</span>`}
        ${p.has_key ? `<span class="badge ok">Key 已存</span>` : `<span class="badge">无 Key</span>`}
        <button class="mini-btn danger" data-del-provider="${p.id}" title="删除这个配置">删除</button>
      </div>`).join("") : `<p class="muted mini">还没有配置，下面填或粘贴一段导入。</p>`);
    listHost.querySelectorAll("[data-del-provider]").forEach((btn) => btn.onclick = async () => {
      if (!await cptfConfirm("删除这个模型配置？（本地密钥一并清除）")) return;
      const response = await fetch(`/api/providers/${btn.dataset.delProvider}`, {method: "DELETE"});
      if (!response.ok) return cptfAlert((await response.json()).detail || "删除失败");
      await loadProfiles();
      loadModelStatus();
    });
  }

  const importForm = document.querySelector("#provider-import-form");
  if (importForm && !importForm.dataset.bound) {
    importForm.dataset.bound = "1";
    const importBtn = importForm.querySelector("#provider-import-save");
    const importMsg = importForm.querySelector("#provider-import-msg");
    importBtn.onclick = async () => {
      const text = importForm.querySelector('[name="payload"]').value.trim();
      if (!text) { importMsg.textContent = "先把配置粘进来"; return; }
      importMsg.textContent = "";
      importBtn.disabled = true;
      importBtn.textContent = "导入中…";
      let data = {};
      try {
        const response = await fetch("/api/providers/import", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({text, set_default: importForm.querySelector('[name="set_default"]').checked}),
        });
        data = await response.json();
        if (!response.ok) { importMsg.textContent = data.detail || "导入失败"; return; }
      } catch (error) {
        importMsg.textContent = "请求失败：" + error.message;
        return;
      } finally {
        importBtn.disabled = false;
        importBtn.textContent = "导入";
      }
      dialog.close();
      await loadProfiles();
      loadModelStatus();
      const NL = String.fromCharCode(10);
      const names = (data.created || []).map((c) => `${c.provider} · ${c.model}`).join(NL);
      const skipped = (data.skipped || []).length ? `${NL}跳过：${NL}${data.skipped.join(NL)}` : "";
      cptfAlert(`导入成功 ${data.created.length} 个：${NL}${names}${skipped}` +
        (data.default_set ? `${NL}已设为默认模型，agent 立即使用。` : ""));
      importForm.querySelector('[name="payload"]').value = "";
    };
    const closeBtn = dialog.querySelector("[data-close-provider]");
    if (closeBtn) closeBtn.onclick = () => dialog.close();
  }

  providerForm.addEventListener("submit", async (event) => {
    if (event.submitter && event.submitter.value === "cancel") return;
    event.preventDefault();
    const data = new FormData(providerForm);
    const msg = document.querySelector("#provider-msg");
    const save = document.querySelector("#provider-save");
    msg.textContent = "";
    save.disabled = true;
    const response = await fetch("/api/providers", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        name: data.get("name"), model: data.get("model"),
        base_url: data.get("base_url"), api_key: data.get("api_key"),
      }),
    });
    save.disabled = false;
    if (!response.ok) {
      const error = await response.json();
      msg.textContent = error.detail || "保存失败";
      return;
    }
    dialog.close();
    await loadProfiles();
    loadModelStatus();
  });
  document.querySelector("#test-model").onclick = async () => {
    const providers = await fetch("/api/providers").then((response) => response.json());
    // 测【当前使用模型】：模型状态面板的当前 provider（如 ntrAPI/grok-4.6）
    const status = await fetch("/api/model-status").then((r) => r.json()).catch(() => null);
    const usable = (status && status.provider_id && providers.find((item) => item.id === status.provider_id))
      || providers.find((item) => item.has_key) || providers[0];
    if (!usable) return cptfAlert("还没有配置模型供应商");
    const button = document.querySelector("#test-model");
    button.disabled = true;
    button.textContent = `测试中（${usable.name}）…`;
    const response = await fetch(`/api/providers/${usable.id}/test`, {method: "POST"});
    button.disabled = false;
    button.textContent = "测试当前模型";
    const body = await response.json();
    cptfAlert(response.ok
      ? `可用\n供应商：${body.provider}\n模型：${body.model}\n接口：${body.api_style}\n回复：${body.reply}`
      : `不可用\n${body.detail || "未知错误"}`);
  };
  document.querySelector("#import-cc-switch").onclick = () => document.querySelector("#cc-switch-file").click();
  document.querySelector("#cc-switch-file").onchange = async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    let config;
    try { config = JSON.parse(await file.text()); } catch { return cptfAlert("配置文件不是有效 JSON"); }
    const response = await fetch("/api/providers/import-cc-switch", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(config)});
    if (!response.ok) return cptfAlert((await response.json()).detail);
    event.target.value = "";
    loadProfiles();
    loadModelStatus();
  };
}

/* ---------- 工作流外壳高度运行时贴合窗口（缩放/侧栏/任何偏移都自适应） ---------- */
function fitChatShell() {
  const shell = document.querySelector(".wf-shell");
  if (!shell) return;
  const top = shell.getBoundingClientRect().top;
  const height = Math.max(360, window.innerHeight - Math.max(top, 0));
  shell.style.height = height + "px";
  shell.style.overflow = "hidden";
}
window.addEventListener("resize", fitChatShell);

/* ---------- 分栏拖拽（侧栏 / 运行页 / 任何左右分界） ---------- */
function startColumnDrag(event, options) {
  const {min = 200, max = 640, getWidth, apply, onEnd} = options;
  const startX = event.clientX;
  const startWidth = getWidth();
  document.body.classList.add("col-resizing");
  if (event.currentTarget) event.currentTarget.classList.add("dragging");
  const move = (moveEvent) => {
    const width = Math.min(max, Math.max(min, startWidth + moveEvent.clientX - startX));
    apply(width);
  };
  const up = () => {
    document.removeEventListener("pointermove", move);
    document.removeEventListener("pointerup", up);
    document.body.classList.remove("col-resizing");
    if (event.currentTarget) event.currentTarget.classList.remove("dragging");
    if (onEnd) onEnd();
  };
  document.addEventListener("pointermove", move);
  document.addEventListener("pointerup", up);
  event.preventDefault();
}

/* 侧栏宽度：全局生效、记住上次、双击复位 */

/* ---------- 全局右键菜单（WebView2 桌面窗口没有浏览器默认菜单，必须自己画） ----------
   捕获阶段拦截：空白处也能弹出。选中文字时保留复制/引用/搜索/全选；
   无论有没有选中，都提供刷新页面（桌面端没有 F5 入口）。 */
function cptfReload() {
  try {
    if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.reload === "function") {
      window.pywebview.api.reload();
      return;
    }
  } catch (e) { /* 桥未就绪就走 location */ }
  try { location.reload(); } catch (e) { location.href = location.href.split("#")[0] + location.hash; }
}

function bindTextContextMenu() {
  if (window.__ctxMenuBound) return;
  window.__ctxMenuBound = true;
  let menu = null;
  const close = () => { if (menu) { menu.remove(); menu = null; } };
  document.addEventListener("click", close);
  document.addEventListener("scroll", close, true);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") close();
    if ((event.key === "F5" || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "r"))
        && !event.repeat) {
      event.preventDefault();
      cptfReload();
    }
  });
  document.addEventListener("contextmenu", (event) => {
    const target = event.target;
    if (target.closest(".ctx-menu")) return;
    const inField = !!target.closest("input, textarea, [contenteditable=true]");
    const selection = window.getSelection();
    const text = (selection && selection.toString() || "").trim();
    // 输入框里没选中文字：让系统编辑菜单（剪切/粘贴）继续工作。
    if (inField && !text) return;
    event.preventDefault();
    event.stopPropagation();
    close();
    menu = document.createElement("div");
    menu.className = "ctx-menu";
    const selected = !!text && !inField;
    menu.innerHTML = (selected
      ? `<button type="button" data-act="copy">复制</button>
         <button type="button" data-act="quote">引用到输入框</button>
         <button type="button" data-act="search">搜索选中内容</button>
         <button type="button" data-act="selectall">全选本条</button>
         <div class="ctx-sep"></div>`
      : "") +
      `<button type="button" data-act="reload">刷新页面</button>
       <button type="button" data-act="reload-hard">刷新并清缓存</button>`;
    document.body.appendChild(menu);
    const rect = menu.getBoundingClientRect();
    menu.style.left = Math.min(event.clientX, window.innerWidth - rect.width - 8) + "px";
    menu.style.top = Math.min(event.clientY, window.innerHeight - rect.height - 8) + "px";
    menu.querySelectorAll("[data-act]").forEach((button) => button.onclick = async () => {
      const act = button.dataset.act;
      if (act === "copy") {
        try { await navigator.clipboard.writeText(text); } catch (err) { console.warn(err); }
      } else if (act === "quote") {
        const area = document.querySelector("#global-chat-form textarea, #wf-chat-form textarea, #guidance-form textarea");
        if (area) {
          const quoted = text.split("\n").map((line) => "> " + line).join("\n");
          area.value += (area.value.trim() ? "\n\n" : "") + quoted + "\n";
          area.focus();
          area.selectionStart = area.selectionEnd = area.value.length;
        }
      } else if (act === "search") {
        window.open("https://www.baidu.com/s?wd=" + encodeURIComponent(text.slice(0, 200)), "_blank");
      } else if (act === "selectall") {
        const bubble = target.closest(".bubble-body, .think-body, .msg, .cptf-flow, .cptf-scope")
          || document.querySelector(".messages");
        if (bubble) {
          const range = document.createRange();
          range.selectNodeContents(bubble);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        }
      } else if (act === "reload") {
        cptfReload();
      } else if (act === "reload-hard") {
        location.href = location.pathname + "?_=" + Date.now() + location.hash;
      }
      close();
    });
  }, true);
}

function initSidebarSplitter() {
  const handle = document.querySelector("#sidebar-resizer");
  const app = document.querySelector(".app");
  if (!handle || !app) return;
  const KEY = "cptf.sidebarWidth";
  const saved = parseInt(localStorage.getItem(KEY) || "", 10);
  if (saved) app.style.setProperty("--sidebar-w", `${Math.min(520, Math.max(200, saved))}px`);
  const current = () => parseInt(getComputedStyle(app).getPropertyValue("--sidebar-w"), 10) || 272;
  handle.addEventListener("pointerdown", (event) => startColumnDrag(event, {
    min: 200, max: 520,
    getWidth: current,
    apply: (width) => {
      app.style.setProperty("--sidebar-w", `${width}px`);
      localStorage.setItem(KEY, String(width));
    },
    onEnd: () => localStorage.setItem(KEY, String(current())),
  }));
  handle.addEventListener("dblclick", () => {
    app.style.setProperty("--sidebar-w", "272px");
    localStorage.removeItem(KEY);
  });
}

/* 弹层：点任意空白处关闭（点触发按钮由按钮自己处理开关） */
function initPopoverDismiss() {
  document.addEventListener("pointerdown", (event) => {
    const target = event.target;
    if (target.closest && target.closest(".popover")) return;
    if (target.closest && target.closest("#chat-model-pill, #chat-effort-pill, #chat-ctx")) return;
    document.querySelectorAll(".popover").forEach((pop) => { pop.hidden = true; });
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    document.querySelectorAll(".popover").forEach((pop) => { pop.hidden = true; });
  });
}

function applyUiPrefs(settings) {
  const theme = settings?.theme || localStorage.getItem("cptf.theme") || "dark";
  const scale = Number(settings?.font_scale || localStorage.getItem("cptf.fontScale") || 100);
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.setProperty("--font-scale", String((scale || 100) / 100));
  localStorage.setItem("cptf.theme", theme);
  localStorage.setItem("cptf.fontScale", String(scale || 100));
}

async function openSettingsDialog() {
  const dialog = document.querySelector("#settings-dialog");
  if (!dialog) return;
  const msg = document.querySelector("#settings-msg");
  msg.textContent = "";
  let data = {};
  try { data = await fetch("/api/settings").then((r) => r.json()); } catch (e) { data = {}; }
  applyUiPrefs(data);
  document.querySelector("#set-theme").value = data.theme || "dark";
  document.querySelector("#set-font").value = String(data.font_scale || 100);
  document.querySelector("#set-report-root").value = data.report_root || "";
  document.querySelector("#set-data-dir").textContent = "平台数据目录（库/附件/密钥）：" + (data.data_dir || "");
  document.querySelector("#set-autostart").checked = !!data.autostart;
  document.querySelector("#set-tray").checked = data.minimize_to_tray !== false;
  document.querySelector("#set-full-access").checked = !!data.full_access;
  const emailBox = document.querySelector("#set-report-email");
  if (emailBox) emailBox.value = data.report_email || "";
  document.querySelector("#set-token-hint").textContent =
    `当前思考强度 ${data.thinking_effort || "medium"}：对话上限 ${data.chat_tokens || "—"} tok，planner/worker ${data.effort_tokens || "—"} tok。`;
  if (!dialog.dataset.bound) {
    dialog.dataset.bound = "1";
    document.querySelector("#set-save").onclick = async () => {
      msg.textContent = "保存中…";
      const payload = {
        theme: document.querySelector("#set-theme").value,
        font_scale: Number(document.querySelector("#set-font").value),
        autostart: document.querySelector("#set-autostart").checked,
        minimize_to_tray: document.querySelector("#set-tray").checked,
        report_email: (document.querySelector("#set-report-email") || {}).value || "",
      };
      try {
        const ui = await fetch("/api/settings/ui", {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload),
        });
        if (!ui.ok) throw new Error((await ui.json()).detail || "偏好保存失败");
        const root = document.querySelector("#set-report-root").value.trim();
        if (root) {
          const rr = await fetch("/api/settings/report-root", {
            method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({path: root}),
          });
          if (!rr.ok) throw new Error((await rr.json()).detail || "报告目录保存失败");
        }
        const fa = await fetch("/api/settings/full-access", {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({enabled: document.querySelector("#set-full-access").checked}),
        });
        if (!fa.ok) throw new Error((await fa.json()).detail || "完全访问保存失败");
        applyUiPrefs(payload);
        msg.textContent = "已保存";
        setTimeout(() => dialog.close(), 400);
      } catch (err) {
        msg.textContent = err.message || String(err);
      }
    };
    document.querySelector("#set-compact").onclick = async () => {
      if (!await cptfConfirm("把当前对话压缩成一份纪要并清空历史？不可撤销。")) return;
      msg.textContent = "压缩中…";
      const response = await fetch("/api/global/compact", {method: "POST"});
      const body = await response.json().catch(() => ({}));
      msg.textContent = response.ok ? (body.note || "已压缩") : (body.detail || "压缩失败");
    };
    document.querySelector("#set-theme").onchange = () => applyUiPrefs({
      theme: document.querySelector("#set-theme").value,
      font_scale: Number(document.querySelector("#set-font").value),
    });
    document.querySelector("#set-font").onchange = () => applyUiPrefs({
      theme: document.querySelector("#set-theme").value,
      font_scale: Number(document.querySelector("#set-font").value),
    });
  }
  dialog.showModal();
}

async function load() {
  paintVersion(APP_VERSION);
  BOARD = await fetch("/api/board").then((response) => response.json());
  render();
}

window.addEventListener("hashchange", render);
window.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDrawer(); });
initSidebarSplitter();
initPopoverDismiss();
bindTextContextMenu();
loadProfiles();
bindThinking();
loadModelStatus();
const settingsBtn = document.querySelector("#open-settings");
if (settingsBtn) settingsBtn.onclick = () => openSettingsDialog();
applyUiPrefs();
fetch("/api/settings").then((r) => r.json()).then(applyUiPrefs).catch(() => {});
load();
