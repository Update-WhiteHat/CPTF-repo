const CHAINS = {
  sql: "SQL 注入", ssrf: "SSRF", xxe: "XXE", command_execution: "命令执行",
  deserialization_jndi: "反序列化 / JNDI", ssti: "模板注入",
  upload_parser: "上传解析", second_stage_execution: "二段执行",
  component_rce: "组件 RCE", supply_chain_rce: "供应链 RCE",
  agent_tool_escape: "Agent 工具逃逸",
  cloud_metadata: "云元数据 / STS / 集群控制面",
  client_lpe: "客户端提权", authz_bypass: "越权 / IDOR", logic_flaw: "业务逻辑",
  client_business_logic: "客户端业务点", client_component_arch: "组件架构",
  client_frontend_backend: "端云交互", client_data_boundary: "数据边界",
  client_protocol: "私有协议",
};
const PHASES = {phase_0: "合规确认", phase_1: "资产侦察", phase_2: "静态审计", phase_3: "动态验证", phase_4: "证据闭环", phase_5: "知识沉淀"};
const SEVERITY = {critical: "严重", high: "高危", medium: "中危", low: "低危", none: "无", info: "信息"};
const BOARD_RATING_SCHEME = "CVSS-B 4.0";
const BOARD_RATING_ORDER = ["none", "low", "medium", "high", "critical"];

function boardFindingLevel(item) {
  const level = item.highest_severity;
  return item.highest_severity_scheme === BOARD_RATING_SCHEME && BOARD_RATING_ORDER.includes(level) ? level : "";
}
const WORKFLOWS = {
  desktop: {title: "客户端工作流", desc: "桌面客户端审计：资产侦察、静态审计、动态验证与证据闭环。", accent: ""},
  web: {title: "Web 工作流", desc: "Web / 小程序 / App 服务端面：越权、业务逻辑、注入与 RCE 链。", accent: "web"},
};
// 仅作 /api/settings 返回前的首屏兜底；正式显示以后端版本为准，改版本时必须同步。
// 2026-12-19 v3.2.20：修正标题版本回退，并与后端 VERSION_TAG 保持一致。
const APP_VERSION = "3.2.20";
let SETTINGS_PROMISE = null;
function getSettings() {
  // 启动阶段多个组件会读 /api/settings；共享同一请求，避免重复往返和响应乱序。
  if (!SETTINGS_PROMISE) {
    SETTINGS_PROMISE = fetch("/api/settings").then((r) => r.json()).catch((err) => {
      SETTINGS_PROMISE = null;
      throw err;
    });
  }
  return SETTINGS_PROMISE;
}

// 等待态组件由 wait-tips.js 提供。万一静态资源被旧缓存挡住，这里给安全降级：
// 各渲染点永远拿到一个可调用函数，绝不因组件缺失让整页渲染抛错。
if (typeof cptfWaitHtml !== "function") {
  window.cptfWaitHtml = () => '<span class="typing"><i></i><i></i><i></i></span>';
}
if (typeof cptfLiveFlowHtml !== "function") {
  window.cptfLiveFlowHtml = () => '<p class="muted mini">实时过程组件未加载，刷新页面即可显示。</p>';
}

// 平台内统一弹窗：所有 confirm/alert 都走这里，标题恒为「来自探途的提示」，
// 不再用浏览器原生弹窗（pywebview 原生框标题会暴露监听端口）。
// 兜底：若前端资源是旧版 HTML（缺这三个 dialog），现场补建，绝不退回浏览器原生弹窗。
function ensureCptfDialogs() {
  if (document.querySelector("#cptf-confirm") && document.querySelector("#cptf-alert")
      && document.querySelector("#cptf-prompt")) return;
  const holder = document.createElement("div");
  holder.innerHTML = `
    <dialog class="modal" id="cptf-confirm"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自探途的提示</h2><p class="muted" id="cptf-confirm-text"></p></div>
      <div class="modal-actions"><button class="btn ghost" value="cancel">取消</button>
      <button class="btn" value="ok" id="cptf-confirm-ok">确定</button></div></form></dialog>
    <dialog class="modal" id="cptf-alert"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自探途的提示</h2><p class="muted" id="cptf-alert-text"></p></div>
      <div class="modal-actions"><button class="btn" value="ok">知道了</button></div></form></dialog>
    <dialog class="modal" id="cptf-prompt"><form method="dialog" class="modal-body">
      <div class="modal-head"><h2>来自探途的提示</h2><p class="muted" id="cptf-prompt-text"></p>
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
  dialog.returnValue = "";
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

/* 多字段表单弹窗（1.5.16，Skills 新增用）：html 注入字段，onOk 返回 false 不关闭 */
function cptfForm(title, html, onOk) {
  ensureCptfDialogs();
  const src = document.querySelector("#cptf-prompt");
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<form method="dialog" class="modal-body">
    <div class="modal-head"><h2>${title}</h2></div>
    <div class="modal-body">${html}</div>
    <p class="modal-msg" id="cptf-form-msg"></p>
    <div class="modal-actions">
      <button class="btn ghost" value="cancel" formnovalidate>取消</button>
      <button class="btn" value="ok" id="cptf-form-ok">确定</button>
    </div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener("close", async () => {
      const ok = dialog.returnValue === "ok";
      let pass = true;
      if (ok && onOk) pass = await onOk();
      dialog.remove();
      resolve(ok && pass !== false);
    }, {once: true});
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
let sessClickTimer = null;
let sessLastClick = {id: 0, at: 0};

async function renameSession(id, current) {
  if (sessClickTimer) { clearTimeout(sessClickTimer); sessClickTimer = null; }
  sessLastClick = {id: 0, at: 0};
  const title = await cptfPrompt("重命名会话：", String(current || "").trim());
  if (!title || !title.trim()) return;
  await fetch(`/api/chat/sessions/${id}/rename`, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({title: title.trim()})});
  render();
}

document.addEventListener("dblclick", (event) => {
  const name = event.target.closest && event.target.closest("[data-sess-rename]");
  if (!name) return;
  event.stopPropagation();
  renameSession(name.dataset.sessRename, name.textContent);
});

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
  const go = t.closest("[data-sess-go]");
  if (go) {
    const target = Number(go.dataset.sessGo);
    const nameNode = go.querySelector("[data-sess-rename]");
    const now = Date.now();
    // 自己判双击：400ms 内同一条目点第二次 = 改名，不依赖浏览器 dblclick
    if (sessLastClick.id === target && now - sessLastClick.at < 400) {
      sessLastClick = {id: 0, at: 0};
      renameSession(target, nameNode ? nameNode.textContent : "");
      return;
    }
    sessLastClick = {id: target, at: now};
    if (sessClickTimer) clearTimeout(sessClickTimer);
    sessClickTimer = setTimeout(() => {
      sessClickTimer = null;
      CHAT_SESSION_ID = target;
      localStorage.setItem("cptf.chatSession", String(CHAT_SESSION_ID));
      render();
    }, 260);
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
    if (!await cptfConfirm("软删除该会话？列表里会消失，消息仍留在库里，不会物理抹掉。")) return;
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
    const data = await getSettings();
    FULL_ACCESS = !!data.full_access;
    syncFullAccess();
  } catch (e) { /* 忽略 */ }
}

function storedHomeSession() {
  const value = Number(localStorage.getItem("cptf.chatSession") || 0);
  return Number.isInteger(value) && value > 0 ? value : 1;
}
let CHAT_SESSION_ID = storedHomeSession();
let CHAT_SESSIONS = [];

const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

// 后端异常时 FastAPI 可能返回纯文本 "Internal Server Error"。
// 不要直接 response.json()，否则界面会显示“意外的标记 'I'”这种无关错误。
async function apiErrorText(response, fallback = "请求失败") {
  let text = "";
  try { text = await response.text(); } catch (error) { /* ignore */ }
  try {
    const data = JSON.parse(text);
    const detail = data.detail ?? data.error ?? data.message;
    if (Array.isArray(detail)) {
      return detail.map((item) => item.msg || JSON.stringify(item)).join("；");
    }
    if (detail) return String(detail);
  } catch (error) { /* not JSON */ }
  const clean = String(text || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  if (clean && !/^internal server error$/i.test(clean)) return clean.slice(0, 300);
  return `${fallback}（HTTP ${response.status}）`;
}

// 只保留后端给的可读诊断：单行、限长、抹掉可能的密钥/令牌。
// 绝不回显 Key 明文，也不回显堆栈（堆栈只会在 error.stack 里，这里不取）。
function safeDiagText(value) {
  let text = String(value == null ? "" : value).replace(/\s+/g, " ").trim();
  if (!text) return "";
  text = text
    .replace(/\bsk-[A-Za-z0-9_-]{4,}/g, "sk-***")
    .replace(/(bearer\s+)[A-Za-z0-9._-]{4,}/ig, "$1***")
    .replace(/((?:api[_-]?key|authorization|token|secret|password)\s*[:=]\s*)\S+/ig, "$1***");
  return text.slice(0, 300);
}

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
  const p = Math.max(0, Math.min(100, percent));
  const off = (100 - p).toFixed(2);
  return `<div class="donut ${cls}">
    <svg viewBox="0 0 48 48" width="54" height="54" aria-hidden="true">
      <circle cx="24" cy="24" r="18" class="donut-bg"></circle>
      <circle cx="24" cy="24" r="18" pathLength="100" class="donut-fg" stroke-dasharray="100" stroke-dashoffset="${off}"${p ? "" : ' opacity="0"'} transform="rotate(-90 24 24)"></circle>
      <text x="24" y="28" text-anchor="middle" class="donut-num">${esc(center)}</text>
    </svg>
    <span class="donut-cap">${esc(caption)}</span>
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

const LIVE_CACHE_CALLS = 25;
let modelStatusRequest = 0;
let cacheStatusMode = "live";
let cacheRefreshView = null;
let cacheRefreshFlight = null;

function cacheRing(kind, metrics, status, note = "") {
  const name = kind === "input" ? "输入命中" : "输出命中";
  const fullName = kind === "input" ? "输入缓存命中率" : "输出缓存命中率";
  const hit = metrics?.hit_tokens, total = metrics?.total_tokens;
  const known = Number.isFinite(hit) && Number.isFinite(total) && hit >= 0 && total > 0 && hit <= total;
  const pct = known ? 100 * (hit / total) : 0;
  // 三态：有数据 / 有调用但供应商没上报缓存量 / 完全没有调用。
  // 过去一律显示「—」，用户看到的就是「永远是 null」。
  const noCalls = !status?.samples;
  const unreported = !known && !noCalls;
  const center = !known ? (unreported ? "未上报" : "暂无")
    : pct === 100 || pct === 0 ? `${pct}%` :
      pct < 0.1 ? "<0.1%" : pct > 99.9 ? ">99.9%" : `${pct.toFixed(1)}%`;
  const details = known
    ? `${hit.toLocaleString("zh-CN")} / ${total.toLocaleString("zh-CN")} Token · 有效样本 ${metrics.samples}/${status.samples} 次`
    : unreported
      ? `供应商未上报${kind === "output" ? "输出" : "输入"}缓存命中量（最近 ${status.samples} 次调用都没有该字段）`
      : "暂无该模型的调用数据";
  const scope = `最近 ${LIVE_CACHE_CALLS} 次已记录调用，每 15 秒刷新`;
  const tip = `${fullName}：${center} · ${details} · ${scope}${note ? " · " + note : ""}`;
  return `<span class="model-cache-ring" role="img" aria-label="${esc(tip)}" title="${esc(tip)}">${donut(pct, center, name, known ? "ring-cache" : "ring-muted")}</span>`;
}

function cacheStatusFromRequests(data, providerId, model) {
  const all = data?.requests?.items;
  if (!Array.isArray(all)) throw new Error("用量响应格式无效");
  const rows = all.filter(row => row.provider_id_at_call === providerId && row.model === model);
  const result = {samples: rows.length, input: {hit_tokens: 0, total_tokens: 0, samples: 0},
                  output: {hit_tokens: 0, total_tokens: 0, samples: 0}};
  for (const row of rows) {
    for (const [kind, hit, total] of [
      ["input", row.cache_read_tokens, row.input_tokens_total],
      ["output", row.output_cache_read_tokens, row.completion_tokens],
    ]) {
      if (!Number.isSafeInteger(hit) || !Number.isSafeInteger(total) || hit < 0 || total <= 0 || hit > total) continue;
      result[kind].hit_tokens += hit;
      result[kind].total_tokens += total;
      result[kind].samples++;
    }
  }
  return result;
}

function paintModelCache(view, data, note) {
  if (view !== cacheRefreshView) return;
  for (const kind of ["input", "output"]) {
    const node = view.host.querySelector(`[data-cache-kind="${kind}"]`);
    if (node) node.innerHTML = cacheRing(kind, data?.[kind], data, note);
  }
}

async function refreshModelCache() {
  const view = cacheRefreshView;
  if (!view || document.hidden || cacheRefreshFlight === view) return;
  cacheRefreshFlight = view;
  try {
    let data, note = "";
    const options = {cache: "no-store", signal: AbortSignal.timeout(8000)};
    if (cacheStatusMode === "live") {
      const response = await fetch("/api/usage/cache-status", options);
      if (response.status === 404) cacheStatusMode = "ledger";
      else {
        if (!response.ok) throw new Error("读取缓存统计失败");
        data = await response.json();
        if (data.provider_id !== view.providerId || data.model !== view.model) return;
      }
    }
    if (cacheStatusMode === "ledger") {
      // 已安装的前端热更基线没有轻量接口，复用已授权的本地用量台账。
      const qs = new URLSearchParams({provider_id: view.providerId, model: view.model,
                                      page_size: LIVE_CACHE_CALLS, dimension_limit: 1, detail_limit: 1});
      const response = await fetch(`/api/usage/summary?${qs}`, options);
      if (!response.ok) throw new Error("读取用量台账失败");
      data = cacheStatusFromRequests(await response.json(), view.providerId, view.model);
      if (!data.output.samples) note = "当前基线不记录输出缓存";
    }
    view.last = data;
    paintModelCache(view, data, note);
  } catch (_) {
    paintModelCache(view, view.last, "刷新失败，等待重试");
  } finally {
    if (cacheRefreshFlight === view) cacheRefreshFlight = null;
  }
}

/* ---------------- 模型调度器组件（1.5.15 idev 风格） ----------------
   所有「选模型」的入口统一走这里渲染：侧栏默认 Agent、run 的执行模型切换、
   工作流对话框模型下拉、composer 模型 chip、主页全局对话模型 pill。
   数据源 /api/model-scheduler：Auto + 全部 agent 档案，含冷却/可用状态。
   行样式对齐 idev：状态点 + 模型名 + 思考强度档 + 倍率（上下文/窗口档），
   不再显示"供应商名 / 模型名"长前缀——供应商只做分组标题。
   Auto=store.pick_provider 同一套逻辑（默认档优先、冷却自动跳过），所见即所跑。 */
let SCHEDULER_CACHE = null;
async function schedulerData() {
  if (!SCHEDULER_CACHE) {
    SCHEDULER_CACHE = await fetch("/api/model-scheduler").then((r) => r.json()).catch(() => null);
    setTimeout(() => { SCHEDULER_CACHE = null; }, 5000); // 冷却状态会变，短缓存
  }
  return SCHEDULER_CACHE;
}

// 思考强度档：以后端 /api/model-scheduler 返回的 reasoning.levels 为准。
// 不再在前端按模型名猜，避免中转站改名后档位错配；老后端才走最小回退。
const EFFORT_VALUE_LABEL = {off: "关闭", low: "Low", medium: "Medium",
                            high: "High", max: "Max", xhigh: "Xhigh"};
function schedulerEffortLevels(item) {
  const cap = item && item.reasoning;
  if (cap && Array.isArray(cap.levels) && cap.levels.length) {
    return cap.levels.map((lv) => {
      if (typeof lv === "string") return {value: lv, label: EFFORT_VALUE_LABEL[lv] || lv};
      return {value: lv.value, label: lv.label || EFFORT_VALUE_LABEL[lv.value] || lv.value};
    });
  }
  return [{value: "off", label: "关闭"}, {value: "low", label: "低"}, {value: "medium", label: "中"}];
}
// 选中态记录：profile_id -> level（会话内存；调度器重开时回显）
const SCHED_EFFORT_PICK = {};
// 倍率：窗口越大档越高（idev 的 0.2x~2.2x 是计费倍率；这里用窗口档近似并在 title 说明）
function schedulerRate(item) {
  const win = item.context_window || 0;
  if (!win) return "—";
  if (win >= 1000000) return "2.0x";
  if (win >= 400000) return "1.5x";
  if (win >= 256000) return "1.0x";
  if (win >= 131072) return "0.5x";
  return "0.2x";
}

function schedulerRowHtml(item) {
  const short = (item.name || "").replace(/^.*? \/ /, "");   // 去掉「供应商 / 」前缀
  const dot = !item.usable ? "warn" : (item.cooldown ? "warn" : "ok");
  const flag = !item.usable
    ? (item.cooldown ? `<span class="muted mini">⚠ ${esc(item.cooldown.kind)}</span>`
                     : `<span class="muted mini">⚠ 无Key</span>`)
    : (item.is_default ? `<span class="muted mini">默认</span>` : "");
  const picked = SCHED_EFFORT_PICK[item.profile_id];
  const active = picked || item.is_default ? ` active` : "";
  const maxLevel = item.reasoning && item.reasoning.max_level;
  const levelTag = maxLevel && maxLevel !== "off"
    ? `<span class="sched-level">${esc(EFFORT_VALUE_LABEL[maxLevel] || maxLevel)}</span>` : "";
  return `<div class="sched-row-wrap">
    <button type="button" class="sched-row${active}"
      data-profile-id="${item.profile_id}" title="${esc(item.name)} · 窗口 ${fmtShort(item.context_window || 0)} · 档位上限 ${esc(maxLevel || "-")} · 点▸选强度，点行切模型">
      <span class="sched-dot ${dot}"></span>
      <span class="sched-name">${esc(short)}</span>
      ${levelTag}
      <span class="sched-rate">${schedulerRate(item)}</span>
      ${flag}
      <span class="sched-caret" data-effort-caret="${item.profile_id}">▸</span>
    </button>
    <div class="sched-effort-panel" hidden data-panel-for="${item.profile_id}"></div>
  </div>`;
}

function applyEffortLevel(level) {
  const map = {"关闭": "off", "关": "off", "低": "low", "中": "medium",
               "高": "high", "最高": "high", "Max": "max", "Xhigh": "xhigh",
               off: "off", low: "low", medium: "medium", high: "high",
               max: "max", xhigh: "xhigh"};
  const lv = map[level] || "medium";
  return fetch("/api/settings/thinking-effort", {
    method: "PUT", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({level: lv})}).catch(() => null);
}

/** 点了某模型的强度档：在行下方展开 idev 式侧栏（Effort 档位 + Select）。 */
function openEffortPanel(rowBtn, panel, item, onSelect) {
  const levels = schedulerEffortLevels(item);
  const fallback = (item.reasoning && item.reasoning.default) || "medium";
  const globalEffort = (SCHEDULER_CACHE && SCHEDULER_CACHE.current_effort) || "";
  const current = SCHED_EFFORT_PICK[item.profile_id]
    || (levels.some((lv) => lv.value === globalEffort) ? globalEffort : fallback);
  const src = (item.reasoning && item.reasoning.source) || "";
  const srcLabel = src === "model-metadata" ? "厂商元数据"
    : (src === "model-catalog" ? "厂商模型目录"
      : (src === "manual" ? "手动覆盖" : "仅 token 预算"));
  document.querySelectorAll(".sched-effort-panel").forEach((p) => {
    if (p !== panel) { p.hidden = true; p.innerHTML = ""; }
  });
  panel.innerHTML = `<div class="sched-effort-head"><span>Effort</span>
      <span class="muted mini">${esc(srcLabel)}</span>
      <button type="button" class="sched-effort-close" title="收起">✕</button></div>
    ${levels.map((lv) => `<button type="button" class="sched-effort-row ${lv.value === current ? "active" : ""}" data-level="${esc(lv.value)}">
      <span>${esc(lv.label)}</span>${lv.value === current ? `<span class="sched-effort-check">✓</span>` : ""}</button>`).join("")}
    <button type="button" class="sched-effort-select">Select</button>`;
  panel.hidden = false;
  panel.querySelector(".sched-effort-close").onclick = (event) => {
    event.stopPropagation();
    panel.hidden = true; panel.innerHTML = "";
  };
  panel.querySelectorAll(".sched-effort-row").forEach((row) => row.onclick = (event) => {
    event.stopPropagation();
    panel.querySelectorAll(".sched-effort-row").forEach((r) => r.classList.remove("active"));
    row.classList.add("active");
    const check = panel.querySelector(".sched-effort-check");
    if (check) check.remove();
    row.insertAdjacentHTML("beforeend", `<span class="sched-effort-check">✓</span>`);
  });
  panel.querySelector(".sched-effort-select").onclick = (event) => {
    event.stopPropagation();
    const activeRow = panel.querySelector(".sched-effort-row.active");
    const level = activeRow ? activeRow.dataset.level : current;
    SCHED_EFFORT_PICK[item.profile_id] = level;
    if (onSelect) onSelect(item.profile_id, level);
  };
}

function bindSchedulerInteractions(root, data, onPick) {
  root.querySelectorAll(".sched-row").forEach((rowBtn) => {
    rowBtn.onclick = (event) => {
      if (event.target.closest("[data-effort-caret], .sched-effort-panel, .sched-effort-select, .sched-effort-row, .sched-effort-close")) return;
      const pid = parseInt(rowBtn.dataset.profileId, 10);
      closeAllModelPops();
      onPick(pid, SCHED_EFFORT_PICK[pid] || "");
    };
  });
  root.querySelectorAll("[data-effort-caret]").forEach((caret) => {
    caret.onclick = (event) => {
      event.preventDefault();
      event.stopPropagation();
      const wrap = caret.closest(".sched-row-wrap");
      const panel = wrap && wrap.querySelector(".sched-effort-panel");
      const rowBtn = wrap && wrap.querySelector(".sched-row");
      if (!panel || !rowBtn) return;
      if (!panel.hidden) { panel.hidden = true; panel.innerHTML = ""; return; }
      const pid = parseInt(rowBtn.dataset.profileId, 10);
      const item = data.items.find((it) => it.profile_id === pid);
      if (!item) return;
      openEffortPanel(rowBtn, panel, item, (profileId, level) => {
        closeAllModelPops();
        onPick(profileId, level);
      });
    };
  });
}

function closeAllModelPops() {
  if (window.__cptfSchedDismiss) {
    document.removeEventListener("mousedown", window.__cptfSchedDismiss, true);
    window.__cptfSchedDismiss = null;
  }
  const floating = document.querySelector("#model-scheduler-pop");
  if (floating) floating.remove();
  ["#model-pop", "#ctx-pop"].forEach((sel) => {
    const node = document.querySelector(sel);
    if (node) node.hidden = true;
  });
  ["#chat-model-pill", "#chat-ctx"].forEach((sel) => {
    const node = document.querySelector(sel);
    if (node) node.classList.remove("open");
  });
}

/** 在 anchorEl 附近弹出调度器。onPick(profileId, level) 回调选中档案（0 = Auto）。 */
async function openModelScheduler(anchorEl, onPick, currentProfileId) {
  const token = (window.__cptfSchedToken = (window.__cptfSchedToken || 0) + 1);
  const route = (location.hash || "").split("?")[0];
  const data = await schedulerData();
  if (!data) { cptfAlert("调度器数据加载失败"); return; }
  if (window.__cptfSchedToken !== token) return;          // 已被关闭 / 切页
  if ((location.hash || "").split("?")[0] !== route) return;
  closeAllModelPops();
  if (window.__cptfSchedToken !== token) return;
  const pop = document.createElement("div");
  pop.className = "model-pop sched-grid";
  pop.id = "model-scheduler-pop";
  const autoActive = !currentProfileId;
  const groups = new Map();
  data.items.forEach((item) => {
    const g = item.provider || "其他";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(item);
  });
  pop.innerHTML = `<div class="pop-title">模型调度
      <span class="muted mini">${data.cooldown_count ? data.cooldown_count + " 个冷却中" : "全部可用"} · 倍率≈窗口档</span></div>
    <button type="button" class="sched-row auto ${autoActive ? "active" : ""}" data-profile-id="0">
      <span class="sched-dot auto"></span><span class="sched-name">Auto</span>
      <span class="muted mini">默认档优先 · 冷却自动跳过</span>
    </button>
    ${[...groups.entries()].map(([g, items]) =>
      `<div class="sched-group"><div class="sched-group-name">${esc(g)}</div>` +
      items.map(schedulerRowHtml).join("") + `</div>`).join("")}`;
  document.body.appendChild(pop);
  const rect = anchorEl.getBoundingClientRect();
  pop.style.top = Math.min(rect.bottom + 6, window.innerHeight - pop.offsetHeight - 12) + "px";
  pop.style.left = Math.min(rect.left, window.innerWidth - pop.offsetWidth - 12) + "px";
  if (window.__cptfSchedDismiss) document.removeEventListener("mousedown", window.__cptfSchedDismiss, true);
  window.__cptfSchedDismiss = (event) => {
    if (!(event.target instanceof Element)) return;
    if (pop.contains(event.target) || (anchorEl && anchorEl.contains(event.target))) return;
    closeAllModelPops();
    document.removeEventListener("mousedown", window.__cptfSchedDismiss, true);
    window.__cptfSchedDismiss = null;
  };
  document.addEventListener("mousedown", window.__cptfSchedDismiss, true);
  bindSchedulerInteractions(pop, data, (profileId, level) => {
    if (window.__cptfSchedDismiss) {
      document.removeEventListener("mousedown", window.__cptfSchedDismiss, true);
      window.__cptfSchedDismiss = null;
    }
    closeAllModelPops();
    onPick(profileId, level || "");
  });
}
function closeModelScheduler() {
  closeAllModelPops();
}
// composer-v1.js 加载早于 app.js，通过桥接拿到调度器
window.CPTF_MODEL_SCHEDULER = openModelScheduler;


async function loadModelStatus() {
  const host = document.querySelector("#model-status");
  if (!host) return;
  const request = ++modelStatusRequest;
  let s;
  try { s = await fetch("/api/model-status").then((r) => r.json()); } catch (e) { return; }
  if (s.provider && s.balance && !s.balance.available) {
    const fresh = await fetch("/api/model-status?refresh=1").then((r) => r.json()).catch(() => null);
    if (fresh) s = fresh;
  }
  if (request !== modelStatusRequest) return;
  if (!s.provider) {
    cacheRefreshView = null;
    host.oncontextmenu = null;
    host.innerHTML = `<p class="muted mini">未配置模型，点下方「添加模型」</p>`;
    return;
  }
  const win = s.context_window || 0;
  const ctxCircle = donut(win ? 100 : 0, win ? fmtShort(win) : "—", "上下文");
  const balTip = (s.balance && s.balance.note)
    ? s.balance.note
    : "点击刷新真实余额；右键配置来源";
  const ctxTip = (s.context_window_source === "heuristic" ? "估算窗口 · " : "") + "左键改上下文窗口；右键编辑余额来源";
  host.innerHTML = `<div class="donut-row model-status-rings">
    <span class="balance-donut-wrap" title="${esc(balTip)}">${balanceDonut(s.balance)}</span>
    <span id="ctx-circle" title="${ctxTip}">${ctxCircle}</span>
    <span data-cache-kind="input">${cacheRing("input", null, null, "等待刷新")}</span>
    <span data-cache-kind="output">${cacheRing("output", null, null, "等待刷新")}</span>
  </div>
    <div class="ms-meta muted mini">${esc(s.provider)} · ${esc(s.model)}</div>`;
  cacheRefreshView = s.provider_id && s.model ? {host, providerId: s.provider_id, model: s.model} : null;
  refreshModelCache();
  const ctx = host.querySelector("#ctx-circle");
  if (ctx && s.provider_id) {
    ctx.style.cursor = "pointer";
    ctx.onclick = () => openContextWindowDialog(s.provider_id, win);
  }
  const balCircle = host.querySelector(".balance-donut-wrap");
  if (balCircle && s.provider_id) {
    balCircle.style.cursor = "pointer";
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
  }
  // 保留余额环和上下文环的右键编辑；缓存环仅显示指标。
  host.oncontextmenu = s.provider_id ? (event) => {
    if (!event.target.closest(".balance-donut-wrap, #ctx-circle")) return;
    event.preventDefault();
    event.stopPropagation();
    openBalanceConfigDialog(s.provider_id, s.balance);
  } : null;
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
  // 1.x 新页面：files / review / terminal / vault / market / logs / orchestrate / syslog
  const KNOWN = ["home", "overview", "desktop", "web", "agents", "orchestrate",
                 "syslog", "files", "review", "terminal", "vault", "skills", "market", "logs",
                 "asset-map", "browser", "takeover"];
  // 页面注册与路由共用 V1.PAGES，避免新页面被静默重定向到首页。
  const v1Pages = window.CPTF_V1?.PAGES;
  const page = KNOWN.includes(parts[0]) || (v1Pages && Object.hasOwn(v1Pages, parts[0])) ? parts[0] : "home";
  const runId = (page === "desktop" || page === "web") && parts[1] === "run" ? parts[2] : null;
  const params = {};
  if (queryPart) queryPart.split("&").forEach((kv) => {
    const [key, value] = kv.split("=");
    if (key) params[key] = decodeURIComponent(value || "");
  });
  return {page, runId, params};
}

/* ---------- 主页 ---------- */
/* ---------- 运行状态语义 ----------
   运行累加、暂停冻结、恢复续计、停止定格：
   时间基准取后端事件（pause/stop 由服务端写），刷新后仍能对上；
   工作流 live 点、思考过程读秒、当前挖掘面共用同一套状态色。 */
const RUN_STATE_LABEL = {
  running: "执行中", paused: "已暂停", blocked: "待审批",
  stopped: "已停止", completed: "已完成", failed: "已失败",
  rolled_back: "已回滚（历史保留）",
};
const RUN_DOT_VISIBLE = ["running", "paused", "blocked", "stopped", "failed"];

function liveDotClass(status) {
  if (status === "paused" || status === "blocked") return "live-dot paused";
  if (status === "stopped" || status === "failed") return "live-dot stopped";
  return "live-dot";
}

/* 冻结时刻：暂停取 pause 事件、停止取 stop 事件；其它终态取最后一条事件。 */
function runFreezeAt(detail) {
  const status = detail && detail.status;
  const events = (detail && detail.events) || [];
  const want = status === "paused" ? "pause" : status === "stopped" ? "stop" : null;
  if (want) {
    for (let i = events.length - 1; i >= 0; i -= 1) {
      if (events[i].kind === want) return events[i].at || "";
    }
  }
  return events.length ? (events[events.length - 1].at || "") : "";
}

/* 暂停区间：pause → resume 配对；正在暂停则延长到冻结时刻。 */
function pausedIntervals(detail, status, freezeAt) {
  const events = (detail && detail.events) || [];
  const out = [];
  let pauseAt = null;
  events.forEach((event) => {
    const at = Date.parse(event.at || "");
    if (Number.isNaN(at)) return;
    if (event.kind === "pause") pauseAt = at;
    else if (event.kind === "resume" && pauseAt !== null) { out.push([pauseAt, at]); pauseAt = null; }
  });
  if (pauseAt !== null) {
    out.push([pauseAt, status === "paused" ? (Date.parse(freezeAt || "") || Date.now()) : pauseAt]);
  }
  return out;
}

/* 扣掉与 [start, end] 重叠的暂停区间，得到真实累加耗时。 */
function activeElapsedMs(start, end, intervals) {
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return 0;
  return intervals.reduce((ms, span) => {
    const from = Math.max(start, span[0]);
    const to = Math.min(end, span[1]);
    return ms - Math.max(0, to - from);
  }, end - start);
}

function metricCards(items, projectId) {
  const waiting = items.filter((item) => ["paused", "blocked"].includes(item.status)).length;
  const verified = items.reduce((sum, item) => sum + ((item.finding_counts || {}).reproduced || 0), 0);
  const submitted = items.reduce((sum, item) => sum + ((item.finding_counts || {}).submitted || 0), 0);
  const projects = projectId ? 1 : BOARD.totals.projects;
  const assets = projectId
    ? new Set(items.map((item) => `${item.project_id}:${item.asset_id}`)).size
    : BOARD.totals.assets;
  return `<section class="metrics">
    <div class="metric"><span>项目</span><strong>${projects}</strong></div>
    <div class="metric"><span>资产</span><strong>${assets}</strong></div>
    <div class="metric"><span>任务</span><strong>${items.length}</strong></div>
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
  const highest = items.map(boardFindingLevel).reduce((best, level) =>
    BOARD_RATING_ORDER.indexOf(level) > BOARD_RATING_ORDER.indexOf(best) ? level : best, "");
  const status = group.connected ? badge("节点在线", "ok") : badge("节点未连接", "offline");
  return `<article class="wf-card ${wf.accent}">
    <div class="card-head"><h2>${wf.title}</h2>${status}</div>
    <p class="wf-desc">${wf.desc}</p>
    <p class="muted">${nodeLine(group)}</p>
    <div class="wf-stats">
      <div><span>项目</span><strong>${workflowProjects(items).length}</strong></div>
      <div><span>已复现</span><strong>${verified}</strong></div>
      <div><span>最高评级 · ${BOARD_RATING_SCHEME}</span><strong>${highest ? SEVERITY[highest] : "暂无评级"}</strong></div>
    </div>
    <div class="wf-actions"><a class="btn" href="#/${kind}">进入工作流</a></div>
  </article>`;
}

function recentTable(items) {
  if (!items.length) return `<div class="empty"><strong>还没有项目</strong><span>在工作流里新建项目后，最近活动会显示在这里。</span></div>`;
  const rows = items.slice(0, 8).map((item) => {
    const level = boardFindingLevel(item);
    return `<tr data-go="${item.workflow || item._workflow}/${item.run_id}">
    <td>${badge(item._label, item._workflow === "web" ? "low" : "")}</td>
    <td><div class="stack"><strong>${esc(item.project)}</strong><span class="muted">${esc(item.asset)} ${esc(item.version)}</span></div></td>
    <td>${PHASES[item.phase] || esc(item.phase) || "—"}</td>
    <td>${when(item.tested_at)}</td>
    <td>${level ? badge(SEVERITY[level], level) : "暂无评级"}</td>
  </tr>`;
  }).join("");
  return `<div class="table-wrap"><table><thead><tr><th>工作流</th><th>测试资产</th><th>阶段</th><th>测试时间</th><th>最高评级 · ${BOARD_RATING_SCHEME}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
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

/* ---------- 全局截图：普通视口 / 整页长图 / 隐藏 探途 截屏 ---------- */
let SHOT_TOAST_TIMER = null;
function shotToast(text, bad) {
  let node = document.getElementById("shot-toast");
  if (!node) {
    node = document.createElement("div");
    node.id = "shot-toast";
    document.body.appendChild(node);
  }
  node.textContent = text;
  node.classList.toggle("bad", !!bad);
  node.classList.add("show");
  if (SHOT_TOAST_TIMER) clearTimeout(SHOT_TOAST_TIMER);
  SHOT_TOAST_TIMER = setTimeout(() => node.classList.remove("show"), 2800);
}

async function cptfScreenshot(mode, hideApp) {
  const kind = mode || "screen";
  shotToast(kind === "screen"
    ? (hideApp ? "正在截取客户机（已隐藏 探途）…" : "正在截取客户机屏幕…")
    : "正在截取浏览器…");
  try {
    const res = await fetch("/api/screenshot", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({mode: kind, hide_app: !!hideApp, conversation: conversationKey()})});
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.detail || data.error || "截图失败");
    if (!data.url) throw new Error("截图失败：没有返回文件");
    const a = document.createElement("a");
    a.href = data.url;
    a.download = data.url.split("/").pop() || "cptf-shot.png";
    document.body.appendChild(a);
    a.click();
    a.remove();
    const size = data.bytes ? " · " + Math.max(1, Math.round(data.bytes / 1024)) + " KB" : "";
    shotToast("已保存 " + a.download + size);
  } catch (err) {
    shotToast("截图失败：" + (err && err.message ? err.message : err), true);
  }
}
window.cptfScreenshot = cptfScreenshot;

async function cptfEvidence(kind, opts) {
  const payload = Object.assign({kind, phase: "single", conversation: conversationKey()}, opts || {});
  const runMatch = (location.hash || "").match(/\/run\/(\d+)/);
  if (runMatch) payload.run_id = Number(runMatch[1]);
  shotToast(kind === "browser" ? "正在落浏览器取证…" : "正在落取证…");
  try {
    const res = await fetch("/api/evidence/capture", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)});
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.detail || data.error || "取证失败");
    const name = data.label ? "「" + data.label + "」" : "";
    shotToast("取证已落盘 " + name + (data.pair && data.pair.ready ? " · before/after 已成对" : ""));
    return data;
  } catch (err) {
    shotToast("取证失败：" + (err && err.message ? err.message : err), true);
    return null;
  }
}
window.cptfEvidence = cptfEvidence;

function openShotMenu(anchor) {
  let pop = document.getElementById("shot-pop");
  if (!pop) {
    pop = document.createElement("div");
    pop.id = "shot-pop";
    pop.className = "popover shot-pop";
    pop.hidden = true;
    document.body.appendChild(pop);
  }
  const key = anchor && anchor.id ? anchor.id : "";
  if (!pop.hidden && pop.dataset.anchor === key) { pop.hidden = true; return; }
  if (typeof closeAllModelPops === "function") closeAllModelPops();
  pop.dataset.anchor = key;
  pop.innerHTML = `<div class="pop-title">全局取证<span class="muted mini">客户机截图 / 浏览器与 Burp 证据</span></div>
    <button type="button" class="pop-row" data-shot-mode="screen" data-shot-hide="0">
      <span class="pop-main">客户机截图</span><span class="muted mini">F2 · 当前桌面</span></button>
    <button type="button" class="pop-row" data-shot-mode="screen" data-shot-hide="1">
      <span class="pop-main">客户机截图（隐藏 探途）</span><span class="muted mini">F3</span></button>
    <button type="button" class="pop-row" data-evidence-kind="browser" data-full-page="1">
      <span class="pop-main">内置浏览器取证</span><span class="muted mini">整页 · 落证据包</span></button>
    <button type="button" class="pop-row" data-evidence-kind="screen" data-window-title="Burp">
      <span class="pop-main">Burp 窗口取证</span><span class="muted mini">截图 · 落证据包</span></button>`;
  pop.hidden = false;
  anchorPopover(pop, anchor, "right");
  pop.querySelectorAll("[data-shot-mode]").forEach((btn) => {
    btn.onclick = (event) => {
      event.stopPropagation();
      pop.hidden = true;
      cptfScreenshot(btn.dataset.shotMode, btn.dataset.shotHide === "1");
    };
  });
  pop.querySelectorAll("[data-evidence-kind]").forEach((btn) => {
    btn.onclick = (event) => {
      event.stopPropagation();
      pop.hidden = true;
      const kind = btn.dataset.evidenceKind;
      const opts = {label: kind === "browser" ? "browser-manual" : "burp-window",
                    full_page: btn.dataset.fullPage === "1"};
      if (btn.dataset.windowTitle) opts.window_title = btn.dataset.windowTitle;
      cptfEvidence(kind, opts);
    };
  });
}
window.cptfOpenShotMenu = openShotMenu;

document.addEventListener("click", (event) => {
  const trigger = event.target instanceof Element ? event.target.closest("[data-shot-menu]") : null;
  if (trigger) {
    event.preventDefault();
    event.stopPropagation();
    openShotMenu(trigger);
    return;
  }
  const pop = document.getElementById("shot-pop");
  if (pop && !pop.hidden && !(event.target instanceof Element && event.target.closest("#shot-pop"))) {
    pop.hidden = true;
  }
}, true);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    const pop = document.getElementById("shot-pop");
    if (pop) pop.hidden = true;
  }
});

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
        <button type="button" class="icon-btn shot-btn" id="chat-shot-btn" data-shot-menu
                data-tip="截取客户机（普通 / 隐藏 探途）">${ICON.camera}</button>
        <button type="button" class="pill" id="chat-clear"
                title="清空当前对话内容（只清屏，不删除会话）">清屏</button>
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
    <div class="composer-foot"><span class="muted" id="chat-model">使用默认 Agent</span><span class="muted">Enter 发送 · Shift+Enter 换行 · ↑ 回溯历史 · 可拖入文件</span></div>
    <div class="popover" id="ctx-pop" hidden></div>
    <div class="popover" id="model-pop" hidden></div>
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
    <div class="sess-row ${x.id === CHAT_SESSION_ID ? "active" : ""}" data-sess-go="${x.id}"
      title="单击切换，双击名称重命名">
      <span class="sess-name" data-sess-rename="${x.id}" title="双击重命名">${esc(x.title)}</span>
      <span class="muted mini sess-time">${x.last_at ? esc(fmtShortTime(x.last_at)) : ""} · ${x.message_count}条</span>
      <span class="row-actions sess-ops">
        <button class="icon-btn mini" data-sess-archive="${x.id}" data-arch="${x.archived ? 1 : 0}"
          title="${x.archived ? "取消归档" : "归档"}">${x.archived ? "取消归档" : "归档"}</button>
        <button class="icon-btn mini danger" data-sess-del="${x.id}" title="软删除：列表隐藏，消息仍在库里">删除</button>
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

let OVERVIEW_PROJECT = "";  // 总览的项目筛选（空 = 全部项目）

function jsProgressHtml(detail) {
  const events = detail && detail.events ? detail.events : [];
  const rows = events.filter((e) => e.kind === "js_progress");
  if (!rows.length) return "";
  const groups = new Map();
  rows.forEach((e) => {
    const payload = e.payload || {};
    const host = e.step || "target";
    const cur = groups.get(host) || {host, done: 0, total: 0, endpoints: 0, phase: "", matched: null};
    if (payload.phase === "repro") {
      cur.phase = "repro";
      cur.matched = !!payload.matched;
    } else if (payload.phase === "done") {
      cur.phase = "done";
      cur.done = payload.total || cur.done;
      cur.total = payload.total || cur.total;
      cur.endpoints = payload.endpoints || cur.endpoints;
    } else {
      cur.phase = "fetch";
      cur.done = Math.max(cur.done, payload.done || 0);
      cur.total = Math.max(cur.total, payload.total || 0);
      cur.endpoints = Math.max(cur.endpoints, payload.endpoints || 0);
    }
    groups.set(host, cur);
  });
  const cards = [...groups.values()].map((item) => {
    const pct = item.total ? Math.min(100, Math.round(item.done / item.total * 100)) : (item.phase === "done" ? 100 : 0);
    const label = item.phase === "repro"
      ? (item.matched ? "复现通过" : "复现未通过")
      : item.phase === "done" ? "清洗完成" : "抓取脚本";
    return `<div class="js-progress">
      <div class="js-progress-head"><strong>${esc(item.host)}</strong>
        <span class="muted mini">${label} · 已抽 ${item.endpoints} 个接口</span></div>
      <div class="js-progress-bar"><span style="width:${pct}%"></span></div>
      <div class="muted mini">${item.done}/${item.total || "?"} 个脚本</div>
    </div>`;
  }).join("");
  return `<section class="card js-progress-card"><div class="card-head">
    <h2>JS 清洗 / 接口</h2><span class="muted mini">测试阶段产出，按资产归档供下次复用</span></div>${cards}</section>`;
}

async function renderAssetMap() {
  const listed = await fetch("/api/projects").then((r) => r.json()).catch(() => ({items: []}));
  const projects = (listed.items || []).map((item) => ({id: item.id, name: item.name}));
  const selected = new URLSearchParams((location.hash.split("?")[1] || "")).get("project")
    || (projects[0] && String(projects[0].id)) || "";
  const options = projects.map((item) =>
    `<option value="${item.id}"${String(item.id) === selected ? " selected" : ""}>${esc(item.name)}</option>`).join("");
  let body = `<p class="muted">还没有项目。在主页贴 SRC 规则或账号截图，首页会直接调用被动收集。</p>`;
  window.__assetMapData = null;
  if (selected) {
    const data = await fetch("/api/projects/" + selected + "/asset-map").then((r) => r.json());
    if (!data.ready) {
      body = `<div class="empty"><strong>还没有资产地图</strong><span>${esc(data.note || "")}</span>
        <span class="muted">回主页让它继续调用 src_recon，不用在这个页面再开一轮对话。</span></div>`;
    } else {
      window.__assetMapData = data;
      body = assetMapBody(data);
    }
  }
  return `<div class="page-head"><div><p class="eyebrow">SRC / 众测</p><h1>资产集群</h1>
    <p class="sub">按服务入口展示，同服务别名可展开。域名链接只手动打开，不自动启动测试；收集仍在主页完成。</p></div>
    <div class="row-actions"><button type="button" class="btn ghost mini" id="asset-collect-btn">运行被动收集</button>
    <span class="muted mini" id="asset-collect-status"></span>
    <select id="asset-map-project" class="mini-select">${options}</select></div></div>${body}`;
}

document.addEventListener("change", (event) => {
  if (!event.target || event.target.id !== "asset-map-project") return;
  location.hash = "#/asset-map?project=" + encodeURIComponent(event.target.value);
});

document.addEventListener("click", async (event) => {
  const collectButton = event.target.closest && event.target.closest("#asset-collect-btn");
  if (!collectButton) return;
  {
    const project = document.querySelector("#asset-map-project");
    if (!project || !project.value) return;
    if (collectButton.disabled) return;
    const target = await cptfPrompt("目标根域（如 tencent.com）", "tencent.com");
    if (target === null) return;
    const program = await cptfPrompt("程序名（可空，如 tencent）", "");
    const statusNode = document.querySelector("#asset-collect-status");
    const setStatus = (text) => { if (statusNode) statusNode.textContent = text; };
    collectButton.disabled = true;
    setStatus("创建后台任务…");
    try {
      const response = await fetch(`/api/projects/${project.value}/recon/collect/jobs`, {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({target, program: program || "", engines: "hunter", include_ct: true}),
      });
      const job = await response.json();
      if (!response.ok || job.ok === false) {
        setStatus("");
        return cptfAlert(job.error || job.reason || "被动收集任务创建失败");
      }
      const terminal = new Set(["done", "blocked", "error", "stale"]);
      let latest = job;
      const started = Date.now();
      while (!terminal.has(latest.status) && Date.now() - started < 5 * 60 * 1000) {
        setStatus(`后台收集 ${latest.stage || latest.status} · ${(latest.stages || []).length} 个阶段`);
        await new Promise((resolve) => setTimeout(resolve, 2000));
        latest = await fetch(`/api/projects/${project.value}/recon/collect/jobs/${encodeURIComponent(latest.job_id)}`)
          .then((r) => r.json()).catch(() => latest);
      }
      const material = (latest.result && latest.result.assets_total) || 0;
      const hosts = (latest.result && latest.result.new_hosts) || 0;
      if (latest.status === "done") {
        setStatus(`完成 · 资产 ${material} 条`);
        cptfAlert(`被动收集完成：新增候选 ${hosts} 个，资产库 ${material} 条。候选不等于授权。`);
      } else if (latest.status === "stale" || !terminal.has(latest.status)) {
        setStatus(`后台继续 · ${latest.stage || latest.status}`);
        cptfAlert(`任务仍在后台运行（${latest.job_id}），稍后刷新资产集群查看。`);
      } else {
        setStatus("");
        cptfAlert(latest.error || (latest.result && (latest.result.error || latest.result.reason)) || "被动收集未完成");
      }
      render();
    } finally {
      collectButton.disabled = false;
    }
    return;
  }
});

document.addEventListener("click", async (event) => {
  const bulk = event.target.closest && event.target.closest("#asset-start-web, #asset-start-desktop");
  if (bulk) {
    const project = assetProjectId();
    const workflow = bulk.id === "asset-start-web" ? "web" : "desktop";
    const hosts = [...document.querySelectorAll("#asset-map-rows .asset-sel:checked")]
      .map((box) => (ASSET_SCOPES.get(box.dataset.assetKey) || [])[0]).filter(Boolean);
    if (!project || !hosts.length) return;
    const ok = await cptfConfirm(`对选中的 ${hosts.length} 个资产逐个启动${workflow === "web" ? " Web" : "客户端"}工作流？`);
    if (!ok) return;
    const note = document.querySelector("#asset-sel-note");
    const started = [], failed = [];
    for (const host of hosts) {
      try {
        const response = await fetch(`/api/projects/${project}/asset-map/start`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({host, workflow}),
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok && body.run_id) started.push(body.run_id); else failed.push(host);
      } catch (_) { failed.push(host); }
      if (note) note.textContent = `启动中… 已启动 ${started.length} / ${hosts.length}`;
    }
    if (note) note.textContent = `已选 ${hosts.length} 项`;
    cptfAlert(`已启动 ${started.length} 个${workflow === "web" ? " Web" : "客户端"}任务` +
      (failed.length ? `；${failed.length} 个未启动（可能不在授权范围或入口不可用）` : ""));
    return;
  }
  const button = event.target.closest && event.target.closest("[data-map-start]");
  if (!button) return;
  const host = button.dataset.host;
  const workflow = button.dataset.mapStart;
  const project = document.querySelector("#asset-map-project");
  if (!project || !project.value) return;
  const ok = await cptfConfirm(`对 ${host} 启动${workflow === "web" ? " Web" : "客户端"}自动渗透？只启动这一条。`);
  if (!ok) return;
  const response = await fetch(`/api/projects/${project.value}/asset-map/start`, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({host, workflow}),
  });
  const body = await response.json();
  if (!response.ok || !body.run_id) {
    cptfAlert((body && body.detail) || "未启动：资产可能不在 SRC 规则范围内");
    return;
  }
  location.hash = `#/${workflow}/run/${body.run_id}`;
});

function renderOverview() {
  const all = [
    ...BOARD.desktop.items.map((item) => ({...item, _workflow: "desktop", _label: "客户端"})),
    ...BOARD.web.items.map((item) => ({...item, _workflow: "web", _label: "Web"})),
  ].sort((a, b) => String(b.tested_at).localeCompare(String(a.tested_at)));
  const projectNames = new Map();
  all.forEach((item) => {
    if (!projectNames.has(String(item.project_id))) projectNames.set(String(item.project_id), item.project);
  });
  if (OVERVIEW_PROJECT && !projectNames.has(OVERVIEW_PROJECT)) OVERVIEW_PROJECT = "";
  const usageProject = OVERVIEW_PROJECT;
  setTimeout(() => loadUsageOverview(usageProject), 0);
  const items = OVERVIEW_PROJECT
    ? all.filter((item) => String(item.project_id) === OVERVIEW_PROJECT)
    : all;
  const options = [...projectNames.entries()]
    .sort((a, b) => String(a[1]).localeCompare(String(b[1])))
    .map(([id, name]) => `<option value="${esc(id)}"${id === OVERVIEW_PROJECT ? " selected" : ""}>${esc(name)}</option>`)
    .join("");
  return `<div class="page-head">
      <div><p class="eyebrow">总览</p><h1>测试看板</h1>
      <p class="sub">覆盖态势、工作流节点与最近活动。对话入口在<a href="#/home">主页</a>。</p></div>
      <div style="display:flex;align-items:center;gap:8px">
        <label class="muted mini" for="ov-project">项目</label>
        <select id="ov-project" class="mini-select" title="按项目过滤看板与覆盖态势">
          <option value="">全部项目</option>${options}
        </select>
      </div>
    </div>
    ${metricCards(items, OVERVIEW_PROJECT)}
    <section class="card usage-dashboard" id="usage-overview" data-project="${esc(OVERVIEW_PROJECT)}" aria-label="模型用量与账单">
      <div class="usage-header"><h2>模型用量与账单</h2></div>
      <div class="usage-empty" role="status">正在读取模型用量…</div>
    </section>
    ${coveragePanel(OVERVIEW_PROJECT)}
    <div class="cards">${workflowCard("desktop")}${workflowCard("web")}</div>
    <section class="card"><div class="card-head"><h2>最近活动</h2></div>${recentTable(items)}</section>`;
}

const USAGE_DASHBOARD_STATE = new Map();
const USAGE_SOURCES = {
  home_plain: "主页对话", home_tools: "主页工具对话", home_compact: "对话压缩",
  run_plain: "项目对话", run_chat: "项目浏览器对话", automatic_workflow: "自动工作流",
  worker: "工作流执行", legacy: "历史入口",
};
const USAGE_DIMENSIONS = {model: "模型", provider: "供应商", project: "项目", run: "任务", feature: "功能", lane: "Agent 组"};
const USAGE_SERIES = {calls: "调用次数", input_tokens_total: "输入 Token", completion_tokens: "输出 Token",
  cache_read_tokens: "缓存读取", cache_write_tokens: "缓存写入", uncached_input_tokens: "未复用输入"};
const USAGE_COST = {actual: "已对账", estimated: "估算", unknown: "未知"};
const usageNum = v => v == null ? "未知" : Number(v).toLocaleString("zh-CN");
const usageRate = v => v == null ? "未知" : (v * 100).toFixed(2) + "%";
const usageStage = v => ({planner: "规划", worker: "执行", handoff: "交接", chat: "对话"})[v] || v || "—";
const usageTimeFormat = new Intl.DateTimeFormat("sv-SE", {
  timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});

function usageTimestamp(at) {
  if (at == null || at === "") return "未知";
  const iso = typeof at === "string" && /^\d{4}-\d{2}-\d{2}T/.test(at) && !/(Z|[+-]\d\d:\d\d)$/.test(at) ? at + "Z" : at;
  const time = new Date(iso);
  return Number.isFinite(time.getTime()) ? usageTimeFormat.format(time) : "未知";
}

function usageDateWindow(range, today) {
  const end = today || new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit"
  }).formatToParts(new Date()).reduce((parts, p) => ({...parts, [p.type]: p.value}), {});
  const iso = typeof end === "string" ? end : `${end.year}-${end.month}-${end.day}`;
  const start = new Date(iso + "T00:00:00Z");
  start.setUTCDate(start.getUTCDate() - (range === "7" ? 6 : range === "30" ? 29 : 0));
  return {start_date: start.toISOString().slice(0, 10), end_date: iso};
}

function usageMoney(amounts) {
  // Preserve decimal strings and currency boundaries; an empty map means unknown, not free.
  return Object.entries(amounts || {}).map(([currency, value]) => currency + " " + value).join(" / ") || "未知";
}

function usageTrendSvg(trend, field, label) {
  const values = trend.map(row => {
    if ((field === "input_tokens_total" && !(row.calls > row.input_unknown_calls)) ||
        (field === "completion_tokens" && !(row.calls > row.output_unknown_calls)) ||
        (field === "cache_read_tokens" && !row.cache_read_known_calls) ||
        (field === "cache_write_tokens" && !row.cache_write_known_calls)) return null;
    return Number.isFinite(row[field]) && row[field] >= 0 ? row[field] : null;
  });
  if (!values.some(v => v != null) || !trend.some(r => r.calls > 0)) {
    return `<div class="usage-chart-empty">${esc(label)}暂无可绘制数据</div>`;
  }
  const max = Math.max(1, ...values.filter(v => v != null));
  const compact = new Intl.NumberFormat("zh-CN", {notation: "compact", maximumFractionDigits: 1});
  const width = 800, base = 125, span = 102, left = 62, right = 748;
  const x = i => values.length === 1 ? (left + right) / 2 : left + i * (right - left) / (values.length - 1);
  const y = v => base - v * span / max;
  const points = [];
  let d = "", started = false;
  values.forEach((v, i) => {
    if (v == null) { started = false; return; }
    d += `${started ? "L" : "M"}${x(i)} ${y(v)} `;
    started = true;
    points.push(`<circle cx="${x(i)}" cy="${y(v)}" r="${values.length > 35 ? 2 : 3}"><title>${esc(trend[i].day)} · ${esc(usageNum(v))}</title></circle>`);
  });
  const marks = [...new Set(Array.from({length: Math.min(5, values.length)}, (_, i) =>
    Math.round(i * (values.length - 1) / Math.max(1, Math.min(5, values.length) - 1))))];
  return `<svg class="usage-chart-svg" viewBox="0 0 ${width} 153" role="img" aria-label="${esc(label)}每日趋势">
    <title>${esc(label)} · 仅绘制已知数据</title>
    ${[0, .5, 1].map(rate => `<path class="usage-chart-grid" d="M${left} ${y(max * rate)}H${right}"/>
      <text x="${left - 10}" y="${y(max * rate) + 4}" text-anchor="end">${esc(compact.format(max * rate))}</text>`).join("")}
    <path class="usage-chart-line" d="${d}"/>${points.join("")}
    ${marks.map(i => `<text x="${x(i)}" y="147" text-anchor="middle">${esc(String(trend[i].day || "").slice(5))}</text>`).join("")}</svg>`;
}

function usageOptions(options, value) {
  return Object.entries(options).map(([key, label]) =>
    `<option value="${esc(key)}"${value === key ? " selected" : ""}>${esc(label)}</option>`).join("");
}

function usageCostPill(status) {
  const kind = Object.hasOwn(USAGE_COST, status) ? status : "unknown";
  return `<span class="usage-pill usage-${kind}">${USAGE_COST[kind]}</span>`;
}

function usageCostText(row) {
  const {cost_status: status, actual_currency, actual_cost, price_snapshot, estimated_cost} = row;
  return status === "actual" ? `${actual_currency} ${actual_cost}` :
    status === "estimated" ? `${price_snapshot?.currency || ""} ${estimated_cost}` : "—";
}

function usageKpis(t) {
  const input = t.calls > t.input_unknown_calls ? usageNum(t.input_tokens_total) : "未知";
  const output = t.calls > t.output_unknown_calls ? usageNum(t.completion_tokens) : "未知";
  const sample = t.cache_rate_coverage;
  const coverage = Number.isFinite(sample) ? Math.min(100, Math.max(0, sample * 100)) : 0;
  const cached = t.cache_read_known_calls ? usageNum(t.cache_read_tokens) : "未知";
  return `<div class="usage-kpis">
    <article class="usage-kpi"><span class="usage-kpi-label"><i aria-hidden="true" class="usage-ink usage-ink-blue">↗</i> 调用次数</span>
      <strong>${usageNum(t.calls || 0)}</strong><small>本地已记录的模型响应</small></article>
    <article class="usage-kpi"><span class="usage-kpi-label"><i aria-hidden="true" class="usage-ink usage-ink-violet">⇄</i> Token 用量</span>
      <strong>${input}</strong><small>输入（含缓存） · 输出 ${output}</small>
      ${t.input_unknown_calls || t.output_unknown_calls ? `<small>未知：输入 ${usageNum(t.input_unknown_calls)} 次 / 输出 ${usageNum(t.output_unknown_calls)} 次</small>` : ""}</article>
    <article class="usage-kpi"><span class="usage-kpi-label"><i aria-hidden="true" class="usage-ink usage-ink-green">◈</i> 缓存命中率</span>
      <strong>${usageRate(t.cache_hit_rate)}</strong><small>样本覆盖 ${usageRate(sample)}${t.cache_rate_calls != null ? ` · ${usageNum(t.cache_rate_calls)} / ${usageNum(t.calls)} 次` : ""}</small>
      <div class="usage-meter" aria-hidden="true"><span style="width:${coverage}%"></span></div>
      <small>已知缓存读取 ${cached} · 已知未复用 ${usageNum(t.uncached_input_tokens)}</small></article>
    <article class="usage-kpi"><span class="usage-kpi-label"><i aria-hidden="true" class="usage-ink usage-ink-gold">¤</i> 请求费用 · 实际优先</span>
      <strong class="usage-money">${esc(usageMoney(t.effective_cost_by_currency))}</strong><small>已对账 ${usageNum(t.actual_known_calls || 0)} · 估算 ${usageNum((t.effective_cost_known_calls || 0) - (t.actual_known_calls || 0))} · 未知 ${usageNum(t.effective_cost_unknown_calls || 0)} 次</small></article></div>`;
}

function usageRequestRows(requests) {
  return requests.items.map((row, i) => {
    const scope = row.project || (row.home_session_id != null ? "主页会话" : "未归属项目");
    const reference = row.run_id != null ? `任务 #${row.run_id}` :
      row.home_session_id != null ? `会话 #${row.home_session_id}` : "—";
    const source = Object.hasOwn(USAGE_SOURCES, row.usage_source) ? USAGE_SOURCES[row.usage_source] : row.feature || "历史入口";
    const since = row.duration_ms == null ? "—" : row.duration_ms < 1000 ? `${row.duration_ms} ms` : `${(row.duration_ms / 1000).toFixed(2)} s`;
    const breakdown = [
      ["计量入口", source], ["功能 / 阶段", `${row.feature || "—"} / ${usageStage(row.stage)}`],
      ["Agent 组", row.lane_id == null ? "—" : `#${row.lane_id}`], ["协议", row.api_style || "未知"],
      ["缓存写入", usageNum(row.cache_write_tokens)], ["未复用输入", usageNum(row.uncached_input_tokens)],
      ["上游请求 ID", row.upstream_request_id || "未上报"], ["请求方式", row.streamed === true ? "流式" : row.streamed === false ? "非流式" : "未知"],
      ["时点估算费用", row.estimated_cost == null ? "未知" : `${row.price_snapshot?.currency || ""} ${row.estimated_cost}`.trim()],
    ];
    return `<tr class="usage-request-row">
      <td class="usage-date-cell"><time datetime="${esc(row.at || "")}">${esc(usageTimestamp(row.at))}</time><small>${esc(source)}</small></td>
      <td><span class="usage-pill usage-model" title="${esc(row.model || "未知")}">${esc(row.model || "未知")}</span><small>${row.provider_id_at_call == null ? "供应商未知" : `供应商 #${esc(row.provider_id_at_call)}`}</small></td>
      <td><span class="usage-clip" title="${esc(scope)}">${esc(scope)}</span><small>${esc(reference)}</small></td>
      <td class="usage-numeric">${usageNum(row.input_tokens_total)}<small>输出 ${usageNum(row.completion_tokens)}</small></td>
      <td class="usage-numeric">${usageNum(row.cache_read_tokens)}<small>写入 ${usageNum(row.cache_write_tokens)}</small></td>
      <td class="usage-numeric">${esc(since)}</td>
      <td class="usage-numeric">${esc(usageCostText(row))}<small>${usageCostPill(row.cost_status)}</small></td>
      <td><button type="button" class="usage-btn usage-btn-quiet" data-usage-row="${i}" aria-expanded="false" aria-controls="usage-row-${i}">详情</button></td></tr>
      <tr class="usage-row-detail" id="usage-row-${i}" hidden><td colspan="8"><dl>
        ${breakdown.map(([label, value]) => `<div><dt>${label}</dt><dd>${esc(value)}</dd></div>`).join("")}
        </dl></td></tr>`;
  }).join("") || '<tr><td colspan="8" class="usage-empty">当前条件下没有调用记录，试试切换日期或清除筛选。</td></tr>';
}

function usageDimensionTable(data, key) {
  const group = data.dimensions?.[key] || {items: []};
  const label = r => r.value == null ? "未归属" : r.label ? `${r.label} · #${r.value}` : String(r.value);
  return `<div class="usage-table-wrap" tabindex="0" aria-label="按${USAGE_DIMENSIONS[key]}汇总">
    <table class="usage-table"><thead><tr><th scope="col">${USAGE_DIMENSIONS[key]}</th><th scope="col">调用</th>
    <th scope="col">已知输入</th><th scope="col">已知输出</th><th scope="col">缓存命中 / 覆盖</th><th scope="col">请求费用</th></tr></thead><tbody>
    ${group.items.map(r => `<tr><td>${esc(label(r))}</td><td>${usageNum(r.calls)}</td>
      <td>${r.calls > r.input_unknown_calls ? usageNum(r.input_tokens_total) : "未知"}</td>
      <td>${r.calls > r.output_unknown_calls ? usageNum(r.completion_tokens) : "未知"}</td>
      <td>${usageRate(r.cache_hit_rate)}<small>覆盖 ${usageRate(r.cache_rate_coverage)}</small></td>
      <td>${esc(usageMoney(r.effective_cost_by_currency))}<small>未知 ${usageNum(r.effective_cost_unknown_calls)} 次</small></td></tr>`).join("") || '<tr><td colspan="6" class="usage-empty">没有可汇总的数据</td></tr>'}
    </tbody></table></div>${group.truncated ? `<p class="usage-note">共 ${usageNum(group.total)} 项；其余请通过筛选查看。</p>` : ""}`;
}

function usageBilling(data, state) {
  const billing = data.billing || {};
  const from = state.start_date, until = state.end_date;
  return `<div id="usage-billing" class="usage-billing">
    <div class="usage-billing-summary">
      <div><span>筛选内已精确归属金额</span><strong>${esc(usageMoney(billing.actual_cost_by_currency))}</strong></div>
      <div><span>精确关联 / 账户未归属</span><strong>${usageNum(billing.matched_requests || 0)} / ${usageNum(billing.unattributed_requests || 0)}</strong></div>
      <div><span>全台账关联 / 存在歧义</span><strong>${usageNum(billing.ledger_matched_requests || 0)} / ${usageNum(billing.ambiguous_requests || 0)}</strong></div>
    </div>
    <p class="usage-note">账户账单只按日期筛选，不分摊到模型或项目。实际扣费、标准价和额度分别统计，币种不混算。</p>
    <div class="usage-connection-list">${(billing.connections || []).map(c => {
      const id = esc(c.id);
      return `<article class="usage-connection" data-usage-connection>
        <div class="usage-subhead"><div><span class="usage-pill usage-model">${esc(c.platform)}</span>
          <strong>${esc(c.origin)}</strong></div><span class="usage-pill ${c.auto_sync_enabled ? "usage-actual" : "usage-unknown"}">${c.auto_sync_enabled ? "自动同步" : "手动同步"}</span></div>
        <div class="usage-connection-costs"><span>账单 ${usageNum(c.records)} 条</span>
          <span>账户实际 <b>${esc(usageMoney(c.account_actual_cost))}</b></span>
          <span>标准费用 <b>${esc(usageMoney(c.account_standard_cost))}</b></span>
          <span>额度 / 服务 <b>${esc(usageMoney(c.account_service_cost))}</b></span></div>
        <p class="usage-note">${c.synced_at != null ? "最近同步 " + esc(usageTimestamp(c.synced_at * 1000)) : "尚未同步"}${c.truncated ? " · 分批未完成" : ""} · 日期未知 ${usageNum(c.date_unknown_records)} 条 · 实际金额或币种未知 ${usageNum(c.amount_unknown_records?.actual_cost)} 条</p>
        <div class="usage-actions"><input type="date" aria-label="账单起始日期" data-billing-start="${id}" value="${esc(c.start || c.start_date || from)}">
          <input type="date" aria-label="账单结束日期" data-billing-end="${id}" value="${esc(c.end || c.end_date || until)}">
          <button type="button" class="usage-btn" data-billing-sync="${id}">同步账单</button>
          ${c.cursor ? `<button type="button" class="usage-btn" data-billing-resume="${id}">继续下一批</button>` : ""}
          <button type="button" class="usage-btn" data-billing-auto="${id}" data-enabled="${c.auto_sync_enabled ? "1" : "0"}">${c.auto_sync_enabled ? "关闭自动同步" : "启用自动同步"}</button>
          <button type="button" class="usage-btn usage-btn-danger" data-billing-delete="${id}">断开连接</button></div></article>`;
    }).join("") || '<div class="usage-empty">尚未连接网关账单。调用记录不依赖账单连接。</div>'}</div>
    <p id="billing-msg" class="usage-note" role="status">${esc(state.billingMessage)}</p>
    <details class="usage-disclosure"><summary>添加账单连接</summary>
      <p class="usage-note">支持 ntrapi 与已接入的公司 OneAPI 统计接口。提交后清空 cURL，凭据不回显；导入不会立即同步。</p>
      <textarea id="billing-curl" rows="3" aria-label="本地账单cURL" placeholder="在本机粘贴账单查询 cURL" autocomplete="off" spellcheck="false"></textarea>
      <div class="usage-actions"><label>对应供应商 ID <input id="billing-provider" type="number" min="1" placeholder="可选"></label>
        <button type="button" class="usage-btn usage-primary" id="billing-import">识别并连接</button></div></details>
    <details id="usage-advanced-price"><summary>估算价格设置</summary>
      <p class="usage-note">无需填写即可使用看板。每百万 Token 单价，仅用于后续调用；无法核算的历史费用仍为未知。</p>
      <p class="usage-note">在 <code>models</code> 数组中填写 <code>model</code>、<code>currency</code>（CNY / USD）、<code>provider_id</code>（可选）及每百万 Token 单价字段：<code>input_per_million</code>、<code>output_per_million</code>、<code>cache_read_per_million</code>、<code>cache_write_per_million</code>（有缓存写入时）。</p>
      <textarea id="usage-pricing" rows="7" aria-label="模型价格JSON" spellcheck="false"></textarea>
      <div class="usage-actions"><button type="button" class="usage-btn usage-primary" id="usage-save-pricing">保存价格</button>
        <span id="usage-pricing-msg" class="usage-note" role="status"></span></div></details></div>`;
}

function usageDashboard(data, state, project) {
  const requests = data.requests || {items: [], page: 1, page_size: 25, total: 0};
  const filters = state.filters;
  const advanced = {provider_id: "供应商 ID", project_id: "项目 ID", run_id: "任务 ID", lane_id: "Agent 组 ID",
    feature: "功能点", request_id: "上游请求 ID"};
  const pages = Math.max(1, Math.ceil(requests.total / requests.page_size));
  const tabs = {requests: "调用明细", breakdown: "维度统计", billing: "账单对账"};
  const range = [["today", "今天"], ["7", "近 7 天"], ["30", "近 30 天"], ["custom", "自定义"]];
  return `<div class="usage-header"><div><p>模型控制台</p><h2>模型用量与账单</h2></div>
    <div class="usage-actions"><span class="usage-zone">北京时间 UTC+8</span><button type="button" class="usage-btn" id="usage-refresh">↻ 刷新</button></div></div>
    <div class="usage-filters" id="usage-filters">
      <div class="usage-filter-row">
        <label>统计周期<select id="usage-range">${range.map(([key, label]) => `<option value="${key}"${state.range === key ? " selected" : ""}>${label}</option>`).join("")}</select></label>
        <div class="usage-dates"><span class="usage-filter-label">日期范围</span><span><input id="usage-start" type="date" aria-label="开始日期" value="${esc(state.start_date)}"><i>至</i><input id="usage-end" type="date" aria-label="结束日期" value="${esc(state.end_date)}"></span></div>
        <label class="usage-model-filter">模型<input type="text" maxlength="160" data-usage-filter="model" value="${esc(filters.model || "")}" placeholder="输入模型 ID"></label>
        <label>调用入口<select data-usage-filter="usage_source">${usageOptions({"": "全部入口", ...USAGE_SOURCES}, filters.usage_source || "")}</select></label>
        <label>费用状态<select data-usage-filter="cost_status">${usageOptions({"": "全部状态", ...USAGE_COST}, filters.cost_status || "")}</select></label>
        <div class="usage-actions"><button type="button" class="usage-btn usage-primary" id="usage-apply">应用筛选</button>
          <button type="button" class="usage-btn usage-btn-quiet" id="usage-clear">重置</button></div>
      </div>
      <details id="usage-more"${state.more ? " open" : ""}><summary>更多筛选</summary><div class="usage-filter-row">
        ${Object.entries(advanced).map(([key, label]) => `<label>${label}<input ${key.endsWith("_id") && key !== "request_id" ? 'type="number" min="1"' : 'type="text" maxlength="160"'} data-usage-filter="${key}" value="${esc(filters[key] || "")}"${project && key === "project_id" ? " disabled" : ""}></label>`).join("")}
        <label>阶段<select data-usage-filter="stage">${usageOptions({"": "全部阶段", planner: "规划", worker: "执行", handoff: "交接", chat: "对话"}, filters.stage || "")}</select></label>
      </div></details><p id="usage-filter-message" class="usage-note" role="status"></p>
    </div>
    ${usageKpis(data.total || {})}
    <section class="usage-trend"><div class="usage-subhead"><div><h3>用量趋势</h3><p class="usage-note">按日统计 · 未上报的指标在图上留空</p></div>
      <select id="usage-series" aria-label="趋势指标">${usageOptions(USAGE_SERIES, state.series)}</select></div>
      <div id="usage-chart">${usageTrendSvg(data.trend || [], state.series, USAGE_SERIES[state.series])}</div></section>
    <nav class="usage-tabs" aria-label="用量视图">${Object.entries(tabs).map(([id, label]) => `<button type="button" data-usage-tab="${id}" aria-pressed="${state.tab === id}" aria-controls="usage-panel-${id}">${label}</button>`).join("")}</nav>
    <section class="usage-view" id="usage-panel-requests"${state.tab !== "requests" ? " hidden" : ""}>
      <div class="usage-subhead"><div><h3>请求日志</h3><p class="usage-note">完整输入含缓存；未上报不作零。点击详情查看完整请求 ID。</p></div><span class="usage-zone">共 ${usageNum(requests.total)} 条</span></div>
      <div class="usage-table-wrap" tabindex="0" aria-label="调用明细，可横向滚动"><table class="usage-table usage-requests"><thead><tr>
        ${["时间 / 入口", "模型 / 供应商", "归属", "输入 / 输出", "缓存读 / 写", "耗时", "费用", "操作"].map(label => `<th scope="col">${label}</th>`).join("")}
      </tr></thead><tbody>${usageRequestRows(requests)}</tbody></table></div>
      <div class="usage-pagination"><span>第 ${usageNum(requests.page)} / ${usageNum(pages)} 页</span><div class="usage-actions">
        <select id="usage-page-size" aria-label="每页请求数">${usageOptions({25: "每页 25 条", 50: "每页 50 条", 100: "每页 100 条"}, String(state.page_size))}</select>
        <button type="button" class="usage-btn" id="usage-prev" ${requests.page <= 1 ? "disabled" : ""}>上一页</button>
        <button type="button" class="usage-btn" id="usage-next" ${requests.has_more ? "" : "disabled"}>下一页</button></div></div>
    </section>
    <section class="usage-view" id="usage-panel-breakdown"${state.tab !== "breakdown" ? " hidden" : ""}>
      <div class="usage-subhead"><div><h3>分类汇总</h3><p class="usage-note">命中率按输入 Token 加权，覆盖按调用数计算。</p></div>
        <select id="usage-dimension" aria-label="统计维度">${usageOptions(USAGE_DIMENSIONS, state.dimension)}</select></div>
      <div id="usage-dimension-table">${usageDimensionTable(data, state.dimension)}</div>
    </section>
    <section class="usage-view" id="usage-panel-billing"${state.tab !== "billing" ? " hidden" : ""}>${usageBilling(data, state)}</section>`;
}

async function loadUsageOverview(project) {
  const host = document.getElementById("usage-overview");
  if (!host || host.dataset.project !== project) return;
  let state = USAGE_DASHBOARD_STATE.get(project);
  if (!state) {
    state = {range: "7", ...usageDateWindow("7"), page: 1, page_size: 25, filters: {},
      tab: "requests", series: "calls", dimension: "model", more: false, billingMessage: ""};
    USAGE_DASHBOARD_STATE.set(project, state);
  }
  if (state.range !== "custom") Object.assign(state, usageDateWindow(state.range));
  const generation = (host.usageGeneration || 0) + 1;
  host.usageGeneration = generation;
  const active = () => host.isConnected && host.dataset.project === OVERVIEW_PROJECT;
  const current = () => active() && host.usageGeneration === generation;
  host.setAttribute("aria-busy", "true");
  try {
    const params = new URLSearchParams({
      start_date: state.start_date, end_date: state.end_date,
      page: String(state.page), page_size: String(state.page_size), detail_limit: "1"
    });
    if (project) params.set("project_id", project);
    Object.entries(state.filters).forEach(([key, value]) => { if (value) params.set(key, value); });
    const resp = await fetch("/api/usage/summary?" + params.toString());
    if (!resp.ok) {
      const error = await resp.json().catch(() => ({}));
      throw new Error(typeof error.detail === "string" ? error.detail : "用量读取失败");
    }
    const data = await resp.json();
    if (!current()) return;
    const pageInfo = data.requests;
    if (pageInfo && pageInfo.page > 1 && !pageInfo.items.length) {
      state.page = Math.max(1, Math.ceil(pageInfo.total / pageInfo.page_size));
      if (state.page < pageInfo.page) return loadUsageOverview(project);
    }
    host.innerHTML = usageDashboard(data, state, project);
    host.querySelectorAll("[data-usage-tab]").forEach(button => {
      button.onclick = () => {
        state.tab = button.dataset.usageTab;
        host.querySelectorAll("[data-usage-tab]").forEach(tab => {
          const selected = tab.dataset.usageTab === state.tab;
          tab.setAttribute("aria-pressed", String(selected));
          host.querySelector(`#usage-panel-${tab.dataset.usageTab}`).hidden = !selected;
        });
      };
    });
    host.querySelector("#usage-series").onchange = event => {
      state.series = event.target.value;
      host.querySelector("#usage-chart").innerHTML = usageTrendSvg(data.trend || [], state.series, USAGE_SERIES[state.series]);
    };
    host.querySelector("#usage-dimension").onchange = event => {
      state.dimension = event.target.value;
      host.querySelector("#usage-dimension-table").innerHTML = usageDimensionTable(data, state.dimension);
    };
    host.querySelector("#usage-more").addEventListener("toggle", event => { state.more = event.target.open; });
    host.querySelectorAll("[data-usage-row]").forEach(button => {
      button.onclick = () => {
        const detail = host.querySelector(`#usage-row-${button.dataset.usageRow}`);
        detail.hidden = !detail.hidden;
        button.setAttribute("aria-expanded", String(!detail.hidden));
        button.textContent = detail.hidden ? "详情" : "收起";
      };
    });
    host.querySelector("#usage-refresh").onclick = () => loadUsageOverview(project);
    host.querySelector("#usage-range").onchange = (event) => {
      if (event.target.value !== "custom") {
        const dates = usageDateWindow(event.target.value);
        host.querySelector("#usage-start").value = dates.start_date;
        host.querySelector("#usage-end").value = dates.end_date;
      }
    };
    ["#usage-start", "#usage-end"].forEach(selector => {
      host.querySelector(selector).onchange = () => { host.querySelector("#usage-range").value = "custom"; };
    });
    host.querySelector("#usage-apply").onclick = () => {
      const start = host.querySelector("#usage-start").value;
      const end = host.querySelector("#usage-end").value;
      const message = host.querySelector("#usage-filter-message");
      const validDates = [start, end].every(value => /^\d{4}-\d{2}-\d{2}$/.test(value));
      const span = (Date.parse(end) - Date.parse(start)) / 86400000;
      if (!validDates || !(span >= 0 && span < 366)) {
        message.textContent = "请选择有效的起止日期，最多查询 366 天。";
        return;
      }
      const filters = [...host.querySelectorAll("[data-usage-filter]")].filter(el => !el.disabled);
      if (filters.some(el => el.type === "number" && (!el.validity.valid || (el.value && !Number.isSafeInteger(Number(el.value)))))) {
        message.textContent = "供应商、项目、任务和 Agent 组 ID 必须为正整数。";
        return;
      }
      state.range = host.querySelector("#usage-range").value;
      state.start_date = start;
      state.end_date = end;
      state.filters = Object.fromEntries(filters.map(el => [el.dataset.usageFilter, el.value.trim()]));
      state.page = 1;
      return loadUsageOverview(project);
    };
    host.querySelector("#usage-filters").onkeydown = event => {
      if (event.key === "Enter" && !event.isComposing && ["text", "number", "date"].includes(event.target.type)) {
        event.preventDefault();
        host.querySelector("#usage-apply").click();
      }
    };
    host.querySelector("#usage-clear").onclick = () => {
      state.range = "7";
      state.filters = {};
      state.page = 1;
      return loadUsageOverview(project);
    };
    host.querySelector("#usage-prev").onclick = () => { state.page = Math.max(1, state.page - 1); loadUsageOverview(project); };
    host.querySelector("#usage-next").onclick = () => { state.page += 1; loadUsageOverview(project); };
    host.querySelector("#usage-page-size").onchange = event => { state.page_size = Number(event.target.value); state.page = 1; loadUsageOverview(project); };
    host.querySelector("#usage-advanced-price").addEventListener("toggle", async (event) => {
      const panel = event.target;
      if (!panel.open || panel.dataset.loaded) return;
      panel.dataset.loaded = "pending";
      const input = host.querySelector("#usage-pricing");
      const message = host.querySelector("#usage-pricing-msg");
      const save = host.querySelector("#usage-save-pricing");
      input.disabled = save.disabled = true;
      message.textContent = "正在读取价格配置…";
      try {
        const r = await fetch("/api/usage/pricing");
        if (!r.ok) throw new Error("价格读取失败");
        const config = await r.json();
        if (!active() || host.querySelector("#usage-advanced-price") !== panel) return;
        input.value = JSON.stringify(config, null, 2);
        panel.dataset.loaded = "1";
        message.textContent = "";
      } catch (e) {
        delete panel.dataset.loaded;
        message.textContent = e.message + "。关闭后重新展开可重试。";
      } finally {
        input.disabled = save.disabled = false;
      }
    });
    host.querySelector("#usage-save-pricing").onclick = async () => {
      const msg = host.querySelector("#usage-pricing-msg");
      try {
        const config = JSON.parse(host.querySelector("#usage-pricing").value);
        const saved = await fetch("/api/usage/pricing", {method: "PUT",
          headers: {"Content-Type": "application/json"}, body: JSON.stringify(config)});
        const result = await saved.json();
        if (!saved.ok) throw new Error(typeof result.detail === "string" ? result.detail : "价格配置无效");
        msg.textContent = "已保存，后续调用按此价格估算；历史费用仍保持未知。";
      } catch (error) { msg.textContent = "保存失败：" + error.message; }
    };
    const billingRequest = async (path, method, body) => {
      const r = await fetch(path, {method, headers: {"Content-Type": "application/json"},
        body: body ? JSON.stringify(body) : undefined});
      const result = await r.json();
      if (!r.ok) throw new Error(typeof result.detail === "string" ? result.detail : "账单操作失败");
      return result;
    };
    const billingStatus = message => {
      state.billingMessage = message;
      if (active()) {
        const status = host.querySelector("#billing-msg");
        if (status) status.textContent = message;
      }
    };
    const billingAction = async (button, pending, action) => {
      if (state.billingBusy) return;
      state.billingBusy = button.disabled = true;
      billingStatus(pending);
      try {
        billingStatus(await action());
        if (active()) await loadUsageOverview(project);
      } catch (e) {
        billingStatus("操作失败：" + e.message);
      } finally {
        state.billingBusy = button.disabled = false;
      }
    };
    const syncMessage = result => `本批同步 ${usageNum(result.synced)} 条` + (result.truncated ? "，还有账单可继续拉取。" : "，同步完成。");
    const importButton = host.querySelector("#billing-import");
    host.querySelector("#billing-import").onclick = () => {
      if (state.billingBusy) return;
      const input = host.querySelector("#billing-curl");
      const curl = input.value.trim();
      if (!curl) { billingStatus("请先粘贴账单查询 cURL。"); return; }
      const providerValue = host.querySelector("#billing-provider").value;
      const providerId = providerValue ? Number(providerValue) : null;
      if (providerId != null && (!Number.isSafeInteger(providerId) || providerId < 1)) {
        billingStatus("供应商 ID 必须为正整数。");
        return;
      }
      input.value = "";
      return billingAction(importButton, "正在识别账单连接…", async () => {
        await billingRequest("/api/billing/import-curl", "POST", {curl, provider_id: providerId});
        return "连接已保存，尚未同步。可选择日期后点击「同步账单」。";
      });
    };
    host.querySelectorAll("[data-billing-sync]").forEach((button) => {
      button.onclick = () => {
        const id = button.dataset.billingSync;
        const card = button.closest("[data-usage-connection]");
        const start_date = card.querySelector("[data-billing-start]").value;
        const end_date = card.querySelector("[data-billing-end]").value;
        if (!start_date || !end_date || start_date > end_date) { billingStatus("请选择有效的同步起止日期。"); return; }
        return billingAction(button, "正在同步账单…", async () => syncMessage(await billingRequest(
          "/api/billing/" + encodeURIComponent(id) + "/sync", "POST", {start_date, end_date})));
      };
    });
    host.querySelectorAll("[data-billing-delete]").forEach((button) => {
      button.onclick = () => {
        if (state.billingBusy || !window.confirm("断开连接？该连接的本地账单和保存的凭据将被删除，不影响供应商账户。")) return;
        return billingAction(button, "正在断开连接…", async () => {
          await billingRequest("/api/billing/" + encodeURIComponent(button.dataset.billingDelete), "DELETE");
          return "已断开连接。";
        });
      };
    });
    host.querySelectorAll("[data-billing-auto]").forEach(button => {
      button.onclick = () => {
        const enabled = button.dataset.enabled !== "1";
        return billingAction(button, "正在保存同步设置…", async () => {
          await billingRequest("/api/billing/" + encodeURIComponent(button.dataset.billingAuto) + "/auto-sync",
            "POST", {enabled, interval: 900});
          return enabled ? "已启用自动同步（每 15 分钟）。" : "已关闭自动同步。";
        });
      };
    });
    host.querySelectorAll("[data-billing-resume]").forEach(button => {
      button.onclick = () => {
        const c = data.billing.connections.find(c => c.id === button.dataset.billingResume);
        if (!c?.cursor) return;
        return billingAction(button, "正在拉取下一批账单…", async () => syncMessage(await billingRequest(
          "/api/billing/" + encodeURIComponent(c.id) + "/sync", "POST", {start_date: c.start, end_date: c.end, cursor: c.cursor})));
      };
    });
  } catch (error) {
    if (current()) {
      const message = host.querySelector("#usage-filter-message");
      if (message) message.textContent = "刷新失败，仍显示上一次读取的记录。" + error.message;
      else {
        host.innerHTML = `<div class="usage-header"><h2>模型用量与账单</h2></div><div class="usage-empty" role="status">${esc(error.message)}
          <button type="button" class="usage-btn" id="usage-retry">重试</button></div>`;
        host.querySelector("#usage-retry").onclick = () => loadUsageOverview(project);
      }
    }
  } finally {
    if (current()) host.setAttribute("aria-busy", "false");
  }
}

/* 项目筛选走事件委托：总览是整段 innerHTML 重渲染，不挂内联 onclick。 */
document.addEventListener("click", (event) => {
  const image = event.target.closest && event.target.closest(".chat-image");
  if (!image) return;
  event.preventDefault();
  const box = document.createElement("div");
  box.className = "image-lightbox";
  box.innerHTML = `<img src="${esc(image.dataset.preview || image.src)}" alt="">`;
  box.onclick = () => box.remove();
  document.body.appendChild(box);
});

document.addEventListener("change", (event) => {
  const target = event.target;
  if (!target || target.id !== "ov-project") return;
  OVERVIEW_PROJECT = String(target.value || "");
  const view = document.querySelector("#view");
  if (view) view.innerHTML = renderOverview();
});

function coveragePanel(projectId) {
  const byProject = BOARD.coverage_by_project || [];
  const picked = projectId
    ? (byProject.find((item) => String(item.project_id) === String(projectId)) || {}).chains
    : null;
  const overview = picked || BOARD.coverage_overview || [];
  if (!overview.length) return "";
  const cells = overview.map((item) => {
    const state = item.state || "未覆盖";
    const trace = [
      item.project ? `项目：${item.project}` : "",
      item.run_id ? `执行 #${item.run_id}` : "",
      item.evidence_ref ? `证据：${item.evidence_ref}` : "",
    ].filter(Boolean).join(" · ");
    return `<div class="cov cov-${COV_CLASS[state] || "none"}"${trace ? ` title="${esc(trace)}"` : ""}>
      <span class="cov-dot"></span>
      <span class="cov-name">${CHAINS[item.chain] || item.chain}</span>
      <span class="cov-state">${state}</span></div>`;
  }).join("");
  const hits = overview.filter((item) => item.state === "HIT");
  // HIT 必须能回溯到项目/执行/证据，避免「全局命中」说不清是谁命中的。
  const hitList = hits.length
    ? `<ul class="cov-hits">${hits.map((item) => `<li>
        <strong>${CHAINS[item.chain] || item.chain}</strong>
        <span>${esc(item.project || "—")}${item.run_id ? ` · 执行 #${item.run_id}` : ""}</span>
        ${item.evidence_ref ? `<code>${esc(item.evidence_ref)}</code>` : ""}</li>`).join("")}</ul>`
    : "";
  const scope = `${overview.length} 条链取各执行的最强结论 · 已命中 ${hits.length}`;
  return `<section class="card"><div class="card-head"><h2>高危覆盖态势</h2>
      <span class="muted">${scope}</span></div>
    <div class="cov-grid">${cells}</div>${hitList}</section>`;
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
    files: () => state.map((item) => ({
      id: item.id, filename: item.filename, kind: item.kind,
      url: item.preview || `/api/attachments/${item.id}`,
    })),
    has: () => state.length > 0,
    clear: () => {
      state.forEach((item) => { if (item.objectUrl) URL.revokeObjectURL(item.objectUrl); });
      state.length = 0;
      renderChips();
    },
  };
}

const EFFORT_LABEL = {off: "关闭", low: "低", medium: "中", high: "高", max: "Max", xhigh: "Xhigh"};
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
  let messages = [];
  let controller = null;
  const attachments = bindAttachments(form, "/api/attachments/upload");

  const renderMessages = (pending) => {
    let humanCursor = -1;
    const humanMsgs = messages.filter((item) => item.role === "user");
    list.innerHTML = messages.map((item, index) => {
      const mine = item.role === "user";
      const think = mine ? "" : htmlHomeThink(item, messages[index - 1]);
      const browserCard = "";
      const hid = mine ? (++humanCursor) : "";
      const files = (item.attachments || []).map((file) => {
        const image = file.kind === "image" || /\.(png|jpe?g|gif|webp|bmp)$/i.test(file.filename || "");
        return image
          ? `<img class="attach-thumb chat-image" src="${esc(file.url)}" alt="${esc(file.filename || "")}" data-preview="${esc(file.url)}">`
          : `<a href="${esc(file.url)}">${esc(file.filename || "附件")}</a>`;
      }).join("");
      return agentBubble({
        role: mine ? "user" : "assistant",
        content: item.content, at: item.at, hid: mine ? hid : undefined,
        attachments: files, thinkHtml: think, model: mine ? "" : (item.model || ""),
      });
    }).join("") + (pending ? `<div class="msg assistant pending"><div class="msg-head">
        <span class="agent-avatar">C</span><span class="agent-name">探途 Agent</span>
        <span class="agent-state live">执行中</span></div>
        ${htmlMsgThink([], {pending: true})}
        <div class="msg-body">${cptfWaitHtml({label: "正在推理"})}</div></div>` : "");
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
    list.dataset.browserUsed = messages.some((item) => (item.steps || []).some((step) =>
      (step.tools || []).some((tool) => String(tool.name || "").startsWith("browser_")))) ? "1" : "0";
    placeBrowserDock();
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
    // 上下文环
    const usage = await fetch("/api/context-usage?session_id=" + CHAT_SESSION_ID).then((r) => r.json()).catch(() => null);
    const pct = usage ? Math.min(100, Math.round(usage.percent)) : 0;
    const arc = document.querySelector("#ctx-arc");
    const label = document.querySelector("#ctx-pct");
    if (arc) arc.setAttribute("stroke-dashoffset", String(94.2 * (1 - pct / 100)));
    if (label) label.textContent = pct + "%";
  };

  try {
    // Restore the saved session only after the server confirms it still exists
    // and is not archived. Otherwise a deleted id would silently keep loading
    // an empty thread while the sidebar shows another conversation.
    const stored = storedHomeSession();
    const sessions = await fetch("/api/chat/sessions").then((r) => r.json()).catch(() => null);
    let sessionReady = false;
    if (sessions && Array.isArray(sessions.items)) {
      CHAT_SESSIONS = sessions.items;
      const hit = sessions.items.find((x) => Number(x.id) === stored && !x.archived);
      if (hit) {
        CHAT_SESSION_ID = hit.id;
        sessionReady = true;
      } else if (stored !== 1) {
        CHAT_SESSION_ID = 1;
        localStorage.removeItem("cptf.chatSession");
      }
    }
    if (sessions === null) {
      // Network failure: keep the stored id for this view; it is not proof that
      // the session exists, so do not rewrite storage here.
      CHAT_SESSION_ID = stored;
    }
    const history = await fetch("/api/chat/history?session_id=" + CHAT_SESSION_ID).then((response) => response.json());
    // history 里每条已带 steps，渲染时直接用
    messages = history.messages || [];
    if (sessionReady && Number(history.session_id) === CHAT_SESSION_ID) {
      localStorage.setItem("cptf.chatSession", String(CHAT_SESSION_ID));
    }
  } catch (error) { /* 历史失败不阻塞 */ }
  renderMessages(false);
  refreshControls();

  // 会话列表已在恢复阶段拉取；这里只补一次刷新（有变化才重渲染，避免闪烁）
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

  const POP_SELECTORS = ["#ctx-pop", "#model-pop"];
  const POP_TRIGGERS = ["#chat-model-pill", "#chat-ctx"];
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
    if (target.closest(".popover, .model-pop, .sched-effort-panel, .sched-row-wrap")) return;
    if (POP_TRIGGERS.some((sel) => target.closest(sel))) return;
    closePops();
  };
  window.__cptfPopKey = (event) => {
    if (event.key === "Escape") closePops();
  };
  document.addEventListener("click", window.__cptfPopClick, true);
  document.addEventListener("keydown", window.__cptfPopKey);

  abortButton.onclick = () => { if (controller) controller.abort(); };

  // —— 清屏：清空当前会话的消息，不删除会话本身（删除仍走会话行的「删除」键）——
  const clearButton = document.querySelector("#chat-clear");
  if (clearButton) clearButton.onclick = async () => {
    if (controller) return cptfAlert("模型正在生成，先点「停止生成」再清屏。");
    clearButton.disabled = true;
    try {
      const response = await fetch(`/api/chat/sessions/${CHAT_SESSION_ID}/clear`, {
        method: "POST", headers: {"Content-Type": "application/json"}, body: "{}",
      });
      if (!response.ok) return cptfAlert(await apiErrorText(response, "清屏失败"));
      // 以后端为准重新拉一遍：会话列表（条数会变）+ 当前会话历史，再重渲染。
      const sessions = await fetch("/api/chat/sessions").then((r) => r.json()).catch(() => null);
      if (sessions && Array.isArray(sessions.items)) CHAT_SESSIONS = sessions.items;
      const history = await fetch("/api/chat/history?session_id=" + CHAT_SESSION_ID)
        .then((r) => r.json()).catch(() => null);
      messages = history ? (history.messages || []) : [];
      renderMessages(false);
      refreshHomeSessBar();
      refreshControls();
    } catch (error) {
      const diag = safeDiagText(error && error.message);
      cptfAlert("清屏失败" + (diag ? "：" + diag : "，请检查网络或模型配置"));
    } finally {
      clearButton.disabled = false;
    }
  };

  // —— 模型选择：统一走调度器交互（行切模型，▸ 开强度，Select 真正提交） ——
  modelPill.onclick = async () => {
    const pop = document.querySelector("#model-pop");
    const others = ["#ctx-pop"].map((s) => document.querySelector(s));
    others.forEach((node) => { if (node) node.hidden = true; });
    if (!pop.hidden) { pop.hidden = true; return; }
    closeAllModelPops();
    const data = await schedulerData();
    if (!data) return;
    const groups = new Map();
    data.items.forEach((item) => {
      const g = item.provider || "其他";
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(item);
    });
    pop.classList.remove("small");
    pop.innerHTML = `<div class="pop-title">模型调度
        <span class="muted mini">${data.cooldown_count ? data.cooldown_count + " 个冷却中" : "全部可用"}</span></div>
      <button type="button" class="sched-row auto ${CHAT_PROFILE_ID ? "" : "active"}" data-profile-id="0">
        <span class="sched-dot auto"></span><span class="sched-name">Auto</span>
        <span class="muted mini">默认档优先 · 冷却自动跳过</span>
      </button>
      ${[...groups.entries()].map(([g, items]) =>
        `<div class="sched-group"><div class="sched-group-name">${esc(g)}</div>` +
        items.map(schedulerRowHtml).join("") +
        `</div>`).join("")}
      <button type="button" class="pop-row ghost" data-open-provider>＋ 添加模型…</button>`;
    pop.hidden = false;
    anchorPopover(pop, modelPill, "left");
    modelPill.classList.add("open");
    const applyPick = async (profileId, level) => {
      CHAT_PROFILE_ID = Number(profileId) || null;
      const picked = data.items.find((p) => p.profile_id === CHAT_PROFILE_ID);
      const short = picked ? (picked.model || picked.name) : "默认模型";
      modelPill.querySelector(".pill-text").textContent = level ? `${short} ${level}` : short;
      const foot = document.querySelector("#chat-model");
      if (foot) foot.textContent = picked ? `${picked.provider} · ${picked.model}` : "使用默认 Agent（Auto）";
      if (CHAT_PROFILE_ID) {
        await fetch("/api/agent-profiles/" + CHAT_PROFILE_ID + "/default", {method: "POST"}).catch(() => {});
      }
      if (level) await applyEffortLevel(level);
      closeAllModelPops();
    };
    bindSchedulerInteractions(pop, data, applyPick);
    const addBtn = pop.querySelector("[data-open-provider]");
    if (addBtn) addBtn.onclick = () => { closeAllModelPops(); document.querySelector("#add-provider").click(); };
  };

  // —— 上下文用量 + 窗口设置 ——
  document.querySelector("#chat-ctx").onclick = async () => {
    if (window.__ctxBusy) return;  // 连点保护
    window.__ctxBusy = true;
    try {
    const pop = document.querySelector("#ctx-pop");
    const others = ["#model-pop"].map((s) => document.querySelector(s));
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
    const sentFiles = attachments.files();
    const sent = content || (attachmentIds.length ? "（附图）" : "");
    messages = [...messages, {role: "user", content: sent, attachments: sentFiles, at: new Date().toISOString()}];
    form.content.value = "";
    form.content.style.height = "auto";
    attachments.clear();
    button.disabled = true;
    button.classList.add("loading");
    abortButton.hidden = false;
    controller = new AbortController();
    renderMessages(true);
    // 后端给的可读诊断（error.message / detail）：只在本次请求内留存，用于兜底提示。
    let lastDiag = "";
    try {
      const response = await fetch("/api/chat", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({content, attachment_ids: attachmentIds, profile_id: CHAT_PROFILE_ID, stream: true, session_id: CHAT_SESSION_ID}),
        signal: controller.signal,
      });
      if (!response.ok) {
        // 后端可能回纯文本 500：统一走 apiErrorText，再做安全裁剪（不回显 Key / 堆栈）。
        lastDiag = safeDiagText(await apiErrorText(response, "未知错误"));
        messages = messages.slice(0, -1);
        messages = [...messages, {role: "assistant", content: "模型调用失败：" + (lastDiag || "未知错误")}];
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
            lastDiag = safeDiagText(evt.detail || evt.message);
            messages[messages.length - 1] = {role: "assistant", content: "模型调用失败：" + (lastDiag || "未知错误")};
            renderMessages(false);
          }
        });
      } else {
        const body = await response.json();
        messages = [...messages, {role: "assistant", content: body.reply,
                                  steps: body.steps || [], at: new Date().toISOString()}];
        renderMessages(false);
      }
      refreshControls();
    } catch (error) {
      messages = messages.slice(0, -1);
      if (error.name === "AbortError") {
        messages = [...messages, {role: "assistant", content: "已停止本次模型调用。"}];
      }
      if (error.name !== "AbortError") {
        // 兜底也要看得懂：把后端/网络给的安全诊断一并带上（不回显 Key 与堆栈）。
        const diag = safeDiagText(lastDiag || (error && (error.detail || error.message)));
        messages = [...messages, {role: "assistant",
          content: "请求失败，请检查网络或模型配置" + (diag ? "：" + diag : "")}];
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
// 这里原本是 document.addEventListener(...)，但被写在 renderRunsTable() 函数体内部，
// 只有执行过表格渲染才会注册 —— 用户停在工作流列表时点「识别并导入」毫无反应。
// 现改为由 bindProviderImportOnce() 全局只绑一次（见文件末尾调用）。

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
    if (!await cptfConfirm("删除该项目？项目下空闲执行记录移入废纸篓（7 天内可恢复，也可彻底删除），运行中的任务会跳过。")) return;
    const response = await fetch(`/api/projects/${pid}/archive`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({archived: true})});
    if (!response.ok) return cptfAlert((await response.json()).detail || "删除失败");
    const trashed = await fetch(`/api/projects/${pid}/trash-runs`, {method: "POST"});
    const trashBody = await trashed.json().catch(() => ({}));
    if (!trashed.ok) return cptfAlert(trashBody.detail || "移入废纸篓失败");
    if (trashBody.skipped_count) {
      cptfAlert(`${trashBody.moved_count} 条已移入废纸篓；${trashBody.skipped_count} 条仍在运行，已跳过。`);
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
          <span class="row-actions">
            <button type="button" class="btn ghost mini" data-unarch="${it.id}">恢复</button>
            <button type="button" class="btn danger mini" data-arch-del="${it.id}" title="把该项目下所有执行记录移入废纸篓（7 天内可恢复）">删除到废纸篓</button>
          </span>
        </div>`).join("")
        : `<p class="muted mini">暂无归档项目。</p>`;
      // 归档项删除：项目下空闲 run 移入废纸篓，再取消归档让项目从归档区消失。
      archZone.querySelectorAll("[data-arch-del]").forEach((btn) => btn.onclick = async () => {
        const pid = btn.dataset.archDel;
        const name = (items.find((x) => String(x.id) === String(pid)) || {}).name || "该项目";
        if (!await cptfConfirm(`把「${name}」下所有空闲执行记录移入废纸篓？7 天内可恢复，也可在废纸篓里彻底删除；运行中的任务会跳过。`)) return;
        const trashed = await fetch(`/api/projects/${pid}/trash-runs`, {method: "POST"});
        const body = await trashed.json().catch(() => ({}));
        if (!trashed.ok) return cptfAlert(body.detail || "移入废纸篓失败");
        if (body.skipped_count) {
          cptfAlert(`${body.moved_count} 条已移入废纸篓；${body.skipped_count} 条仍在运行，已跳过。`);
        } else {
          cptfAlert(`已把 ${body.moved_count} 条执行记录移入废纸篓。`);
        }
        // 取消归档只是让它在归档区消失；run 已进废纸篓，可从废纸篓恢复/彻底删。
        await fetch(`/api/projects/${pid}/archive`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({archived: false})}).catch(() => {});
        BOARD = await fetch("/api/board").then((res) => res.json());
        refreshTrashCount();
        render();
      });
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
    if (!await cptfConfirm(`确认把执行记录 #${id} 移入废纸篓？7 天内可恢复，到期只清除执行记录，项目工作区保留。`)) return;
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
  // 计数一进页面就去查真实条数，不等点开（用户实测：展开前一直显示 0）。
  const refreshTrashCount = () => fetch("/api/trash").then((r) => r.json())
    .then((data) => {
      const el = document.querySelector("#trash-count");
      if (el) el.textContent = String((data.items || []).length);
    }).catch(() => {});
  // 废纸篓只局部刷新自己，不再 render() 整页——否则删一个就退出一次，交互极差。
  const loadTrash = async () => {
    if (!trashPanel) return;
    const data = await fetch("/api/trash").then((r) => r.json()).catch(() => ({items: []}));
    const items = data.items || [];
    refreshTrashCount();
    trashPanel.innerHTML = items.length ? `
      <div class="trash-bar">
        <label class="check-row" style="margin:0"><input type="checkbox" id="trash-sel-all"> 全选</label>
        <span class="muted mini" id="trash-sel-note">已选 0 条</span>
        <span class="grow"></span>
        <button type="button" class="btn ghost mini" id="trash-restore-sel">恢复选中</button>
        <button type="button" class="btn danger mini" id="trash-purge-sel">彻底删除选中</button>
      </div>
      <div class="trash-row trash-head"><span></span><span>项目</span><span>资产</span><span>移入时间</span><span>剩余</span><span>操作</span></div>` +
      items.map((it) => `
      <div class="trash-row">
        <span><input type="checkbox" class="trash-sel" value="${it.run_id}"></span>
        <span>[${it.workflow === "web" ? "Web" : "客户端"}] ${esc(it.project)}</span>
        <span>${esc(it.asset)}</span>
        <span>${esc(fmtTime(it.trashed_at))}</span>
        <span class="muted mini">${it.days_left}天${it.hours_left % 24}时</span>
        <span class="row-actions">
          <button type="button" class="btn ghost mini" data-restore="${it.run_id}">恢复</button>
          <button type="button" class="btn danger mini" data-purge="${it.run_id}">彻底删除</button>
        </span></div>`).join("")
      : `<p class="muted mini">废纸篓为空。删除的执行记录在此保留 7 天，可随时恢复。</p>`;
    const selAll = trashPanel.querySelector("#trash-sel-all");
    const note = trashPanel.querySelector("#trash-sel-note");
    const checked = () => [...trashPanel.querySelectorAll(".trash-sel:checked")].map((b) => b.value);
    const syncNote = () => { if (note) note.textContent = `已选 ${checked().length} 条`; };
    if (selAll) selAll.onchange = () => {
      trashPanel.querySelectorAll(".trash-sel").forEach((b) => { b.checked = selAll.checked; });
      syncNote();
    };
    trashPanel.querySelectorAll(".trash-sel").forEach((b) => b.onchange = syncNote);
    const afterMutate = async () => {
      BOARD = await fetch("/api/board").then((res) => res.json());
      await loadTrash();   // 只重画废纸篓，页面不跳、不退出
    };
    trashPanel.querySelectorAll("[data-restore]").forEach((btn) => btn.onclick = async () => {
      const response = await fetch(`/api/runs/${btn.dataset.restore}/restore`, {method: "POST"});
      if (!response.ok) return cptfAlert((await response.json()).detail || "恢复失败");
      await afterMutate();
    });
    trashPanel.querySelectorAll("[data-purge]").forEach((btn) => btn.onclick = async () => {
      if (!await cptfConfirm("彻底删除：仅清除执行记录、事件与从属数据；项目工作区/资产文件保留。继续？")) return;
      const response = await fetch(`/api/runs/${btn.dataset.purge}/purge`, {method: "DELETE"});
      if (!response.ok) return cptfAlert((await response.json()).detail || "彻底删除失败");
      await afterMutate();
    });
    const purgeSel = trashPanel.querySelector("#trash-purge-sel");
    if (purgeSel) purgeSel.onclick = async () => {
      const ids = checked();
      if (!ids.length) return cptfAlert("先勾选要彻底删除的记录");
      if (!await cptfConfirm(`彻底删除选中的 ${ids.length} 条？仅清除执行记录与从属数据，项目工作区/资产文件保留。`)) return;
      const response = await fetch("/api/trash/purge-batch", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ids: ids.map((x) => Number(x))})});
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = body.detail;
        const why = typeof detail === "string" ? detail
          : (Array.isArray(detail) ? detail.map((d) => d.msg || JSON.stringify(d)).join("；")
            : JSON.stringify(detail || {}));
        return cptfAlert(why || `批量删除失败（HTTP ${response.status}）`);
      }
      if ((body.failed || []).length) cptfAlert(`${body.failed.length} 条失败：${body.failed.map((f) => f.reason).join("；")}`);
      else if (!(body.purged || []).length) return cptfAlert("没有删除任何记录（可能不在废纸篓中）");
      await afterMutate();
    };
    const restoreSel = trashPanel.querySelector("#trash-restore-sel");
    if (restoreSel) restoreSel.onclick = async () => {
      const ids = checked();
      if (!ids.length) return cptfAlert("先勾选要恢复的记录");
      for (const id of ids) {
        const r = await fetch(`/api/runs/${id}/restore`, {method: "POST"});
        if (!r.ok) return cptfAlert(`#${id} 恢复失败`);
      }
      await afterMutate();
    };
  };
  refreshTrashCount();
  if (trashBtn && trashPanel) trashBtn.onclick = async () => {
    trashPanel.hidden = !trashPanel.hidden;
    if (trashPanel.hidden) return;
    await loadTrash();
  };
}

function initRunModelSelect() {
  const runSel = document.querySelector("#run-model-select");
  if (!runSel || runSel.dataset.bound) return;
  runSel.dataset.bound = "1";
  // 1.5.14：调度器弹层替代裸下拉——点开后选 Auto 或任意档案，冷却档带 ⚠ 标
  runSel.onmousedown = (event) => {
    event.preventDefault();
    openModelScheduler(runSel, async (profileId) => {
      if (!profileId) return;                       // Auto=保持默认档不动
      const runId = runSel.dataset.runId || parseHash().runId || "";
      if (!runId) return cptfAlert("无法定位当前项目，请先打开对话页再切换模型");
      const response = await fetch(`/api/runs/${runId}/model`, {
        method: "PUT", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({profile_id: profileId})});
      const body = await response.json();
      if (!response.ok) return cptfAlert(body.detail || "切换失败");
      cptfAlert(`已切换到 ${body.provider} · ${body.model}，下一步执行生效`);
      openRun(parseHash().page, runId, false, parseHash().runId ? "page" : "peek");
    }, 0);
  };
}

function bindRunTools(kind) {
  const search = document.querySelector("#run-search");
  const project = document.querySelector("#run-project");
  if (search) search.oninput = () => renderRunsTable(kind);
  if (project) project.onchange = () => renderRunsTable(kind);
  renderRunsTable(kind);
  const newBtn = document.querySelector("#wf-new-task");
  if (newBtn) newBtn.onclick = () => openWfNewTaskDialog(kind, async (created) => {
    if (!created || !created.run_id) return;
    // 列表页新建后必须刷新 BOARD：否则切回 #/web 时 render() 用的还是创建前的空 BOARD，
    // 项目要 F5 才出现（运行页那条路径 3232-3237 一直是对的）。
    // 必须判断 r.ok：HTTP 500 + 合法 JSON 会把 BOARD 写成 {"detail": ...}，之后整页白屏。
    try {
      const response = await fetch("/api/board");
      if (response.ok) BOARD = await response.json();
    } catch (error) { /* 保留旧 BOARD */ }
    location.hash = `#/${kind}/run/${created.run_id}`;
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

// 旧安装基线遇到重名会返回 500。只在请求失败后查询可见项目，不做提交前查重。
async function hasListedTargetProjectName(payload) {
  try {
    let name = payload.name.trim();
    if (!name) {
      const target = payload.target;
      name = new URL(target.includes("://") ? target : "https://" + target).hostname.replace(/^\[|\]$/g, "");
    }
    if (!name) return false;
    const response = await fetch("/api/projects", {cache: "no-store", signal: AbortSignal.timeout(1500)});
    if (!response.ok) return false;
    const {items} = await response.json();
    return Array.isArray(items) && items.some((project) => project.name === name);
  } catch (_) {
    return false;
  }
}

async function createTargetProject(payload) {
  let response;
  try {
    response = await fetch("/api/tasks/from-target", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload),
    });
  } catch (_) {
    throw new Error("未能确认创建结果。请检查本机服务，并先到项目列表核对。");
  }
  if (response.status >= 500) {
    const failed = `创建项目失败（HTTP ${response.status}）`;
    if (response.status === 500 && await hasListedTargetProjectName(payload)) {
      throw new Error(`${failed}：项目列表中已有同名项目，请打开已有项目，或更换名称后重试。`);
    }
    throw new Error(`${failed}。请查看运行日志；若曾用过这个名称（包括归档项目），可尝试换一个名称。`);
  }
  if (!response.ok) throw new Error(await apiErrorText(response, "创建项目失败"));
  const body = await response.json().catch(() => null);
  if (!Number.isInteger(body?.run_id) || body.run_id <= 0) {
    throw new Error(`无法确认创建结果（HTTP ${response.status}）。请先到项目列表核对，避免重复提交。`);
  }
  return body;
}

async function wfCreateTask(kind, target, autoStart) {
  const body = await createTargetProject({
    target, workflow: kind, name: "",
    src_platform: kind === "web" ? "自定义" : "桌面自定义",
    authorized: true, auto_start: !!autoStart,
  });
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
  // 工作流对话框模型下拉（Web / 客户端共用）——1.5.14 改走调度器数据源（Auto + 冷却标注）
  const wfModelSel = document.querySelector("#wf-model-select");
  if (wfModelSel) {
    const preferKey = "cptf.wfModel." + kind;
    schedulerData().then((sched) => {
      if (!sched) return;
      const list = sched.items.filter((p) => p.workflow === kind);
      const saved = localStorage.getItem(preferKey) || "";
      wfModelSel.innerHTML = `<option value="">模型：Auto</option>` + list.map((p) => {
        const flag = p.cooldown ? " ⚠冷却" : (p.has_key ? "" : " ⚠无Key");
        return `<option value="${p.profile_id}" ${String(p.profile_id) === saved ? "selected" : ""}>${esc(p.name)}${flag}</option>`;
      }).join("");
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
      if (!mine && typeof item.content === "string" && item.content.startsWith("[auto]")) {
        return `<div class="bubble batch-note"><div class="bubble-head">
          <span class="batch-tag">批次小结</span>
          <span class="msg-time">${esc(fmtTime(item.at))}</span></div>
          <div class="bubble-body">${esc(item.content.replace(/^\[auto\]\s*/, ""))}</div></div>`;
      }
      return `<div class="bubble ${mine ? "user" : "assistant"}">
        <div class="bubble-head">${mine ? `<span class="muted mini">我</span>` : `<span class="avatar">探途</span><span class="muted mini">模型</span>`}
          <span class="msg-time">${esc(fmtTime(item.at))}</span>
          <button class="copy-btn" data-copy="${esc(item.content)}" title="复制本条">复制</button></div>
        <div class="bubble-body">${mine ? esc(item.content) : foldToolDumpHtml(item.content)}</div></div>`;
    }).join("") + (pending ? `<div class="bubble assistant pending"><div class="bubble-head">
        <span class="avatar">探途</span><span class="muted mini">执行中</span></div>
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
    if (wfLive) {
      wfLive.hidden = !RUN_DOT_VISIBLE.includes(detail.status);
      wfLive.className = liveDotClass(detail.status);
      wfLive.title = RUN_STATE_LABEL[detail.status] || "执行中";
    }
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
    startThinkTicker(detail);
    return {running, paused, blocked};
  };

  const load = async () => {
    if (!current) {
      render([{role: "assistant", content:
        "这个工作流还没有任务。两种开工方式：\n① 点右上「＋ 新建渗透任务」填目标；\n② 直接在下面输入目标（如「对 http://127.0.0.1:8088 做渗透测试」），会自动建项目并开聊。"}]);
      return;
    }
    try {
      const detail = await fetch("/api/runs/" + current.run_id + "?event_limit=80&light=1").then((r) => r.json());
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
      const fresh = await fetch("/api/runs/" + current.run_id + "?event_limit=80&light=1").then((r) => r.json());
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
        <span class="avatar">探途</span><span class="muted mini">报告</span></div>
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
        <span class="avatar">探途</span><span class="muted mini">自动挖掘</span></div>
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
    if (live) {
      live.hidden = !RUN_DOT_VISIBLE.includes(status);
      live.className = liveDotClass(status);
      live.title = RUN_STATE_LABEL[status] || "执行中";
    }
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
      <span class="avatar">探途</span><span class="muted mini">自动挖掘</span></div>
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
      <span class="avatar">探途</span><span class="muted mini">任务控制</span></div>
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
          <span class="avatar">探途</span><span class="muted mini">组并发</span></div>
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
          <span class="avatar">探途</span><span class="muted mini">已开工</span></div>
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
    const detail = await fetch("/api/runs/" + current.run_id + "?event_limit=80&light=1").then((r) => r.json());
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
  dialog.setAttribute("aria-labelledby", "wf-new-task-title");
  dialog.innerHTML = `<form method="dialog" class="modal-body" id="wf-new-task-form">
    <div class="modal-head">
      <h2 id="wf-new-task-title">新建项目</h2>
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
    <p class="modal-msg" id="wf-new-task-msg" role="alert"></p>
    <div class="modal-actions">
      <button class="btn ghost" type="button" value="cancel">取消</button>
      <button class="btn" type="submit" value="save">创建</button>
    </div>
  </form>`;
  const form = dialog.querySelector("#wf-new-task-form");
  const msg = dialog.querySelector("#wf-new-task-msg");
  const cancel = form.querySelector('[value="cancel"]');
  const save = form.querySelector('[value="save"]');
  cancel.onclick = () => dialog.close("cancel");
  dialog.addEventListener("cancel", (event) => { if (save.disabled) event.preventDefault(); });
  dialog.addEventListener("close", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (save.disabled) return;
    const fields = form.elements;
    if (!fields.authorized.checked) { msg.textContent = "需要勾选授权确认（这是开工记录，不是限制本地靶场）"; return; }
    msg.textContent = "";
    save.disabled = true;
    cancel.disabled = true;
    let body;
    try {
      body = await createTargetProject({
        target: fields.target.value.trim(), name: fields.name.value.trim(),
        workflow: kind, src_platform: fields.src.value.trim() || "自定义",
        authorized: true, auto_start: fields.auto.checked,
      });
    } catch (error) {
      msg.textContent = error.message;
      return;
    } finally {
      save.disabled = false;
      cancel.disabled = false;
    }
    dialog.close("save");
    if (typeof onCreated === "function") onCreated(body);
    else location.hash = `#/${kind}/run/${body.run_id}`;
  };
}

/* ---------- Agent 组编排中心（双工作流共用，布局继承单 agent 运行页） ---------- */
/* ---------- 系统日志 ----------
 * 与 run 事件流分开：run 是「挖洞在干什么」，这里是「软件本身健不健康」。
 * 重点回答三件事：什么时候在工作、跑了哪些项目、有没有崩溃/崩在哪。
 */
let SYSLOG_FILTER = {level: "", category: "", keyword: "", workflow: "", project_id: ""};

function logCsvCell(value) {
  const text = value == null ? "" : String(value);
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

function downloadLogExport(filename, lines) {
  const blob = new Blob(["\ufeff" + lines.join("\r\n") + "\r\n"], {type: "text/csv;charset=utf-8"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function logExportRuns() {
  const board = BOARD || await fetch("/api/board", {cache: "no-store"}).then((response) => response.json());
  const seen = new Set();
  const runs = [];
  ["desktop", "web"].forEach((workflow) => {
    (((board || {})[workflow] || {}).items || []).forEach((item) => {
      const runId = Number(item.run_id);
      if (!Number.isInteger(runId) || seen.has(runId)) return;
      seen.add(runId);
      runs.push({run_id: runId, workflow, project: item.project || "未命名", asset: item.asset || "", status: item.status || ""});
    });
  });
  return runs.sort((a, b) => b.run_id - a.run_id);
}

async function openLogExportDialog() {
  if (document.querySelector("#log-export-dialog")) return;
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.id = "log-export-dialog";
  dialog.innerHTML = `<form method="dialog" class="modal-body">
    <div class="modal-head"><h2>导出日志</h2>
      <p class="muted">运行日志和事件日志按任务导出；全局日志只包含不属于任何项目或任务的平台记录。</p></div>
    <label>导出范围 <select id="log-export-mode">
      <option value="run">运行日志</option><option value="event">事件日志</option><option value="global">全局日志</option>
    </select></label>
    <label>任务 <select id="log-export-run"></select></label>
    <p class="modal-msg" id="log-export-msg" role="alert"></p>
    <div class="modal-actions"><button class="btn ghost" value="close">关闭</button>
      <button class="btn" type="button" id="log-export-submit">导出</button></div>
  </form>`;
  document.body.appendChild(dialog);
  dialog.addEventListener("close", () => dialog.remove());
  dialog.showModal();
  const mode = dialog.querySelector("#log-export-mode");
  const run = dialog.querySelector("#log-export-run");
  const msg = dialog.querySelector("#log-export-msg");
  const submit = dialog.querySelector("#log-export-submit");
  const runs = await logExportRuns().catch(() => []);
  run.innerHTML = runs.length
    ? runs.map((item) => `<option value="${item.run_id}">${esc(item.project)} · run ${item.run_id} · ${esc(item.status)}</option>`).join("")
    : '<option value="">当前没有可导出的任务</option>';
  const sync = () => { run.disabled = mode.value === "global" || !runs.length; };
  mode.onchange = sync;
  sync();
  submit.onclick = async () => {
    msg.textContent = "";
    submit.disabled = true;
    try {
      let lines;
      let filename;
      const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
      if (mode.value === "global") {
        const response = await fetch("/api/syslog?limit=2000", {cache: "no-store"});
        if (!response.ok) throw new Error(await apiErrorText(response, "读取全局日志失败"));
        const items = ((await response.json()).items || []).filter((item) => !item.project_id && !item.run_id);
        lines = ["时间,级别,分类,事件,项目,run,角色,进程,详情,堆栈"];
        items.forEach((item) => lines.push([fmtTime(item.at), item.level || "", item.category || "", item.event || "",
          item.project_name || "", item.run_id ?? "", item.role || "", item.pid ?? "", item.detail || "", item.traceback || ""].map(logCsvCell).join(",")));
        filename = `cptf-global-log-${stamp}.csv`;
      } else {
        const runId = Number(run.value);
        if (!Number.isInteger(runId) || runId <= 0) throw new Error("请先选择要导出的任务");
        if (mode.value === "run") {
          const response = await fetch(`/api/syslog?run_id=${runId}&limit=2000`, {cache: "no-store"});
          if (!response.ok) throw new Error(await apiErrorText(response, "读取运行日志失败"));
          const items = (await response.json()).items || [];
          lines = ["时间,级别,分类,事件,项目,run,角色,进程,详情,堆栈"];
          items.forEach((item) => lines.push([fmtTime(item.at), item.level || "", item.category || "", item.event || "",
            item.project_name || "", item.run_id ?? "", item.role || "", item.pid ?? "", item.detail || "", item.traceback || ""].map(logCsvCell).join(",")));
          filename = `cptf-run-log-${runId}-${stamp}.csv`;
        } else {
          const response = await fetch(`/api/runs/${runId}?event_limit=100000`, {cache: "no-store"});
          if (!response.ok) throw new Error(await apiErrorText(response, "读取事件日志失败"));
          const events = (await response.json()).events || [];
          lines = ["序号,时间,类型,步骤,载荷"];
          events.forEach((event) => lines.push([event.seq, fmtTime(event.at), event.kind || "", event.step || "",
            JSON.stringify(event.payload || {})].map(logCsvCell).join(",")));
          filename = `cptf-event-log-${runId}-${stamp}.csv`;
        }
      }
      downloadLogExport(filename, lines);
      msg.textContent = `已导出 ${Math.max(0, lines.length - 1)} 条记录：${filename}`;
    } catch (error) {
      msg.textContent = error.message || "导出失败";
    } finally {
      submit.disabled = false;
    }
  };
}

function renderSyslogPage() {
  return `
  <section class="panel syslog-panel">
    <header class="panel-head">
      <h2>运行日志</h2>
      <div class="syslog-actions syslog-cascade">
        <select id="syslog-workflow" title="第一级：按工作流筛选">
          <option value="">全部工作流</option>
          <option value="desktop">客户端工作流</option>
          <option value="web">Web 工作流</option>
          <option value="__global">全局 / 平台本身</option>
        </select>
        <select id="syslog-project" title="第二级：按该工作流下的项目筛选">
          <option value="">该工作流下全部项目</option>
        </select>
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
          <option value="agent">Agent</option>
          <option value="tool">工具</option>
        </select>
        <input id="syslog-kw" placeholder="搜索事件/详情…" />
        <button class="btn" id="syslog-refresh">刷新</button>
        <button class="btn ghost" id="syslog-export" data-log-export>导出日志</button>
      </div>
    </header>
    <div id="syslog-stats" class="syslog-stats"></div>
    <div id="syslog-list" class="syslog-list"><p class="muted">加载中…</p></div>
  </section>`;
}

function bindSyslogPage() {
  const $ = (id) => document.getElementById(id);
  // 分级筛选第一级→第二级：工作流决定项目下拉的可选项（同一资产 web/desktop 各自专属项目）。
  const projects = [];
  ([["desktop", "desktop"], ["web", "web"]]).forEach(([wf]) => {
    ((BOARD && BOARD[wf] && BOARD[wf].items) || []).forEach((it) => {
      if (!projects.find((p) => p.id === it.project_id)) {
        projects.push({id: it.project_id, name: it.project || "未命名", workflow: wf});
      }
    });
  });
  const fillProjects = () => {
    const sel = $("syslog-project");
    if (!sel) return;
    const wf = SYSLOG_FILTER.workflow;
    const opts = (wf && wf !== "__global")
      ? projects.filter((p) => p.workflow === wf) : projects;
    sel.innerHTML = `<option value="">${wf === "__global" ? "全局日志" : "该工作流下全部项目"}</option>`
      + opts.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join("");
    if (!opts.find((p) => String(p.id) === String(SYSLOG_FILTER.project_id))) {
      SYSLOG_FILTER.project_id = "";   // 换了工作流，旧项目失效
    }
  };
  fillProjects();
  const wfSel = $("syslog-workflow");
  if (wfSel) {
    wfSel.value = SYSLOG_FILTER.workflow;
    wfSel.onchange = () => {
      SYSLOG_FILTER.workflow = wfSel.value;
      if (wfSel.value === "__global") SYSLOG_FILTER.project_id = "";
      fillProjects();
      reload();
    };
  }
  const pSel = $("syslog-project");
  if (pSel) pSel.onchange = () => { SYSLOG_FILTER.project_id = pSel.value; reload(); };

  const reload = async () => {
    const list = $("syslog-list"), stats = $("syslog-stats");
    if (!list) return;
    const q = new URLSearchParams({limit: "300"});
    if (SYSLOG_FILTER.project_id) q.set("project_id", SYSLOG_FILTER.project_id);
    if (SYSLOG_FILTER.level) q.set("level", SYSLOG_FILTER.level);
    if (SYSLOG_FILTER.category) q.set("category", SYSLOG_FILTER.category);
    if (SYSLOG_FILTER.keyword) q.set("keyword", SYSLOG_FILTER.keyword);
    // 全局日志：只留 project_id 为空的；具体项目：后端已按 project_id 过滤。
    const globalOnly = SYSLOG_FILTER.workflow === "__global";
    try {
      const data = await fetch("/api/syslog?" + q.toString()).then((r) => r.json());
      let items = data.items || [];
      const st = data.stats || {};
      if (globalOnly) items = items.filter((it) => !it.project_id);
      // 选了工作流但未选具体项目：只留属于该工作流项目的日志，滤掉别的报文。
      if (SYSLOG_FILTER.workflow && SYSLOG_FILTER.workflow !== "__global" && !SYSLOG_FILTER.project_id) {
        const ids = new Set(projects.filter((p) => p.workflow === SYSLOG_FILTER.workflow).map((p) => String(p.id)));
        items = items.filter((it) => it.project_id && ids.has(String(it.project_id)));
      }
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
        <span class="muted">勾选即组队；达到模型上下文窗口后自动交接；直到覆盖链形成可信终态</span></div>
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
      <!-- 2026-12-18 13:10：并发不设上限，0 表示全部组同时启动 -->
      <label class="muted mini">并发组数（0=全部）
        <input type="number" id="agents-concurrency" class="mini-input" min="0" step="1" value="0"
          title="同时启动的组数；0=全部组同时启动（不设上限），直到所有链 HIT/MISS/无入口才收兵"></label>
      <span class="muted mini" id="agents-launch-note">组数由勾选决定，不设任务预算闸；active 验证组内仍串行（反误报纪律）；上下文到顶自动交接并继续</span>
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
  // 2026-12-18 13:10：取消 32 组硬上限，按用户输入数量生成编制。
  const count = countMatch ? Math.max(1, parseInt(countMatch[1], 10)) : null;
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
      mode: group.mode, stop_condition: "coverage_terminal", budget: group.budget};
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
  const concurrencyInput = document.querySelector("#agents-concurrency");
  try {
    const saved = parseInt(localStorage.getItem("cptf.agentConcurrency") || "", 10);
    // 2026-12-18 13:10：0 也是合法值（全部同时启动），不再夹到 32。
    if (concurrencyInput && saved >= 0) concurrencyInput.value = String(saved);
  } catch (error) { /* private mode: keep default */ }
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
          <span class="muted mini">收兵：覆盖链 HIT/MISS/无入口</span>
        </span>
      </div>`).join("");
    catHost.querySelectorAll(".fp-check").forEach((box) => box.onchange = renderGroups);
    catHost.querySelectorAll(".fp-mode").forEach((input) => input.onchange = () => {
      const index = Number(input.dataset.index);
      if (input.classList.contains("fp-mode")) catalog[index].mode = input.value;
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
          <span>覆盖链 HIT/MISS/无入口</span>
          <span class="muted mini">上下文</span><strong>自动交接</strong></div>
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
    // 2026-12-18 13:10：并发不设上限；输入 0/空 = 拉起全部组。
    const rawLimit = parseInt(concurrencyInput?.value || "0", 10) || 0;
    const limit = rawLimit > 0 ? rawLimit : lastGroups.length;
    try { localStorage.setItem("cptf.agentConcurrency", String(rawLimit)); } catch (error) { /* ignore */ }
    const launch = await fetch(`/api/runs/${runId}/groups/launch`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({max_iters: 3, max_rounds: 4, limit}),
    });
    const body = await launch.json();
    if (!launch.ok) return cptfAlert(body.detail || "启动失败");
    const deferred = (body.deferred || []).length;
    cptfAlert(`组并发已启动：${body.lanes.length} 条 lane 并行`
      + (deferred ? `；${deferred} 组保持 pending，可调大并发后再拉` : ""));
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

// 导入后后端已自动探活一次并写回 status/detail/enabled：这里直接给人话结论。
function mcpUsable(server) {
  return Boolean(server && server.enabled && server.status === "connected");
}
function mcpStatusLine(server) {
  const state = (MCP_STATUS[server.status] || ["未知状态"])[0];
  const reason = server.detail ? `（${server.detail}）` : "";
  return `${server.name}：${mcpUsable(server) ? "可用" : "不可用"} · ${state}${reason}`;
}

function mcpMini(kind, server) {
  const isScript = server.kind === "script";
  const isBuiltin = server.kind === "builtin";
  const badge = isBuiltin
    ? `<span class="kind-badge script">内置</span>`
    : isScript
    ? `<span class="kind-badge script">脚本</span>`
    : `<span class="kind-badge mcp">MCP</span>`;
  const count = (isScript && !isBuiltin) ? "" : `<span class="tool-count" title="${server.tool_count || 0} 个工具">${server.tool_count || 0}</span>`;
  const state = `<span class="state">${mcpUsable(server) ? "可用" : "不可用"}</span>`;
  return `<div class="mcp-mini" data-mcp-open="${server.id}" title="${esc(server.detail || "")}">
    <span class="dot ${server.status}"></span>
    <span class="name">${esc(server.name)}</span>
    ${state}${badge}${count}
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
    if (!isNew) cptfAlert("已保存。状态已重置，侧栏会直接显示可用/不可用；需要时再点该入口的「真握手探活」。");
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
    // 后端在后台线程探活（stdio 最长 40s/个），导入接口立刻返回：
    // 这里先提示，再延时刷新几次把可用/不可用状态显示出来，不需要逐个手点「真握手探活」。
    const NL = String.fromCharCode(10);
    cptfAlert(`导入完成：新增 ${data.created}，覆盖 ${data.updated}` +
      ((data.skipped || []).length ? `${NL}跳过：${NL}${data.skipped.join(NL)}` : "") +
      `${NL}正在后台自动探活，几秒后列表会自动刷新可用状态；无需逐个手点「真握手探活」。`);
    await loadSidebarMcp(page);
    [3000, 8000, 20000].forEach((delay) => {
      setTimeout(() => { try { loadSidebarMcp(page); } catch (error) { /* 忽略刷新失败 */ } }, delay);
    });
    return;
  };
}

/* ---------- 工作流面板 ---------- */
async function bindWorkflowPanels(kind) {
  const settings = await getSettings();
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
    if (!response.ok) return cptfAlert(await apiErrorText(response, "报告目录保存失败"));
    bindWorkflowPanels(kind);
  };
}

const EVENT_LABELS = {
  reasoning: "推理", coverage: "覆盖更新", approval: "审批请求",
  approval_decision: "审批决定", guidance: "人工调教", chat: "模型对话",
  resume: "恢复执行", stop: "停止", pause: "暂停", rollback: "历史回滚", login_notification: "登录通知",
  auto_queued: "自动挖掘已启动", auto_start: "自动挖掘开始", auto_paused: "自动暂停",
  llm_start: "模型思考", llm: "模型返回", tool_call: "命令下发", tool_result: "命令结果",
  intent: "意图分派", intent_mapped: "意图映射", fact: "事实记录", evidence: "证据落盘",
  finding: "发现", finding_verify: "发现复核", hypothesis: "假设", hypothesis_update: "假设更新",
  todolist: "待办清单", context_rotated: "上下文轮换", artifacts: "产物落点",
  plan_review: "Comate 方向审查", watchdog: "Comate 看门狗",
  lane_done: "分组收兵", lane_blocked: "分组阻塞", model_switched: "模型切换",
  provider_blocked: "供应商熔断", provider_switch: "自动换线", group_skipped: "分组跳过",
  surface_rotate: "自动换面",
  skill: "技能执行", error: "异常", toolchain: "工具链", auto_approve: "全放行",
};
const GROUP_STATUS_LABEL = {
  pending: "待启动", running: "运行中", done: "已收兵", stopped: "已停止",
  blocked: "额度阻塞", skipped: "链已终态·未执行",
};
const COV_CLASS = {"未覆盖": "none", "无入口": "none", "VERIFYING": "verify", "OOB-PARTIAL": "verify", "HIT": "hit", "MISS": "miss"};
const ICON = {
  pause: "<svg viewBox='0 0 24 24' width='16' height='16'><rect x='6' y='5' width='4' height='14' rx='1'/><rect x='14' y='5' width='4' height='14' rx='1'/></svg>",
  play: "<svg viewBox='0 0 24 24' width='16' height='16'><path d='M7 5l12 7-12 7z'/></svg>",
  stop: "<svg viewBox='0 0 24 24' width='16' height='16'><rect x='6' y='6' width='12' height='12' rx='2'/></svg>",
  rollback: "<svg viewBox='0 0 24 24' width='16' height='16' fill='none' stroke='currentColor' stroke-width='2'><path d='M9 14L4 9l5-5'/><path d='M4 9h11a5 5 0 0 1 0 10h-3'/></svg>",
  attach: "<svg viewBox='0 0 24 24' width='18' height='18' fill='none' stroke='currentColor' stroke-width='2'><path d='M21 11.5l-8.5 8.5a5 5 0 0 1-7-7l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7L10 18'/></svg>",
  camera: "<svg viewBox='0 0 24 24' width='16' height='16' fill='none' stroke='currentColor' stroke-width='2'><path d='M4 8h3l2-3h6l2 3h3v11H4z'/><circle cx='12' cy='13' r='3.4'/></svg>",
  send: "<svg viewBox='0 0 24 24' width='18' height='18'><path d='M4 11l15-7-7 15-2-6z'/></svg>",
  copy: "<svg viewBox='0 0 24 24' width='15' height='15' fill='none' stroke='currentColor' stroke-width='2'><rect x='9' y='9' width='11' height='11' rx='2'/><path d='M5 15V5a2 2 0 0 1 2-2h10'/></svg>",
  retry: "<svg viewBox='0 0 24 24' width='15' height='15' fill='none' stroke='currentColor' stroke-width='2'><path d='M20 11a8 8 0 1 0-2.3 5.7'/><path d='M20 4v7h-7'/></svg>",
  quote: "<svg viewBox='0 0 24 24' width='15' height='15' fill='none' stroke='currentColor' stroke-width='2'><path d='M7 7h4v5H8a4 4 0 0 1-1 2'/><path d='M14 7h4v5h-3a4 4 0 0 1-1 2'/></svg>",
  more: "<svg viewBox='0 0 24 24' width='15' height='15' fill='currentColor'><circle cx='5' cy='12' r='1.7'/><circle cx='12' cy='12' r='1.7'/><circle cx='19' cy='12' r='1.7'/></svg>",
  check: "<svg viewBox='0 0 24 24' width='14' height='14' fill='none' stroke='currentColor' stroke-width='2.2'><path d='M5 12.5l4.2 4.2L19 6.8'/></svg>",
  alert: "<svg viewBox='0 0 24 24' width='15' height='15' fill='none' stroke='currentColor' stroke-width='2'><path d='M12 4l9 16H3z'/><path d='M12 10v4'/><circle cx='12' cy='17.2' r='.8' fill='currentColor' stroke='none'/></svg>",
  spark: "<svg viewBox='0 0 24 24' width='15' height='15' fill='none' stroke='currentColor' stroke-width='1.8'><path d='M12 3l1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7z'/><path d='M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z'/></svg>",
  chevron: "<svg viewBox='0 0 24 24' width='14' height='14' fill='none' stroke='currentColor' stroke-width='2'><path d='M8 10l4 4 4-4'/></svg>",
  tool: "<svg viewBox='0 0 24 24' width='14' height='14' fill='none' stroke='currentColor' stroke-width='1.8'><path d='M14.7 6.3a4.2 4.2 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4.2 4.2 0 0 0 5.4-5.4l-2.6 2.6-2.4-2.4z'/></svg>",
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
  if (event.kind === "evidence") {
    const pair = p.pair || {};
    return `<h4>证据落盘</h4>
      <p class="meta">${esc(p.kind || event.step || "证据")} · ${esc(p.label || "")}${p.phase ? " · " + esc(p.phase) : ""}${pair.ready ? " · before/after 已成对" : ""}</p>
      ${p.path ? `<p class="meta"><code>${esc(p.path)}</code></p>` : ""}`;
  }
  if (event.kind === "coverage") {
    return `<h4>覆盖链更新</h4><p class="meta">${esc(CHAINS[event.step] || event.step)} → ${esc(p.state || "")}</p>
      ${p.evidence_ref ? `<p class="meta">证据：${esc(p.evidence_ref)}</p>` : ""}`;
  }
  if (event.kind === "plan_review") {
    const issues = Array.isArray(p.issues) ? p.issues : [];
    const summary = issues.slice(0, 3)
      .map(item => `${item.severity || "info"} · ${item.message || item.code || ""}`)
      .join("；");
    return `<h4>Comate 方向审查</h4>
      <p class="meta">放行 ${esc(String(p.accepted_count ?? 0))} 条 · 拦截 ${esc(String(p.blocked_count ?? 0))} 条</p>
      <p class="thought">${esc(summary || "本轮方向通过")}</p>`;
  }
  if (event.kind === "watchdog") {
    return `<h4>Comate 看门狗</h4>
      <p class="meta">${esc(p.kind || "监视票")} · ${esc(p.severity || "")}</p>
      <p class="thought">${esc(p.evidence || p.suggestion || "")}</p>`;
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
  if (event.kind === "plan_review") return `放行 ${p.accepted_count || 0} · 拦截 ${p.blocked_count || 0}`;
  if (event.kind === "watchdog") return p.suggestion || p.kind || "监视票";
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
const MODEL_FAILURE_KINDS = new Set([
  "permission", "auth", "hard_quota", "rate_limit", "upstream",
  "transport", "overloaded", "server_error", "unknown",
]);

function normalizedFailureHint(value) {
  return String(value || "").replace(/^\s*\[llm:[a-z_]+\]\s*/i, "").trim();
}

// 统一模型失败事件：新版后端写 llm_failure（带 status_code/kind），
// 旧执行器只会写 error + reason。两种都必须能在对话框里还原成失败步骤。
function modelFailureOf(event) {
  const payload = (event && event.payload) || {};
  if (!event) return null;
  if (event.kind === "llm_failure") {
    const hint = normalizedFailureHint(payload.safe_hint || payload.reason || "");
    const statusMatch = hint.match(/(?:HTTP\s*)?\b([45]\d{2})\b/i);
    return {
      kind: String(payload.kind || "unknown"),
      status: Number(payload.status_code) || (statusMatch ? Number(statusMatch[1]) : 0),
      hint,
      retryable: payload.retryable === true,
      next: String(payload.next_action || ""),
      stage: String(payload.stage || event.step || ""),
      duration: Number(payload.duration_ms) || 0,
      failureId: String(payload.failure_id || ""),
    };
  }
  if (!["error", "auto_paused", "blocked"].includes(event.kind)) return null;
  const hint = normalizedFailureHint(payload.reason || payload.safe_hint || payload.note || "");
  if (!hint) return null;
  const statusMatch = hint.match(/(?:HTTP\s*)?\b([45]\d{2})\b/i);
  let kind = String(payload.kind || "");
  if (!kind) {
    if (/quota|额度|余额|402/i.test(hint)) kind = "hard_quota";
    else if (/403|permission|权限|拒绝访问|denied/i.test(hint)) kind = "permission";
    else if (/401|auth|鉴权|认证/i.test(hint)) kind = "auth";
    else if (/429|rate.?limit|限流/i.test(hint)) kind = "rate_limit";
    else if (/5\d\d|upstream|overload|服务端/i.test(hint)) kind = "upstream";
    else if (/404|invalid url|not found/i.test(hint)) kind = "upstream";
    else kind = event.kind === "error" ? "error" : event.kind;
  }
  if (event.kind === "auto_paused" && !MODEL_FAILURE_KINDS.has(kind) && !statusMatch) return null;
  return {
    kind,
    status: Number(payload.status_code) || (statusMatch ? Number(statusMatch[1]) : 0),
    hint,
    retryable: payload.retryable === true || payload.transient === true,
    next: String(payload.next_action || ""),
    stage: String(payload.stage || event.step || ""),
    duration: Number(payload.duration_ms) || 0,
    failureId: String(payload.failure_id || ""),
  };
}

function sameModelFailure(a, b) {
  if (!a || !b) return false;
  if (a.failureId && b.failureId) return a.failureId === b.failureId;
  return String(a.kind || "") === String(b.kind || "")
    && Number(a.status || 0) === Number(b.status || 0)
    && normalizedFailureHint(a.hint) === normalizedFailureHint(b.hint);
}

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
          .join(" · ").slice(0, 6000);
      }
    } else if (event.kind === "reasoning" || event.kind === "fact") {
      const text = String(payload.thought || "").trim();
      if (pendingStart && text) pendingStart.thoughts.push(text.slice(0, 4000));
    } else if (modelFailureOf(event)) {
      const failure = modelFailureOf(event);
      let target = pendingStart;
      if (!target || target.done) {
        target = {stage: failure.stage || event.step || "worker", lane: payload.lane || "",
                  model: "", startedAt: payload.at || "", ms: 0, prompt: 0, out: 0, tps: 0,
                  tools: [], thoughts: [], done: true};
        steps.push(target);
      }
      target.done = true;
      target.failed = true;
      target.ms = failure.duration || target.ms;
      target.error = failure;
      const previous = steps.length >= 2 ? steps[steps.length - 2] : null;
      if (previous && previous.failed && previous.error && sameModelFailure(previous.error, failure)
          && !target.thoughts.length && !target.tools.length) {
        previous.repeat = (Number(previous.repeat) || 1) + 1;
        previous.ms = (Number(previous.ms) || 0) + (Number(target.ms) || 0);
        steps.pop();
      }
      pendingStart = null;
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

/* ---------- Markdown：Agent 回复按成熟客户端的方式排版 ----------
   先整体转义，再做有限白名单转换；不引入外部库，离线可用。
   支持标题、列表、引用、表格、围栏代码、行内代码、粗体/斜体、http(s) 链接。
*/
function mdInline(text) {
  let out = esc(text);
  out = out.replace(/`([^`\n]+)`/g, "<code>$1</code>");
  out = out.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/(^|[\s(])\*([^*\n]+)\*(?=$|[\s).,!?:;])/g, "$1<em>$2</em>");
  out = out.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
    '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  return out;
}

function mdHtml(text) {
  const raw = String(text || "").replace(/\r\n?/g, "\n").trim();
  if (!raw) return "";
  const codeBlocks = [];
  const body = raw.replace(/```([A-Za-z0-9_+-]*)\n([\s\S]*?)```/g, (match, lang, code) => {
    const index = codeBlocks.length;
    codeBlocks.push(`<div class="md-code"><div class="md-code-head"><span>${esc(lang || "code")}</span>
      <button type="button" class="copy-btn" data-copy="${esc(code)}">复制</button></div>
      <pre><code>${esc(code)}</code></pre></div>`);
    return `\n\n\u0000CODE${index}\u0000\n\n`;
  });
  const lines = body.split("\n");
  const out = [];
  let para = [];
  let list = null;
  const flushPara = () => {
    if (para.length) {
      out.push(`<p>${para.map(mdInline).join("<br>")}</p>`);
      para = [];
    }
  };
  const flushList = () => {
    if (list) {
      out.push(`<${list.tag}>${list.items.map((item) => `<li>${mdInline(item)}</li>`).join("")}</${list.tag}>`);
      list = null;
    }
  };
  const flushAll = () => { flushPara(); flushList(); };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) { flushAll(); continue; }
    const codeAt = trimmed.match(/^\u0000CODE(\d+)\u0000$/);
    if (codeAt) { flushAll(); out.push(codeBlocks[Number(codeAt[1])] || ""); continue; }
    if (/^```/.test(trimmed)) { flushAll(); continue; }
    const heading = trimmed.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      flushAll();
      const level = Math.min(6, heading[1].length + 2);
      out.push(`<h${level}>${mdInline(heading[2])}</h${level}>`);
      continue;
    }
    if (/^([-*_]){3,}$/.test(trimmed)) { flushAll(); out.push("<hr>"); continue; }
    const quote = trimmed.match(/^>\s?(.*)$/);
    if (quote) { flushAll(); out.push(`<blockquote>${mdInline(quote[1])}</blockquote>`); continue; }
    const ordered = trimmed.match(/^\d+[.)]\s+(.*)$/);
    const bullet = trimmed.match(/^[-*+]\s+(.*)$/);
    if (ordered || bullet) {
      flushPara();
      const tag = ordered ? "ol" : "ul";
      if (!list || list.tag !== tag) { flushList(); list = {tag, items: []}; }
      list.items.push((ordered || bullet)[1]);
      continue;
    }
    if (trimmed.includes("|") && i + 1 < lines.length
        && /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(lines[i + 1])) {
      flushAll();
      const splitRow = (row) => row.replace(/^\s*\|/, "").replace(/\|\s*$/, "")
        .split("|").map((cell) => cell.trim());
      const head = splitRow(trimmed);
      const rows = [];
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
        rows.push(splitRow(lines[i].trim()));
        i += 1;
      }
      i -= 1;
      out.push(`<div class="md-table-wrap"><table><thead><tr>${head.map((cell) =>
        `<th>${mdInline(cell)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) =>
        `<tr>${row.map((cell) => `<td>${mdInline(cell)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`);
      continue;
    }
    para.push(trimmed);
  }
  flushAll();
  return out.join("");
}

function thinkStepPreview(step) {
  const thought = (step.thoughts || [])[0] || "";
  if (thought) return thought.replace(/\s+/g, " ").slice(0, 120);
  if ((step.tools || []).length) {
    const tool = step.tools[0];
    return `${tool.name} ${compactArgs(tool.args)}`.slice(0, 120);
  }
  if (step.failed || step.error) return "模型调用未返回";
  return step.done ? "已返回" : "等待模型返回";
}

function htmlThinkStep(step, running, stateLabel) {
  const label = stateLabel || "执行中";
  const failed = step.failed || step.error;
  const statusText = failed ? "失败" : (step.done ? "完成" : label);
  const error = failed ? `<div class="think-error">
      <div class="think-error-head"><strong>模型调用失败${step.error?.status ? ` · HTTP ${esc(String(step.error.status))}` : ""}</strong>
        <span class="tag bad">${esc(step.error?.kind || "error")}</span></div>
      ${step.error?.hint ? `<p>${esc(shortFailureHint(step.error.hint))}</p>` : ""}
      <p class="muted mini">阶段 ${esc(step.error?.stage || step.stage || "-")} · 模型 ${esc(step.model || "-")} · ${step.error?.retryable ? "可重试" : "需人工处理"} · 下一步 ${esc(step.error?.next || "检查模型配置")}</p>
    </div>` : "";
  const thoughts = step.thoughts.length
    ? `<div class="proc-thoughts"><div class="proc-label">判断依据</div>
        ${step.thoughts.map((text) => `<p>${esc(text)}</p>`).join("")}</div>` : "";
  const tools = step.tools.length
    ? `<div class="proc-tools">${step.tools.map((tool) => `<details class="proc-tool">
        <summary><span class="proc-tool-name">${ICON.tool}<code>${esc(tool.name)}</code></span>
          <span class="proc-tool-args">${esc(compactArgs(tool.args))}</span>
          ${tool.ok === false ? `<span class="tag bad">被拒</span>` : `<span class="tag ok">已执行</span>`}
          <span class="proc-chevron">${ICON.chevron}</span></summary>
        <div class="proc-tool-body"><div class="proc-label">参数</div>
          <pre>${esc(JSON.stringify(tool.args || {}, null, 2))}</pre>
          ${tool.result ? `<div class="proc-label">结果</div><pre>${esc(tool.result)}</pre>` : ""}</div>
      </details>`).join("")}</div>` : "";
  return `<details class="proc-step${failed ? " proc-failed" : ""}" ${running && !step.done && !failed ? "open" : ""}>
    <summary class="proc-step-head">
      <span class="proc-status ${failed ? "bad" : (step.done ? "ok" : "live")}">${failed ? ICON.alert : (step.done ? ICON.check : "<span class='live-dot'></span>")}</span>
      <span class="proc-stage">${step.stage === "planner" ? "规划" : "执行"}</span>
      ${step.lane ? `<span class="lane-tag">${esc(step.lane)}</span>` : ""}
      <span class="proc-preview">${esc(thinkStepPreview(step))}</span>
      ${Number(step.repeat) > 1 ? `<span class="proc-repeat">×${Number(step.repeat)}</span>` : ""}
      <span class="proc-step-meta">${step.done
        ? (Number(step.ms) ? `${(Number(step.ms) / 1000).toFixed(1)}s` : "—")
        : esc(statusText)}</span>
      <span class="proc-chevron">${ICON.chevron}</span>
    </summary>
    <div class="proc-step-body">
      ${error}
      <div class="proc-metrics muted mini">${step.done
        ? `输入 ${fmtShort(step.prompt)} → 输出 ${step.out} tok${step.tps ? ` · ${step.tps} tok/s` : ""}`
        : esc(statusText)}${step.model ? ` · ${esc(step.model)}` : ""}</div>
      ${thoughts}
      ${tools}
    </div>
  </details>`;
}

function shortFailureHint(text) {
  const raw = String(text || "").replace(/\s+/g, " ").trim();
  if (!raw) return "";
  const message = raw.match(/"message"\s*:\s*"([^"]+)"/);
  const prefix = raw.split("{")[0].trim();
  const textOut = [prefix, message ? message[1] : ""].filter(Boolean).join(" ") || raw;
  return textOut.length > 220 ? textOut.slice(0, 220) + "…" : textOut;
}

function failureBodyHtml(failure) {
  const f = failure || {};
  const kind = String(f.kind || "error");
  const status = Number(f.status) || 0;
  const hint = shortFailureHint(f.hint || "模型接口没有返回可用回复。");
  const title = status ? `模型调用失败 · HTTP ${esc(String(status))}` : "模型调用失败";
  const next = String(f.next || "检查当前 provider / model / endpoint 权限与额度");
  const stage = f.stage ? `阶段 ${esc(f.stage)} · ` : "";
  return `<div class="think-error">
    <div class="think-error-head"><strong>${title}</strong><span class="tag bad">${esc(kind)}</span></div>
    <p>${esc(hint)}</p>
    ${f.latest && !sameModelFailure(f, f.latest)
      ? `<p class="muted mini">最近一次重试：${f.latest.status ? `HTTP ${f.latest.status} · ` : ""}${esc(f.latest.kind || "error")} · ${esc(shortFailureHint(f.latest.hint || ""))}</p>` : ""}
    <p class="muted mini">${stage}下一步：${esc(next)}；这条错误已保留在事件流，不会伪装成成功。</p>
  </div>`;
}

function agentActionBar(content) {
  const text = String(content || "");
  return `<div class="msg-actions agent-actions">
    <button type="button" class="icon-btn mini" data-copy="${esc(text)}" data-tip="复制">${ICON.copy}</button>
    <button type="button" class="icon-btn mini" data-agent-action="retry" data-tip="重试">${ICON.retry}</button>
    <button type="button" class="icon-btn mini" data-agent-action="quote" data-tip="引用到输入框">${ICON.quote}</button>
    <button type="button" class="icon-btn mini" data-agent-action="more" data-tip="更多">${ICON.more}</button>
  </div>`;
}

function suggestChips(items) {
  const list = (items || []).filter(Boolean);
  if (!list.length) return "";
  return `<div class="suggest-chips">${list.map((text) =>
    `<button type="button" class="suggest-chip" data-suggest="${esc(text)}">${esc(text)}</button>`).join("")}</div>`;
}

function agentBubble(opts = {}) {
  const mine = opts.role === "user";
  if (mine) {
    return `<div class="msg user" ${opts.hid !== undefined ? `data-hmsg="${opts.hid}"` : ""}>
      <div class="msg-head"><span class="msg-time">${esc(fmtTime(opts.at))}</span><span class="agent-name">我</span></div>
      <div class="msg-body">${opts.attachments || ""}${esc(opts.content || "")}</div>
      ${opts.actions || ""}
    </div>`;
  }
  const pending = !!opts.pending;
  const kindText = opts.failure?.status ? `HTTP ${opts.failure.status}` : (opts.failure?.kind || "错误");
  const state = pending ? "执行中" : (opts.failure ? (RUN_STATE_LABEL[opts.status] || "失败") : "完成");
  return `<div class="msg assistant${opts.failure ? " failed" : ""}">
    <div class="msg-head">
      <span class="agent-avatar">C</span><span class="agent-name">探途 Agent</span>
      ${opts.model ? `<span class="model-tag">${esc(opts.model)}</span>` : ""}
      <span class="msg-time">${esc(fmtTime(opts.at))}</span>
      <span class="agent-state ${opts.failure ? "bad" : (pending ? "live" : "ok")}">${esc(state)}</span>
    </div>
    ${opts.failure ? failureBodyHtml(opts.failure) : ""}
    ${opts.thinkHtml || ""}
    ${opts.content ? `<div class="msg-body md-body">${mdHtml(opts.content)}</div>` : ""}
    ${agentActionBar(opts.copyText || opts.content || "")}
    ${opts.failure ? suggestChips([
      `检查模型配置为什么返回 ${kindText}`,
      "换一个 provider 重试",
      "查看本次完整事件轨",
    ]) : ""}
  </div>`;
}

function failureCardHtml(failure) {
  const f = failure || {};
  const copyText = `模型调用失败${f.status ? " · HTTP " + f.status : ""} · ${f.kind || "error"}\n${f.hint || ""}`;
  return `<div class="msg assistant failed" data-failure="1">
    <div class="msg-head">
      <span class="agent-avatar">C</span><span class="agent-name">探途 Agent</span>
      <span class="tag bad">未返回</span><span class="agent-state bad">失败</span>
    </div>
    ${failureBodyHtml(f)}
    <div class="msg-actions agent-actions">
      <button type="button" class="icon-btn mini" data-copy="${esc(copyText)}" data-tip="复制诊断">${ICON.copy}</button>
      <button type="button" class="icon-btn mini" data-agent-action="retry" data-tip="重试">${ICON.retry}</button>
      <button type="button" class="icon-btn mini" data-agent-action="quote" data-tip="引用到输入框">${ICON.quote}</button>
    </div>
    ${suggestChips([
      `检查模型配置为什么返回 ${f.status ? "HTTP " + f.status : (f.kind || "错误")}`,
      "换一个 provider 重试",
      "查看本次完整事件轨",
    ])}
  </div>`;
}

function chatFailureHtml(raw) {
  const text = String(raw || "").trim();
  const match = text.match(/\[llm:([a-z_]+)\]\s*(?:HTTP\s*(\d{3}))?\s*[:：]?\s*([\s\S]*)/i);
  const kind = match ? match[1] : "";
  const status = match ? (match[2] || "") : "";
  const hint = match && match[3] ? match[3].trim() : text;
  return failureCardHtml({kind: kind || "error", status: Number(status) || 0, hint});
}

function checkpointFailure(detail) {
  const checkpoint = (detail.progress || {}).model_checkpoint;
  if (!checkpoint || typeof checkpoint !== "object") return null;
  const kind = String(checkpoint.kind || "");
  const status = Number(checkpoint.status_code) || 0;
  const hint = String(checkpoint.safe_hint || checkpoint.reason || "").trim();
  if (!kind && !status && !hint) return null;
  return {kind: kind || "unknown", status, hint, retryable: checkpoint.retryable === true,
          next: String(checkpoint.next_action || ""), stage: String(checkpoint.stage || ""), duration: 0};
}

// 对话框里的失败要来自「最近一次模型调用」，而不是只存在于 200 条事件轨窗口。
// 若任务因权限/额度被 durable hold，优先展示 checkpoint 的阻塞原因，
// 同时附上最近一次重试的错误，避免读者只看到自动重试产生的次要报错。
function failureForDialog(detail) {
  const events = (detail.events || []).slice()
    .sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
  let lastFailure = null;
  let lastSuccess = null;
  events.forEach((event) => {
    if (modelFailureOf(event)) lastFailure = event;
    if (["llm", "chat"].includes(event.kind)) lastSuccess = event;
  });
  const latest = lastFailure ? modelFailureOf(lastFailure) : null;
  const checkpoint = checkpointFailure(detail);
  if (checkpoint && ["paused", "failed", "blocked", "stopped"].includes(detail.status)) {
    if (latest && !sameModelFailure(checkpoint, latest)) {
      return {...checkpoint, latest};
    }
    return checkpoint;
  }
  if (latest && (!lastSuccess || (Number(lastFailure.seq) || 0) > (Number(lastSuccess.seq) || 0))) {
    return latest;
  }
  const last = events[events.length - 1];
  if (checkpoint && last && modelFailureOf(last)) return {...checkpoint, latest: modelFailureOf(last)};
  return null;
}

function htmlMsgThink(steps, opts = {}) {
  const list = steps || [];
  const status = opts.status || "";
  const stateLabel = RUN_STATE_LABEL[status] || "执行中";
  if (!list.length && !opts.pending) {
    if (!opts.stats) return "";
    return `<div class="proc proc-empty">
      <span class="proc-title">${ICON.check}<span>${esc(opts.title || "执行过程")}</span></span>
      <span class="proc-stats">${esc(opts.stats)}</span>
    </div>`;
  }
  const running = !!opts.pending || list.some((step) => !step.done);
  const failedCount = list.filter((step) => step.failed || step.error).length;
  const toolCount = list.reduce((sum, step) => sum + (step.tools || []).length, 0);
  const totalMs = list.reduce((sum, step) => sum + (Number(step.ms) || 0), 0);
  const totalOut = list.reduce((sum, step) => sum + (Number(step.out) || 0), 0);
  const retryTotal = list.reduce((sum, step) => sum + Math.max(0, (Number(step.repeat) || 1) - 1), 0);
  const stats = opts.stats
    || (list.length
      ? `${list.length} 步${toolCount ? ` · ${toolCount} 个命令` : ""}${totalMs ? ` · ${(totalMs / 1000).toFixed(1)}s` : ""}${retryTotal ? ` · 重试 ${retryTotal} 次` : ""}${totalOut ? " · 输出 " + totalOut + " tok" : ""}${failedCount ? " · 失败 " + failedCount : ""}`
      : `${stateLabel}…`);
  const body = opts.pending && !list.length
    ? cptfWaitHtml({label: "正在推理", tips: opts.tips || [], compact: true})
    : list.map((step) => htmlThinkStep(step, running, stateLabel)).join("");
  // 状态灯只在有明确运行态时出现；暂停黄、停止红，与工作流面板保持一致。
  const dotStatus = status || (running ? "running" : "");
  return `<details class="proc" ${(opts.pending || failedCount) ? "open" : ""}>
    <summary class="proc-head">
      <span class="proc-title">${failedCount ? ICON.alert : ICON.spark}<span>${esc(opts.title || "执行过程")}</span></span>
      <span class="proc-stats">${esc(stats)}</span>
      ${dotStatus ? `<span class="${liveDotClass(dotStatus)}" title="${esc(RUN_STATE_LABEL[dotStatus] || "执行中")}"></span>` : ""}
      <span class="proc-chevron">${ICON.chevron}</span>
    </summary>
    <div class="proc-body">${body}</div>
  </details>`;
}

// ---------- 对话内运行中的浏览器（实时推流，Dodo 式） ----------
const BROWSER_STREAMS = new Map();

function browserSlotOf(item) {
  if (item && item.browser && item.browser.slot) return item.browser.slot;
  const steps = (item && item.steps) || [];
  for (const step of steps) {
    for (const tool of step.tools || []) {
      if (String(tool.name || "").startsWith("browser_")) return "A";
    }
  }
  return "";
}

function conversationKey() {
  const match = (location.hash || "").match(/\/run\/(\d+)/);
  if (match) return "run:" + match[1];
  return "home:" + (Number(window.CHAT_SESSION_ID) || 1);
}

function browserStreamFor(slot, conversation, target, manual = false) {
  const key = (manual ? "manual::" : "") + slot + "::" + (conversation || "") + (target ? "::" + target : "");
  let entry = BROWSER_STREAMS.get(key);
  if (entry) return entry;
  const path = manual ? "/api/browser/manual/stream" : "/api/browser/stream";
  entry = {subs: new Set(), last: "", lastFrame: null, error: "", closed: false, conversation: conversation || "",
           es: new EventSource(path + "?slot=" + encodeURIComponent(slot)
                               + "&conversation=" + encodeURIComponent(conversation || "")
                               + (target ? "&target=" + encodeURIComponent(target) : ""))};
  entry.closeIfUnused = () => {
    if (entry.closed || entry.subs.size) return;
    entry.closed = true;
    entry.es.close();
    if (BROWSER_STREAMS.get(key) === entry) BROWSER_STREAMS.delete(key);
    entry.last = ""; entry.lastFrame = null;
  };
  entry.unavailable = (text) => {
    if (entry.closed) return;
    // Reconnection alone cannot make this cached image a fresh observation.
    entry.error = text;
    entry.last = ""; entry.lastFrame = null;
    entry.subs.forEach((img) => {
      window.cptfBrowserInput.invalidateFrame(img);
      img.hidden = true;
      if (img.__browserStreamError) img.__browserStreamError(text);
    });
  };
  entry.present = (img, data) => {
    const hooks = img.__browserStreamHooks || {};
    return window.cptfBrowserInput.frame(img, data, {
      identity: hooks.identity, acceptFrame: hooks.acceptFrame, onPending: hooks.onPending,
      isCurrent: () => !entry.closed && entry.subs.has(img)
        && (!hooks.isCurrent || hooks.isCurrent()),
      onFrame: (decoded) => {
        if (hooks.onFrame && hooks.onFrame(decoded) === false) return false;
        entry.last = decoded.png; entry.lastFrame = decoded; entry.error = "";
        const ph = img.parentElement && img.parentElement.querySelector(".browser-empty");
        if (ph) ph.hidden = true;
        return true;
      },
      onError: (text) => entry.unavailable(text)
    });
  };
  entry.es.onmessage = (evt) => {
    if (entry.closed) return;
    try {
      const data = JSON.parse(evt.data);
      if (data.error) {
        entry.unavailable(window.cptfBrowserInput.messages.stream);
        return;
      }
      if (!data.png) return;
      entry.subs.forEach((img) => {
        if (!img || !img.isConnected) { entry.subs.delete(img); return; }
        entry.present(img, data);
      });
      entry.closeIfUnused();
    } catch (e) {
      entry.unavailable(window.cptfBrowserInput.messages.frame);
    }
  };
  entry.es.onerror = () => {
    if (entry.closed) return;
    entry.unavailable(window.cptfBrowserInput.messages.stream);
  };
  BROWSER_STREAMS.set(key, entry);
  return entry;
}

function subscribeBrowserFrame(slot, img, conversation, options) {
  // 传空字符串表示「只看这个槽位当前活动页」；不传才跟随当前对话。
  const conv = conversation === undefined ? conversationKey() : String(conversation || "");
  const entry = browserStreamFor(slot, conv, options && options.target, options && options.manual);
  img.__browserStreamError = options && options.onError;
  img.__browserStreamHooks = options || {};
  entry.subs.add(img);
  if (entry.error && img.__browserStreamError) img.__browserStreamError(entry.error);
  if (entry.last) entry.present(img, entry.lastFrame || {png: entry.last});
  let subscribed = true;
  return () => {
    if (!subscribed) return;
    subscribed = false;
    entry.subs.delete(img);
    window.cptfBrowserInput.invalidateFrame(img);
    img.__browserStreamError = null;
    img.__browserStreamHooks = null;
    entry.closeIfUnused();
  };
}
window.cptfBrowserSubscribe = subscribeBrowserFrame;

function htmlBrowserLive(item) {
  const slot = browserSlotOf(item);
  if (!slot) return "";
  return `<div class="browser-live" data-browser-live-card="${esc(slot)}">
    <button type="button" class="browser-live-thumb" data-browser-open="${esc(slot)}" title="点击预览，全屏交互">
      <img data-browser-frame="${esc(slot)}" alt="远程浏览器画面">
      <span class="live-badge"><i></i>LIVE</span>
    </button>
    <div class="browser-live-meta">
      <span>远程浏览器运行中，点击预览可展开全屏交互</span>
      <button type="button" class="link-btn" data-browser-dismiss="${esc(slot)}">关闭预览</button>
    </div>
  </div>`;
}

function bindBrowserFrames(root) {
  (root || document).querySelectorAll("img[data-browser-frame]").forEach((img) => {
    if (img.dataset.bound) return;
    img.dataset.bound = "1";
    subscribeBrowserFrame(img.dataset.browserFrame || "A", img, conversationKey());
  });
}

function closeBrowserModal() {
  window.__browserModalClosed = true;
  if (window.__browserModalRequest) {
    window.__browserModalRequest.abort();
    window.__browserModalRequest = null;
  }
  if (window.__browserModalInput) {
    window.__browserModalInput.dispose();
  }
  window.__browserModalInput = null;
  window.__browserModalConv = null;
  window.__browserModalControl = null;
  const node = document.querySelector("#browser-modal");
  if (node) window.cptfBrowserInput.invalidateFrame(node.querySelector("#browser-modal-img"));
  if (node) node.remove();
  if (window.__browserModalUnsub) { window.__browserModalUnsub(); window.__browserModalUnsub = null; }
  if (window.__browserModalKeys) {
    document.removeEventListener("keydown", window.__browserModalKeys);
    window.__browserModalKeys = null;
  }
}

async function openBrowserModal(slot, conversation) {
  closeBrowserModal();
  const conv = conversation === undefined ? conversationKey() : String(conversation || "");
  window.__browserModalClosed = false;
  const box = document.createElement("div");
  box.id = "browser-modal";
  box.innerHTML = `
    <div class="browser-modal-head">
      <strong><i class="live-dot"></i>运行中的浏览器 · 槽位 ${esc(slot)}</strong>
      <span class="muted mini" id="browser-modal-msg" role="status" aria-live="polite">内置画面；拖动、滚轮、输入都会转发到绑定页面，保留当前运行模式</span>
      <button type="button" class="btn ghost mini" id="browser-modal-close">关闭</button>
    </div>
    <div class="browser-modal-body">
      <img id="browser-modal-img" alt="内置浏览器实时画面" hidden>
    </div>
    <input id="browser-modal-type" class="browser-type" placeholder="直接输入（支持中文输入法）；回车/退格会转发到页面">`;
  document.body.appendChild(box);
  document.querySelector("#browser-modal-close").onclick = closeBrowserModal;

  const img = document.querySelector("#browser-modal-img");
  const current = () => box.isConnected && document.querySelector("#browser-modal") === box
    && !window.__browserModalClosed;
  const showError = (text) => {
    if (current()) box.querySelector("#browser-modal-msg").textContent = text;
  };
  let input = null, streamPaused = true, inputFailed = false;
  const send = (payload) => input && current() && !streamPaused && !inputFailed
    ? input.send(payload) : Promise.resolve({ok: false});

  // 键盘：输入框承接系统输入法（中文），上屏后再送进页面；功能键单独转发
  let composing = false;
  const typeBox2 = document.querySelector("#browser-modal-type");
  typeBox2.disabled = true;
  const pushText = (text) => { if (text) send({type: "text", text}); };
  typeBox2.addEventListener("compositionstart", () => { composing = true; });
  typeBox2.addEventListener("compositionupdate", () => { composing = true; });
  typeBox2.addEventListener("compositionend", (evt) => {
    composing = false;
    pushText(evt.data || typeBox2.value);
    typeBox2.value = "";
  });
  typeBox2.addEventListener("input", () => {
    if (composing) return;                 // 拼音候选阶段不提交
    const value = typeBox2.value;
    if (!value) return;
    pushText(value);
    typeBox2.value = "";
  });
  typeBox2.addEventListener("keydown", (evt) => {
    if (composing || evt.isComposing || evt.keyCode === 229) return;
    const special = ["Enter", "Backspace", "Tab", "ArrowUp", "ArrowDown", "ArrowLeft",
                     "ArrowRight", "Delete", "Home", "End", "PageUp", "PageDown"];
    if (!special.includes(evt.key) && !evt.ctrlKey && !evt.metaKey && !evt.altKey) return;
    evt.preventDefault();
    send({type: "key", key: evt.key, code: evt.code, keyCode: evt.keyCode,
          modifiers: (evt.altKey ? 1 : 0) | (evt.ctrlKey ? 2 : 0)
                   | (evt.metaKey ? 4 : 0) | (evt.shiftKey ? 8 : 0)});
  });
  const onKey = (evt) => { if (evt.key === "Escape") closeBrowserModal(); };
  document.addEventListener("keydown", onKey);
  window.__browserModalKeys = onKey;
  const abort = new AbortController();
  window.__browserModalRequest = abort;
  let timer;
  showError("正在连接绑定页面…");
  try {
    const body = {slot};
    if (conv) body.conversation = conv;
    const control = await Promise.race([
      (async () => {
        const response = await fetch("/api/browser/control-session", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify(body), signal: abort.signal
        });
        if (!response.ok) throw {status: response.status};
        return await response.json();
      })(),
      new Promise((_, reject) => {
        timer = setTimeout(() => { abort.abort(); reject({code: "timeout"}); }, 5000);
      })
    ]);
    if (!current()) return false;
    if (!control || control.slot !== slot || typeof control.target !== "string"
        || !/^[A-Za-z0-9_.:-]{1,256}$/.test(control.target)
        || typeof control.conversation !== "string" || !control.conversation
        || control.conversation.length > 512 || /[\x00-\x20]/.test(control.conversation)
        || (conv && control.conversation !== conv)) throw {code: "binding"};
    const pinned = Object.freeze({slot: control.slot, target: control.target, conversation: control.conversation});
    img.dataset.targetId = pinned.target;
    img.dataset.targetSlot = pinned.slot;
    window.__browserModalControl = pinned;
    window.__browserModalConv = pinned.conversation;
    const bindInput = () => {
      input = window.cptfBrowserInput.bind(img, {...pinned, requireFrame: true, onError: (text) => {
        if (!current()) return;
        // Input/cleanup failures require explicit reconnection, never a frame-driven retry.
        inputFailed = true;
        window.cptfBrowserInput.invalidateFrame(img);
        if (input && !input.stopped) input.dispose();
        typeBox2.disabled = true;
        showError(text);
      }, focus: () => { if (current()) typeBox2.focus(); }});
      window.__browserModalInput = input;
    };
    const streamError = (text) => {
      if (!current()) return;
      streamPaused = true;
      window.cptfBrowserInput.invalidateFrame(img);
      if (input) input.dispose(); // Drops unsent input and best-effort releases the original binding.
      img.hidden = true;
      typeBox2.disabled = true;
      showError(text);
    };
    const streamFrame = (data) => {
      if (!current() || inputFailed) return false;
      if (streamPaused || !input) {
        // A new exact-identity frame creates a NEW controller; disposed handles stay disposed.
        bindInput();
        streamPaused = false;
        showError("已收到新的绑定画面；人工输入已恢复。");
      }
      typeBox2.disabled = false;
      return true;
    };
    window.__browserModalUnsub = subscribeBrowserFrame(pinned.slot, img, pinned.conversation,
      {target: pinned.target, identity: pinned, isCurrent: current,
        acceptFrame: () => current() && !inputFailed,
        onPending: () => { typeBox2.disabled = true; },
        onError: streamError, onFrame: streamFrame});
    return true;
  } catch (error) {
    if (current()) {
      if (input) { input.dispose(); window.__browserModalInput = null; }
      window.__browserModalControl = null;
      window.__browserModalConv = null;
      const status = error && error.status;
      const suffix = Number.isInteger(status) && status >= 100 && status <= 599
        ? "（HTTP " + status + "）" : error && error.code === "timeout" ? "（超时）" : "";
      showError("浏览器控制会话连接失败" + suffix + "；请检查目标绑定后重新连接。");
    }
    return false;
  } finally {
    clearTimeout(timer);
    if (window.__browserModalRequest === abort) window.__browserModalRequest = null;
  }
}

// ---------- 全局固定预览（所有页面共用，不随对话滚动） ----------
const BROWSER_DOCK = {timer: null, unsub: null, dismissed: false, slot: "A", wasRunning: false};

function placeBrowserDock() {
  const dock = document.getElementById("browser-dock");
  if (!dock) return;
  const side = document.querySelector("#run-side");
  if (side) {
    const layout = document.querySelector("#run-layout");
    if (layout && layout.dataset.prevSideW === undefined) {
      layout.dataset.prevSideW = layout.style.getPropertyValue("--run-side-w") || "";
    }
    if (layout) layout.style.setProperty("--run-side-w", "520px");
    if (dock.parentElement !== side) side.insertBefore(dock, side.querySelector(".side-head")?.nextSibling || null);
    dock.classList.add("in-side");
    dock.classList.remove("floating");
    return;
  }
  const composer = document.querySelector(".composer-dock");
  if (composer && composer.parentElement) {
    composer.parentElement.insertBefore(dock, composer);
    dock.classList.remove("in-side", "floating");
    return;
  }
  // 没有可挂载的容器：退回右下角悬浮，绝不插进页面流里把布局挤歪
  // （2026-12-17：项目页重渲染后停靠窗被留在页面流里，压成一条细条压住终端）。
  if (dock.parentElement !== document.body) document.body.appendChild(dock);
  dock.classList.remove("in-side");
  dock.classList.add("floating");
}

function rehomeBrowserDock() {
  const dock = document.getElementById("browser-dock");
  if (!dock || dock.hidden) return;
  placeBrowserDock();
}

// 详情页会周期性重渲染（#view 整块替换），停靠窗若在 #run-side 里会被一起销毁，
// 下一拍才重建到 body——中间这段时间它会以静态块的形式压在页面流里。
// 这里监听 DOM 变化并去抖归位，保证它始终在侧栏或右下角悬浮。
if (typeof MutationObserver === "function" && document.body) {
  let dockRehomeTimer = null;
  const scheduleDockRehome = () => {
    if (dockRehomeTimer) return;
    dockRehomeTimer = setTimeout(() => { dockRehomeTimer = null; rehomeBrowserDock(); }, 60);
  };
  new MutationObserver(scheduleDockRehome).observe(document.body, {childList: true, subtree: true});
  window.addEventListener("hashchange", scheduleDockRehome);
}

function ensureBrowserDock() {
  if (document.getElementById("browser-dock")) return;
  const dock = document.createElement("div");
  dock.id = "browser-dock";
  dock.hidden = true;
  dock.innerHTML = `
    <div class="dock-head">
      <span class="dock-title"><i class="live-dot"></i>远程浏览器运行中</span>
      <button type="button" class="link-btn" id="dock-mini">收起</button>
      <button type="button" class="link-btn" id="dock-expand">全屏</button>
      <button type="button" class="link-btn" id="dock-dismiss">关闭</button>
    </div>
    <button type="button" class="dock-body" id="dock-preview" title="点击展开全屏交互">
      <img id="dock-img" alt="远程浏览器">
      <span class="dock-empty">等待浏览器画面…</span>
      <span class="live-badge"><i></i>LIVE</span>
    </button>`;
  document.body.appendChild(dock);
  document.querySelector("#dock-expand").onclick = () => openBrowserModal(BROWSER_DOCK.slot);
  document.querySelector("#dock-mini").onclick = (evt) => {
    const node = evt.target.closest("#browser-dock");
    if (!node) return;
    node.classList.toggle("mini");
    evt.target.textContent = node.classList.contains("mini") ? "展开" : "收起";
  };
  document.querySelector("#dock-dismiss").onclick = () => {
    BROWSER_DOCK.dismissed = true;
    dock.hidden = true;
    if (BROWSER_DOCK.unsub) { BROWSER_DOCK.unsub(); BROWSER_DOCK.unsub = null; }
  };
  document.querySelector("#dock-preview").onclick = () => openBrowserModal(BROWSER_DOCK.slot);
}

async function refreshBrowserDock() {
  ensureBrowserDock();
  const dock = document.getElementById("browser-dock");
  if (!dock) return;
  let running = false;
  try {
    const st = await fetch("/api/browser/status?slot=" + BROWSER_DOCK.slot).then((r) => r.json());
    running = !!(st.slot && st.slot.running);
  } catch (e) { running = false; }
  const side = document.querySelector("#run-side");
  const used = side ? side.dataset.browser === "1"
    : (document.querySelector("#global-messages") || {}).dataset?.browserUsed === "1";
  if (running && !BROWSER_DOCK.wasRunning) BROWSER_DOCK.dismissed = false;
  BROWSER_DOCK.wasRunning = running;
  if (!running || !used || BROWSER_DOCK.dismissed) {
    dock.hidden = true;
    if (BROWSER_DOCK.unsub) { BROWSER_DOCK.unsub(); BROWSER_DOCK.unsub = null; }
    return;
  }
  placeBrowserDock();
  dock.hidden = false;
  const conv = conversationKey();
  if (!BROWSER_DOCK.unsub || BROWSER_DOCK.conv !== conv) {
    if (BROWSER_DOCK.unsub) BROWSER_DOCK.unsub();
    const img = document.getElementById("dock-img");
    if (img) {
      BROWSER_DOCK.unsub = subscribeBrowserFrame(BROWSER_DOCK.slot, img, conv);
      BROWSER_DOCK.conv = conv;
    }
  }
}

function startBrowserDock() {
  ensureBrowserDock();
  placeBrowserDock();
  if (BROWSER_DOCK.timer) clearInterval(BROWSER_DOCK.timer);
  BROWSER_DOCK.timer = setInterval(refreshBrowserDock, 5000);
  refreshBrowserDock();
}
window.cptfStartBrowserDock = startBrowserDock;

window.cptfToggleBrowserDock = () => {
  ensureBrowserDock();
  const dock = document.getElementById("browser-dock");
  if (!dock) return;
  if (!dock.hidden && !BROWSER_DOCK.dismissed) {
    BROWSER_DOCK.dismissed = true;
    dock.hidden = true;
    if (BROWSER_DOCK.unsub) { BROWSER_DOCK.unsub(); BROWSER_DOCK.unsub = null; }
    return;
  }
  BROWSER_DOCK.dismissed = false;
  refreshBrowserDock();
};

document.addEventListener("click", (event) => {
  if (event.target && event.target.id === "browser-modal") closeBrowserModal();
});

function htmlHomeThink(item, prev) {
  if (!item || item.role === "user") return "";
  // 有真实执行轨迹就直接按 run 页同款步骤渲染（工具、耗时、结果）
  if (Array.isArray(item.steps) && item.steps.length) {
    const total = item.steps.reduce((sum, step) => sum + (Number(step.ms) || 0), 0);
    const prompt = item.steps.reduce((sum, step) => sum + (Number(step.prompt) || 0), 0);
    const out = item.steps.reduce((sum, step) => sum + (Number(step.out) || 0), 0);
    const stats = `${(total / 1000).toFixed(1)}s`
      + (prompt || out ? ` · 输入 ${fmtShort(prompt)} → 输出 ${out} tok` : "")
      + (item.steps.some((step) => (step.tools || []).length) ? ` · ${item.steps.reduce((n, step) => n + (step.tools || []).length, 0)} 个工具调用` : "");
    const usedBrowser = item.steps.some((step) =>
      (step.tools || []).some((tool) => String(tool.name || "").startsWith("browser_")));
    const skillChip = usedBrowser
      ? `<div class="think-skill-chip">使用了技能 <code>browser-use</code></div>` : "";
    return skillChip + htmlMsgThink(item.steps, {stats});
  }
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
  return htmlMsgThink(steps, {pending: running && steps.some((step) => !step.done),
                             status: detail && detail.status});
}

function foldToolDumpHtml(text) {
  const raw = String(text || "");
  const lines = raw.split(/\r?\n/);
  const toolHead = /^(\d+)\/([A-Za-z_][\w.-]*)$/;
  const calls = [];
  let i = 0;
  while (i < lines.length) {
    const m = String(lines[i] || "").trim().match(toolHead);
    if (!m) break;
    const name = m[2];
    const args = {};
    i += 1;
    while (i < lines.length) {
      const key = String(lines[i] || "").trim();
      if (!key) { i += 1; continue; }
      if (toolHead.test(key)) break;
      const nxt = String(lines[i + 1] || "");
      if (i + 1 < lines.length && !toolHead.test(nxt.trim())) {
        args[key] = nxt.trim();
        i += 2;
      } else break;
    }
    calls.push({name, args});
  }
  if (calls.length < 2) return `<p>${esc(raw)}</p>`;
  const rest = lines.slice(i).join("\n").trim();
  const groups = [];
  calls.forEach((call) => {
    const path = call.args.path || call.args.file || call.args.filename || call.args.task || "";
    const last = groups[groups.length - 1];
    if (last && last.name === call.name) {
      last.count += 1;
      if (path) last.paths.push(path);
    } else groups.push({name: call.name, count: 1, paths: path ? [path] : []});
  });
  const items = groups.map((g) => {
    const sample = g.paths.length
      ? " · " + esc(g.paths[g.paths.length - 1].replace(/^.*[/\\]([^/\\]+[/\\][^/\\]+)$/, "$1"))
      : "";
    return `<li><code>${esc(g.name)}</code> ×${g.count}${sample}</li>`;
  }).join("");
  const restHtml = rest ? `<div class="tool-dump-rest">${esc(rest)}</div>` : "";
  return `<details class="tool-dump"><summary>工具调用 ${calls.length} 次（已折叠汇总）</summary><ul class="tool-dump-list">${items}</ul></details>${restHtml}`;
}

function compactArgs(args) {
  const entries = Object.entries(args || {});
  if (!entries.length) return "（无参数）";
  return entries.map(([key, value]) => {
    const text = typeof value === "object" ? JSON.stringify(value) : String(value);
    return `${key}=${text.length > 70 ? text.slice(0, 70) + "…" : text}`;
  }).join(" ");
}

/* 实时计时：状态驱动。运行累加、暂停冻结、恢复续计、停止定格；
   暂停区间从后端 pause/resume 事件扣掉，刷新后也不跳表。 */
function startThinkTicker(detail) {
  clearInterval(window.__thinkTicker);
  window.__thinkTicker = null;
  const status = (detail && detail.status) || "running";
  const label = RUN_STATE_LABEL[status] || "执行中";
  const frozen = status !== "running";
  const freezeAt = frozen ? runFreezeAt(detail) : "";
  const intervals = pausedIntervals(detail, status, freezeAt);
  const tick = () => {
    document.querySelectorAll("[data-tick]").forEach((node) => {
      const started = Date.parse(node.dataset.tick || "");
      if (Number.isNaN(started)) { node.textContent = `${label}…`; return; }
      const end = frozen ? (Date.parse(freezeAt || "") || Date.now()) : Date.now();
      const ms = activeElapsedMs(started, end, intervals);
      node.textContent = `${label} ${(ms / 1000).toFixed(1)}s`;
    });
  };
  if (document.querySelector("[data-tick]")) {
    tick();  // 冻结状态只算一次：画面定格，但读数是真实累计时间
    if (!frozen) window.__thinkTicker = setInterval(tick, 500);
  }
}

// 时序纯函数导出：隔离浏览器验收 / 回归用，不参与业务逻辑。
window.__cptfTiming = {RUN_STATE_LABEL, liveDotClass, runFreezeAt, pausedIntervals, activeElapsedMs};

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
    const who = item.role === "user" || item.role === "human" ? "我" : "探途";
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

/* Agent 气泡动作：重试 / 引用 / 查看更多；建议词只填入输入框，不自动发送。 */
document.addEventListener("click", (event) => {
  const actionBtn = event.target.closest && event.target.closest("[data-agent-action]");
  if (actionBtn) {
    const action = actionBtn.dataset.agentAction;
    if (action === "retry") {
      const match = (location.hash || "").match(/\/run\/(\d+)/);
      if (match) {
        fetch(`/api/runs/${match[1]}/resume`, {method: "POST"}).then(async (response) => {
          if (!response.ok) {
            const detail = (await response.json().catch(() => ({}))).detail;
            cptfAlert(detail || "重试失败");
          } else {
            location.reload();
          }
        }).catch(() => cptfAlert("重试请求失败"));
      } else {
        const area = document.querySelector("#global-chat-form textarea");
        if (area) { area.value = "重试上一轮"; area.focus(); }
      }
    } else if (action === "quote") {
      const area = document.querySelector(".run-chat textarea, #global-chat-form textarea");
      const card = actionBtn.closest(".msg");
      const body = card && card.querySelector(".msg-body");
      const text = body ? body.innerText.trim() : "";
      if (area && text) { area.value = "> " + text.slice(0, 1200) + "\n"; area.focus(); }
    } else if (action === "more") {
      const rail = document.querySelector(".cptf-flow-rail");
      if (rail) rail.scrollIntoView({behavior: "smooth", block: "center"});
    }
    return;
  }
  const chip = event.target.closest && event.target.closest("[data-suggest]");
  if (chip) {
    const area = document.querySelector(".run-chat textarea, #global-chat-form textarea");
    if (area) {
      area.value = chip.dataset.suggest || "";
      area.focus();
      area.dispatchEvent(new Event("input", {bubbles: true}));
    }
  }
});

// Agent 组面板：组多时默认折叠，避免 17 个组把中栏撑满、底部 dock 被挤到拖不动。
const LANE_PANEL_KEY = "cptf.lanePanelOpen";
const LANE_PANEL_AUTO_COLLAPSE = 6;

function lanePanelShouldOpen(groupCount) {
  try {
    const saved = localStorage.getItem(LANE_PANEL_KEY);
    if (saved === "1") return true;
    if (saved === "0") return false;
  } catch (_) { /* 存储不可用时按数量自动判断 */ }
  return groupCount <= LANE_PANEL_AUTO_COLLAPSE;
}

// toggle 事件不冒泡，用捕获阶段统一记住用户的展开/收起选择（运行页会反复重渲染）。
document.addEventListener("toggle", (event) => {
  const node = event.target;
  if (!node || node.id !== "lane-panel") return;
  try { localStorage.setItem(LANE_PANEL_KEY, node.open ? "1" : "0"); } catch (_) { /* ignore */ }
}, true);

function runStepHistory(detail) {
  const events = (detail.events || []).slice().reverse();
  const total = Math.max(events.length, Number(detail.event_total) || 0);
  return `<details class="cptf-live-panel run-step-history" id="run-step-history">
    <summary><strong>步骤历史</strong><span class="muted mini">只读 · ${events.length}/${total} 条</span></summary>
    <p class="muted mini">显示已加载的事件，不会创建新执行或恢复浏览器会话。</p>
    ${events.length ? `<ol class="progress-list">${events.map((event) => `<li class="run-step-row">
      <strong>#${esc(event.seq)}</strong><span>${esc(EVENT_LABELS[event.kind] || event.kind)}</span>
      <span class="muted mini">${esc(fmtTime(event.at))}</span></li>`).join("")}</ol>` : '<p class="muted mini">暂无步骤</p>'}
  </details>`;
}

function renderDrawer(detail, mode = "peek") {
  const chatEvents = (detail.events || []).slice().reverse()
    .filter((event) => ["chat", "guidance"].includes(event.kind));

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
  const dialogFailure = failureForDialog(detail);
  const thinkSlices = thinkSlicesByTurn(detail.events || []);
  let thinkCursor = 0;
  let humanCursor = -1;
  const messages = msgs.length ? msgs.map((item, index) => {
    if (item.role === "human") {
      humanCursor += 1;
      const hid = humanCursor;
      const isLast = index === lastHumanIndex;
      return `<div class="msg user" data-hmsg="${hid}">
        <div class="msg-head"><span class="msg-time">${esc(fmtTime(item.at))}</span><span class="agent-name">我</span></div>
        <div class="msg-body">${esc(item.content)}</div>
        <div class="msg-actions">
          <button type="button" class="icon-btn mini" data-copy="${esc(item.content)}" data-tip="复制">${ICON.copy}</button>
          ${isLast ? `<button type="button" class="icon-btn mini" id="chat-pause" data-tip="${paused ? "继续" : "暂停"}" ${canInterrupt ? "" : "disabled"}>${paused ? ICON.play : ICON.pause}</button>
          <button type="button" class="icon-btn mini" id="chat-stop" data-tip="停止" ${canInterrupt ? "" : "disabled"}>${ICON.stop}</button>` : ""}
        </div>
      </div>`;
    }
    if (typeof item.content === "string" && item.content.startsWith("[auto]")) {
      return `<div class="msg batch-note">
        <div class="msg-head"><span class="batch-tag">批次小结</span>
          <span class="msg-time">${esc(fmtTime(item.at))}</span></div>
        <div class="msg-body">${esc(item.content.replace(/^\[auto\]\s*/, ""))}</div>
      </div>`;
    }
    const slice = thinkSlices[thinkCursor++] || [];
    const {steps} = collectThinkSteps(slice);
    const visibleSteps = dialogFailure
      ? steps.filter((step) => !(step.failed && sameModelFailure(step.error, dialogFailure)))
      : steps;
    const pending = running && index === lastAssistantIndex;
    return agentBubble({
      role: "assistant", content: item.content, at: item.at, model: modelName,
      status: detail.status, pending,
      thinkHtml: htmlMsgThink(visibleSteps, {pending, status: detail.status}),
    });
  }).join("") : (dialogFailure ? "" : "<p class='muted'>对这个项目说话，下面会出现这一轮的深度思考。</p>");
  const leftover = thinkSlices.slice(thinkCursor).flat();
  const leftoverSteps = collectThinkSteps(leftover).steps;
  const visibleLeftoverSteps = dialogFailure
    ? leftoverSteps.filter((step) => !(step.failed && sameModelFailure(step.error, dialogFailure)))
    : leftoverSteps;
  const leftoverThink = visibleLeftoverSteps.length
    ? htmlMsgThink(visibleLeftoverSteps, {pending: running, status: detail.status})
    : (running && !msgs.length ? htmlMsgThink([], {pending: true, status: detail.status}) : "");
  const processBubble = (leftoverThink || dialogFailure)
    ? agentBubble({
        role: "assistant", content: "", at: new Date().toISOString(), model: modelName,
        status: detail.status, pending: running && !dialogFailure,
        thinkHtml: leftoverThink, failure: dialogFailure,
      })
    : "";
  const jumpRail = humanMsgs.length
    ? `<aside class="jump-rail" title="对话快速定位">
        ${humanMsgs.map((item, index) => `<button type="button" class="jump-dot" data-jump="${index}" title="${esc((item.content || "").slice(0, 80))}"></button>`).join("")}
      </aside>`
    : "";

  const coverage = Object.entries(CHAINS).map(([key, label]) => {
    const state = detail.coverage[key]?.state || "未覆盖";
    return `<div class="cov cov-${COV_CLASS[state] || "none"}"><span class="cov-dot"></span><span class="cov-name">${label}</span><span class="cov-state">${state}</span></div>`;
  }).join("");
  const laneGroups = RUN_GROUPS.groups || [];
  const laneCards = laneGroups.length ? `<details class="lane-panel" id="lane-panel"${lanePanelShouldOpen(laneGroups.length) ? " open" : ""}>
    <summary class="lane-panel-head"><strong>Agent 组</strong>
      <span class="muted mini">${laneGroups.length} 组并发 · 编制由 Agent 组页管理</span>
      <span class="muted mini lane-panel-hint">点此展开 / 收起</span></summary>
    <div class="lane-cards">
    ${laneGroups.map((group) => {
      const pct = Math.min(100, Math.round((group.tokens_used || 0) * 100 / (group.budget || 1)));
      const st = group.status === "running" ? '<span class="live-dot"></span>' : "";
      return `<div class="lane-card" data-group="${group.id}">
        <div class="lane-card-head"><strong>${esc(group.name)}</strong>${st}
          <span class="badge ${group.status === "running" ? "ok" : ""}">${esc(GROUP_STATUS_LABEL[group.status] || group.status)}</span>
          ${group.status === "running" ? `<button type="button" class="mini-btn lane-stop" data-group="${group.id}" title="停止本组">停</button>` : ""}
        </div>
        <div class="lane-budget"><div class="lane-budget-bar"><span style="width:${Math.min(pct, 100)}%"></span></div>
          <span class="muted mini">${group.tokens_used || 0} tok · ${group.rotation_count || 0} 次轮换</span></div>
        <div class="group-chains">${(group.chains || []).map((chain) => `<span class="badge">${esc(chain)}</span>`).join("")}</div>
      </div>`;
    }).join("")}
    </div>
  </details>` : "";
  // 只有 running 才算「进行中」：blocked(待审批) / stopped / paused / failed 一律回初始态，按钮可点。
  const autoBusy = detail.status === "running";
  const autoDone = detail.status === "completed";
  const autoPaused = detail.status === "paused";
  const budget = detail.budget_used ? ` · token ${detail.budget_used}${detail.budget_limit ? "/" + detail.budget_limit : ""}` : "";
  const autoBar = `<div class="auto-bar">
      <button class="btn ${autoBusy ? "ghost" : ""}" id="auto-start" ${autoBusy || autoDone ? "disabled" : ""} title="${autoBusy ? "运行中，可点暂停/停止" : ""}">${autoBusy ? "自动挖掘进行中…" : autoPaused ? "继续挖掘" : "启动自动挖掘"}</button>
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
    <!-- 工作区是「任务配置」不是「过程内容」：放在执行控制条下面，
         跟启动/授权/模型选择归在一组。原来夹在思考过程和终端之间，
         看起来像过程产物，实际是设置项（用户 2026-11-16 指出位置无意义）。 -->
    <details class="workspace-bar compact run-config-bar">
      <summary>工作区 · ${esc(detail.project.workspace_path || "未设置")}</summary>
      <label>路径<input type="text" id="workspace-input" value="${esc(detail.project.workspace_path || "")}"></label>
      <button class="btn ghost mini" id="workspace-save">保存</button>
      <label class="switch"><input type="checkbox" id="auto-run" ${detail.project.auto_run ? "checked" : ""}>
        <span>自动执行工具${detail.project.auto_run ? "（已开启）" : "（默认关闭）"}</span></label>
    </details>
    <details class="workspace-bar compact run-config-bar" id="cred-config">
      <summary>登录口验证（弱口令 / 撞库 / 离线破解）· 项目级配置</summary>
      <label class="switch"><input type="checkbox" id="cred-enabled"><span>开启</span></label>
      <label class="check-row"><input type="checkbox" id="cred-tool-probe" value="login_credential_probe">
        <span>平台定向探测 login_credential_probe</span></label>
      <label class="check-row"><input type="checkbox" id="cred-tool-burp" value="burp_intruder">
        <span>Burp Intruder（mcp_call send_to_intruder）</span></label>
      <label>字典（每行一个，工作区或 CPTF_WORDLIST_DIR 内）
        <textarea id="cred-wordlists" rows="3" placeholder="wordlists/common.txt"></textarea></label>
      <label>并发率（req/s）<input type="number" id="cred-rps" min="0.1" step="0.1"></label>
      <label>尝试上限（次/目标）<input type="number" id="cred-max" min="1" step="1"></label>
      <label>每账号保留次数<input type="number" id="cred-reserve" min="0" step="1"></label>
      <button class="btn ghost mini" id="cred-save">保存</button>
      <span class="muted mini" id="cred-msg"></span>
    </details>
    <!-- IDE 三栏：左中=挖掘工作区（实时过程 + 底部 dock）｜可拖分界｜右=Agent 对话
         过程/审批在中栏，各自滚动；右栏从顶部通到底，互不挤压。 -->
    <div class="run-layout ide-split" id="run-layout">
      <div class="run-center">
        ${jsProgressHtml(detail)}
        ${runStepHistory(detail)}
        <details class="cptf-live-panel" id="run-live-panel" open>
          <summary><strong>实时挖掘过程</strong>
            <span class="muted mini">思考 / 命令 / 事件 / 发现按时间混排</span></summary>
          <div id="run-live-body">${cptfLiveFlowHtml(detail, RUN_GROUPS, detail.status === "running")}</div>
        </details>
        <div class="run-main${(laneCards || approvalCards) ? "" : " is-empty"}">
          ${laneCards}
          ${approvalCards}
        </div>
        <div class="run-dock" id="run-dock" data-project="${esc(detail.project.name || "")}"
             data-run="${detail.run_id || ""}" data-workspace="${esc(detail.project.workspace_path || "")}">
          <!-- 独立拖拽条：看得见、抓得住。旧版只在 dock 顶边 5px 隐式判定，
               用户根本不知道能拖，体感就是「不能调高度」。 -->
          <div class="dock-resize-bar" id="dock-resize-bar" title="上下拖动调整面板高度（双击复位）">
            <span></span>
          </div>
          <div class="dock-head">
            <div class="dock-tabs" id="dock-tabs">
              <button data-dock="terminal" class="on">终端</button>
              <button data-dock="review">改动审核<span class="badge" id="dock-patch-badge" style="display:none"></span></button>
              <button data-dock="files">工作区文件</button>
              <button data-dock="findings">覆盖链与发现</button>
            </div>
            <div class="row-flex">
              <span class="muted-xs" id="dock-hint"></span>
              <button class="dock-btn" id="dock-toggle" title="展开 / 收起（Ctrl+反引号）">▴</button>
            </div>
          </div>
          <div class="dock-body" id="dock-body"></div>
          <!-- 覆盖链与发现的数据快照：dock 里按需渲染，避免每次切 tab 都重算 -->
          <script type="application/json" id="dock-cov-data">${JSON.stringify({
            coverage: Object.entries(CHAINS).map(([key, label]) => ({
              key, label, state: detail.coverage[key]?.state || "未覆盖",
            })),
            findings: detail.findings,
          }).replace(/</g, "\\u003c")}</script>
        </div>
      </div>
      <div class="run-splitter" id="run-splitter" title="拖动调整对话区宽度（双击复位）"></div>
      <aside class="run-side" id="run-side"
        data-browser="${(detail.events || []).some((e) => /browser_/.test(String(e.step || ""))) ? 1 : 0}">
        <div class="side-head">
          <strong>Agent 对话</strong>
          <div class="row-flex">
            <div class="side-mode" id="side-mode">
              <button type="button" class="dock-btn on" data-side-mode="agent" title="平台 planner/worker">平台</button>
              <button type="button" class="dock-btn" data-side-mode="claude" title="Claude Code CLI，走 ntr grok">Claude Code</button>
            </div>
            <span class="muted-xs" id="side-meta"></span>
            <button class="dock-btn" id="side-term-btn" title="展开下方终端（Ctrl+反引号）">⌨</button>
          </div>
        </div>
        <section class="run-chat" id="side-agent-pane">
          ${jumpRail}
          <div class="messages" id="run-messages-side">${messages}${processBubble}</div>
          <form id="guidance-form" class="chat composer-box">
            <textarea name="content" placeholder="对这个项目说话：/ 命令 · @ 引用对话 · 回车发送"></textarea>
            <span class="attach-chips"></span>
            <!-- IDE 扩展式单行工具条：
                   左：附件 · 完全访问 · 上下文圆环（不显文字）
                   右：模型名 · 思考强度 · 发送
                 为什么把模型与强度挪进来：它们和「这次对话怎么跑」直接相关，
                 放在侧栏要视线来回跳；贴输入框是 IDE 扩展的通行做法。 -->
            <div class="composer-inline">
              <button type="button" class="icon-btn attach-btn" data-tip="添加附件">${ICON.attach}</button>
              ${fullAccessChip()}
              <button type="button" class="ctx-ring" id="run-ctx" data-tip="任务上下文用量">
                <svg viewBox="0 0 20 20" aria-hidden="true">
                  <circle class="ring-bg" cx="10" cy="10" r="7.4"></circle>
                  <circle class="ring-fg" cx="10" cy="10" r="7.4"
                          stroke-dasharray="0 46.5"></circle>
                </svg>
              </button>
              <div class="popover" id="run-ctx-pop" hidden></div>
              <span class="composer-spacer"></span>
              <button type="button" class="model-chip" id="run-model-chip"
                      title="切换这次对话使用的模型">
                <span class="mc-name" id="run-model-name">模型</span>
                <span class="mc-caret">▾</span>
              </button>
              <button type="button" class="icon-btn shot-btn" id="run-shot-btn" data-shot-menu
                      data-tip="截取客户机（普通 / 隐藏 探途）">${ICON.camera}</button>
              <button class="icon-btn primary" id="chat-send" data-tip="发送">${ICON.send}</button>
            </div>
            <!-- / 命令 与 @ 引用 的共用弹出面板 -->
            <div class="slash-pop" id="slash-pop" hidden></div>
          </form>
        </section>
        <section class="run-chat side-cc-pane" id="side-cc-pane" hidden>
          <div class="side-cc-host" id="side-cc-host"></div>
          <p class="muted mini side-cc-hint">Claude Code 跑在项目工作区，模型走平台 ntr grok。这是 CLI 嵌入，不是 VS Code 扩展宿主——扩展 JS 不会执行。</p>
        </section>
      </aside>
    </div>`;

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
  // diff 属于思考过程的一部分：过程面板每次重绘后把 write_file 对应的
  // 改动内联进去（无人值守时不用跳到独立审核页就能看到模型改了什么）。
  hydrateFlowDiffs(detail.run_id);
  return true;
}

/* ---------- 思考过程内联 diff ----------
 * 无人值守模式下，人最关心「模型刚改了什么」。原来要切到独立的改动审核页，
 * 过程被打断。这里在 write_file 工具卡片下方直接铺出 diff：
 *   · 一次拉全量 patches，按 rel_path 匹配，避免每张卡片一个请求
 *   · 结果缓存 3 秒；自动挖掘刷新很快，不做节流会打爆接口
 *   · 匹配不到就留空，绝不阻塞过程面板渲染
 */
let flowDiffCache = { runId: null, at: 0, map: new Map() };

async function hydrateFlowDiffs(runId) {
  if (!runId) return;
  const body = document.querySelector("#run-live-body") || document.querySelector("#wf-flow-body");
  if (!body) return;
  const now = Date.now();
  let map = flowDiffCache.map;
  if (flowDiffCache.runId !== runId || now - flowDiffCache.at > 3000) {
    try {
      const data = await fetch(`/api/patches?run_id=${runId}&limit=200`).then((r) => r.json());
      map = new Map();
      for (const p of (data.items || [])) {
        // 同一文件多次改：保留最新一条（列表按 id desc）
        const key = p.rel_path || p.path || "";
        if (key && !map.has(key)) map.set(key, p);
      }
      flowDiffCache = { runId, at: now, map };
    } catch (e) { return; }   // 拉取失败静默，不影响过程展示
  }
  // 已经注水过的卡片跳过（用 data-diff-done 标记，避免重复 DOM 操作）
  body.querySelectorAll(".cptf-flow-cmd").forEach((card) => {
    if (card.dataset.diffDone === "1") return;
    const summary = card.querySelector("summary");
    if (!summary) return;
    const text = summary.textContent || "";
    if (!/write_file|write file|写入文件/i.test(text)) return;
    // 从摘要里抽出路径：工具卡片展示的是 compactArgs(arguments)，
    // 典型形如 {"path":"xxx","content":"..."} 或直接是路径字符串。
    let rel = "";
    const mJson = text.match(/["']?(?:rel_path|path)["']?\s*[:：]\s*["']([^"']+)["']/);
    if (mJson) rel = mJson[1];
    else {
      const parts = text.split(/[\s,{}]/).filter(Boolean);
      const cand = parts.find((p) => /\.(py|md|js|json|txt|ps1|sh|yaml|yml|c|cpp|h)$/i.test(p));
      if (cand) rel = cand.replace(/^["']|["']$/g, "");
    }
    const patch = rel ? map.get(rel) : null;
    card.dataset.diffDone = "1";   // 没匹配到也标记，避免每次刷新都重解析
    if (!patch) return;
    const box = document.createElement("div");
    box.className = "cptf-flow-diff";
    const hunks = patch.hunks || [];
    const lines = [];
    for (const h of hunks) {
      if (h.header) lines.push(`<div class="dl hunk"><span class="txt">${esc(h.header)}</span></div>`);
      for (const ln of (h.lines || [])) {
        const cls = ln.t === "+" ? "add" : ln.t === "-" ? "del" : "ctx";
        const no = ln.rn != null ? ln.rn : ln.ln;
        lines.push(`<div class="dl ${cls}"><span class="ln">${no == null ? "" : esc(String(no))}</span>`
          + `<span class="txt">${esc(ln.t + (ln.text || ""))}</span></div>`);
      }
    }
    box.innerHTML = `<div class="cptf-flow-diff-head">
        <span class="fd-path">${esc(patch.rel_path || rel)}</span>
        <span class="fd-add">+${patch.added || 0}</span>
        <span class="fd-del">−${patch.removed || 0}</span>
        <span class="badge ${patch.status === "applied" ? "ok" : ""}">${esc(patch.status || "")}</span>
      </div><div class="cptf-flow-diff-body">${lines.join("") || '<div class="dl ctx"><span class="txt">（无行级 diff）</span></div>'}</div>`;
    // 点标题折叠/展开
    const head = box.querySelector(".cptf-flow-diff-head");
    if (head) {
      head.style.cursor = "pointer";
      head.title = "点击展开 / 收起 diff";
      head.onclick = () => box.classList.toggle("muted-preview");
    }
    card.appendChild(box);
  });
}

let livePatchTimer = null;
function scheduleLivePatch(id) {
  if (livePatchTimer) return;
  livePatchTimer = setTimeout(async () => {
    livePatchTimer = null;
    try {
      const [detail, groups] = await Promise.all([
        fetch(`/api/runs/${id}?event_limit=80&light=1`).then((r) => r.json()),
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
  const detailResponse = await fetch(`/api/runs/${id}?event_limit=200&light=1`);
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
    startThinkTicker(detail);
    // IDE 式底部 dock（终端 / 改动审核 / 工作区文件）：整页模式才有，
    // 抽屉（peek）模式空间太小，不挂。挂载失败不阻断主流程。
    try {
      if (window.CPTF_DOCK && window.CPTF_DOCK.mount) window.CPTF_DOCK.mount();
    } catch (err) { console.warn("dock 挂载失败:", err); }
    // 输入区增强：/ 命令、@ 引用、上下文圆环、模型芯片与思考强度。
    // 放在 dock 之后挂，因为它要读 #run-dock 的 data-run 取上下文用量。
    try {
      const chatForm = document.querySelector("#guidance-form");
      if (window.CPTF_COMPOSER && chatForm) window.CPTF_COMPOSER.mount(chatForm);
    } catch (err) { console.warn("composer 挂载失败:", err); }
    // 初次渲染也要把 diff 注进思考过程（patchLivePanel 只在自动刷新时跑）
    try { hydrateFlowDiffs(detail.run_id); } catch (err) { console.warn("diff 注水失败:", err); }
  } else {
    drawer.hidden = false;
    document.querySelector("#drawer-body").innerHTML = renderDrawer(detail, "peek");
    initRunModelSelect();
    loadFullAccess();
    startThinkTicker(detail);
  }
  document.querySelectorAll("[data-close]").forEach((el) => el.onclick = closeDrawer);
  document.querySelectorAll("[data-openfull]").forEach((el) => el.onclick = () => {
    closeDrawer();
    location.hash = `#/${kind}/run/${id}`;
  });
  document.querySelectorAll("[data-back]").forEach((el) => el.onclick = () => { location.hash = `#/${kind}`; });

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
  // 输入框随内容自动长高：单行时不占地方，多行时最高到 132px（CSS max-height 兜底），
  // 再超就内部滚动。这样「完全访问」腾出的那行高度真正还给输入区。
  const autoGrow = () => {
    textarea.style.height = "auto";
    const next = Math.min(textarea.scrollHeight, 132);
    textarea.style.height = next + "px";
    textarea.style.overflowY = textarea.scrollHeight > 132 ? "auto" : "hidden";
  };
  textarea.addEventListener("input", autoGrow);
  autoGrow();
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
    if (typeof autoGrow === "function") autoGrow();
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
        const error = await response.json().catch(() => ({}));
        const detail = typeof error.detail === "string" ? error.detail
          : JSON.stringify(error.detail || error || "模型调用失败");
        const pendingNode = threadEl && threadEl.querySelector(".msg.assistant.pending");
        if (pendingNode) {
          pendingNode.outerHTML = chatFailureHtml(detail);
          threadEl.scrollTop = threadEl.scrollHeight;
        } else {
          cptfAlert(detail || "模型调用失败");
        }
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
          } else if (evt.type === "error" && pendingAssistant) {
            pendingAssistant.outerHTML = chatFailureHtml(evt.detail || "模型调用失败");
            threadEl.scrollTop = threadEl.scrollHeight;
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

  const interrupt = async (action) => {
    // 乐观更新：点击当帧就把按钮切到目标态，不等后端往返；失败再由 openRun 拉回真实状态。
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
      // 状态灯跟点击动作同帧收敛：暂停黄、停止红、继续绿，不再靠隐藏绿点糊过去。
      const next = action === "pause" ? "paused" : action === "stop" ? "stopped" : "running";
      let live = bar.querySelector(".live-dot");
      if (!live && action === "resume") { live = document.createElement("span"); bar.prepend(live); }
      if (live) {
        live.className = liveDotClass(next);
        live.hidden = false;
        live.title = RUN_STATE_LABEL[next] || "执行中";
      }
    }
    const response = await fetch(`/api/runs/${id}/interrupt`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action}),
    });
    const body = await response.json();
    if (!response.ok) { cptfAlert(body.detail || "操作失败"); openRun(kind, id, false, mode); return; }
    openRun(kind, id, false, mode);
  };
  const pauseBtn = document.querySelector("#chat-pause");
  if (pauseBtn) pauseBtn.onclick = () => interrupt(detail.status === "paused" ? "resume" : "pause");
  const stopBtn = document.querySelector("#chat-stop");
  if (stopBtn) stopBtn.onclick = () => {
    cptfConfirm("停止后按钮会回到初始态，需要重新点「启动自动挖掘」才能恢复。确认停止？", {ok: "停止", danger: true})
      .then((ok) => { if (ok) interrupt("stop"); });
  };
  document.querySelector("#workspace-save").onclick = async () => {
    const path = document.querySelector("#workspace-input").value.trim();
    const response = await fetch(`/api/projects/${detail.project.id}/workspace`, {
      method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({path}),
    });
    if (!response.ok) return cptfAlert(await apiErrorText(response, "工作区保存失败"));
    openRun(kind, id, false, mode);
  };
  // 项目级登录口验证配置：工具/字典/并发率/上限/保留次数都由人工在这里定
  (async () => {
    const box = document.querySelector("#cred-config");
    if (!box) return;
    const msg = box.querySelector("#cred-msg");
    try {
      const response = await fetch(`/api/projects/${detail.project.id}/credential-probe`, {cache: "no-store"});
      if (!response.ok) { msg.textContent = "读取配置失败"; return; }
      const data = await response.json();
      const config = data.config || {};
      box.querySelector("#cred-enabled").checked = !!config.enabled;
      box.querySelector("#cred-tool-probe").checked = (config.tools || []).includes("login_credential_probe");
      box.querySelector("#cred-tool-burp").checked = (config.tools || []).includes("burp_intruder");
      box.querySelector("#cred-wordlists").value = (config.wordlists || []).join("\n");
      box.querySelector("#cred-rps").value = config.rps ?? data.defaults?.rps ?? 5;
      box.querySelector("#cred-max").value = config.max_attempts ?? data.defaults?.max_attempts ?? 1000;
      box.querySelector("#cred-reserve").value = config.reserve ?? data.defaults?.reserve ?? 1;
    } catch (error) { msg.textContent = "读取配置失败：" + (error.message || error); }
    box.querySelector("#cred-save").onclick = async () => {
      const tools = [];
      if (box.querySelector("#cred-tool-probe").checked) tools.push("login_credential_probe");
      if (box.querySelector("#cred-tool-burp").checked) tools.push("burp_intruder");
      const payload = {
        enabled: box.querySelector("#cred-enabled").checked,
        tools,
        wordlists: box.querySelector("#cred-wordlists").value.split("\n").map((v) => v.trim()).filter(Boolean),
        rps: Number(box.querySelector("#cred-rps").value) || 5,
        max_attempts: Number(box.querySelector("#cred-max").value) || 1000,
        reserve: Number(box.querySelector("#cred-reserve").value) || 0,
      };
      const response = await fetch(`/api/projects/${detail.project.id}/credential-probe`, {
        method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
      });
      const body = await response.json().catch(() => ({}));
      msg.textContent = response.ok ? "已保存" : (body.detail || "保存失败");
    };
  })();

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
    // 圆环模式下不能写 textContent —— 那会把里面的 <svg> 整个抹掉（踩过）。
    // 数值统一走 composer-v1.js 的 paintRing，这里只负责点击后弹详情。
    try {
      if (window.CPTF_COMPOSER && window.CPTF_COMPOSER.paintRing) {
        window.CPTF_COMPOSER.paintRing(runCtxBtn, ctx.used, ctx.window);
      }
    } catch (err) { /* 不影响主流程 */ }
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
      try { latestDetail = await fetch(`/api/runs/${id}?event_limit=80&light=1`).then((r) => r.json()); }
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
  window.__cptfSchedToken = (window.__cptfSchedToken || 0) + 1;
  closeAllModelPops();
  if (!BOARD) return;
  const {page, runId, params} = parseHash();
  const browserUI = window.CPTF_V1;
  if (page !== "browser" && browserUI && browserUI.cleanupBrowser) browserUI.cleanupBrowser();
  document.querySelectorAll("#nav a").forEach((link) => link.classList.toggle("active", link.dataset.page === page));
  // 运行页（整页详情 / 首页聊天态）才锁死外壳高度到视口：
  // 否则 .app 的 grid 行会被内容撑到 1192px，body 出现滚动，
  // 右栏输入框被顶到视口外（用户实测「对话框不在浏览器底部」）。
  // 只在这几种 page 下加，列表页保持原来的 body 滚动。
  document.body.classList.toggle(
    "cptf-runmode",
    Boolean(runId && page !== "home") || page === "home" || page === "desktop" || page === "web",
  );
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
    loadSidebarMcp(page);
    closeDrawerIfOpen();
    return;
  }
  if (page === "syslog") {
    view.innerHTML = renderSyslogPage();
    bindSyslogPage();
    loadSidebarMcp(page);
    closeDrawerIfOpen();
    return;
  }
  if (page === "asset-map") {
    loadSidebarMcp(page);
    window.__cptfRenderToken = (window.__cptfRenderToken || 0) + 1;
    const token = window.__cptfRenderToken;
    renderAssetMap().then((html) => {
      if (window.__cptfRenderToken !== token) return;
      view.innerHTML = html;
      paintAssetRows();
    }).catch((err) => {
      if (window.__cptfRenderToken !== token) return;
      view.innerHTML = `<div class="empty"><strong>资产地图加载失败</strong><span>${esc(err.message || err)}</span></div>`;
    });
    closeDrawerIfOpen();
    return;
  }
  // 1.x 页面（文件与预览 / 改动审核 / 终端 / 凭据库 / 插件商城 / 分层日志）
  // 由 app-v1.js 定义 window.CPTF_V1 接手，app.js 只做分派——
  // 这样上游 0.9.x 改 app.js 时不会与 1.x 页面实现冲突。
  const V1 = window.CPTF_V1;
  if (V1 && V1.PAGES && Object.prototype.hasOwnProperty.call(V1.PAGES, page)) {
    loadSidebarMcp(page);
    const renderFn = V1[V1.PAGES[page]];
    // 竞态守卫：渲染是异步的（要拉接口），快速切页时旧 Promise 后落地会盖掉新页面。
    // 用单调递增 token 标记「最新一次渲染」，落地前不一致就丢弃。
    window.__cptfRenderToken = (window.__cptfRenderToken || 0) + 1;
    const token = window.__cptfRenderToken;
    Promise.resolve(typeof renderFn === "function" ? renderFn() : null).then((html) => {
      if (html == null) return;
      if (window.__cptfRenderToken !== token) return;   // 已被更新的路由取代
      if (parseHash().page !== page) return;            // 双保险：路由已经变了
      view.innerHTML = html;
      if (V1.after) V1.after(page);
    }).catch((err) => {
      if (window.__cptfRenderToken !== token) return;
      view.innerHTML = `<div class="empty"><strong>页面渲染失败</strong>
        <span>${String((err && err.message) || err)}</span></div>`;
    });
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

const THINKING_LABEL = {off: "关闭", low: "低", medium: "中", high: "高", max: "Max", xhigh: "Xhigh"};

function paintVersion(version, hotVersion, baseVersion) {
  const base = String(version || APP_VERSION).replace(/^v/i, "");
  const hot = String(hotVersion || "").replace(/^v/i, "");
  const baseline = String(baseVersion || "").replace(/^v/i, "");
  const effective = hot || base;
  const ver = "v" + effective;
  const el = document.querySelector("#app-version");
  if (el) el.textContent = ver;
  const tbv = document.querySelector("#tb-version");
  if (tbv) {
    tbv.textContent = ver;
    if (baseline && baseline !== effective) {
      tbv.title = `基线 v${baseline} · 当前生效 v${effective}`;
    } else if (hot && hot !== base) {
      tbv.title = `基础 v${base} · 签名热更新 v${hot}`;
    } else {
      tbv.title = `基础 v${base}`;
    }
  }
  // 标题只能在这里统一渲染：否则 /api/settings 的两次请求谁后返回，
  // 谁就会把版本号或形态标签覆盖成旧值。
  paintDocumentTitle();
}

// 版本形态标识：offline（隔离离线包）/ online（正式服）。
// 两者可能同时运行，标题栏与侧栏都必须标明，避免在错的库上操作。
function paintEdition(edition, instance) {
  // 接口不可用时不要写默认值：把离线实例标成 [ONLINE] 比不标更危险。
  if (edition === null || edition === undefined) return;
  const ed = String(edition || "online").toLowerCase() === "offline" ? "offline" : "online";
  const inst = String(instance || "").trim();
  document.documentElement.setAttribute("data-edition", ed);
  document.documentElement.setAttribute("data-instance", inst && inst !== "default" ? inst : "");
  const tag = document.querySelector("#edition-tag");
  if (tag) {
    tag.textContent = ed === "offline" ? "OFFLINE" : "ONLINE";
    tag.className = "edition-tag " + ed;
  }
  paintDocumentTitle();
}

// 窗口/页面抬头的唯一出口：侧栏、工具栏、document.title 共用同一文案与版本。
// 原生窗口标题在桌面壳层，页面这里保持同样的「探途 · ONLINE · 探君之路，行之坦途~ vX」。
function paintDocumentTitle() {
  const ed = document.documentElement.getAttribute("data-edition") || "online";
  const inst = document.documentElement.getAttribute("data-instance") || "";
  const tbv = document.querySelector("#tb-version");
  const ver = ((tbv && tbv.textContent) || "").trim()
    || ("v" + String(APP_VERSION).replace(/^v/i, ""));
  const instanceTag = inst && inst !== "default" ? `[${inst}] ` : "";
  document.title = `${instanceTag}探途 · ${ed === "offline" ? "OFFLINE" : "ONLINE"} · 探君之路，行之坦途~ ${ver}`;
  syncNativeWindowTitle();
}

// pywebview 原生窗口标题来自桌面壳层，热更新无法替换壳层文件。
// 页面加载后把同一份标题同步给当前 pywebview 窗口；非桌面环境自动 no-op。
function syncNativeWindowTitle() {
  const api = window.pywebview && window.pywebview.api;
  if (!api) return;
  const title = document.title;
  try {
    if (typeof api.set_window_title === "function") api.set_window_title(title);
    else if (typeof api.set_title === "function") api.set_title(title);
  } catch (_) { /* 旧桌面壳没有标题接口时保持 no-op */ }
}
window.addEventListener("pywebviewready", () => { syncNativeWindowTitle(); });

function readGuideData(id) {
  try {
    const node = document.querySelector(`script[type="application/json"]#${id}`);
    const data = JSON.parse(node ? node.textContent : "{}");
    return data && typeof data === "object" ? data : {};
  } catch (_) {
    return {};
  }
}

const MODULE_GUIDES = readGuideData("module-guide-data");
const MODULE_TOUR = readGuideData("module-tour-data");
const MODULE_TOUR_VERSION = String(MODULE_TOUR.version || "r18-1");
const MODULE_TOUR_SEEN_KEY = "cptf.moduleTourSeen";

function guideTopicKeys() {
  const keys = [];
  document.querySelectorAll("#nav a[data-page]").forEach((link) => {
    const page = link.dataset.page;
    if (page === "license-batch") return;
    const key = page === "syslog" ? "logs" : page;
    if (key && !keys.includes(key)) keys.push(key);
  });
  ["run", "settings"].forEach((key) => { if (!keys.includes(key)) keys.push(key); });
  return keys;
}

function guideFor(key) {
  if (Array.isArray(MODULE_GUIDES[key])) return MODULE_GUIDES[key];
  const link = document.querySelector(`#nav a[data-page="${key}"]`);
  const title = (link ? link.textContent : key).replace(/\s+/g, " ").trim() || key;
  return [title, "该模块已出现在当前版本导航中。", "先确认当前项目与实例。",
    ["打开该模块并查看页面说明。"], "详细步骤尚未补充。"];
}

function currentGuideTopic() {
  try {
    const {page, runId} = parseHash();
    if (runId) return "run";
    const key = page === "syslog" ? "logs" : page;
    if (guideTopicKeys().includes(key)) return key;
  } catch (_) { /* malformed route: show the introduction */ }
  return "home";
}

let moduleTourState = null;

function markModuleTourSeen() {
  try { localStorage.setItem(MODULE_TOUR_SEEN_KEY, MODULE_TOUR_VERSION); } catch (_) { /* storage unavailable */ }
}

async function waitForGuideTarget(selector, timeout = 3000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const target = selector ? document.querySelector(selector) : null;
    if (!selector || target) return target;
    await new Promise((resolve) => setTimeout(resolve, 60));
  }
  return selector ? document.querySelector(selector) : null;
}

function closeModuleTour(markSeen = true) {
  if (!moduleTourState) return;
  moduleTourState.root.remove();
  moduleTourState = null;
  if (markSeen) markModuleTourSeen();
}

async function showModuleTourStep(index) {
  const state = moduleTourState;
  const steps = Array.isArray(MODULE_TOUR.steps) ? MODULE_TOUR.steps : [];
  if (!state || !steps.length) return;
  const bounded = Math.max(0, Math.min(index, steps.length - 1));
  const step = steps[bounded] || {};
  state.index = bounded;
  if (step.route && location.hash !== step.route) {
    location.hash = step.route;
    render();
  }
  const target = await waitForGuideTarget(String(step.selector || ""));
  if (!moduleTourState) return;
  const highlight = state.root.querySelector("#module-tour-highlight");
  const tip = state.root.querySelector("#module-tour-tip");
  const rect = target ? target.getBoundingClientRect() : null;
  if (rect && rect.width > 0 && rect.height > 0) {
    highlight.hidden = false;
    Object.assign(highlight.style, {
      left: `${Math.max(4, rect.left - 6)}px`, top: `${Math.max(4, rect.top - 6)}px`,
      width: `${rect.width + 12}px`, height: `${rect.height + 12}px`,
    });
  } else highlight.hidden = true;
  tip.querySelector("#module-tour-title").textContent = String(step.title || "操作引导");
  tip.querySelector("#module-tour-body").textContent = String(step.body || "");
  tip.querySelector("#module-tour-progress").textContent = `${bounded + 1} / ${steps.length}`;
  tip.querySelector("#module-tour-prev").disabled = bounded === 0;
  tip.querySelector("#module-tour-next").textContent = bounded === steps.length - 1 ? "完成" : "下一步";
  const width = Math.min(380, window.innerWidth - 24);
  tip.style.width = `${width}px`;
  const top = rect ? Math.min(window.innerHeight - 190, rect.bottom + 14) : Math.max(16, (window.innerHeight - 170) / 2);
  const left = rect ? Math.min(window.innerWidth - width - 12, Math.max(12, rect.left)) : Math.max(12, (window.innerWidth - width) / 2);
  tip.style.left = `${left}px`;
  tip.style.top = `${Math.max(12, top)}px`;
}

function startModuleTour() {
  if (moduleTourState || !Array.isArray(MODULE_TOUR.steps) || !MODULE_TOUR.steps.length) return;
  let seen = null;
  try { seen = localStorage.getItem(MODULE_TOUR_SEEN_KEY); } catch (_) { /* storage unavailable */ }
  if (seen === MODULE_TOUR_VERSION) return;
  const root = document.createElement("div");
  root.id = "module-tour";
  root.style.cssText = "position:fixed;inset:0;z-index:100000;background:rgba(15,23,42,.18)";
  root.innerHTML = `<div id="module-tour-highlight" hidden style="position:fixed;border:3px solid #38bdf8;border-radius:10px;box-shadow:0 0 0 9999px rgba(15,23,42,.52);pointer-events:none"></div>
    <div id="module-tour-tip" role="dialog" aria-modal="true" style="position:fixed;padding:14px 16px;border-radius:12px;background:#0f172a;color:#f8fafc;border:1px solid #334155;box-shadow:0 12px 34px rgba(0,0,0,.4)">
      <div style="display:flex;justify-content:space-between;gap:12px;align-items:baseline"><strong id="module-tour-title"></strong><span id="module-tour-progress" class="muted mini"></span></div>
      <p id="module-tour-body" style="margin:8px 0 12px;line-height:1.6"></p>
      <div style="display:flex;justify-content:flex-end;gap:8px"><button class="btn ghost mini" id="module-tour-skip">跳过</button>
        <button class="btn ghost mini" id="module-tour-prev">上一步</button><button class="btn mini" id="module-tour-next">下一步</button></div>
    </div>`;
  document.body.appendChild(root);
  moduleTourState = {root, index: 0};
  root.querySelector("#module-tour-skip").onclick = () => closeModuleTour(true);
  root.querySelector("#module-tour-prev").onclick = () => showModuleTourStep(moduleTourState.index - 1);
  root.querySelector("#module-tour-next").onclick = () => {
    if (moduleTourState.index >= MODULE_TOUR.steps.length - 1) closeModuleTour(true);
    else showModuleTourStep(moduleTourState.index + 1);
  };
  showModuleTourStep(0);
}

function bindModuleGuide() {
  const dialog = document.querySelector("#module-guide");
  if (!dialog) return;
  const directory = dialog.querySelector("#module-guide-topic");
  const article = dialog.querySelector("#module-guide-content");
  const entries = [...document.querySelectorAll("[data-guide-topic]")];
  if (!entries.length || !directory || !article) return;
  const keys = guideTopicKeys();
  directory.replaceChildren(...keys.map((key) => new Option(guideFor(key)[0], key)));
  const show = (key) => {
    const topic = keys.includes(key) ? key : "home";
    const [title, purpose, prerequisite, steps, tip] = guideFor(topic);
    directory.value = topic;
    article.innerHTML = `<h3 id="module-guide-chapter">${esc(title)}</h3><p>${esc(purpose)}</p>
      <h4>开始前</h4><p>${esc(prerequisite)}</p><h4>操作步骤</h4>
      <ol>${steps.map((step) => `<li>${esc(step)}</li>`).join("")}</ol><h4>常见问题</h4><p>${esc(tip)}</p>`;
    article.scrollTop = 0;
  };
  directory.onchange = () => show(directory.value);
  fetch("/api/license/status", {cache: "no-store"}).then((response) => response.ok ? response.json() : null)
    .then((status) => {
      const activeUser = status?.required === true && status.state === "active";
      const adminEdition = status?.required === false;
      if (!activeUser && !adminEdition) return;
      entries.forEach((entry) => {
        entry.onclick = () => {
          if (dialog.open || moduleTourState) return;
          show(entry.dataset.guideTopic || currentGuideTopic());
          dialog.showModal();
        };
        entry.hidden = false;
      });
      window.CPTF_GUIDE_STATE = {
        topics: keys,
        missing: keys.filter((key) => !Array.isArray(MODULE_GUIDES[key])),
        tourVersion: MODULE_TOUR_VERSION,
      };
      if (activeUser) setTimeout(startModuleTour, 300);
    }).catch(() => {});
}

function bindAppToolbar() {
  bindModuleGuide();
  document.querySelectorAll("[data-tb]").forEach((b) => b.onclick = () => {
    location.hash = b.dataset.tb;
    render();
  });
  const reload = document.querySelector("#tb-reload");
  if (reload) reload.onclick = () => {
    const api = window.pywebview && window.pywebview.api;
    if (api && api.reload) api.reload(); else location.reload();
  };
  const quit = document.querySelector("#tb-quit");
  if (quit) quit.onclick = async () => {
    if (typeof cptfConfirm !== "function" || await cptfConfirm("确认退出 探途？")) {
      const api = window.pywebview && window.pywebview.api;
      if (api && api.quit) api.quit(); else window.close();
    }
  };
}

async function bindThinking() {
  // 1.5.16：侧栏旧思考强度下拉已移除，改为「侧栏强度摘要条」——
  // 显示当前档位 + 「更改」按钮（弹统一调度器，选 Auto 行后再选强度）。
  // composer 旁的独立强度按钮已删除；强度跟随模型调度器一起选。
  const host = document.querySelector("#side-effort");
  const valueEl = document.querySelector("#side-effort-value");
  const changeBtn = document.querySelector("#side-effort-change");
  const settings = await getSettings().catch(() => null);
  if (settings && settings.version) {
    paintVersion(settings.version,
                 settings.hot_version || (settings.effective_version !== settings.version
                   ? settings.effective_version : ""),
                 settings.base_version);
  }
  paintEdition(settings && settings.edition, settings && settings.instance);
  if (!host) return;
  const legacy = {fast: "low", balanced: "medium", deep: "high"};
  const current = settings ? (legacy[settings.thinking_effort] || settings.thinking_effort || "medium") : "medium";
  if (valueEl) valueEl.textContent = {off: "关闭", low: "低", medium: "中", high: "高", max: "Max", xhigh: "Xhigh"}[current] || current;
  if (changeBtn) changeBtn.onclick = () => {
    const anchor = changeBtn;
    openModelScheduler(anchor, async (profileId, level) => {
      if (profileId) await fetch(`/api/agent-profiles/${profileId}/default`, {method: "POST"});
      if (level) {
        const map = {"关闭": "off", "低": "low", "中": "medium", "高": "high", "最高": "high", "Max": "high"};
        const lv = map[level] || "medium";
        await fetch("/api/settings/thinking-effort", {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({level: lv})});
        if (valueEl) valueEl.textContent = level;
      }
      loadModelStatus();
    }, 0);
  };
}

/* ---------- 模型配置粘贴识别 ----------
 * 用户实测反馈（2026-11-16）：粘贴 codex config.toml 后点「识别并导入」没反应。
 * 根因：原来这段监听器被写在 renderRunsTable() 函数体内部，只有渲染过表格才注册。
 *
 * 现在的行为（更符合直觉）：
 *   点「识别」→ **先把识别结果填进上面的表单**，用户能看清识别成了什么、能改
 *   → 再点「保存」才真正入库。不再一点就直接 reload，避免「黑箱导入」。
 */
function bindProviderImport() {
  const btn = document.querySelector("#toml-import-btn");
  const area = document.querySelector("#toml-import");
  if (!btn || !area) return;

  btn.onclick = async () => {
    const text = (area.value || "").trim();
    if (!text) {
      // 粘贴框空但用户可能直接粘进了别处：给明确指引，不静默
      area.focus();
      return cptfAlert("先在上面的框里粘贴配置（codex TOML / cc-switch JSON / 中转站 JSON 都行）");
    }
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = "识别中…";
    try {
      // 先走「只解析不入库」：把识别结果回填表单，让人复核
      const parsed = await fetch("/api/providers/parse", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({text}),
      });
      if (parsed.ok) {
        const body = await parsed.json();
        const first = (body.items || [])[0];
        if (!first) throw new Error("没解析出模型配置");
        fillProviderForm(first);
        const msg = document.querySelector("#provider-msg");
        if (msg) {
          msg.textContent = `已识别：${first.name} · ${first.model}`
            + (first.api_style ? ` · ${first.api_style}` : "")
            + (body.items.length > 1 ? `（共 ${body.items.length} 条，已填第 1 条）` : "")
            + " —— 确认无误后点「保存」";
          msg.style.color = "var(--ok)";
        }
        return;
      }
      // 解析接口不存在（老后端）→ 退回直接导入，但把结果讲清楚
      const resp = await fetch("/api/providers/import", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({text, set_default: true}),
      });
      const body = await resp.json();
      if (!resp.ok) return cptfAlert(body.detail || "导入失败");
      const created = (body.created || []).map((c) => `${c.provider}（${c.model}）`).join("、");
      cptfAlert(`导入完成：${created || "无"}`);
      location.reload();
    } catch (err) {
      const msg = document.querySelector("#provider-msg");
      if (msg) { msg.textContent = "识别失败：" + err.message; msg.style.color = "var(--danger)"; }
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  };
}

// 把解析结果填进「添加模型」表单（用户在弹窗里能直接看到并修改）
function fillProviderForm(item) {
  const form = document.querySelector("#provider-form");
  if (!form) return;
  const set = (name, value) => {
    const input = form.querySelector(`[name="${name}"]`);
    if (input && value != null) input.value = String(value);
  };
  set("name", item.name || "自定义模型");
  set("model", item.model || "");
  set("base_url", item.base_url || "");
  set("reasoning_mode", item.reasoning_mode || "auto");
  // Key 只在弹窗内可见，不回显到页面其它地方
  set("api_key", item.api_key || "");
  if (item.api_style) form.dataset.apiStyle = item.api_style;
  if (item.max_context) form.dataset.maxContext = String(item.max_context);
  const first = form.querySelector('input[name="name"]');
  if (first) first.focus();
}

async function loadProfiles() {
  const profiles = await fetch("/api/model-scheduler").then((response) => response.json()).catch(() => null);
  const items = profiles ? profiles.items : [];
  const select = document.querySelector("#agent-profile");
  // Auto 档：交给后端 pick_provider（默认档优先、冷却自动跳过），值为空串
  select.innerHTML = `<option value="">Auto（默认档优先 · 冷却自动跳过）</option>` +
    items.map((item) => {
      const flag = item.cooldown ? " ⚠冷却" : (item.has_key ? "" : " ⚠无Key");
      return `<option value="${item.profile_id}" ${item.is_default ? "selected" : ""}>${esc(item.name)}${flag}</option>`;
    }).join("");
  select.onchange = async () => {
    // 空=回到 Auto；非空=把该档案设为默认
    if (!select.value) { loadModelStatus(); return; }
    await fetch(`/api/agent-profiles/${select.value}/default`, {method: "POST"});
    loadModelStatus();
  };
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
        <button class="mini-btn" data-expand-models="${p.id}" title="把这把 Key 能调的网关模型全部建成档案，调度器里随心切">展开模型</button>
        <button class="mini-btn danger" data-del-provider="${p.id}" title="删除这个配置">删除</button>
      </div>`).join("") : `<p class="muted mini">还没有配置，下面填或粘贴一段导入。</p>`);
    listHost.querySelectorAll("[data-expand-models]").forEach((btn) => btn.onclick = async () => {
      const pid = btn.dataset.expandModels;
      btn.disabled = true;
      btn.textContent = "拉取中…";
      try {
        const response = await fetch(`/api/providers/${pid}/expand-models`, {
          method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
        const result = await response.json();
        if (!response.ok) { cptfAlert(result.detail || "展开失败"); return; }
        const NL = String.fromCharCode(10);
        cptfAlert(`展开完成：新建 ${result.expanded.length} 个档案` +
          (result.expanded.length ? `：${NL}${result.expanded.slice(0, 12).join(NL)}` +
            (result.expanded.length > 12 ? `${NL}… 等 ${result.expanded.length} 个` : "") : "") +
          `${NL}（网关共 ${result.total_models} 个模型，已存在 ${result.skipped_count} 个跳过）。调度器里即可切换。`);
        loadModelStatus();
      } catch (error) {
        cptfAlert("请求失败：" + error.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "展开模型";
      }
    });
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

  // 「获取模型列表」：用表单里的 base_url+key（或已存供应商）拉 /models 回填 datalist。
  // 临时 key 只进本次请求内存，不落盘、不回显。
  const fetchModelsBtn = document.querySelector("#fetch-models-btn");
  if (fetchModelsBtn && !fetchModelsBtn.dataset.bound) {
    fetchModelsBtn.dataset.bound = "1";
    fetchModelsBtn.onclick = async () => {
      const msg = document.querySelector("#provider-msg");
      const data = new FormData(providerForm);
      const baseUrl = String(data.get("base_url") || "").trim();
      const apiKey = String(data.get("api_key") || "").trim();
      const savedId = parseInt(providerForm.dataset.editProviderId || "0", 10);
      if (!baseUrl && !savedId) { msg.textContent = "先填 API Base URL（已存供应商可留空）"; return; }
      if (!apiKey && !savedId) { msg.textContent = "先填 API Key，或选择已存供应商"; return; }
      msg.textContent = "拉取模型列表中…";
      fetchModelsBtn.disabled = true;
      try {
        const response = await fetch("/api/providers/fetch-models", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({provider_id: savedId || 0, base_url: baseUrl, api_key: apiKey}),
        });
        const result = await response.json();
        if (!response.ok) { msg.textContent = result.detail || "拉取失败"; return; }
        const list = document.querySelector("#model-list-options");
        const caps = result.capabilities || {};
        if (list) list.innerHTML = result.models.map((m) => {
          const cap = caps[m];
          const tag = cap && cap.supported
            ? " · " + (cap.levels || []).map((lv) => lv.label || lv).join("/")
            : "";
          return `<option value="${esc(m)}" label="${esc(m + tag)}"></option>`;
        }).join("");
        const modelInput = providerForm.querySelector('[name="model"]');
        if (modelInput && !modelInput.value && result.models.length) modelInput.value = result.models[0];
        msg.textContent = `拉到 ${result.count} 个模型；下拉里标了各自支持的推理档位`;
      } catch (error) {
        msg.textContent = "请求失败：" + error.message;
      } finally {
        fetchModelsBtn.disabled = false;
      }
    };
  }

  providerForm.addEventListener("submit", async (event) => {
    if (event.submitter && event.submitter.value === "cancel") return;
    event.preventDefault();
    const data = new FormData(providerForm);
    const msg = document.querySelector("#provider-msg");
    const save = document.querySelector("#provider-save");
    msg.textContent = "";
    save.disabled = true;
    // 粘贴识别时若判定出 api_style（responses / anthropic），随表单一起提交，
    // 否则会被后端按 base_url 猜成 openai，导致 Codex 式中转站调不通。
    const extra = {};
    if (providerForm.dataset.apiStyle) extra.api_style = providerForm.dataset.apiStyle;
    if (providerForm.dataset.maxContext) {
      const ctx = parseInt(providerForm.dataset.maxContext, 10);
      if (ctx > 0) extra.max_context = ctx;
    }
    const response = await fetch("/api/providers", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        name: data.get("name"), model: data.get("model"),
        base_url: data.get("base_url"), api_key: data.get("api_key"),
        reasoning_mode: data.get("reasoning_mode") || "auto",
        ...extra,
      }),
    });
    save.disabled = false;
    if (!response.ok) {
      const error = await response.json();
      msg.textContent = error.detail || "保存失败";
      return;
    }
    delete providerForm.dataset.apiStyle;
    delete providerForm.dataset.maxContext;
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
  const scanBtn = document.querySelector("#scan-cc-switch");
  if (scanBtn) scanBtn.onclick = () => openCcSwitchScan();
}

/* ---------- 扫描本机 cc-switch 配置（后端只回 name/base_url/model/has_key，不含密钥明文） ---------- */
function applyCcSwitchPick(picked) {
  if (!picked) return;
  // 扫描结果没有密钥明文：只填名称 / Base URL / 模型，绝不伪造或回显 Key。
  const payload = {name: picked.name || "", base_url: picked.base_url || "", model: picked.model || ""};
  const dialog = document.querySelector("#provider-dialog");
  const importForm = document.querySelector("#provider-import-form");
  if (!importForm) return;
  if (dialog && !dialog.open) dialog.showModal();
  const area = importForm.querySelector('[name="payload"]');
  if (area) area.value = JSON.stringify(payload, null, 2);
  // 扫描结果不带 Key：绝不能顺手把这个「还没 Key」的供应商设成全局默认模型，
  // 否则之后所有对话都会因鉴权失败报错。默认模型等补完 Key 再手动设。
  const setDefault = importForm.querySelector('[name="set_default"]');
  if (setDefault) setDefault.checked = false;
  const msg = importForm.querySelector("#provider-import-msg");
  if (msg) {
    msg.textContent = `已从 cc-switch 填入「${payload.name || "未命名"}」，正在导入…`
      + (picked.has_key ? "（本机配置里有密钥；导入后如未带出，请在「添加模型」里补填 Key）" : "（该条目没有密钥）")
      + "；已取消「设为默认模型」，补完 Key 再手动设置。";
  }
  // 走原有导入流程：同一个按钮、同一个 /api/providers/import 处理器。
  const save = importForm.querySelector("#provider-import-save");
  if (save) save.click();
}

function openCcSwitchScan() {
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  dialog.innerHTML = `<div class="modal-body">
    <div class="modal-head">
      <h2>扫描 CCswitch</h2>
      <p class="muted">只读本机 cc-switch 配置，列出名称 / Base URL / 模型 / 是否有密钥。不会显示或回显任何密钥明文。</p>
    </div>
    <div class="cc-scan-list" id="cc-scan-list"><p class="muted mini">扫描中…</p></div>
    <p class="modal-msg" id="cc-scan-msg"></p>
    <div class="modal-actions">
      <button class="btn ghost" type="button" data-close-scan>关闭</button>
    </div>
  </div>`;
  document.body.appendChild(dialog);
  dialog.showModal();
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("[data-close-scan]").onclick = () => dialog.close();
  const list = dialog.querySelector("#cc-scan-list");
  const msg = dialog.querySelector("#cc-scan-msg");
  const notFound = `<p class="muted mini">未在本机找到 cc-switch 配置</p>`;
  fetch("/api/providers/cc-switch-scan").then(async (response) => {
    if (!response.ok) throw new Error(await apiErrorText(response, "扫描接口不可用"));
    return response.json();
  }).then((data) => {
    const providers = (data && data.providers) || [];
    if (!data || data.ok === false || !providers.length) {
      list.innerHTML = notFound;
      return;
    }
    list.innerHTML = providers.map((item, index) => `<button type="button" class="cc-scan-row" data-cc-pick="${index}">
        <span class="cc-scan-name">${esc(item.name || "未命名")}</span>
        <span class="muted mini">${esc(item.base_url || "默认端点")}</span>
        <span class="muted mini">${esc(item.model || "未指定模型")}</span>
        <span class="badge ${item.has_key ? "ok" : ""}">${item.has_key ? "有密钥" : "无密钥"}</span>
      </button>`).join("");
    list.querySelectorAll("[data-cc-pick]").forEach((row) => row.onclick = () => {
      const picked = providers[Number(row.dataset.ccPick)];
      if (!picked) return;
      dialog.close();
      applyCcSwitchPick(picked);
    });
  }).catch((error) => {
    list.innerHTML = `<p class="muted mini">扫描失败</p>`;
    msg.textContent = "扫描失败：" + (safeDiagText(error && error.message) || "请求失败");
  });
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
  // 不要走 pywebview.api.reload：桌面桥 load_url() 会丢掉 # 后的路由，
  // 停在某个项目/任务上刷新就会被弹回首页。location.reload() 保留 hash 与查询参数。
  try { location.reload(); }
  catch (e) { location.href = location.href.split("#")[0] + location.hash; }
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
    const target = event.target && event.target.nodeType === 1
      ? event.target
      : (event.target && event.target.parentElement);
    if (!target || typeof target.closest !== "function") return;
    if (target.closest(".ctx-menu")) return;
    // 捕获阶段先于元素自己的 oncontextmenu。
    // #model-status 整块（余额环 + 1.0M）右键是「编辑余额」，这里必须放行，
    // 否则只剩「刷新页面」。点到 SVG 文字节点也要认（所以上面先归一成 Element）。
    if (target.closest("#model-status, .donut-row, .balance-donut-wrap, #ctx-circle")) return;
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
        // 清缓存刷新同样要保留当前路由与查询参数，否则也会回到首页。
        const keep = location.search + location.hash;
        location.href = location.pathname + "?_=" + Date.now() + (keep ? "&" + keep.replace(/^\?/, "") : "");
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
    if (target.closest && target.closest(".popover, .model-pop, .sched-effort-panel, .sched-row-wrap")) return;
    if (target.closest && target.closest("#chat-model-pill, #chat-ctx, #run-model-chip, #side-effort-change")) return;
    closeAllModelPops();
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    closeAllModelPops();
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

const GITHUB_RELEASE_REPO = "Update-WhiteHat/CPTF-repo";
const GITHUB_UPDATE_BRANCH = "main";
const GITHUB_UPDATE_MANIFEST = "updates/latest.json";
const GITHUB_UPDATE_MAX_BYTES = 200 * 1024 * 1024;
const GITHUB_CONTENTS_LIMIT = 1024 * 1024;

function encodeGithubPath(path) {
  return String(path || "").split("/").filter(Boolean).map(encodeURIComponent).join("/");
}

function githubAssetName(path) {
  return String(path || "").split("/").pop() || "update.zip";
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    return await fetch(url, {...options, signal: controller ? controller.signal : options.signal});
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function decodeGithubBase64(text) {
  const binary = atob(String(text || "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function fetchGithubText(path) {
  const encoded = encodeGithubPath(path);
  const apiUrl = `https://api.github.com/repos/${GITHUB_RELEASE_REPO}/contents/${encoded}?ref=${GITHUB_UPDATE_BRANCH}`;
  const urls = [
    apiUrl,
    `https://raw.githubusercontent.com/${GITHUB_RELEASE_REPO}/${GITHUB_UPDATE_BRANCH}/${encoded}`,
    `https://cdn.jsdelivr.net/gh/${GITHUB_RELEASE_REPO}@${GITHUB_UPDATE_BRANCH}/${encoded}`,
  ];
  let lastError = null;
  for (const url of urls) {
    try {
      const response = await fetchWithTimeout(url, {
        cache: "no-store",
        headers: url === apiUrl ? {Accept: "application/vnd.github+json"} : {},
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (url === apiUrl) {
        const data = await response.json();
        if (data && data.encoding === "base64" && typeof data.content === "string") {
          return new TextDecoder().decode(decodeGithubBase64(data.content));
        }
        throw new Error(data && data.message ? data.message : "GitHub 内容接口格式错误");
      }
      return await response.text();
    } catch (error) { lastError = error; }
  }
  throw lastError || new Error("无法访问 GitHub 更新文件");
}

async function fetchGithubBytes(path, expectedSize = 0) {
  const encoded = encodeGithubPath(path);
  const apiUrl = `https://api.github.com/repos/${GITHUB_RELEASE_REPO}/contents/${encoded}?ref=${GITHUB_UPDATE_BRANCH}`;
  const urls = [];
  if (!expectedSize || expectedSize <= GITHUB_CONTENTS_LIMIT) urls.push(apiUrl);
  urls.push(`https://raw.githubusercontent.com/${GITHUB_RELEASE_REPO}/${GITHUB_UPDATE_BRANCH}/${encoded}`);
  urls.push(`https://cdn.jsdelivr.net/gh/${GITHUB_RELEASE_REPO}@${GITHUB_UPDATE_BRANCH}/${encoded}`);
  let lastError = null;
  for (const url of urls) {
    try {
      const response = await fetchWithTimeout(url, {
        cache: "no-store",
        headers: url === apiUrl ? {Accept: "application/vnd.github+json"} : {},
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (url === apiUrl) {
        const data = await response.json();
        if (!data || data.encoding !== "base64" || typeof data.content !== "string") {
          throw new Error(data && data.message ? data.message : "GitHub 内容接口格式错误");
        }
        return decodeGithubBase64(data.content);
      }
      return new Uint8Array(await response.arrayBuffer());
    } catch (error) { lastError = error; }
  }
  throw lastError || new Error("无法下载 GitHub 更新包");
}

async function sha256HexBytes(bytes) {
  try {
    if (!(globalThis.crypto && globalThis.crypto.subtle && globalThis.crypto.subtle.digest)) return "";
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch (_) { return ""; }
}

function selectGithubHotChannel(manifest, baselineId, currentSeq) {
  const channels = (manifest && manifest.channels) || {};
  const entry = channels[baselineId];
  if (!entry || typeof entry !== "object") return null;
  const seq = Number(entry.seq);
  const version = String(entry.version || "");
  const file = String(entry.file || "");
  const validVersion = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/;
  if (!Number.isInteger(seq) || seq < 1 || seq <= currentSeq) return null;
  if (!validVersion.test(version)) throw new Error("GitHub 更新版本号格式错误");
  if (!file || file.startsWith("/") || file.includes("\\") || file.split("/").includes("..")) {
    throw new Error("GitHub 更新文件路径不合法");
  }
  const size = Number(entry.size || 0);
  if (!Number.isFinite(size) || size < 0 || size > GITHUB_UPDATE_MAX_BYTES) {
    throw new Error("GitHub 更新包大小超出限制");
  }
  const sha256 = String(entry.sha256 || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error("GitHub 更新清单缺少有效校验值");
  return {version, seq, file, size, sha256, note: String(entry.note || "")};
}

async function fetchGithubHotUpdate(baselineId, currentSeq) {
  const text = await fetchGithubText(GITHUB_UPDATE_MANIFEST);
  let manifest;
  try { manifest = JSON.parse(text); }
  catch (_) { throw new Error("GitHub 更新清单不是有效 JSON"); }
  if (!manifest || typeof manifest !== "object") throw new Error("GitHub 更新清单格式错误");
  return selectGithubHotChannel(manifest, baselineId, currentSeq);
}

async function stageGithubHotTarget(target) {
  if (!target) throw new Error("没有可用的 GitHub 更新");
  const bytes = await fetchGithubBytes(target.file, target.size);
  if (!bytes || !bytes.length) throw new Error("GitHub 更新包为空");
  if (bytes.length > GITHUB_UPDATE_MAX_BYTES) throw new Error("热更新包超过 200MB");
  if (target.size && bytes.length !== target.size) throw new Error("GitHub 更新包大小不一致");
  // 校验值必须真的算出来：以前算不出时静默放行，等于客户端这层预检形同虚设。
  const actual = await sha256HexBytes(bytes);
  if (!actual) {
    throw new Error("当前环境无法计算校验值（非安全上下文），请用 localhost/https 打开，或改用本地签名包");
  }
  if (actual !== target.sha256) throw new Error("GitHub 更新包校验值不一致");
  const form = new FormData();
  form.append("file", new Blob([bytes], {type: "application/zip"}), githubAssetName(target.file));
  form.append("version", target.version);
  const response = await fetch("/api/update/apply", {
    method: "POST", headers: {"X-CPTF-Update": "local-maintenance"}, body: form,
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || result.ok !== true) {
    throw new Error(typeof result.detail === "string" ? result.detail : `更新操作未确认（HTTP ${response.status}）`);
  }
  if (result.pending_restart !== true || result.version !== target.version) {
    throw new Error("服务器未确认该版本待生效，请刷新查看状态");
  }
  rememberPendingUpdate({version: target.version, seq: target.seq, note: target.note,
                         source: "github", install_browser: true});
  return result;
}

const GITHUB_FORCE_RESTART_SECONDS = 20;
const PENDING_UPDATE_KEY = "cptf.pendingUpdate";
const BUILT_IN_UPDATE_NOTES = {
  "CPTF-3.0.0-native-r13-20261215:17": {
    version: "3.1.10",
    note: "日志支持运行日志、事件日志、全局日志三种导出；列表指引改为结构化数据并长期保留；首次运行使用可视化步骤引导。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r18-user-20261216:4": {
    version: "3.1.7",
    note: "内置浏览器自动安装状态不再留空，失败时可在内置浏览器模块重试；日志支持运行日志、事件日志、全局日志三种导出；列表指引改为结构化数据并长期保留；首次运行使用可视化步骤引导。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r13-20261215:20": {
    version: "3.1.13",
    note: "项目内内置浏览器停靠窗不再被右栏 flex 压缩成细条（禁止收缩 + 最小高度）；无容器时右下角悬浮。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r13-20261215:19": {
    version: "3.1.12",
    note: "项目内内置浏览器停靠位置修复（始终在右侧栏，无容器时右下角悬浮，不再压成细条）；前端资源缓存串全量刷新；弱口令/撞库/离线破解改为项目级配置。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r13-20261215:18": {
    version: "3.1.11",
    note: "内置浏览器自动安装状态不再留空，失败时可在内置浏览器模块重试；日志支持运行日志、事件日志、全局日志三种导出；列表指引改为结构化数据并长期保留；首次运行使用可视化步骤引导。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-user-20261217:1": {
    version: "3.2.7",
    note: "反馈表修复：侧栏同类功能收纳分组、添加模型可直接扫描本机 CCswitch 配置（不回显密钥）、MCP 导入后自动探活并显示可用状态、内置浏览器地址自动补 https、浏览器卡死可强制重装、切回 Web 工作流不再需要刷新、首页对话可清屏、LLM 报错显示后端诊断。资产地图直接显示只读探测结果（HTTP 状态码、页面标题、Server、Content-Type、响应体大小），未核验的探测不再当成服务属性展示。修复：登录口弱口令配置接口恒 500、探测索引单条损坏整批丢弃、首页导入资产丢更新、资产地图启动未校验撤销状态、凭据填入未校验页面范围、版本号接口热更后仍报基线、后台自动更新失败反复重下且静默、更新包校验值可被静默跳过。模型请求出口稳定化：工具清单按名称排序，Anthropic 工具路径补显式缓存断点并在网关 400 时自动降级。复核追加修复：MCP 导入探活改后台执行并保留完整 tool schema（否则 agent 调用会报缺少 input schema）、强制重装前先关闭内置浏览器并加并发保护、扫描 CCswitch 导入时不再把未带 Key 的供应商设为默认模型、刷新看板失败不再写坏 BOARD、模型列表与余额查询补断流兜底、清屏接口要求 JSON body 防跨站触发。侧栏分组默认折叠并记住展开状态；底部面板改为吸底，中栏内容再长也能拖动。修复登录挑战死锁（过期挑战不再永久堵死会话采纳）、建挑战不再自毁有效票据、MCP stdio 并发串行化（并发 lane 不再互相吃掉响应）、browser_open 回传 target 让 browser_eval 可用。本轮为签名核心快照：内置浏览器工具在验证阶段也可用；browser_open/browser_status 的 running 改名 browser_running，不再被通用执行判定误记成失败。版本号统一为 v3.2.7。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-admin-20261217:1": {
    version: "3.2.7",
    note: "反馈表修复：侧栏同类功能收纳分组、添加模型可直接扫描本机 CCswitch 配置（不回显密钥）、MCP 导入后自动探活并显示可用状态、内置浏览器地址自动补 https、浏览器卡死可强制重装、切回 Web 工作流不再需要刷新、首页对话可清屏、LLM 报错显示后端诊断。资产地图直接显示只读探测结果（HTTP 状态码、页面标题、Server、Content-Type、响应体大小），未核验的探测不再当成服务属性展示。修复：登录口弱口令配置接口恒 500、探测索引单条损坏整批丢弃、首页导入资产丢更新、资产地图启动未校验撤销状态、凭据填入未校验页面范围、版本号接口热更后仍报基线、后台自动更新失败反复重下且静默、更新包校验值可被静默跳过。模型请求出口稳定化：工具清单按名称排序，Anthropic 工具路径补显式缓存断点并在网关 400 时自动降级。复核追加修复：MCP 导入探活改后台执行并保留完整 tool schema（否则 agent 调用会报缺少 input schema）、强制重装前先关闭内置浏览器并加并发保护、扫描 CCswitch 导入时不再把未带 Key 的供应商设为默认模型、刷新看板失败不再写坏 BOARD、模型列表与余额查询补断流兜底、清屏接口要求 JSON body 防跨站触发。侧栏分组默认折叠并记住展开状态；底部面板改为吸底，中栏内容再长也能拖动。修复登录挑战死锁（过期挑战不再永久堵死会话采纳）、建挑战不再自毁有效票据、MCP stdio 并发串行化（并发 lane 不再互相吃掉响应）、browser_open 回传 target 让 browser_eval 可用。本轮为签名核心快照：内置浏览器工具在验证阶段也可用；browser_open/browser_status 的 running 改名 browser_running，不再被通用执行判定误记成失败。版本号统一为 v3.2.7。",
    install_browser: true,
  },
  // 2026-12-18 11:35 v3.2.8：修复拒答误判（正常推理文本被丢弃并连带丢弃 tool_calls）、
  // 推理模型 max_tokens=2048 截断、planner 未强制 submit_plan；补 finish_reason/tool_call_count 观测字段。
  "CPTF-3.0.0-native-r20-user-20261217:4": {
    version: "3.2.8",
    note: "修复模型自主调用工具失败：收紧拒答识别（不再把“不做任何 active”“不在授权白名单”“统一拒绝码”等正常推理误判为拒答）、带 tool_calls 的响应不再被拒答检测丢弃、思维链不再混入正文；planner 强制调用 submit_plan；推理模型输出预算从 2048 提升到 8192 并在截断时自动扩大重试；llm 事件补记 finish_reason 与工具调用数。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-admin-20261217:4": {
    version: "3.2.8",
    note: "修复模型自主调用工具失败：收紧拒答识别（不再把“不做任何 active”“不在授权白名单”“统一拒绝码”等正常推理误判为拒答）、带 tool_calls 的响应不再被拒答检测丢弃、思维链不再混入正文；planner 强制调用 submit_plan；推理模型输出预算从 2048 提升到 8192 并在截断时自动扩大重试；llm 事件补记 finish_reason 与工具调用数。",
    install_browser: true,
  },
  // 2026-12-18 12:10 v3.2.9：编排层措辞误判审计修复（orchestrator/watchdog/失败归因/拒答残留/交接简报/
  // 发现低价值词表/海外动作闸门），支持否定语义与影响证明放行。
  "CPTF-3.0.0-native-r20-user-20261217:5": {
    version: "3.2.9",
    note: "编排层措辞误判审计修复：orchestrator 不再把“路径不存在/403 拒绝”等普通事实判成工具受阻（改为从真实工具错误识别）；watchdog 方向审查支持否定语（“禁止进容器/不绕过 DRM/不做全网扫描”不再误拦，“排查容器逃逸风险”放行）；工具失败归因不再把 connection refused/目标拒绝连接误判为授权拒绝并单列网络失败；收紧拒答残留宽词（书面授权/不属于授权/无法协助等）；交接简报元思考改为句首匹配并把预算从 400 提升到 2000；发现登记低价值词表命中但 detail 写明实际影响时放行；海外动作闸门支持否定语并收紧影响证明词。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-admin-20261217:5": {
    version: "3.2.9",
    note: "编排层措辞误判审计修复：orchestrator 不再把“路径不存在/403 拒绝”等普通事实判成工具受阻（改为从真实工具错误识别）；watchdog 方向审查支持否定语（“禁止进容器/不绕过 DRM/不做全网扫描”不再误拦，“排查容器逃逸风险”放行）；工具失败归因不再把 connection refused/目标拒绝连接误判为授权拒绝并单列网络失败；收紧拒答残留宽词（书面授权/不属于授权/无法协助等）；交接简报元思考改为句首匹配并把预算从 400 提升到 2000；发现登记低价值词表命中但 detail 写明实际影响时放行；海外动作闸门支持否定语并收紧影响证明词。",
    install_browser: true,
  },
  // 2026-12-18 13:20 v3.2.10：恢复引擎“所有面测到 HIT/MISS/无入口才收兵”，取消任意暂停与硬闸。
  "CPTF-3.0.0-native-r20-user-20261217:6": {
    version: "3.2.10",
    note: "恢复引擎“所有面都到终态才收兵”：取消组预算耗尽/planner 无新方向/空转熔断/累计 token 与时长硬闸/自动暂停，组 lane 持续跑到本组链全部 HIT/MISS/无入口；planner 交空时平台自动补收口意图；并发不设上限（取消 64/32 截断，0=全部组同时启动）；SQLite 并发写锁增加 60s busy_timeout 与重试，lane 遇锁退避重试不再异常退出。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-admin-20261217:6": {
    version: "3.2.10",
    note: "恢复引擎“所有面都到终态才收兵”：取消组预算耗尽/planner 无新方向/空转熔断/累计 token 与时长硬闸/自动暂停，组 lane 持续跑到本组链全部 HIT/MISS/无入口；planner 交空时平台自动补收口意图；并发不设上限（取消 64/32 截断，0=全部组同时启动）；SQLite 并发写锁增加 60s busy_timeout 与重试，lane 遇锁退避重试不再异常退出。",
    install_browser: true,
  },
  // 2026-12-18 13:25 v3.2.11：lane 遇可重试模型错误继续重试；单意图至少 8 轮工具调用；浏览器默认 run 会话绑定。
  "CPTF-3.0.0-native-r20-user-20261217:7": {
    version: "3.2.11",
    note: "修复实战中的收口卡点：组 lane 遇到 transport/timeout/rate 等可重试模型错误不再停止，退避重试直到链路终态；单条意图至少允许 8 轮工具调用（原 3 轮常在探测后来不及 set_coverage）；内置浏览器 browser_open 默认绑定 run:<id> 会话标签，browser_eval/browser_inject 未传 target_id 时自动复用，不再报“没有绑定浏览器目标”。",
    install_browser: true,
  },
  "CPTF-3.0.0-native-r20-admin-20261217:7": {
    version: "3.2.11",
    note: "修复实战中的收口卡点：组 lane 遇到 transport/timeout/rate 等可重试模型错误不再停止，退避重试直到链路终态；单条意图至少允许 8 轮工具调用（原 3 轮常在探测后来不及 set_coverage）；内置浏览器 browser_open 默认绑定 run:<id> 会话标签，browser_eval/browser_inject 未传 target_id 时自动复用，不再报“没有绑定浏览器目标”。",
    install_browser: true,
  },
};
let githubUpdateRestarting = false;
let githubUpdateNoticeTimer = null;

function rememberPendingUpdate(info) {
  try {
    localStorage.setItem(PENDING_UPDATE_KEY, JSON.stringify({
      version: String(info.version || ""), seq: Number(info.seq) || 0,
      note: String(info.note || "").slice(0, 400), source: String(info.source || "github"),
      install_browser: info.install_browser === true, at: Date.now(),
    }));
  } catch (_) { /* storage unavailable */ }
}

function readPendingUpdate() {
  try {
    const value = JSON.parse(localStorage.getItem(PENDING_UPDATE_KEY) || "null");
    return value && typeof value === "object" ? value : null;
  } catch (_) {
    return null;
  }
}

// 后台自动更新失败留痕：同一 seq 只失败一次就不再重试，避免每 5 分钟重下整包。
const GITHUB_AUTO_FAIL_KEY = "cptf.githubAutoFailed";

function readGithubAutoFailure() {
  try {
    const value = JSON.parse(sessionStorage.getItem(GITHUB_AUTO_FAIL_KEY) || "null");
    return value && typeof value === "object" ? value : null;
  } catch (_) {
    return null;
  }
}

function rememberGithubAutoFailure(seq, reason) {
  try {
    sessionStorage.setItem(GITHUB_AUTO_FAIL_KEY, JSON.stringify({
      seq: Number(seq) || 0, reason: String(reason || "").slice(0, 200), at: Date.now(),
    }));
  } catch (_) { /* storage unavailable */ }
}

function clearPendingUpdate() {
  try { localStorage.removeItem(PENDING_UPDATE_KEY); } catch (_) { /* storage unavailable */ }
}

async function ensureBrowserInstalled(onStatus) {
  const report = (text) => { if (typeof onStatus === "function") onStatus(text); };
  const fallback = "自动安装未启动，可在「内置浏览器」模块手动安装";
  let alreadyTriggered = false;
  try { alreadyTriggered = sessionStorage.getItem("cptf.browserAutoInstall") === "1"; } catch (_) { /* storage unavailable */ }
  try {
    const statusResponse = await fetch("/api/browser/status", {cache: "no-store"});
    if (!statusResponse.ok) { report(fallback); return; }
    const status = await statusResponse.json();
    const state = String((status.install || {}).state || "idle");
    if (state === "done") { report("内置 Chromium 已安装"); return; }
    if (state === "downloading" || state === "extracting") { report("内置 Chromium 正在安装"); return; }
    if (alreadyTriggered) { report("内置 Chromium 自动安装已触发，若未完成可在「内置浏览器」模块重试"); return; }
    try { sessionStorage.setItem("cptf.browserAutoInstall", "1"); } catch (_) { /* storage unavailable */ }
    const response = await fetch("/api/browser/install", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: "{}",
    });
    if (!response.ok) {
      try { sessionStorage.removeItem("cptf.browserAutoInstall"); } catch (_) { /* storage unavailable */ }
      report(fallback);
      return;
    }
    report("已开始安装内置 Chromium");
  } catch (_) { report(fallback); }
}

async function showAppliedUpdateNotice() {
  let pending = readPendingUpdate();
  let builtInKey = "";
  try {
    const [proofResponse, statusResponse] = await Promise.all([
      fetch("/api/system/protection", {cache: "no-store"}),
      fetch("/api/update/status", {cache: "no-store"}),
    ]);
    if (!proofResponse.ok || !statusResponse.ok) return;
    const proof = await proofResponse.json();
    const status = await statusResponse.json();
    const runningSeq = Number(proof.running_seq) || 0;
    const runningVersion = String((status.hot || {}).running_version || status.version || "");
    const baselineId = String((proof.baseline_trust || {}).baseline_id || "");
    const currentKey = `${baselineId}:${runningSeq}`;
    const builtIn = BUILT_IN_UPDATE_NOTES[currentKey];
    if (builtIn) {
      let shown = false;
      try { shown = localStorage.getItem("cptf.updateNoteShown." + currentKey) === "1"; } catch (_) { /* storage unavailable */ }
      if (shown) {
        if (pending && (Number(pending.seq) || 0) <= runningSeq) clearPendingUpdate();
        return;
      }
      builtInKey = currentKey;
      pending = {version: builtIn.version || runningVersion, seq: runningSeq, note: builtIn.note,
                 install_browser: builtIn.install_browser === true, source: "builtin"};
      clearPendingUpdate();
    } else if (!pending) return;
    const applied = pending.seq > 0 ? runningSeq >= pending.seq : runningVersion === pending.version;
    if (!applied) return;
    if (pending.source !== "builtin") clearPendingUpdate();
    const box = document.createElement("div");
    box.id = "github-update-applied";
    box.setAttribute("role", "status");
    box.style.cssText = "position:fixed;right:18px;bottom:18px;z-index:99999;max-width:420px;padding:12px 14px;border-radius:10px;background:#173b2a;color:#ecfdf5;border:1px solid #2f6b4f;box-shadow:0 8px 24px rgba(0,0,0,.35);font-size:13px;line-height:1.55";
    const title = document.createElement("strong");
    title.textContent = `更新已完成 v${pending.version || runningVersion}${pending.seq ? `（seq ${pending.seq}）` : ""}`;
    const note = document.createElement("div");
    note.textContent = pending.note || "本次更新已生效。";
    const browser = document.createElement("div");
    browser.id = "github-update-browser";
    browser.className = "muted mini";
    const close = document.createElement("button");
    close.type = "button"; close.className = "btn mini"; close.textContent = "知道了";
    close.style.marginTop = "8px";
    close.onclick = () => box.remove();
    box.append(title, note, browser, close);
    document.body.appendChild(box);
    const shownKey = builtInKey || currentKey;
    if (BUILT_IN_UPDATE_NOTES[shownKey]) {
      try { localStorage.setItem("cptf.updateNoteShown." + shownKey, "1"); } catch (_) { /* storage unavailable */ }
    }
    if (pending.install_browser) ensureBrowserInstalled((text) => { browser.textContent = text; });
  } catch (_) { /* keep the pending note for the next successful startup */ }
}

function githubUpdateAttemptedRecently(seq) {
  try {
    const raw = globalThis.localStorage && globalThis.localStorage.getItem("cptf.githubForceAttempt");
    if (!raw) return false;
    const record = JSON.parse(raw);
    return Number(record.seq) === Number(seq) && Date.now() - Number(record.at || 0) < 15 * 60 * 1000;
  } catch (_) { return false; }
}

function noteGithubRestartAttempt(version, seq) {
  try {
    globalThis.localStorage && globalThis.localStorage.setItem("cptf.githubForceAttempt", JSON.stringify({
      version: String(version || ""), seq: Number(seq) || 0, at: Date.now(),
    }));
  } catch (_) {}
}

async function requestGithubRestart(box, version, seq, message) {
  if (githubUpdateRestarting) return;
  githubUpdateRestarting = true;
  noteGithubRestartAttempt(version, seq);
  try {
    const response = await fetch("/api/update/restart", {
      method: "POST", headers: {"X-CPTF-Update": "local-maintenance"},
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || body.ok !== true) throw new Error(body.detail || `HTTP ${response.status}`);
    if (message) message.textContent = "正在重启并应用已验签的强制更新…";
    box.textContent = "正在重启并应用已验签的强制更新…";
  } catch (error) {
    githubUpdateRestarting = false;
    if (githubUpdateNoticeTimer) { clearInterval(githubUpdateNoticeTimer); githubUpdateNoticeTimer = null; }
    box.textContent = `自动重启未成功：${error.message || "请求失败"}，请点击重试。`;
    const retry = document.createElement("button");
    retry.type = "button"; retry.className = "btn mini"; retry.textContent = "立即重启";
    retry.onclick = () => requestGithubRestart(box, version, seq);
    box.appendChild(retry);
  }
}

function showGithubUpdateNotice(version, seq, options = {}) {
  const force = options.force === true;
  const previous = document.querySelector("#github-update-notice");
  if (previous) previous.remove();
  if (githubUpdateNoticeTimer) { clearInterval(githubUpdateNoticeTimer); githubUpdateNoticeTimer = null; }
  const box = document.createElement("div");
  box.id = "github-update-notice";
  box.setAttribute("role", "status");
  box.style.cssText = "position:fixed;right:18px;bottom:18px;z-index:99999;display:flex;flex-wrap:wrap;gap:10px;align-items:center;max-width:420px;padding:10px 14px;border-radius:10px;background:#1f2937;color:#f8fafc;border:1px solid #374151;box-shadow:0 8px 24px rgba(0,0,0,.35);font-size:13px";
  const label = document.createElement("span");
  const canAuto = force && !githubUpdateAttemptedRecently(seq);
  let remaining = GITHUB_FORCE_RESTART_SECONDS;
  const renderLabel = () => {
    label.textContent = canAuto
      ? `已校验最新版 v${version}（seq ${seq}），${remaining} 秒后自动重启安装`
      : `已校验最新版 v${version}（seq ${seq}），待重启生效`;
  };
  renderLabel();
  const button = document.createElement("button");
  button.type = "button"; button.className = "btn mini"; button.id = "github-update-restart";
  button.textContent = "立即重启";
  button.onclick = () => requestGithubRestart(box, version, seq);
  box.appendChild(label);
  box.appendChild(button);
  if (options.note) {
    const note = document.createElement("div");
    note.id = "github-update-note";
    note.style.cssText = "flex-basis:100%;font-size:12px;line-height:1.5;color:#cbd5e1";
    note.textContent = String(options.note).slice(0, 400);
    box.appendChild(note);
  }
  document.body.appendChild(box);
  if (canAuto) {
    githubUpdateNoticeTimer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(githubUpdateNoticeTimer);
        githubUpdateNoticeTimer = null;
        requestGithubRestart(box, version, seq, label);
      } else {
        renderLabel();
      }
    }, 1000);
  }
}

async function autoCheckGithubUpdate() {
  try {
    if (!/^https?:$/.test(location.protocol)) return;
    const session = globalThis.sessionStorage;
    if (session && session.getItem("cptf.githubUpdateAutoBusy")) return;
    if (session) session.setItem("cptf.githubUpdateAutoBusy", "1");
    let proof = {};
    try {
      const response = await fetch("/api/system/protection", {cache: "no-store"});
      if (!response.ok) return;
      proof = await response.json();
    } catch (_) { return; }
    if (!proof || proof.protected !== true || proof.frozen !== true) return;
    const baselineId = proof.baseline_trust && proof.baseline_trust.baseline_id;
    if (!baselineId) return;
    const latestSeq = Number(proof.latest_seq) || 0;
    const runningSeq = Number(proof.running_seq) || 0;
    if (proof.pending_restart === true || latestSeq > runningSeq) {
      let version = "更新", seq = Math.max(latestSeq, runningSeq), note = "";
      try {
        const statusResponse = await fetch("/api/update/status", {cache: "no-store"});
        if (statusResponse.ok) {
          const status = await statusResponse.json();
          const hot = (status && status.hot) || {};
          version = hot.version || version;
          seq = Number(hot.seq) || seq;
          // 用本次暂存的说明，不要复用 localStorage 里上一次更新留下的旧 note。
          note = String(hot.note || "");
        }
      } catch (_) {}
      showGithubUpdateNotice(version, seq, {force: true, note});
      return;
    }
    const target = await fetchGithubHotUpdate(baselineId, Math.max(latestSeq, runningSeq));
    if (!target) return;
    // 同一 seq 失败过就不再后台重下：否则每 5 分钟把整个包（上限 200MB）重拉一遍。
    const failed = readGithubAutoFailure();
    if (failed && Number(failed.seq) === Number(target.seq)) return;
    // 只有本机签名校验并暂存成功后才会触发重启；远端清单本身不作为强制依据。
    try {
      await stageGithubHotTarget(target);
    } catch (error) {
      rememberGithubAutoFailure(target.seq, error && error.message);
      throw error;
    }
    showGithubUpdateNotice(target.version, target.seq, {force: true, note: target.note});
  } catch (error) {
    // 后台检查默认静默，但失败原因要留痕并写进设置页，避免"什么都没发生"。
    const box = document.querySelector("#hot-msg");
    if (box && error && error.message) box.textContent = `后台自动更新未完成：${error.message}`;
  } finally {
    try { globalThis.sessionStorage && globalThis.sessionStorage.removeItem("cptf.githubUpdateAutoBusy"); } catch (_) {}
  }
}

async function renderHotUpdatePanel() {
  const box = document.querySelector("#set-hotupdate");
  if (!box) return;
  box.innerHTML = '<span class="muted mini">读取中…</span>';
  let data;
  try {
    const r = await fetch("/api/update/status");
    if (!r.ok) throw new Error(r.status === 404 ? "此版本未提供更新入口，请使用完整安装包。" : `HTTP ${r.status}`);
    data = await r.json();
    if (!data || typeof data !== "object") throw new Error("更新状态无效");
  } catch (error) {
    box.textContent = `无法读取更新状态：${error.message || "请求失败"}`;
    return;
  }
  const hot = data.hot || {};
  const signed = hot.signed === true;
  const running = hot.running_version || (!signed && hot.active && hot.version) || data.version || "未知";
  const pending = hot.pending_restart === true;
  box.innerHTML = `
    <span class="muted mini" id="hot-running">当前运行 ${esc(running)}</span>
    <span class="muted mini" id="hot-pending">${pending ? `待重启生效：${esc(hot.version || "未知")}` : "无待生效的签名更新"}</span>
    ${signed ? `<label>签名补丁<input id="hot-file" type="file" accept=".zip"></label>
      <label>补丁版本<input id="hot-version" maxlength="64" placeholder="与签名清单一致" autocomplete="off"></label>
      <small class="muted">从已签名且兼容当前基线的包安装，或从 GitHub 拉取远程更新。保护版不支持直接回滚。</small>`
      : '<span class="muted mini">此版本不支持签名更新，请使用完整安装包。</span>'}
    <div class="modal-actions" style="padding:0;justify-content:flex-start;flex-wrap:wrap">
      ${signed ? '<button class="btn" type="button" id="hot-apply">验证并暂存</button>' : ""}
      ${signed ? '<button class="btn ghost" type="button" id="hot-github-check">检查 GitHub 更新</button><button class="btn ghost" type="button" id="hot-github-pull" style="display:none" disabled>拉取并暂存</button>' : ""}
      ${!signed && hot.active ? '<button class="btn ghost" type="button" id="hot-rollback">撤销旧更新</button>' : ""}
      <button class="btn ghost" type="button" id="hot-restart">重启程序</button>
    </div>
    <span class="muted mini" id="hot-msg" role="status"></span>`;
  const get = (selector) => box.querySelector(selector);
  const say = (text) => { if (get("#hot-msg")) get("#hot-msg").textContent = text; };
  const buttons = [...box.querySelectorAll("button")];
  const post = async (action, body) => {
    const r = await fetch(`/api/update/${action}`, {
      method: "POST", headers: {"X-CPTF-Update": "local-maintenance"}, body,
    });
    const result = await r.json().catch(() => ({}));
    if (!r.ok || result?.ok !== true) {
      throw new Error(typeof result?.detail === "string" ? result.detail : `更新操作未确认（HTTP ${r.status}）`);
    }
    return result;
  };
  let busy = false;
  async function perform(task) {
    if (busy) return;
    busy = true;
    buttons.forEach((button) => { button.disabled = true; });
    try {
      await task();
    } catch (error) { say(error.message || "更新操作未完成"); }
    finally {
      busy = false;
      buttons.forEach((button) => { button.disabled = false; });
    }
  }
  if (signed) {
    const file = get("#hot-file"), version = get("#hot-version");
    const validVersion = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/;
    if (file && version) {
      file.onchange = () => {
        const stem = (file.files[0]?.name || "").replace(/\.zip$/i, "");
        version.value = stem.length <= 64 && validVersion.test(stem) ? stem : "";
      };
    }
    const applyLocal = get("#hot-apply");
    if (applyLocal) applyLocal.onclick = () => perform(async () => {
      const f = file.files[0], target = version.value.trim();
      if (!f || !/\.zip$/i.test(f.name)) return say("请选择 ZIP 签名包");
      if (!f.size) return say("签名包为空");
      if (f.size > 200 * 1024 * 1024) return say("热更新包超过 200MB");
      if (target.length > 64 || !validVersion.test(target)) return say("请填写签名清单上的版本号");
      if (!await cptfConfirm(`验证并暂存 ${target}？此操作不会重启程序。`, {ok: "验证并暂存"})) return;
      const form = new FormData();
      form.append("file", f);
      form.append("version", target);
      say("正在上传并检查签名…");
      const result = await post("apply", form);
      if (result.pending_restart !== true || result.version !== target) throw new Error("服务器未确认该版本待生效，请刷新查看状态");
      rememberPendingUpdate({version: target, note: "本地签名补丁已验证并生效。", source: "local", install_browser: true});
      get("#hot-pending").textContent = `待重启生效：${target}`;
      say("已验签并暂存，当前运行版本未切换。");
    });
  }
  let githubTarget = null;
  let githubBusy = false;
  const githubCheck = get("#hot-github-check"), githubPull = get("#hot-github-pull");
  const baseInfo = async () => {
    let proof = {};
    try {
      const r = await fetch("/api/system/protection", {cache: "no-store"});
      if (r.ok) proof = await r.json();
    } catch (_) { /* fallback to update status */ }
    const baselineId = (proof.baseline_trust && proof.baseline_trust.baseline_id) || hot.baseline_id || "";
    if (!baselineId) throw new Error("当前版本缺少保护基线标识，无法检查 GitHub 更新");
    const seq = Math.max(Number(proof.latest_seq) || 0, Number(proof.running_seq) || 0, Number(hot.seq) || 0);
    return {baselineId, seq};
  };
  const runGithub = async (task) => {
    if (githubBusy) return;
    githubBusy = true;
    if (githubCheck) githubCheck.disabled = true;
    if (githubPull) githubPull.disabled = true;
    try { await task(); }
    catch (error) { say(error.message || "GitHub 更新操作未完成"); }
    finally {
      githubBusy = false;
      if (githubCheck) githubCheck.disabled = false;
      if (githubPull) githubPull.disabled = !githubTarget;
    }
  };
  if (githubCheck) githubCheck.onclick = () => runGithub(async () => {
    say("正在检查 GitHub 更新…");
    githubTarget = null;
    if (githubPull) githubPull.style.display = "none";
    const {baselineId, seq} = await baseInfo();
    const target = await fetchGithubHotUpdate(baselineId, seq);
    if (!target) { say(`当前基线（seq ${seq}）没有可用的 GitHub 更新`); return; }
    githubTarget = target;
    if (githubPull) githubPull.style.display = "";
    // 拉取前就把本次更新说明摆出来，别让用户盲拉。
    say(`发现 GitHub 更新：v${target.version} · seq ${target.seq}` +
        (target.note ? `｜本次更新：${target.note}` : ""));
  });
  if (githubPull) githubPull.onclick = () => runGithub(async () => {
    if (!githubTarget) return;
    if (!await cptfConfirm(`从 GitHub 拉取 v${githubTarget.version}（seq ${githubTarget.seq}）并验签暂存？`, {ok: "拉取并暂存"})) return;
    say("正在下载 GitHub 更新…");
    await stageGithubHotTarget(githubTarget);
    get("#hot-pending").textContent = `待重启生效：${githubTarget.version}`;
    say("GitHub 更新已验签并暂存，请点击重启程序。");
  });
  const rollback = get("#hot-rollback");
  if (rollback) rollback.onclick = () => perform(async () => {
    if (!await cptfConfirm("撤销旧更新？", {ok: "撤销", danger: true})) return;
    const result = await post("rollback");
    say(result.message || "已提交撤销");
  });
  get("#hot-restart").onclick = () => perform(async () => {
    if (!await cptfConfirm("确认重启 探途？进行中的工作可能中断。", {ok: "重启", danger: true})) return;
    const result = await post("restart");
    say(result.message || "已请求重启；重启后请核对运行版本");
  });
}

async function loadMailTransportPanel() {
  const host = document.querySelector("#set-mail-transport");
  if (!host) return;
  const readiness = host.querySelector("#set-mail-readiness");
  const message = host.querySelector("#set-mail-msg");
  const request = async (path, method = "GET", body) => {
    const response = await fetch(path, {
      method, headers: {"Content-Type": "application/json"},
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "邮件操作失败");
    return data;
  };
  try {
    const profile = await request("/api/credentials/smtp");
    const recipient = document.querySelector("#set-report-email");
    if (recipient && profile.recipient) recipient.value = profile.recipient;
    const status = await request("/api/notify/readiness");
    readiness.textContent = status.test_ready === true
      ? "发送前置条件已就绪；仍需测试，SMTP 接受不等于收件箱送达。"
      : "尚未就绪：请到凭据库保存 SMTP 登录邮箱和授权码，并启用报告邮件。";
  } catch (error) { readiness.textContent = "读取失败：" + error.message; }
  // Never refill redacted credentials, or infer a password from another setting.
  if (host.dataset.bound) return;
  host.dataset.bound = "1";
  host.querySelector("#set-mail-vault").onclick = () => {
    document.querySelector("#settings-dialog")?.close();
    location.hash = "#/vault";
  };
  host.querySelector("#set-mail-test").onclick = async () => {
    if (!await cptfConfirm("向已保存的报告收件邮箱发送一封测试邮件？不会发送漏洞或凭据。")) return;
    const button = host.querySelector("#set-mail-test");
    button.disabled = true;
    try {
      const result = await request("/api/credentials/smtp/test", "POST", {});
      message.textContent = result.sent === true
        ? "SMTP 已接受测试邮件，请检查收件箱；尚未确认收件箱送达。"
        : (result.reason || "未发送：请检查渠道与本机 SMTP 配置。");
    } catch (error) { message.textContent = "测试失败：" + error.message; }
    finally { button.disabled = false; }
  };
}

async function loadInstancePanel() {
  const nameNode = document.querySelector("#set-instance-name");
  const listNode = document.querySelector("#set-instance-list");
  if (!nameNode || !listNode) return;
  try {
    const data = await fetch("/api/instances").then((r) => r.json());
    nameNode.textContent = data.current || "default";
    listNode.innerHTML = (data.items || []).map((item) =>
      `<span class="badge">${esc(item.name)}${item.current ? "（当前）" : ""} · `
      + `${item.running ? "运行中" : "未启动"}${item.port ? " · :" + item.port : ""}</span>`).join(" ");
  } catch (error) {
    listNode.textContent = "实例列表读取失败";
  }
}

async function openSettingsDialog() {
  const dialog = document.querySelector("#settings-dialog");
  if (!dialog) return;
  const msg = document.querySelector("#settings-msg");
  msg.textContent = "";
  let data = {};
  try { data = await fetch("/api/settings").then((r) => r.json()); } catch (e) { data = {}; }
  dialog.dataset.dataDir = data.data_dir || "";
  dialog.dataset.reportRoot = data.report_root || "";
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
  renderHotUpdatePanel();
  loadMailTransportPanel();
  loadInstancePanel();
  if (!dialog.dataset.bound) {
    dialog.dataset.bound = "1";
    document.querySelector("#set-save").onclick = async () => {
      msg.textContent = "保存中…";
      const errors = [];
      const theme = document.querySelector("#set-theme").value;
      const fontScale = Number(document.querySelector("#set-font").value);
      const autostart = document.querySelector("#set-autostart").checked;
      const basePayload = {
        theme,
        font_scale: fontScale,
        minimize_to_tray: document.querySelector("#set-tray").checked,
      };
      const requestJson = async (path, payload) => {
        const response = await fetch(path, {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload),
        });
        const body = await response.json().catch(() => ({}));
        return {response, body};
      };
      // 兼容旧版后端：旧版会在同一事务里两次写入 ui_prefs，新库首次保存会主键冲突。
      // 先提交一次不含 autostart 的偏好创建记录，再单独提交 autostart。
      try {
        const first = await requestJson("/api/settings/ui", basePayload);
        if (!first.response.ok) {
          errors.push("偏好：" + (typeof first.body.detail === "string" ? first.body.detail : `偏好保存失败（HTTP ${first.response.status}）`));
        } else {
          const second = await requestJson("/api/settings/ui", {autostart});
          if (!second.response.ok) {
            errors.push("偏好：" + (typeof second.body.detail === "string" ? second.body.detail : `偏好保存失败（HTTP ${second.response.status}）`));
          } else if (second.body.autostart_warning) {
            errors.push(second.body.autostart_warning);
          }
        }
      } catch (err) {
        errors.push("偏好：" + (err.message || String(err)));
      }
      const rootInput = document.querySelector("#set-report-root");
      if (rootInput) {
        let root = (rootInput.value || "").trim();
        if (!root) {
          const dataDir = (dialog.dataset.dataDir || "").replace(/[\\/]+$/, "");
          if (dataDir) root = dataDir + (dataDir.includes("/") && !dataDir.includes("\\") ? "/reports" : "\\reports");
        }
        if (!root) {
          errors.push("报告目录：留空时需要先读取平台数据目录，请重新打开设置后保存");
        } else {
          try {
            const rr = await requestJson("/api/settings/report-root", {path: root});
            if (!rr.response.ok) {
              errors.push("报告目录：" + (typeof rr.body.detail === "string" ? rr.body.detail : `报告目录保存失败（HTTP ${rr.response.status}）`));
            } else if (rr.body.report_root) {
              rootInput.value = rr.body.report_root;
            }
          } catch (err) {
            errors.push("报告目录：" + (err.message || String(err)));
          }
        }
      }
      try {
        const fa = await fetch("/api/settings/full-access", {
          method: "PUT", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({enabled: document.querySelector("#set-full-access").checked}),
        });
        if (!fa.ok) errors.push("完全访问：" + await apiErrorText(fa, "完全访问保存失败"));
      } catch (err) {
        errors.push("完全访问：" + (err.message || String(err)));
      }
      applyUiPrefs(basePayload);
      if (errors.length) {
        msg.textContent = errors.join("；");
      } else {
        msg.textContent = "已保存";
        setTimeout(() => dialog.close(), 400);
      }
    };
    document.querySelector("#set-compact").onclick = async () => {
      if (!await cptfConfirm("把当前对话压缩成一份纪要并清空历史？不可撤销。")) return;
      msg.textContent = "压缩中…";
      const response = await fetch("/api/global/compact", {method: "POST"});
      const body = await response.json().catch(() => ({}));
      msg.textContent = response.ok ? (body.note || "已压缩") : (body.detail || "压缩失败");
    };
    document.querySelector("#set-instance-launch").onclick = async () => {
      const input = document.querySelector("#set-instance-new");
      const instanceMsg = document.querySelector("#set-instance-msg");
      const name = (input.value || "").trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(name)) {
        instanceMsg.textContent = "实例名只能是 1-32 位字母/数字/._-，且以字母或数字开头";
        return;
      }
      if (!await cptfConfirm(`启动独立实例 ${name}？它使用自己的数据库、凭据、工作区、端口和浏览器配置，不会串到当前实例。`)) return;
      const response = await fetch("/api/instances/launch", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({name}),
      });
      const body = await response.json().catch(() => ({}));
      instanceMsg.textContent = response.ok
        ? `已启动 ${name}（pid ${body.pid}），新窗口稍后打开；端口写入 ${body.port_file}。`
        : (body.detail || "启动失败");
      if (response.ok) {
        input.value = "";
        await loadInstancePanel();
      }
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
  // 侧栏「工具与扩展」分组默认折叠（这才是收纳），并记住用户上次的展开/折叠状态。
  try {
    const group = document.querySelector("#side-ext-group");
    if (group) {
      const KEY = "cptf.sideExtGroupOpen";
      const saved = localStorage.getItem(KEY);
      if (saved === "1") group.open = true;
      else if (saved === "0") group.open = false;
      group.addEventListener("toggle", () => {
        try { localStorage.setItem(KEY, group.open ? "1" : "0"); } catch (_) { /* 存储不可用 */ }
      });
    }
  } catch (_) { /* 存储不可用时保持默认折叠 */ }
  paintVersion(APP_VERSION, "", "3.0.0");
  // 形态 + 版本一律以后端 /api/settings 为准，避免工具条/侧栏/窗口标题各写各的。
  // 启动阶段统一复用同一个 /api/settings 请求，避免多次往返和响应乱序。
  getSettings().then((s) => {
    if (s && s.version) {
      paintVersion(s.version, s.hot_version || s.effective_version, s.base_version);
    }
    paintEdition(s && s.edition, s && s.instance);
  }).catch(() => {});
  BOARD = await fetch("/api/board").then((response) => response.json());
  render();
}

window.addEventListener("hashchange", render);
document.addEventListener("cptf:rating-saved", () => {
  fetch("/api/board").then((response) => response.ok ? response.json() : null).then((board) => {
    if (!board) return;
    BOARD = board;
    if (parseHash().page === "overview") render();
  }).catch(() => {});
});
window.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDrawer(); });
bindAppToolbar();
initSidebarSplitter();
initPopoverDismiss();
bindTextContextMenu();
loadProfiles();
bindThinking();
loadModelStatus();
if (document.querySelector("#model-status")) {
  setInterval(refreshModelCache, 15000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshModelCache(); });
}
const settingsBtn = document.querySelector("#open-settings");
if (settingsBtn) settingsBtn.onclick = () => openSettingsDialog();
applyUiPrefs();
getSettings().then(applyUiPrefs).catch(() => {});
bindProviderImport();
load();
setTimeout(() => { showAppliedUpdateNotice().catch(() => {}); }, 600);
setTimeout(() => { autoCheckGithubUpdate().catch(() => {}); }, 1500);
setInterval(() => { autoCheckGithubUpdate().catch(() => {}); }, 5 * 60 * 1000);

const ASSET_SOURCE_LABEL = {
  "official": "规则产品",
  "certificate-transparency": "证书日志",
  "dns-a": "DNS",
  "http-get": "首页探活",
  "hunter": "Hunter",
  "fofa": "FOFA",
  "quake": "Quake",
  "zone": "0.zone",
  "zoomeye": "ZoomEye",
  "censys": "Censys",
  "shodan": "Shodan",
  "virustotal": "VirusTotal",
};

let ASSET_VIEW = {limit: 50, filter: "strong"};

function assetSourceChips(sources) {
  return Object.entries(sources || {})
    .sort((a, b) => Number(b[1]) - Number(a[1]))
    .map(([key, count]) => `<span class="src-chip" title="${esc(key)}">${esc(ASSET_SOURCE_LABEL[key] || key)}<b>${count}</b></span>`)
    .join("");
}

function assetEngineStrip(engines) {
  const rows = (engines && engines.engines) || [];
  if (!rows.length) return "";
  return `<section class="engine-strip">${rows.map((item) => `
    <div class="engine-card ${item.ready ? "on" : "off"}">
      <span class="engine-dot"></span>
      <strong>${esc(item.label)}</strong>
      <small>${esc(item.vendor)}</small>
      <em>${item.ready ? "已接入" : "未配置"}</em>
    </div>`).join("")}</section>`;
}

const ASSET_SCOPES = new Map();
const ASSET_UI_KEYS = new WeakMap();
let ASSET_UI_SEQ = 0;

function assetRowHtml(row, nested = false, groupKey = "") {
  const width = Math.max(6, Math.round((Number(row.score) || 0) / 200 * 100));
  const age = row.freshness >= 3 ? "蓝海" : row.freshness ? "近期" : "老";
  const kind = row.freshness >= 3 ? "blue" : row.freshness ? "warm" : "old";
  const pools = (row.sources || []).map((s) => ASSET_SOURCE_LABEL[s] || s);
  const children = row.children || [];
  const kids = row.alias_count ?? row.child_count ?? children.length;
  const groupAssets = [...new Set([row.asset, ...children.map((kid) => kid.asset)].filter(Boolean))];
  if (!ASSET_UI_KEYS.has(row)) ASSET_UI_KEYS.set(row, "asset-" + (++ASSET_UI_SEQ));
  const assetKey = ASSET_UI_KEYS.get(row);
  // Raw names stay in memory only; HTML attributes carry an opaque key so
  // credential-looking asset strings never leak into data-* or tooltips.
  ASSET_SCOPES.set(assetKey, groupAssets);
  const reviewState = ["pending", "tested", "confirmed", "false_positive"].includes(row.review_status)
    ? row.review_status : "pending";
  const reviewLabels = {pending: "待确认", tested: "已测试", confirmed: "已确认", false_positive: "误报"};
  const reviewSelect = `<select class="mini-select asset-review review-${reviewState}" data-asset-key="${assetKey}" data-current="${reviewState}" title="本地人工标记；不改变授权、scope 或可启动状态">${Object.entries(reviewLabels).map(([value, label]) => `<option value="${value}"${value === reviewState ? " selected" : ""}>${label}</option>`).join("")}</select>`;
  const secretKey = /token|password|passwd|pwd|bduss|secret|credential|signature|(?:api|access|private)[_-]?key|csrf|(?:^|[_-])(?:sign|sig|auth(?:orization)?|cookie|session(?:id)?|sid|pass|key|jwt|ticket)(?:$|[_-])/i;
  const tokenValue = (value) => /(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/.test(value)
    || /(?:^|[^A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{32,}(?:$|[^A-Za-z0-9_+/=-])/.test(value);
  const privateParam = (key, value) => secretKey.test(key) || tokenValue(key) || tokenValue(value)
    || [...value.matchAll(/(?:^|[?&#;\s])([^=?&#;\s]+)=/g)].some((match) => secretKey.test(match[1]));
  // 按解码后的 key/value 判定，但保留正常参数的原始编码（如 q=a%20b）。
  // 显示文字、canonical、tooltip 和 data 属性也走同一规则，不能只保护 href。
  const redactText = (value) => {
    const raw = String(value ?? "");
    const hashAt = raw.indexOf("#");
    const base = hashAt < 0 ? raw : raw.slice(0, hashAt);
    const fragment = hashAt < 0 ? "" : raw.slice(hashAt + 1);
    const privateHash = fragment && (tokenValue(fragment)
      || [...new URLSearchParams(fragment.replace(/^.*?\?/, ""))].some(([key, val]) => privateParam(key, val)));
    const suffix = hashAt < 0 || privateHash ? "" : "#" + fragment;
    const queryAt = base.indexOf("?");
    let text = base;
    if (queryAt >= 0) {
      const kept = base.slice(queryAt + 1).split("&").filter((part) =>
        ![...new URLSearchParams(part)].some(([key, val]) => privateParam(key, val)));
      text = base.slice(0, queryAt) + (kept.length ? "?" + kept.join("&") : "");
    }
    return (text + suffix).replace(/(https?:\/\/)[^/?#\s]*@/gi, "$1[凭据已隐藏]@");
  };
  const assetLabel = redactText(row.asset);
  const parent = redactText(groupKey || row.asset);
  const kidBtn = !nested && kids
    ? `<button type="button" class="link-btn" data-map-expand="${esc(parent)}" data-map-alias-count="${esc(kids)}" aria-expanded="false">同服务别名 ${esc(kids)}</button>`
    : "";
  // 只使用后端入口或原始绝对 URL，不补协议、不改主机/路径/端口。
  // 这是手动外链而非服务端探测；scope/runnable 只影响标记和启动按钮。
  const safeUrl = (raw) => {
    if (typeof raw !== "string" || !/^https?:\/\//i.test(raw)
        || /[\u0000-\u0020\u007f-\u009f\\]/.test(raw)
        || /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(raw) || raw.includes("#")) return "";
    try {
      const url = new URL(raw);
      if (!["http:", "https:"].includes(url.protocol) || !url.hostname
          || url.username || url.password || url.hash || /^https?:\/\/[^/?#]*@/i.test(raw)) return "";
      return redactText(raw);
    } catch (_) { return ""; }
  };
  const virtual = row.parent_missing || row.evidence === "parent_missing"
    || row.service_reason === "parent_missing" || row.scope_status === "parent_missing"
    || row.verification_status === "parent_missing";
  const entry = virtual ? "" : (safeUrl(row.entry_url) || safeUrl(row.asset));
  const domain = entry
    ? `<a class="domainanchor" href="${esc(entry)}" target="_blank" rel="noopener noreferrer"><code>${esc(assetLabel)}</code></a>`
    : `<code>${esc(assetLabel)}</code>`;
  const canonicalLabel = redactText(row.canonical_url);
  const canonical = canonicalLabel && canonicalLabel !== assetLabel
    ? `<div class="muted mini asset-service-note">重定向至 <code>${esc(canonicalLabel)}</code></div>` : "";
  const statusLabels = {
    unverified: "未验证", pending: "待确认", unknown: "未知", verified: "已验证",
    probed: "已探测待确认", probed_unconfirmed: "已探测待确认",
    api_independent: "API 独立", api_unverified: "API 独立（待核验）",
    redirect_verified: "已确认重定向同服务", same_service_redirect: "已确认重定向同服务",
    verified_redirect: "已确认重定向同服务",
    login_or_error_landing: "登录或错误落点保留", login_or_error: "登录或错误落点保留",
    login_error_landing: "登录或错误落点保留",
    probe_unverified: "已探测，尚未确认服务",
    not_probed: "尚未探测，保留候选",
    verified_redirect_alias: "已确认重定向同服务",
    redirect_observed: "已记录跳转，尚未归并",
    direct_observed: "已确认直达入口",
    independent_endpoint: "已知独立接口/路径，保留",
    auth_redirect: "登录/SSO 跳转，保留",
    generic_error: "通用错误页，保留待核验",
    waf: "安全拦截页，保留待核验",
    login_error_waf_or_unknown_landing: "登录/错误/拦截或未知落点，保留",
    outside_project_scope: "跳转落点超出范围，不归并",
    query_identity_not_stable: "带参数的入口，不自动归并",
    asset_entry_mismatch: "根请求与已采集入口不一致，保留",
    scope_authorization_conflict: "范围/授权边界不同，不归并",
    non_success_response: "非成功响应，保留待核验",
  };
  const statusText = (code) => Object.prototype.hasOwnProperty.call(statusLabels, code)
    ? esc(statusLabels[code]) : `<code>${esc(redactText(code))}</code>`;
  // 只认后端核对过 proof 的 http_status：assets.json 会把任意键原样带过来，
  // 用 status/code 兜底会把未探测的资产（或业务码 200）画成探测成功。
  const httpCode = Number.isInteger(row.http_status) && row.http_status >= 100 && row.http_status <= 599
    ? row.http_status : 0;
  // FOFA / Hunter 风格补充信息：只在数据存在时显示，不存在就不占位。
  // 先脱敏再截断：先截断会把 token/凭据切成半截，脱敏正则就匹配不到了。
  const chip = (value, limit, label) => value
    ? `<span class="src-chip" title="${label}">${esc(redactText(String(value)).slice(0, limit))}</span>` : "";
  const extraChips = [
    chip(row.title, 80, "页面标题"),
    chip(row.server, 60, "Server 响应头"),
    chip(row.content_type, 60, "Content-Type"),
    row.body_size ? `<span class="src-chip" title="响应体大小">${esc(String(row.body_size))} B</span>` : "",
    chip(row.icp, 40, "备案信息"),
    chip(row.cert, 40, "证书"),
  ].filter(Boolean).join("");
  const statusClass = httpCode >= 500 ? "st-5xx" : httpCode >= 400 ? "st-4xx"
    : httpCode >= 300 ? "st-3xx" : httpCode >= 200 ? "st-2xx" : "st-none";
  const httpBadge = httpCode
    ? `<span class="http-status ${statusClass}" title="最近一次探测的 HTTP 响应状态码">${httpCode}</span>`
    : `<span class="http-status st-none" title="尚未探测到响应状态码">未探测</span>`;
  const verification = row.verification_status
    ? `<span class="src-chip asset-verification">核验状态：${statusText(row.verification_status)}</span>` : "";
  const pendingApi = row.verification_status && /(?:unverified|pending|unknown)/i.test(row.verification_status)
    && /(?:api|接口)/i.test([row.entry_url, row.asset, row.feature, row.service_reason].join(" "))
    ? `<span class="src-chip weak">待核验 API 入口</span>` : "";
  const weak = row.evidence === "weak" ? `<span class="src-chip weak">仅证书名</span>` : "";
  const privacy = [row.asset, row.entry_url, row.canonical_url, row.title, row.server,
    row.content_type, row.icp, row.cert].some((value) =>
    value && redactText(String(value)) !== String(value)) ? `<span class="src-chip weak">敏感参数已隐藏</span>` : "";
  const head = `<tr class="asset-row${nested ? " nested" : ""}"${nested ? ' data-child-of="' + esc(parent) + '" hidden' : ""}>
    <td class="asset-check"><input type="checkbox" class="asset-sel" data-asset-key="${assetKey}" aria-label="选择 ${esc(assetLabel)}"></td>
    <td>${httpBadge}${domain}${canonical}
      ${extraChips}${verification}${pendingApi}${privacy}${row.service_reason ? `<div class="muted mini asset-service-note">${statusText(row.service_reason)}</div>` : ""}
      <div class="muted mini">${esc(redactText(row.feature))} ${kidBtn}${row.interfaces ? `<span class="src-chip">接口 ${row.interfaces}</span>` : ""}
      ${row.cdn === "edge" ? `<span class="src-chip weak" title="解析到 CDN 边缘，别扫这个 IP">CDN ${esc(redactText(row.cdn_vendor || "边缘"))}</span>` : ""}
      ${row.cdn === "candidate" ? `<span class="src-chip" title="未命中内置 CDN 段，可能是直连或候选源站">直连/候选</span>` : ""}
      ${row.ports ? `<button type="button" class="src-chip port-chip" data-ports-host="${esc(assetLabel)}" title="${esc((row.ports_top || []).map(redactText).join(" / "))}">端口 ${row.ports}${row.ports_browser ? ` · Web ${row.ports_browser}` : ""}</button>` : ""}</div></td>
    <td><div class="score-bar"><span style="width:${width}%"></span></div>
      <span class="mini">${row.score}</span></td>
    <td><span class="age-pill age-${kind}">${age}</span></td>
    <td>${esc(redactText(row.grade))}<div class="muted mini">${esc(redactText(row.scope_status))}</div></td>
    <td>${pools.length ? pools.map((p) => `<span class="src-chip">${esc(redactText(p))}</span>`).join("") : `<span class="muted mini">未标注</span>`}${weak}</td>
    <td class="row-actions">${(row.runnable || entry)
      ? `<button type="button" class="btn mini${row.runnable ? "" : " ghost"}" data-map-start="web" data-host="${esc(assetLabel)}" title="${row.runnable ? "启动 Web 自动渗透" : "候选资产：启动前请确认授权范围"}">Web</button>
         <button type="button" class="btn mini${row.runnable ? "" : " ghost"}" data-map-start="desktop" data-host="${esc(assetLabel)}" title="${row.runnable ? "启动客户端工作流" : "候选资产：启动前请确认授权范围"}">客户端</button>`
      : ""}${reviewSelect}</td>
  </tr>`;
  const childRows = children.map((kid) => assetRowHtml(kid, true, parent)).join("");
  return head + childRows;
}

function reviewNote(review) {
  if (!review || !review.at) return "证书日志和 DNS 免费；引擎按精华取，普通结果不进图";
  const reasons = Object.entries(review.by_reason || {}).map(([k, v]) => `${k} ${v}`).join("、");
  return `上次复核 ${esc(review.at)}：保留 ${review.kept}，移除 ${review.removed}${reasons ? "（" + esc(reasons) + "）" : ""}`;
}

function assetMapBody(data) {
  const items = data.items || [];
  const counts = data.counts || {};
  const members = [];
  const collect = (row) => { members.push(row); (row.children || []).forEach(collect); };
  items.forEach(collect);
  const raw = counts.raw ?? data.total ?? members.length;
  const hosts = counts.unique_hosts ?? data.total ?? new Set(members.filter((r) => !r.parent_missing).map((r) => {
    try { return new URL(r.asset).hostname; } catch (_) { return r.asset; }
  })).size;
  const services = counts.services ?? items.length;
  const aliases = counts.aliases ?? items.reduce((n, r) => n + Number(r.alias_count ?? r.child_count ?? (r.children || []).length), 0);
  const loadedOnly = counts.services == null;
  const groupCount = (key) => counts[key] ?? paintAssetRows(key, items).length;
  const filters = [
    ["strong", "有证据", groupCount("strong")],
    ["all", loadedOnly ? "全部（已载入）" : "全部", services],
    ["runnable", "可启动", groupCount("runnable")],
    ["blue", "蓝海", groupCount("blue")],
    ["intel", "外部情报", groupCount("intel")],
  ];
  const chips = `<div class="asset-filters">${filters.map(([key, label, n]) =>
    `<button type="button" class="chip${ASSET_VIEW.filter === key ? " active" : ""}" data-map-filter="${key}">${label}<b>${esc(n)}</b></button>`).join("")}</div>`;
  return `<section class="metrics asset-map-metrics">
      <div class="metric"><span>原域名数</span><strong>${esc(hosts)}</strong></div>
      <div class="metric"><span>服务入口数${loadedOnly ? "（已载入）" : ""}</span><strong>${esc(services)}</strong></div>
      <div class="metric"><span>已归并别名数${counts.aliases == null ? "（已载入）" : ""}</span><strong>${esc(aliases)}</strong></div>
      <div class="metric"><span>可启动</span><strong>${esc(groupCount("runnable"))}</strong></div>
      <div class="metric"><span>蓝海新功能</span><strong>${esc(groupCount("blue"))}</strong></div>
    </section>
    <p class="muted mini">原始记录 ${esc(raw)}${counts.verified != null ? ` · 已核验 ${esc(counts.verified)}` : ""}${counts.unverified != null ? ` · 待核验 ${esc(counts.unverified)}` : ""}${loadedOnly ? " · 旧响应仅统计已载入分组，不代表全量服务入口" : ""}</p>
    ${assetEngineStrip(data.engines)}
    <section class="card">
      <div class="card-head"><h2>${esc(data.target || data.project || "资产集群")}</h2>
        <span class="muted">域名链接仅手动打开新标签；Web / 客户端按钮才登记并启动测试，不批量开跑</span></div>
      ${chips}
      <div class="asset-bulk" id="asset-bulk">
        <span class="muted mini" id="asset-sel-note">已选 0 项</span>
        <span class="grow"></span>
        <button type="button" class="btn mini" id="asset-start-web" disabled>启动 Web 工作流</button>
        <button type="button" class="btn mini" id="asset-start-desktop" disabled>启动客户端工作流</button>
        <button type="button" class="btn danger mini" id="asset-delete-selected" disabled>删除选中</button>
      </div>
      <div id="asset-map-rows"></div>
      <div class="asset-more"><button type="button" class="btn ghost" id="asset-map-more" hidden>显示更多</button></div>
    </section>`;
}

function paintAssetRows(filter = ASSET_VIEW.filter, items = null) {
  // 计数回退与展示共用分组谓词，代表行及所有别名合并判断。
  const matches = (row) => {
    const own = filter === "strong" ? row.evidence === "strong"
      : filter === "runnable" ? !!row.runnable
      : filter === "blue" ? row.freshness >= 3
      : filter === "intel" ? (row.sources || []).some((src) => !["official", "certificate-transparency", "dns-a", "http-get"].includes(src))
      : true;
    return own || (row.children || []).some(matches);
  };
  if (items !== null) return items.filter(matches);
  const host = document.getElementById("asset-map-rows");
  const data = window.__assetMapData;
  if (!host || !data) return;
  const all = data.items || [];
  const filtered = all.filter(matches);
  const shown = filtered.slice(0, ASSET_VIEW.limit);
  host.innerHTML = `<table class="data asset-board"><thead><tr>
      <th class="asset-check"><input type="checkbox" id="asset-sel-all" title="全选当前显示"></th>
      <th>资产 / 功能</th><th>分数</th><th>新旧</th><th>评估</th><th>来源</th><th>操作</th>
    </tr></thead><tbody>${shown.map((row, index) => assetRowHtml(row, false, "asset-group-" + index)).join("") || `<tr><td colspan="7">没有匹配资产</td></tr>`}</tbody></table>`;
  syncAssetSelection();
  const more = document.getElementById("asset-map-more");
  if (more) {
    more.hidden = shown.length >= filtered.length;
    more.textContent = `显示更多（还有 ${Math.max(0, filtered.length - shown.length)} 条）`;
  }
}

function assetProjectId() {
  const select = document.querySelector("#asset-map-project");
  if (select && select.value) return select.value;
  return new URLSearchParams((location.hash.split("?")[1] || "")).get("project") || "";
}

function syncAssetSelection() {
  const boxes = [...document.querySelectorAll("#asset-map-rows .asset-sel")]
    .filter((box) => box.closest("tr") && !box.closest("tr").hidden);
  const checked = boxes.filter((box) => box.checked);
  const note = document.querySelector("#asset-sel-note");
  const button = document.querySelector("#asset-delete-selected");
  const all = document.querySelector("#asset-sel-all");
  if (note) note.textContent = `已选 ${checked.length} 项`;
  if (button) button.disabled = !checked.length;
  ["asset-start-web", "asset-start-desktop"].forEach((id) => {
    const node = document.querySelector("#" + id);
    if (node) node.disabled = !checked.length;
  });
  if (all) all.checked = boxes.length > 0 && checked.length === boxes.length;
  boxes.forEach((box) => box.closest("tr").classList.toggle("asset-selected", box.checked));
}

function selectedAssetNames() {
  const names = new Set();
  document.querySelectorAll("#asset-map-rows .asset-sel:checked").forEach((box) => {
    (ASSET_SCOPES.get(box.dataset.assetKey) || []).forEach((name) => names.add(name));
  });
  return [...names];
}

function applyReviewToData(assets, status) {
  const wanted = new Set(assets || []);
  const walk = (row) => {
    if (!row) return;
    if (wanted.has(row.asset)) row.review_status = status;
    (row.children || []).forEach(walk);
  };
  ((window.__assetMapData && window.__assetMapData.items) || []).forEach(walk);
}

document.addEventListener("change", (event) => {
  if (event.target && event.target.id === "asset-sel-all") {
    document.querySelectorAll("#asset-map-rows .asset-sel").forEach((box) => {
      if (!box.closest("tr").hidden) box.checked = event.target.checked;
    });
    syncAssetSelection();
    return;
  }
  if (event.target && event.target.classList && event.target.classList.contains("asset-sel")) {
    syncAssetSelection();
  }
});

document.addEventListener("change", async (event) => {
  const select = event.target.closest && event.target.closest(".asset-review");
  if (!select) return;
  const project = assetProjectId();
  const assets = ASSET_SCOPES.get(select.dataset.assetKey) || [];
  if (!project || !assets.length) return;
  const previous = select.dataset.current || "pending";
  select.disabled = true;
  try {
    const response = await fetch(`/api/projects/${project}/assets/review-status`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({assets, status: select.value}),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || body.ok === false) {
      select.value = previous;
      return cptfAlert(body.detail || body.reason || "状态保存失败");
    }
    select.dataset.current = select.value;
    select.classList.remove("review-pending", "review-tested", "review-confirmed", "review-false_positive");
    select.classList.add("review-" + select.value);
    applyReviewToData(assets, select.value);
  } finally {
    select.disabled = false;
  }
});

document.addEventListener("click", async (event) => {
  const button = event.target.closest && event.target.closest("#asset-delete-selected");
  if (!button) return;
  const project = assetProjectId();
  const assets = selectedAssetNames();
  if (!project || !assets.length) return;
  if (!await cptfConfirm(`从资产集群删除选中的 ${assets.length} 个资产？只移除候选记录，不删除项目、不改授权、不进回收站。`)) return;
  button.disabled = true;
  try {
    const response = await fetch(`/api/projects/${project}/assets/delete`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({assets}),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || body.ok === false) {
      return cptfAlert(body.detail || body.reason || "删除失败");
    }
    cptfAlert(`已删除 ${body.deleted || 0} 个资产，剩余 ${body.remaining || 0} 条`);
    await render();
  } finally {
    button.disabled = false;
  }
});

document.addEventListener("click", (event) => {
  const filter = event.target.closest && event.target.closest("[data-map-filter]");
  if (filter) {
    ASSET_VIEW.filter = filter.dataset.mapFilter;
    ASSET_VIEW.limit = 50;
    document.querySelectorAll("[data-map-filter]").forEach((node) =>
      node.classList.toggle("active", node.dataset.mapFilter === ASSET_VIEW.filter));
    paintAssetRows();
    return;
  }
  if (event.target && event.target.id === "asset-map-more") {
    ASSET_VIEW.limit += 50;
    paintAssetRows();
    return;
  }
  const expand = event.target.closest && event.target.closest("[data-map-expand]");
  if (expand) {
    const parent = expand.dataset.mapExpand;
    const rows = [...document.querySelectorAll("tr[data-child-of]")]
      .filter((node) => node.dataset.childOf === parent);
    const open = rows.length > 0 && rows[0].classList.contains("child-open") === false;
    rows.forEach((node) => {
      node.hidden = !open;
      node.classList.toggle("child-open", open);
    });
    expand.setAttribute("aria-expanded", String(open));
    expand.textContent = open ? "收起同服务别名" : `同服务别名 ${expand.dataset.mapAliasCount || rows.length}`;
    syncAssetSelection();
  }
});

startBrowserDock();


// ---------- 端口清单弹层：查看高价值端口并从内置浏览器打开 ----------
async function openPortsModal(host) {
  const select = document.querySelector("#asset-map-project");
  const projectId = select && select.value;
  if (!projectId) return;
  let data;
  try {
    data = await fetch(`/api/projects/${projectId}/ports/${encodeURIComponent(host)}`).then((r) => r.json());
  } catch (e) { return; }
  const old = document.querySelector("#ports-modal");
  if (old) old.remove();
  const rows = (data.items || []).map((row, index) => `<tr>
    <td><code>${row.port}</code></td>
    <td>${esc(row.service || "")}<div class="muted mini" data-port-service="${index}">${esc(row.service_guess || "")} ${row.confidence ? "· " + esc(row.confidence) : ""}</div></td>
    <td>${row.score}</td>
    <td class="muted mini">${esc(row.why || "")}${row.title ? `<div>标题：${esc(row.title)}</div>` : ""}</td>
    <td>
      ${row.browser
        ? `<button type="button" class="btn mini" data-port-open="${index}">浏览器打开</button>`
        : `<span class="muted mini">只记账</span>`}
      <button type="button" class="btn ghost mini" data-port-identify="${index}">识别服务</button>
    </td>
  </tr>`).join("");
  const box = document.createElement("div");
  box.id = "ports-modal";
  box.innerHTML = `<div class="ports-box">
    <div class="ports-head"><strong>${esc(host)} · 高价值端口</strong>
      <span class="muted mini">按服务/端口/标题评分；只列达标的，非标 Web 端口也会保留</span>
      <button type="button" class="btn ghost mini" id="ports-close">关闭</button></div>
    <div class="ports-body"><table class="data"><thead><tr>
      <th>端口</th><th>服务</th><th>分数</th><th>原因</th><th>操作</th>
    </tr></thead><tbody>${rows || `<tr><td colspan="5">没有达标的端口</td></tr>`}</tbody></table></div>
  </div>`;
  document.body.appendChild(box);
  document.querySelector("#ports-close").onclick = () => box.remove();
  box.onclick = (evt) => { if (evt.target === box) box.remove(); };
  box.querySelectorAll("[data-port-identify]").forEach((btn) => {
    btn.onclick = async () => {
      const row = (data.items || [])[Number(btn.dataset.portIdentify)];
      if (!row) return;
      btn.disabled = true;
      btn.textContent = "识别中…";
      try {
        const result = await fetch(`/api/projects/${projectId}/ports/identify`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({host, port: row.port}),
        }).then((r) => r.json());
        const cell = box.querySelector(`[data-port-service="${btn.dataset.portIdentify}"]`);
        if (cell) cell.textContent = `${result.service || "unknown"} · ${result.confidence || ""}`.trim();
        btn.textContent = result.service === "unknown" ? "未识别" : "已识别";
      } catch (e) {
        btn.textContent = "识别失败";
        btn.disabled = false;
      }
    };
  });
  box.querySelectorAll("[data-port-open]").forEach((btn) => {
    btn.onclick = async () => {
      const row = (data.items || [])[Number(btn.dataset.portOpen)];
      if (!row) return;
      btn.disabled = true;
      btn.textContent = "打开中…";
      try {
        const result = await fetch(`/api/projects/${projectId}/ports/open`, {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({host, port: row.port, url: row.url, slot: "A",
                                conversation: `port:${projectId}:${host}`}),
        }).then((r) => r.json());
        btn.textContent = result.info && result.info.title ? "已打开：" + String(result.info.title).slice(0, 10) : "已打开";
        openBrowserModal("A", `port:${projectId}:${host}`);
      } catch (e) {
        btn.textContent = "打开失败";
        btn.disabled = false;
      }
    };
  });
}

document.addEventListener("click", (event) => {
  const chip = event.target.closest && event.target.closest("[data-ports-host]");
  if (chip) openPortsModal(chip.dataset.portsHost);
});

document.addEventListener("click", (event) => {
  const button = event.target.closest && event.target.closest("[data-log-export]");
  if (button) openLogExportDialog();
});
