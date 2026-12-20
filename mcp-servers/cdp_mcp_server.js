#!/usr/bin/env node
// ============================================================
// CPTF MCP Server: CDP (Chrome DevTools Protocol)  v2.0.0 / CPTF v1.4.0
// 修复（相对 v1.x）:
//   1. 一次性 WebSocket -> 持久连接 + 事件订阅（Network/Fetch 拦截可落地）
//   2. pickTarget 默认取第一个 page -> scope URL 白名单强制（CPTF_SCOPE_URLS）
//   3. cdp_list_storage 全量明文 -> 默认脱敏（key + 长度 + 哈希前缀），
//      显式 reveal 需环境变量 CPTF_ALLOW_REVEAL=1
//   4. 截图任意路径写 -> 锁定 CPTF_AUDIT_DIR 目录内
//   5. JSON-RPC 错误码规范化
// 传输: stdio, newline-delimited JSON-RPC (MCP 2024-11-05)
// 依赖: Node >= 18（内置 fetch / WebSocket，零 npm 依赖）
// 环境变量:
//   CDP_HOST (默认 127.0.0.1) / CDP_PORT (默认 9222)
//   CPTF_SCOPE_URLS  逗号分隔的 URL 前缀白名单，如 "https://c.y.qq.com,app://qqmusic"
//                    配置后：不匹配的目标拒绝注入；未配置：evaluate/navigate/storage
//                    必须显式 target_id（不再默认取第一个页面）
//   CPTF_AUDIT_DIR   截图/证据根目录（默认 ./audits），越界路径拒绝
//   CPTF_ALLOW_REVEAL=1  允许 storage 明文提取（默认脱敏）
// ============================================================
'use strict';

const CDP_HOST = process.env.CDP_HOST || '127.0.0.1';
const CDP_PORT = parseInt(process.env.CDP_PORT || '9222', 10);
const EVAL_TIMEOUT_MS = 15000;
const SCOPE_PREFIXES = (process.env.CPTF_SCOPE_URLS || '').split(',').map(s => s.trim()).filter(Boolean);
const AUDIT_DIR = require('path').resolve(process.env.CPTF_AUDIT_DIR || './audits');
const ALLOW_REVEAL = process.env.CPTF_ALLOW_REVEAL === '1';

const MAX_EVENTS = 1000;          // 每目标事件环形缓冲上限
const MAX_EVENT_BODY_CHARS = 2000; // 单事件截断

class RpcError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// ---------- 持久 CDP 会话 ----------
const sessions = new Map(); // targetId -> CdpSession

class CdpSession {
  constructor(target) {
    this.target = target;
    this.ws = new WebSocket(target.webSocketDebuggerUrl);
    this.seq = 0;
    this.pending = new Map();
    this.events = [];
    this.dropped = 0;
    this.ready = new Promise((resolve, reject) => {
      this.ws.onopen = () => resolve();
      this.ws.onerror = () => reject(new Error(`WebSocket 连接失败: ${target.webSocketDebuggerUrl}`));
    });
    this.ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        this.pushEvent(msg);
      }
    };
    this.ws.onclose = () => { sessions.delete(this.target.id); };
  }

  pushEvent(msg) {
    // 只缓存安全侦察类事件，body 截断
    const entry = { ts: Date.now(), method: msg.method, params: {} };
    const p = msg.params || {};
    if (msg.method === 'Network.requestWillBeSent') {
      entry.params = { url: p.request && p.request.url, method: p.request && p.request.method };
    } else if (msg.method === 'Network.responseReceived') {
      entry.params = { url: p.response && p.response.url, status: p.response && p.response.status };
    } else if (msg.method === 'Network.webSocketFrameReceived' || msg.method === 'Network.webSocketFrameSent') {
      entry.params = { payload: String(p.response && p.response.payloadData || '').slice(0, MAX_EVENT_BODY_CHARS) };
    } else if (msg.method === 'Fetch.requestPaused') {
      entry.params = { url: p.request && p.request.url, stage: p.responseStatusCode ? 'Response' : 'Request', requestId: p.requestId };
    } else if (msg.method === 'Runtime.consoleAPICalled') {
      entry.params = {
        type: p.type,
        text: (p.args || []).map(a => String(a.value !== undefined ? a.value : a.description || '')).join(' ').slice(0, MAX_EVENT_BODY_CHARS),
      };
    } else {
      entry.params = JSON.stringify(p).slice(0, MAX_EVENT_BODY_CHARS);
    }
    if (this.events.length >= MAX_EVENTS) { this.events.shift(); this.dropped++; }
    this.events.push(entry);
  }

  async command(method, params, timeoutMs = EVAL_TIMEOUT_MS) {
    await this.ready;
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`${method} timeout ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }

  close() { try { this.ws.close(); } catch (_) {} }
}

async function listTargets() {
  const res = await fetch(`http://${CDP_HOST}:${CDP_PORT}/json/list`);
  if (!res.ok) throw new Error(`CDP HTTP ${res.status} — 目标是否带 --remote-debugging-port=${CDP_PORT} 启动?`);
  return res.json();
}

function inScope(url) {
  if (!SCOPE_PREFIXES.length) return null; // 未配置 scope，不做判定
  return SCOPE_PREFIXES.some(p => String(url || '').startsWith(p));
}

async function getSession(targetId, { requireScope = true } = {}) {
  const targets = await listTargets();
  let t;
  if (targetId) {
    t = targets.find(x => x.id === targetId);
    if (!t) throw new RpcError(-32602, `target_id 不存在: ${targetId}（先 cdp_list_targets）`);
  } else {
    const pages = targets.filter(x => x.type === 'page' || x.type === 'webview');
    if (SCOPE_PREFIXES.length) {
      t = pages.find(x => inScope(x.url));
      if (!t) throw new RpcError(-32602, 'scope 白名单内无可调试页面，检查 CPTF_SCOPE_URLS 或显式 target_id');
    } else {
      // v2 安全默认：未配 scope 且未指定 target -> 拒绝，防止注入到无关页面
      throw new RpcError(-32602, '未配置 CPTF_SCOPE_URLS 时必须显式指定 target_id（v2 不再默认取第一个页面）');
    }
  }
  if (!t.webSocketDebuggerUrl) throw new RpcError(-32602, `目标 "${t.title}" 无 webSocketDebuggerUrl`);
  if (requireScope && inScope(t.url) === false) {
    throw new RpcError(-32602, `目标 URL 不在 scope 白名单内，拒绝注入: ${t.url}`);
  }
  if (!sessions.has(t.id)) sessions.set(t.id, new CdpSession(t));
  return sessions.get(t.id);
}

// ---------- 工具实现 ----------
async function toolListTargets() {
  const targets = await listTargets();
  return targets.map(t => ({
    id: t.id, type: t.type, title: t.title, url: t.url,
    in_scope: inScope(t.url),
    debuggable: !!t.webSocketDebuggerUrl,
  }));
}

async function toolEvaluate(args) {
  if (!args.expression) throw new RpcError(-32602, 'expression 必填');
  const s = await getSession(args.target_id);
  const result = await s.command('Runtime.evaluate', {
    expression: args.expression, returnByValue: true, awaitPromise: true,
  }, args.timeout_ms || EVAL_TIMEOUT_MS);
  return { target: { id: s.target.id, title: s.target.title, url: s.target.url },
           result: result.result, exception: result.exceptionDetails || null };
}

async function toolNavigate(args) {
  if (!args.url) throw new RpcError(-32602, 'url 必填');
  const s = await getSession(args.target_id);
  // 导航目的地同样受 scope 约束（若配置了白名单）
  if (inScope(args.url) === false) {
    throw new RpcError(-32602, `导航目的地不在 scope 白名单内: ${args.url}`);
  }
  const result = await s.command('Page.navigate', { url: args.url });
  return { target: { id: s.target.id, title: s.target.title }, frameId: result.frameId, errorText: result.errorText || null };
}

async function toolScreenshot(args) {
  const s = await getSession(args.target_id);
  const result = await s.command('Page.captureScreenshot', { format: 'png' });
  const fs = require('fs');
  const path = require('path');
  // v2：路径锁死在 AUDIT_DIR 内，只允许文件名，不允许目录穿越
  const name = path.basename(args.out_path || `cdp_${s.target.id}_${Date.now()}.png`);
  fs.mkdirSync(AUDIT_DIR, { recursive: true });
  const outPath = path.join(AUDIT_DIR, name);
  fs.writeFileSync(outPath, Buffer.from(result.data, 'base64'));
  return { saved_to: outPath, target: { id: s.target.id, title: s.target.title, url: s.target.url } };
}

async function toolListStorage(args) {
  const s = await getSession(args.target_id);
  const expr = `JSON.stringify({
    cookies: document.cookie,
    localStorage: Object.fromEntries(Object.entries(localStorage)),
    sessionStorage: Object.fromEntries(Object.entries(sessionStorage))
  })`;
  const result = await s.command('Runtime.evaluate', { expression: expr, returnByValue: true });
  const storage = JSON.parse((result.result && result.result.value) || '{}');
  if (ALLOW_REVEAL && args.reveal === true) {
    return { target: { id: s.target.id, url: s.target.url }, mode: 'REVEAL（已获 CPTF_ALLOW_REVEAL 授权）', storage };
  }
  // v2 默认脱敏：只给 key 名 + 值长度 + sha256 前 12 位，不出明文
  const crypto = require('crypto');
  const redactVal = (v) => {
    const str = String(v);
    return { len: str.length, sha256_12: crypto.createHash('sha256').update(str).digest('hex').slice(0, 12) };
  };
  const redactObj = (obj) => Object.fromEntries(Object.entries(obj || {}).map(([k, v]) => [k, redactVal(v)]));
  const cookies = {};
  String(storage.cookies || '').split(';').map(x => x.trim()).filter(Boolean).forEach(pair => {
    const idx = pair.indexOf('=');
    if (idx > 0) cookies[pair.slice(0, idx)] = redactVal(pair.slice(idx + 1));
  });
  return {
    target: { id: s.target.id, url: s.target.url },
    mode: 'redacted（data_redline 默认；确需明文须 CPTF_ALLOW_REVEAL=1 且 reveal=true）',
    storage: { cookies, localStorage: redactObj(storage.localStorage), sessionStorage: redactObj(storage.sessionStorage) },
  };
}

async function toolObserveStart(args) {
  // 开启事件订阅：Network（请求/响应/WS帧）+ Runtime console + 可选 Fetch 拦截
  const s = await getSession(args.target_id);
  await s.command('Network.enable');
  await s.command('Runtime.enable');
  if (args.fetch_intercept) {
    await s.command('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
  }
  return { target: { id: s.target.id, url: s.target.url }, observing: true,
           note: '事件进入缓冲（上限1000条），用 cdp_events 收割；Fetch 拦截模式下需 cdp_fetch_continue 放行' };
}

async function toolFetchContinue(args) {
  const s = await getSession(args.target_id);
  const events = s.events.filter(e => e.method === 'Fetch.requestPaused' && e.params.requestId);
  const last = events[events.length - 1];
  if (!last) return { continued: false, note: '无待放行请求' };
  await s.command('Fetch.continueRequest', { requestId: last.params.requestId });
  return { continued: true, requestId: last.params.requestId, url: last.params.url };
}

async function toolEvents(args) {
  const s = await getSession(args.target_id, { requireScope: false });
  const limit = Math.min(args.limit || 100, 500);
  const out = s.events.slice(-limit);
  if (args.clear !== false) s.events = [];
  return { target: { id: s.target.id, url: s.target.url }, events: out, dropped_overflow: s.dropped };
}

async function toolClose(args) {
  const targets = await listTargets();
  const t = targets.find(x => x.id === args.target_id);
  if (t && sessions.has(t.id)) { sessions.get(t.id).close(); sessions.delete(t.id); }
  return { closed: true, target_id: args.target_id };
}

// ---------- MCP 工具清单 ----------
const TOOLS = [
  { name: 'cdp_list_targets', description: '枚举可调试目标并标注 in_scope（scope 白名单匹配结果）',
    inputSchema: { type: 'object', properties: {} } },
  { name: 'cdp_evaluate', description: '在目标页面执行 JS（持久连接，hook 注入后持续生效）。目标必须在 scope 内',
    inputSchema: { type: 'object', properties: {
      expression: { type: 'string' }, target_id: { type: 'string' }, timeout_ms: { type: 'number' } },
      required: ['expression'] } },
  { name: 'cdp_navigate', description: '导航目标页面（目的地同样受 scope 白名单约束）',
    inputSchema: { type: 'object', properties: { url: { type: 'string' }, target_id: { type: 'string' } }, required: ['url'] } },
  { name: 'cdp_screenshot', description: '截图保存 PNG（路径锁定 CPTF_AUDIT_DIR 内）',
    inputSchema: { type: 'object', properties: { out_path: { type: 'string', description: '仅文件名，目录强制为 AUDIT_DIR' }, target_id: { type: 'string' } } } },
  { name: 'cdp_list_storage', description: '提取 cookies/localStorage/sessionStorage。默认脱敏（key+长度+哈希），明文需 CPTF_ALLOW_REVEAL=1 + reveal=true',
    inputSchema: { type: 'object', properties: { target_id: { type: 'string' }, reveal: { type: 'boolean' } } } },
  { name: 'cdp_observe_start', description: '开启事件订阅：Network 请求/响应/WS帧 + console；fetch_intercept=true 时启用 Fetch 请求拦截',
    inputSchema: { type: 'object', properties: { target_id: { type: 'string' }, fetch_intercept: { type: 'boolean' } } } },
  { name: 'cdp_events', description: '收割事件缓冲（请求日志/console/WS帧，默认读后清空，上限500条/次）',
    inputSchema: { type: 'object', properties: { target_id: { type: 'string' }, clear: { type: 'boolean' }, limit: { type: 'number' } } } },
  { name: 'cdp_fetch_continue', description: 'Fetch 拦截模式下放行最近一个被暂停的请求',
    inputSchema: { type: 'object', properties: { target_id: { type: 'string' } } } },
  { name: 'cdp_close', description: '关闭与目标的持久连接（测试结束调用）',
    inputSchema: { type: 'object', properties: { target_id: { type: 'string' } }, required: ['target_id'] } },
];

const DISPATCH = {
  cdp_list_targets: toolListTargets, cdp_evaluate: toolEvaluate, cdp_navigate: toolNavigate,
  cdp_screenshot: toolScreenshot, cdp_list_storage: toolListStorage,
  cdp_observe_start: toolObserveStart, cdp_events: toolEvents,
  cdp_fetch_continue: toolFetchContinue, cdp_close: toolClose,
};

// ---------- MCP stdio 框架 ----------
function send(msg) { process.stdout.write(JSON.stringify(msg) + '\n'); }

async function handle(req) {
  if (req.method === 'initialize') {
    return { protocolVersion: req.protocolVersion || '2024-11-05',
             capabilities: { tools: {} },
             serverInfo: { name: 'cptf-cdp', version: '2.0.0' } };
  }
  if ((req.method || '').startsWith('notifications/')) return null;
  if (req.method === 'ping') return {};
  if (req.method === 'tools/list') return { tools: TOOLS };
  if (req.method === 'tools/call') {
    const { name, arguments: args } = req.params || {};
    if (!DISPATCH[name]) throw new RpcError(-32601, `未知工具: ${name}`);
    const result = await DISPATCH[name](args || {});
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  }
  throw new RpcError(-32601, `未知方法: ${req.method}`);
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    let req;
    try { req = JSON.parse(line); } catch (e) { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
    handle(req).then(result => {
      if (result !== null) send({ jsonrpc: '2.0', id: req.id, result });
    }).catch(err => {
      send({ jsonrpc: '2.0', id: req.id, error: { code: err.code || -32603, message: String(err.message || err) } });
    });
  }
});
process.stdin.on('end', () => { for (const s of sessions.values()) s.close(); process.exit(0); });
process.stderr.write(`[cptf-cdp] v2.0.0 listening on stdio, CDP ${CDP_HOST}:${CDP_PORT}, scope=${SCOPE_PREFIXES.length ? SCOPE_PREFIXES.join(',') : '(未配置-需显式target_id)'}, audit_dir=${AUDIT_DIR}\n`);
