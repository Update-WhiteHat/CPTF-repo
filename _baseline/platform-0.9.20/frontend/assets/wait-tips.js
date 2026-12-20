/* CPTF 等待态 / 实时挖掘面组件
 * 设计约束（避免影响既有功能）：
 *  1. 完全自包含：不引用 app.js 里的任何全局函数或常量，IIFE 内部自带 esc / 格式化 / 事件解析；
 *  2. 只导出纯渲染函数，不改写任何 DOM 事件绑定、不覆盖任何既有全局名；
 *  3. 唯一的 DOM 行为是轮播定时器，全程 try/catch，异常绝不冒泡到业务代码；
 *  4. 可在 Node 里直接 require 做单测（document 不存在时不会启动定时器）。
 * 浏览器：window.cptfWaitHtml / cptfScopeHtml / cptfLiveFlowHtml / cptfTodoTips / startCptfWaitTicker
 */
(function (root) {
  "use strict";

  var ESC = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"};
  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) { return ESC[c]; });
  }
  function shortNum(n) {
    n = Number(n) || 0;
    if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + "k";
    return String(Math.round(n));
  }
  function fmtTime(iso) {
    if (!iso) return "";
    var s = String(iso);
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(s) && !/[zZ]|[+-]\d{2}:?\d{2}$/.test(s)) s += "Z";
    var d = new Date(s);
    if (isNaN(d.getTime())) return s.replace("T", " ").slice(0, 19);
    function p(n) { return String(n).padStart(2, "0"); }
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate())
      + " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }
  function compactArgs(args) {
    try {
      var s = JSON.stringify(args || {});
      return s.length > 150 ? s.slice(0, 150) + "…" : s;
    } catch (e) { return ""; }
  }

  var PHASES = {phase_0: "合规确认", phase_1: "资产侦察", phase_2: "静态审计",
                phase_3: "动态验证", phase_4: "证据闭环", phase_5: "知识沉淀",
                auto_recon: "自动侦察"};
  var CHAINS = {sql: "SQL 注入", ssrf: "SSRF", xxe: "XXE", command_execution: "命令执行",
                deserialization_jndi: "反序列化 / JNDI", ssti: "模板注入",
                upload_parser: "上传解析", second_stage_execution: "二段执行",
                "越权": "越权", race_condition: "竞争条件"};
  var LABELS = {
    reasoning: "推理", coverage: "覆盖更新", approval: "审批请求",
    approval_decision: "审批决定", guidance: "人工调教", chat: "模型对话",
    resume: "恢复执行", stop: "停止", pause: "暂停", rollback: "回滚",
    auto_queued: "挖掘已启动", auto_start: "挖掘开始", auto_paused: "自动暂停",
    llm_start: "模型思考", llm: "模型返回", tool_call: "命令下发", tool_result: "命令结果",
    intent: "当前意图", intent_mapped: "意图映射", fact: "事实记录", evidence: "证据落盘",
    finding: "发现", finding_verify: "发现复核", hypothesis: "假设", hypothesis_update: "假设更新",
    todolist: "验证链待办", context_rotated: "上下文轮换", artifacts: "产物落点",
    lane_done: "分组收兵", lane_blocked: "分组阻塞", model_switched: "模型切换",
    skill: "技能执行", error: "异常", toolchain: "工具链", auto_approve: "全放行"
  };

  /* 静态池：WAF 绕过思路 / 渗透技巧 / 段子。只讲方法学与流程，不放具体攻击载荷。 */
  var TIPS = [
    {tag: "WAF", text: "绕 WAF 先分清拦的是参数键、参数值还是路径：定位规则层，再决定改编码还是换入口，别一上来堆 payload。"},
    {tag: "WAF", text: "遇到 403 别急着判死：换请求方法、改 Content-Type、走静态资源路径，先区分网关规则与应用鉴权。"},
    {tag: "WAF", text: "同一次请求换个 UA、换个出口 IP 再跑一遍，能过滤掉大半 CDN 缓存造成的假象与误报。"},
    {tag: "WAF", text: "WAF 只看它解析得到的那一份数据：先确认它按哪种 Content-Type 解析，再谈编码差异。"},
    {tag: "技巧", text: "越权验证永远备 A/B 两套账号：只换对象 ID、不换 token，响应差异才有说服力。"},
    {tag: "技巧", text: "SSRF 先找稳定回显或 OOB 通道，再谈内网；没有外带时，可复现的时间差也是证据。"},
    {tag: "技巧", text: "复现前先原样存 req/res，别在代理里改完才想起留证据——SRC 收录看的是可复现攻击链。"},
    {tag: "技巧", text: "把 HIT 拆成三件事：可复现攻击链、可证明危害、scope 内 POC。缺一条先补，别提交凑数洞。"},
    {tag: "技巧", text: "假设表只留一条 VERIFYING 主线，MISS 不许顺延堆叠；连续两轮零进展就该换面。"},
    {tag: "技巧", text: "二进制审计先看调用方与权限边界，再盯函数实现；提权洞常卡在「谁可以调」，而不是「怎么实现」。"},
    {tag: "技巧", text: "接口枚举先比参数集合差异，再试越权；枚举本身不是漏洞，差异才是线索。"},
    {tag: "技巧", text: "看到 High IL / SYSTEM 的 whoami 先别兴奋，回头确认是谁拉起的进程、是否依赖用户交互。"},
    {tag: "段子", text: "安全人三大错觉：这个应该没洞、日志应该没删、今晚应该能早睡。"},
    {tag: "段子", text: "WAF：我今天一定拦住。攻击者：我今天就换个编码。"},
    {tag: "段子", text: "挖洞两分钟，写报告两小时，复盘一整天，评级一条「信息」。"},
    {tag: "段子", text: "最稳定的 0day 叫「默认口令」，最不稳定的组件叫「我本地是好的」。"},
    {tag: "段子", text: "agent：我已深度思考。你：证据呢？agent：……那我再思考一轮。"}
  ];

  /* 把当前任务的真实状态翻译成「当前待办」，与静态池混合轮播。 */
  function todoTips(detail) {
    if (!detail) return [];
    var out = [];
    try {
      var cov = detail.coverage || {};
      var open = Object.keys(cov).filter(function (k) {
        return ["未覆盖", "无入口", "TODO", "VERIFYING", "OOB-PARTIAL"].indexOf((cov[k] || {}).state) >= 0;
      });
      if (open.length) {
        out.push({tag: "待办", text: "还有 " + open.length + " 条覆盖链没闭环："
          + open.slice(0, 3).map(function (k) { return CHAINS[k] || k; }).join("、") + "。"});
      }
      var approvals = (Array.isArray(detail.approvals) ? detail.approvals : [])
        .filter(function (a) { return a && a.decision === "pending"; });
      if (approvals.length) {
        out.push({tag: "待办", text: "有 " + approvals.length + " 个危险动作等你审批："
          + (approvals[0].tool_name || "未命名") + "。"});
      }
      var findings = (Array.isArray(detail.findings) ? detail.findings : [])
        .filter(function (f) { return f && (f.status === "draft" || f.status === "poc"); });
      if (findings.length) {
        out.push({tag: "待办", text: findings.length + " 条发现还停在草稿/待复现，补可复现链 + 危害证明才算 HIT。"});
      }
      if (detail.status === "paused") out.push({tag: "待办", text: "执行已暂停，进度都在；点「继续挖掘」接着跑。"});
      if (detail.status === "blocked") out.push({tag: "待办", text: "当前卡在审批：放行或拒绝一个动作，agent 才会继续下一轮。"});
      if (detail.status === "stopped") out.push({tag: "状态", text: "已停止，按钮回到初始态；重新点「启动自动挖掘」从已落盘的事件续跑。"});
      if (detail.budget_used) {
        out.push({tag: "进度", text: "本轮已用 " + shortNum(detail.budget_used) + " tok，步骤 #"
          + (detail.event_seq || 0) + "，事件都落库了，随时可回滚。"});
      }
      // 从已 HIT / reproduced 的项目里提炼真实小贴士（不是编的段子）。
      var hit = (Array.isArray(detail.findings) ? detail.findings : []).filter(function (f) {
        return f && (f.status === "reproduced" || f.status === "accepted");
      });
      if (hit.length) {
        out.push({tag: "战果", text: "已复现 " + hit[0].id + "：" + String(hit[0].title || "").slice(0, 80)
          + "。收口靠 proof/shot/burp 物证，不靠自述。"});
      }
      var hitChains = Object.keys(cov).filter(function (k) { return (cov[k] || {}).state === "HIT"; });
      if (hitChains.length) {
        out.push({tag: "战果", text: "覆盖链 " + hitChains.map(function (k) {
          return CHAINS[k] || k;
        }).join("、") + " 已 HIT；HIT 后允许收兵，扩面另开意图。"});
      }
      // 从最近事件里提炼「可测试面」——真实走过的工具/路径，不给挖洞指令。
      var evs = sortedEvents(detail);
      var probes = evs.filter(function (e) { return e.kind === "tool_call"; }).slice(-3);
      if (probes.length) {
        out.push({tag: "实战", text: "最近走过：" + probes.map(function (e) {
          return e.step;
        }).join(" → ") + "，证据都落事件流，可回滚。"});
      }
    } catch (e) { /* 状态解析异常不影响轮播 */ }
    return out;
  }

  /* 统一等待态：一个旋转标记 + 状态标签 + 轮播中的安全小贴士。
     opts: {label, tips, compact}；compact 用于挤在已有的思考步骤里。 */
  function waitHtml(opts) {
    opts = opts || {};
    var extra = (opts.tips || []).map(function (t) {
      return typeof t === "string" ? {tag: "待办", text: t} : t;
    }).filter(function (t) { return t && t.text; });
    var pool = TIPS.concat(extra);
    var first = pool[Math.floor(Math.random() * pool.length)] || {tag: "提示", text: "执行中…"};
    var cls = "cptf-wait" + (opts.compact ? " cptf-wait-compact" : "");
    return '<div class="' + cls + '" data-cptf-wait="' + esc(JSON.stringify(pool)) + '" data-cptf-wait-idx="0">'
      + '<span class="cptf-wait-orbit" aria-hidden="true"><i></i></span>'
      + (opts.compact ? "" : '<span class="cptf-wait-label">' + esc(opts.label || "执行中") + '</span>')
      + '<span class="cptf-wait-tip">'
      + '<span class="cptf-wait-tag">' + esc(first.tag) + '</span>'
      + '<span class="cptf-wait-text">' + esc(first.text) + '</span>'
      + '</span></div>';
  }

  /* 轮播定时器：单一全局定时器，遍历所有 [data-cptf-wait]；纯装饰，出错静默。 */
  function startTicker() {
    try {
      if (!root || root.__cptfWaitTicker) return true;
      if (typeof document === "undefined" || typeof setInterval === "undefined") return false;
      root.__cptfWaitTicker = setInterval(function () {
        try {
          var nodes = document.querySelectorAll("[data-cptf-wait]");
          for (var i = 0; i < nodes.length; i++) {
            var node = nodes[i], pool;
            // 鼠标悬浮时暂停轮播，移开后从停住的那条继续（不跳、不重置）。
            if (node.matches && node.matches(":hover")) continue;
            try { pool = JSON.parse(node.getAttribute("data-cptf-wait") || "[]"); }
            catch (e) { continue; }
            if (!pool || !pool.length) continue;
            var idx = (Number(node.getAttribute("data-cptf-wait-idx") || 0) + 1) % pool.length;
            node.setAttribute("data-cptf-wait-idx", String(idx));
            var tip = pool[idx] || {}, tag = node.querySelector(".cptf-wait-tag"),
                text = node.querySelector(".cptf-wait-text");
            if (tag) tag.textContent = tip.tag || "提示";
            if (text) text.textContent = tip.text || "";
            // 只换文字，不强制回流/翻转动画：否则过程面板会跟着抽搐，滑条也拉不住。
          }
        } catch (e) { /* 轮播异常绝不影响业务 */ }
      }, 3600);
      return true;
    } catch (e) { return false; }
  }

  function sortedEvents(detail) {
    var raw = (detail && detail.events) || [];
    return (Array.isArray(raw) ? raw : []).filter(function (e) {
      return e && typeof e === "object";
    }).slice().sort(function (a, b) {
      return (Number(a.seq) || 0) - (Number(b.seq) || 0);
    });
  }
  function lastOf(events, kinds) {
    for (var i = events.length - 1; i >= 0; i--) {
      if (kinds.indexOf(events[i].kind) >= 0) return events[i];
    }
    return null;
  }
  function payloadText(p, keys) {
    p = p || {};
    for (var i = 0; i < keys.length; i++) {
      if (p[keys[i]]) return String(p[keys[i]]);
    }
    return "";
  }

  /* 当前挖掘面：明确回答「现在针对哪些方面在挖洞」。 */
  function scopeHtml(detail, groups, running) {
    detail = detail || {};
    var events = sortedEvents(detail);
    var intent = lastOf(events, ["intent", "intent_mapped"]);
    var todo = lastOf(events, ["todolist"]);
    var hypothesis = lastOf(events, ["hypothesis", "hypothesis_update"]);
    var rotation = lastOf(events, ["context_rotated"]);
    var toolCalls = events.filter(function (e) { return e.kind === "tool_call"; }).slice(-4).reverse();
    var groupList = groups && Array.isArray(groups.groups) ? groups.groups
      : (Array.isArray(groups) ? groups : []);
    var activeLanes = groupList.filter(function (g) { return g && g.status === "running"; });
    var cov = detail.coverage || {};
    var covKeys = Object.keys(cov);

    var statusCls = detail.status === "running" ? "ok" : (detail.status === "blocked" ? "warn" : "");
    var head = '<div class="cptf-scope-head"><strong>当前挖掘面</strong>'
      + '<span class="badge ' + statusCls + '">' + esc(detail.status || "—") + '</span>'
      + '<span class="muted mini">' + esc(PHASES[detail.phase] || detail.phase || "—")
      + ' · 步骤 #' + (detail.event_seq || 0)
      + ' · ' + shortNum(detail.budget_used) + ' tok'
      + (rotation && (rotation.payload || {}).rotation
          ? ' · 第 ' + esc((rotation.payload || {}).rotation) + ' 次上下文轮换' : '')
      + '</span>'
      + (running ? '<span class="live-dot" title="实时刷新中"></span>' : '')
      + '</div>';

    var cells = [];
    cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">本轮意图</span>'
      + '<span class="cptf-scope-v">' + (intent
          ? esc(payloadText(intent.payload, ["objective", "note", "text", "intent"]) || intent.step || "—").slice(0, 220)
          : '<span class="muted mini">还没有派发意图</span>') + '</span>'
      + (intent ? '<span class="muted mini">链：' + esc(CHAINS[intent.step] || intent.step || "—") + '</span>' : '')
      + '</div>');
    cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">验证链待办</span>'
      + '<span class="cptf-scope-v">' + (todo
          ? esc(payloadText(todo.payload, ["note", "text", "objective"]) || "—").slice(0, 220)
          : '<span class="muted mini">暂无串行验证链</span>') + '</span></div>');
    cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">覆盖状态</span>'
      + '<span class="cptf-scope-v cptf-scope-chips">' + (covKeys.length
          ? covKeys.map(function (k) {
              var st = (cov[k] || {}).state || "未覆盖";
              var cls = st === "HIT" ? "hit" : (st === "MISS" ? "miss" : "verify");
              return '<span class="cptf-chip ' + cls + '">' + esc(CHAINS[k] || k) + ' · ' + esc(st) + '</span>';
            }).join("")
          : '<span class="muted mini">尚未落覆盖链</span>') + '</span></div>');
    cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">最近命令</span>'
      + '<span class="cptf-scope-v cptf-scope-cmds">' + (toolCalls.length
          ? toolCalls.map(function (e) {
              return '<code>' + esc(e.step || "tool") + '</code> <span class="muted mini">'
                + esc(compactArgs((e.payload || {}).arguments)) + '</span>';
            }).join("<br>")
          : '<span class="muted mini">尚未下发命令</span>') + '</span></div>');
    if (activeLanes.length) {
      cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">并发分组</span>'
        + '<span class="cptf-scope-v">' + activeLanes.map(function (g) {
            return esc(g.name || ("组 #" + g.id)) + '（' + esc((g.chains || []).join(" / ")) + '）';
          }).join("、") + '</span></div>');
    }
    if (hypothesis) {
      cells.push('<div class="cptf-scope-cell"><span class="cptf-scope-k">最新假设</span>'
        + '<span class="cptf-scope-v">' + esc(payloadText(hypothesis.payload,
            ["hypothesis", "note", "text", "statement"]) || hypothesis.step || "—").slice(0, 180)
        + '</span></div>');
    }
    var wait = running || detail.status === "blocked"
      ? waitHtml({label: "agent 正在执行", tips: todoTips(detail)})
      : "";
    return '<div class="cptf-scope">' + head
      + '<div class="cptf-scope-grid">' + cells.join("") + '</div>' + wait + '</div>';
  }

  /* 把事件流还原成「思考 / 命令 / 结果」步骤，独立于 app.js 的深度思考解析。 */
  function flowSteps(events) {
    var steps = [], cur = null;
    events.forEach(function (e) {
      var p = e.payload || {};
      if (e.kind === "llm_start") {
        cur = {stage: e.step || "worker", lane: p.lane || "", model: p.model || "",
               at: p.at || e.at || "", ms: 0, out: 0, tps: 0,
               thoughts: [], tools: [], done: false};
        steps.push(cur);
        return;
      }
      if (!cur) return;
      if (e.kind === "llm") {
        cur.done = true;
        cur.ms = Number(p.duration_ms) || 0;
        cur.out = Number(p.completion_tokens) || 0;
        cur.tps = Number(p.tokens_per_s) || 0;
      } else if (e.kind === "reasoning" || e.kind === "fact") {
        var t = String(p.thought || p.text || "").trim();
        if (t) cur.thoughts.push(t.slice(0, 260));
      } else if (e.kind === "tool_call") {
        cur.tools.push({name: e.step || "tool", args: p.arguments || {}, ok: p.ok, result: ""});
      } else if (e.kind === "tool_result") {
        if (cur.tools.length) {
          var last = cur.tools[cur.tools.length - 1];
          last.result = Object.keys(p).filter(function (k) {
            return ["arguments", "ok"].indexOf(k) < 0;
          }).map(function (k) {
            return k + "=" + (typeof p[k] === "object" ? JSON.stringify(p[k]) : p[k]);
          }).join(" · ").slice(0, 220);
        }
      }
    });
    return steps;
  }

  function stepHtml(step, running) {
    var meta = step.done
      ? (step.ms / 1000).toFixed(1) + "s · 输出 " + step.out + " tok · " + step.tps + " tok/s"
      : '<span class="tick" data-tick="' + esc(step.at) + '">执行中…</span>';
    var why = step.thoughts.length
      ? '<div class="cptf-flow-why">' + step.thoughts.map(function (t) {
          return "<p>" + esc(t) + "</p>";
        }).join("") + '</div>' : "";
    var tools = step.tools.length
      ? step.tools.map(function (t) {
          return '<details class="cptf-flow-cmd"' + (running && !step.done ? " open" : "") + '>'
            + '<summary><code>' + esc(t.name) + '</code>'
            + (t.ok === false ? '<span class="tag bad">被拒</span>' : '<span class="tag ok">已执行</span>')
            + '<span class="muted mini">' + esc(compactArgs(t.args)) + '</span></summary>'
            + (t.result ? '<div class="cptf-flow-cmd-body">' + esc(t.result) + '</div>' : '')
            + '</details>';
        }).join("") : "";
    return '<div class="cptf-flow-step"><div class="cptf-flow-head">'
      + '<span class="cptf-flow-stage">' + (step.stage === "planner" ? "规划" : "执行") + '</span>'
      + (step.lane ? '<span class="lane-tag">' + esc(step.lane) + '</span>' : '')
      + '<span class="muted mini">' + meta + '</span></div>' + why + tools + '</div>';
  }

  function eventNote(e) {
    var p = e.payload || {};
    if (e.kind === "tool_call") return (e.step || "") + " " + compactArgs(p.arguments);
    if (e.kind === "llm") return (p.duration_ms || 0) + "ms · 输出 " + (p.completion_tokens || 0) + " tok";
    if (e.kind === "reasoning" || e.kind === "fact") return String(p.thought || p.text || "").slice(0, 180);
    if (e.kind === "intent") return payloadText(p, ["objective", "note", "text"]).slice(0, 180);
    if (e.kind === "todolist") return payloadText(p, ["note", "text"]).slice(0, 180);
    if (e.kind === "auto_queued") return p.note || "已启动";
    return payloadText(p, ["note", "reason", "state", "brief"]) || e.step || LABELS[e.kind] || e.kind;
  }

  /* 完整实时面板：当前挖掘面 + 最近思考/命令 + 事件轨。 */
  function liveFlowHtml(detail, groups, running) {
    detail = detail || {};
    var events = sortedEvents(detail);
    var steps = flowSteps(events).slice(-5).reverse();
    var cards = steps.length
      ? steps.map(function (s) { return stepHtml(s, running); }).join("")
      : '<p class="muted mini">' + (running
          ? '已启动，等待首个思考 / 命令事件（模型首轮通常 30–90 秒）…'
          : '还没有自动挖掘过程记录，点「启动自动挖掘」即可开始。') + '</p>';
    var rail = events.slice(-14).reverse().map(function (e) {
      return '<div class="cptf-flow-row"><span class="cptf-flow-seq">#' + esc(e.seq) + '</span>'
        + '<span class="cptf-flow-kind">' + esc(LABELS[e.kind] || e.kind) + '</span>'
        + '<span class="cptf-flow-note">' + esc(String(eventNote(e) || "").slice(0, 180)) + '</span>'
        + '<span class="muted mini">' + esc(fmtTime(e.at)) + '</span></div>';
    }).join("");
    var wait = running
      ? waitHtml({label: "等待模型返回", tips: todoTips(detail), compact: true})
      : "";
    return scopeHtml(detail, groups, running)
      + '<div class="cptf-flow"><div class="cptf-flow-title">思考 / 命令执行过程'
      + '<span class="muted mini">' + events.length + ' 条事件</span></div>'
      + '<div class="cptf-flow-steps">' + cards + wait + '</div>'
      + '<div class="cptf-flow-rail"><div class="cptf-flow-rail-head">事件轨（最近 14 条）</div>'
      + (rail || '<p class="muted mini">暂无事件</p>') + '</div></div>';
  }

  var API = {
    CPTF_WAIT_TIPS: TIPS,
    cptfTodoTips: todoTips,
    cptfWaitHtml: waitHtml,
    cptfScopeHtml: scopeHtml,
    cptfLiveFlowHtml: liveFlowHtml,
    startCptfWaitTicker: startTicker,
    _test: {esc: esc, sortedEvents: sortedEvents, flowSteps: flowSteps,
            eventNote: eventNote, shortNum: shortNum, fmtTime: fmtTime}
  };
  if (typeof module !== "undefined" && module.exports) module.exports = API;
  if (root) {
    Object.keys(API).forEach(function (k) { root[k] = API[k]; });
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", startTicker);
    } else {
      startTicker();
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : null));
