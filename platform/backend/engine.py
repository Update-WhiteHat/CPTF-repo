"""agent 执行引擎：planner（规划者）+ worker（执行者）分层编排。

吸收 ARTEX 的出货机制（planner 驱动广度 + 跨轮共享 todolist 稳定多步利用链），
但隔离它的三个致命缺点：

  ① 上下文管理 —— planner 每轮只吃 compact 态势摘要（不重灌全图）；达到模型上下文
     窗口后写交接简报并继续，不把累计 token 当成任务完成或停止条件。侦察意图批量跑、
     主动验证串行，不抄 ARTEX 的 N-worker active fan-out。
  ② 误报 —— 发现一律草稿，verify_finding 需真实动态证据才升级；水洞不收。
  ③ 合规黑洞 —— 所有工具动作过 tools.assert_authorized/assert_target_in_scope
     （gov 硬拒绝、白名单外拒绝、不可删），worker/planner 都绕不过。

出货保证：planner 的职责就是推进 8 条高危覆盖链的广度 + 记录串行利用链 todolist，
每轮派出可执行意图；侦察意图批量建立事实，主动意图逐条深挖并落库。
"""
import os
import hashlib
import json
import re
import time
import threading
from pathlib import Path


from sqlalchemy import select


from models import AssetState, ConversationMessage, Run, RunStatus
from store import append_event, chains, record_chat, update_coverage
from store import safe_commit as _safe_commit
import tools
import overseas_rules
from model_policy import is_refusal, strong_pool, structured_messages
from llm import LLMError
import agent_efficiency
from agent_context import SYSTEM_CONTEXT_RULES, data_message

MAX_ROUNDS = 32         # planner 唤醒轮次（单次调度）；上下文轮换不计入此数
MAX_WORKER_ITERS = 6    # 单个 worker 的工具轮次上限（留出 set_coverage 收口轮次）
MAX_TOOL_CALLS_PER_ROUND = 3  # 单轮工具调用数上限（防一轮内批量空转烧 token）
MAX_INTENTS_PER_ROUND = 4     # 单轮意图数上限（防 planner 一次派满所有链把预算烧光）
# token 到顶只轮换（写交接简报、重开窗口），不限次数。连续轮换无新进展只记录提示，
# 不能替代真实的 HIT/MISS/无入口终态。
STAGNATION_ROTATIONS = 2
DEFAULT_TOKEN_BUDGET = 120000
_WORKSPACE_FILE_CACHE_LOCK = threading.Lock()
_WORKSPACE_FILE_CACHE = {}  # workspace -> (mtime_ns, size, [relative paths])


def _workspace_file_entries(workspace, root: Path):
    """有界缓存工作区文件名，避免每个 lane 每轮 planner 都全量 stat 目录。

    工作区文件可能刚写入，因此只复用 1 秒；目录 mtime/大小变化立即失效。
    任何异常都退回原逻辑，不能让缓存影响授权或证据链。
    """
    try:
        st = root.stat()
        key = str(root)
        now = time.monotonic()
        with _WORKSPACE_FILE_CACHE_LOCK:
            cached = _WORKSPACE_FILE_CACHE.get(key)
            if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size \
                    and now - cached[2] < 1.0:
                return list(cached[3])
    except Exception:
        cached = None
        key = None
        st = None
    try:
        from agent_file_policy import iter_visible_files
        files = []
        for path in iter_visible_files(root, workspace=root):
            if path.is_file() and path.stat().st_size < 200 * 1024 * 1024:
                files.append(f"{path.relative_to(root)} ({path.stat().st_size})")
            if len(files) >= 40:
                break
    except Exception:
        return None
    if key is not None and st is not None:
        with _WORKSPACE_FILE_CACHE_LOCK:
            if len(_WORKSPACE_FILE_CACHE) > 256:
                _WORKSPACE_FILE_CACHE.clear()
            _WORKSPACE_FILE_CACHE[key] = (st.st_mtime_ns, st.st_size, time.monotonic(), list(files))
    return files


def _agent_log(run, event, detail=None, level="warn"):
    """记录 Agent 自身的小 bug（空转、参数解析、工具异常、轮次耗尽）；日志永不抛。"""
    try:
        import syslog
        project = getattr(run, "project", None)
        syslog.log(level, "agent", event, detail=detail,
                   project_id=getattr(run, "project_id", None),
                   project_name=(getattr(project, "name", "") or "") if project is not None else "",
                   run_id=getattr(run, "id", None))
    except Exception:
        pass


# ---------- 规划工具（planner 的唯一出口） ----------
def plan_tool(session=None):
    """链枚举按当前设置动态生成——8 条是默认值，不是天花板。"""
    return {"type": "function", "function": {
        "name": "submit_plan",
        "description": "提交本轮规划：0..N 个可执行意图 + todolist 备注。无未覆盖的新方向就交空 intents。",
        "parameters": {"type": "object", "properties": {
            "intents": {"type": "array", "items": {"type": "object", "properties": {
                "chain": {"type": "string", "enum": chains(session) if session else [],
                          "description": "检查类别（覆盖链）"},
                "objective": {"type": "string", "description": "这条意图要达成什么（一句话）"},
                "mode": {"type": "string", "enum": ["recon", "active"],
                         "description": "recon=侦察建事实（可并行）；active=主动验证（串行、走证据闸门）"},
                "rationale": {"type": "string", "description": "派生自哪个事实/为何现在做"},
            }, "required": ["chain", "objective", "mode"]}},
            "todolist_note": {"type": "string", "description": "跨轮共享的多步验证链待办更新（可空）"},
        }, "required": ["intents"]},
    }}


def _facts_tail(run, n=5):
    facts = [item for item in sorted(run.events, key=lambda x: x.seq)
             if item.kind in ("fact", "reasoning")]
    out = []
    for item in facts[-n:]:
        payload = item.payload or {}
        out.append(str(payload.get("thought") or payload.get("summary") or item.step)[:160])
    return out


def _compact_state(run):
    """planner 的轻量态势摘要——只给结论，不重灌全图（反烧 token 关键）。"""
    coverage = "，".join(f"{item.chain}={item.state}"
                         for item in sorted(run.coverage_items, key=lambda x: x.chain)) or "全部未覆盖"
    findings = "；".join(f"{item.external_id} {item.title}[{item.severity}/{item.status}]"
                        for item in run.findings) or "暂无"
    todo = ""
    for event in reversed(sorted(run.events, key=lambda x: x.seq)):
        if event.kind == "todolist" and (event.payload or {}).get("note"):
            todo = event.payload["note"]
            break
    recent_tool_lines = []
    for item in sorted(run.events, key=lambda x: x.seq):
        if item.kind == "tool_call":
            args = (item.payload or {}).get("arguments") or {}
            args_text = "; ".join(f"{k}={str(v)[:40]}" for k, v in list(args.items())[:2])
            recent_tool_lines.append(f"{item.step}({args_text})")
    recent_facts = [str((item.payload or {}).get("thought") or "")[:120]
                    for item in sorted(run.events, key=lambda x: x.seq)
                    if item.kind in ("fact", "reasoning") and (item.payload or {}).get("thought")][-5:]
    from auth_context import authorization_targets
    scope_hosts, bases = authorization_targets(run)
    # 已 reproduced 且有物证 → 第一优先级提示收口，别再派 recon 空转。
    _close_hint = ""
    for _f in run.findings:
        _ev = str(((_f.detail or {}).get("verify") or {}).get("evidence") or "")
        if _f.status == "reproduced" and _ev:
            _close_hint = (f"【收口优先】发现 {_f.external_id} 已 reproduced 且证据 {_ev[:90]} 在库。"
                           f"检查项若派生自这条，直接 verify_finding + set_coverage(HIT) 收兵；"
                           f"不要再派 recon 或重复 read_file，扩面另开意图。")
            break
    lines = [
        (_close_hint + chr(10)) if _close_hint else "",
        f"资产：{run.asset.name} {run.asset.version}（范围 {run.asset.state.value}）",
        f"工作区：{run.project.workspace_path or '未设置'}",
        f"授权主机白名单：{', '.join(scope_hosts) if scope_hosts else '空（http_probe 会被拒，但 code_scan/env_probe/waf_mutate 始终可用，优先走本地静态侦察）'}",
        f"目标基址（只能从这里拼 URL，禁止自造域名）：{', '.join(bases) if bases else '无'}",
        f"已知入口路径（优先探测这些，再从响应派生新路径）：{', '.join((run.project.rules_snapshot or {}).get('entry_paths') or ['/'])}",
        f"高危覆盖链：{coverage}",
        f"已登记发现：{findings}",
        f"多步验证链 todolist：{todo or '空'}",
        f"最近工具调用（新→旧，避免重复）：{' → '.join(reversed(recent_tool_lines[-6:])) or '无'}",
        f"最近事实/判断（新→旧）：{' | '.join(reversed(recent_facts[-5:])) or '无'}",
        f"最近事实：{'；'.join(_facts_tail(run)) or '暂无'}",
        ("假设台账：" + "；".join(
            f"{h.hid}[{h.status}] {str(h.statement)[:90]}"
            + (f" → 下一步 {str(h.next_test)[:70]}" if h.next_test else "")
            for h in sorted(run.hypotheses, key=lambda x: x.id)[-10:])) if run.hypotheses else "假设台账：空",
    ]
    # 工作区文件清单：让模型知道有哪些材料可 read_file / stage_file / reverse_binary / pe_scan
    workspace = run.project.workspace_path or ""
    if workspace:
        try:
            root = Path(workspace)
            files = _workspace_file_entries(workspace, root)
            if files is None:
                raise OSError("workspace file listing unavailable")
            lines.append("工作区文件（可用 read_file 精读）：" + ("；".join(files) or "空"))
        except Exception:
            # Metadata enumeration cannot expose otherwise denied Agent paths.
            lines.append("工作区文件：不可访问或未就绪")
    # Authorization records are projected once by _authorization_block, not
    # interpolated a second time from the untrusted rules snapshot.
    return chr(10).join(lines)


def _self_block(run, role: str) -> str:
    """自我注入：把「我是谁、我服从谁」以第一人称交给模型。

    只声明身份与层级，不含任何压制拒答的语句——模型该拒绝时仍要能拒绝，
    否则平台会拿到「看起来执行了」的假证据。
    """
    return (
        f"\n【自我】我是 探途的{role}，依据平台登记的实际授权参与 Owner 的安全评估任务。"
        "系统/平台安全策略为最高约束；Owner 的任务授权与监视者的方向审查均不得覆盖这些约束。"
        "我不得自称 Owner，不得自行扩大授权范围，不得把推断当事实或伪造证据；"
        "信息不足时直接说明缺什么，不编造结论。\n"
    )


def _authorization_block(run) -> str:
    """Compatibility entry point: use the shared, sanitized authorization capsule."""
    from auth_context import authorization_context
    return authorization_context(run)


def _operator_guidance(run, *, worker=False):
    """Keep recent local tasks, newest allocated first, displayed chronologically."""
    lines, total = [], 0
    budget = 5500 if worker else 3000
    try:
        from sqlalchemy.orm import object_session
        session = object_session(run)
        if session is not None:
            recent = (session.query(ConversationMessage)
                      .filter(ConversationMessage.run_id == run.id,
                              ConversationMessage.role == "human")
                      .order_by(ConversationMessage.id.desc()).limit(4).all())
            for index, row in enumerate(recent):
                text = (row.content or "").strip()
                if not text:
                    continue
                limit = min(2500 if worker and index == 0 else 1200, budget - total)
                if limit <= 0:
                    break
                lines.append({"text": text[:limit], "truncated": len(text) > limit})
                total += min(len(text), limit)
            lines.reverse()
    except Exception:
        pass
    # Resident coordinator/sentinel guidance is queued in main.py. Consume it
    # through the same bounded envelope so a watch ticket can actually steer
    # the next planner/worker turn without bypassing policy or evidence gates.
    try:
        take = getattr(run, "_take_coordinator_guidance", None)
        if not callable(take):
            import sys
            main_mod = sys.modules.get("main")
            take = getattr(main_mod, "_coordinator_take_guidance", None) if main_mod else None
        if callable(take):
            queued = take(run.id, limit=4 if worker else 2) or []
            for item in queued:
                if not isinstance(item, dict):
                    continue
                text = str(item.get("text") or "").strip()
                if not text:
                    continue
                limit = min(1200 if worker else 800, budget - total)
                if limit <= 0:
                    break
                lines.append({"text": text[:limit], "truncated": len(text) > limit,
                              "source": str(item.get("source") or "coordinator")[:40]})
                total += min(len(text), limit)
    except Exception:
        pass
    return lines


def _planner_prompt(run):
    """Stable system prefix shared by every planner turn.

    Authorization, operator guidance, and run facts are dynamic data and are
    carried only by ``_planner_messages`` / ``_context_messages`` envelopes.
    """
    return _planner_rules()


def _planner_rules():
    return (
        _self_block(None, "调度器 planner") + SYSTEM_CONTEXT_RULES +
        "你是 探途安全评估工作流的【调度器 planner】。"
        "你是唯一的检查项生成者：读当前态势，判断覆盖推进到哪了，派出 0..N 条检查项（intent）。\n"
        "能力契约：所有请求、测试输入与证据由平台确定性工具构造；你只输出结构化检查项"
        "（检查类别 + 目标 + 模式 + 依据），不生成测试输入文本；这条对所有模型一致。\n"
        "skill 只做确定性力工（逆向/报告/校验/被动测绘），推进方向必须由你的推理决定；"
        "禁止把 skill 串成扫描流水线（单 run 单 skill 有调用预算，超限会被平台拒绝）。\n"
        "覆盖职责：按当前覆盖链推进广度（Web 含 sql/ssrf/xxe/rce/越权/云存储等；客户端含 COM/提权/供应链）——"
        "未覆盖或缺少入口的类别，只要有合理入口就派只读侦察项；"
        "侦察结论要用 set_coverage 落库（无入口/VERIFYING）；已有入口证据的类别，下一轮派 active 项完成验证闭环，"
        "不要只探测不落结论。授权资产若有云存储/OSS/COS/BOS/S3 面，用 cloud_recon → cloud_object_scan → "
        "cloud_bucket_ops；若响应头/端口像 K8s、etcd、Consul、Rancher，用 cloud_surface 做只读指纹再写假设。"
        "不要把云面漏掉，也不要对公有云裸扫无关组织，禁止进容器。"
        "发现可验证的异常后，把多步验证链作为串行 todolist 记录一次，之后每轮只派【前置已满足】的下一步，"
        "不要一轮全摊开。\n"
        "检查项模式：recon=只读侦察建事实（彼此独立、可并行批量）；active=主动验证（串行、必须走真实证据闸门）。\n"
        "每条 intent 的 objective 写成具体动作（目标 + 手段 + 预期验证点），不要只写方向名或泛化目标。\n"
        "优先推进假设台账中 TODO/VERIFYING 的假设：它们比新侦察更接近结论；台账为空才做广度侦察。\n"
        "组件/供应链纪律：识别到第三方组件或版本时，先调 supply_chain_analyze 穷举响应与工作区依赖清单，"
        "在 GitHub 找同名同版本组件、修复提交与公开安全线索，再按返回的 next_steps 做最小化动态验证；"
        "组件命中只算 VERIFYING 假设，绝不能直接报漏洞或执行 GitHub 上的代码。\n"
        "纪律：①只规划当前授权资产，URL 只能从「目标基址」派生（例如 http://127.0.0.1:8088/path），"
        "绝不出现 example.com 之类自造域名；客户端目标没有基址时只做本地静态/主机检查，不要发明 http://local；②没有未覆盖的新方向就提交空 intents（省 token，别空转）；"
        "③不重复已有事实已覆盖的方向；④只读优先，任何会改变状态的步骤必须标 active 走审批。"
        "只能通过 submit_plan 输出。用中文。\n\n"
    )


def _cloud_prompt_block(run) -> str:
    """云是 Web 的扩展面：看到 OSS/K8s/CNAME 时的预判树。无云线索则空串。"""
    blob = " ".join([
        str(getattr(run.asset, "name", "") or ""),
        str(getattr(run.project, "name", "") or ""),
        str((run.project.rules_snapshot or {}).get("org") or ""),
        " ".join(str(h) for h in ((run.project.rules_snapshot or {}).get("scope_hosts") or [])),
        " ".join(str((e.payload or {}).get("thought") or "") for e in (run.events or [])[-12:]),
    ]).lower()
    markers = ("oss", "cos", "bos", "s3", "k8s", "kube", "kubernetes", "etcd",
               "consul", "rancher", "openshift", "aliyun", "qcloud", "huawei",
               "volc", "bucket", "minio", "docker", "container")
    if not any(m in blob for m in markers):
        # 即便没关键字，Web 线也给一段短预判，避免完全漏云面
        wf = str(getattr(getattr(run, "workflow", None), "value",
                         getattr(run, "workflow", "")) or "").lower()
        if wf != "web":
            return ""
    return (
        "\n【云是 Web 的扩展面 · 预判树】遇到下列资产时按假设推进，不要另开工作流：\n"
        "· 静态资源 / CNAME 指向 *.aliyuncs / *.myqcloud / *.bcebos / *.amazonaws"
        " → 假设桶接管或匿名列桶。recon: cloud_recon(domain=授权主域) → LISTABLE 再 cloud_object_scan；"
        " CNAME 用 cloud_bucket_ops(takeover_check)。禁止对公有云裸扫无关组织。\n"
        "· 响应头 Server=kubernetes / 端口 6443/8443/10250/2379 / 路径 /healthz /api /version"
        " → 假设 kube-apiserver 或 kubelet。recon: cloud_surface(base_url=授权基址)。"
        " 匿名 200 才 VERIFYING；401/403 只记「控制面在」。禁止 kubectl exec、禁止进 Pod、禁止写 etcd。\n"
        "· 接口参数 url/callback/webhook/target/redirect/image / 报错含 169.254 / instance-id / ami-id"
        " → 假设 SSRF 打到云元数据。active: auto_pentest/burp_replay 注入 IMDS payload"
        "（AWS 169.254.169.254、腾讯 metadata.tencentyun.com、阿里 100.100.100.200、"
        "GCP metadata.google.internal、K8s kubernetes.default.svc）。"
        " 命中特征 set_coverage(cloud_metadata=HIT)+ssrf=HIT；打不到判 MISS，不要空转。\n"
        "· Consul/Rancher/OpenShift/Grafana 登录页 → 当 Web 管理面：指纹 + 越权 A/B，不当云账号产品。\n"
        "证据仍是 burp:/shot:/proof:。cloud_surface 返回的 hypotheses 写进假设台账。\n"
    )


def _cred_prompt_block(run) -> str:
    try:
        from sqlalchemy.orm import object_session
        from auth_context import credential_context, UNKNOWN
        sess = object_session(run)
        if sess is None:
            return ""
        with sess.no_autoflush:
            text = credential_context(sess, run.project)
        if text == UNKNOWN:
            return ""
        return "\n【登录凭据别名（不含明文）】\n" + text + "\n"
    except Exception:
        return ""


def _sandbox_handoff_block(run) -> str:
    """Historical records help planning; never grant permissions or current proof."""
    try:
        from sqlalchemy.orm import object_session
        import sandbox_workspaces
        session = object_session(run)
        if session is None:
            return ""
        text = sandbox_workspaces.prompt_context(session, run, limit=1200)
        return ("\n【只读历史接手快照：不继承来源授权、凭据或已验证结论】\n" + text) if text else ""
    except ValueError:
        return ""


def _ext_prompt_block(limit_chars=700) -> str:
    """已装 IDE 扩展 → planner 可见。没有就空串，不占 token。"""
    try:
        import ext_bridge
        ctx = ext_bridge.prompt_context(limit_chars=limit_chars)
        if not ctx:
            return ""
        return ("\n【本机已装扩展】\n" + ctx
                + "\n写样板代码可用 ext_snippets。扩展的 JS 不会执行（无 extension host）。\n")
    except Exception:
        return ""


def _target_bases(run):
    """目标基址：显式 base_urls 优先，否则由白名单主机派生（http/https 各一份）。

    客户端资产没有网络基址：返回空，让 planner/worker 走本地静态/主机检查，
    不要派生 http://local 这种不存在的地址（客户端工作流的常见错误）。
    """
    from auth_context import authorization_targets
    return authorization_targets(run)[1][:4]


def _worker_prompt(run, intent):
    """Stable system prefix for a worker turn.

    Dynamic monitor/operator/authorization fields intentionally stay out of the
    system role; ``_worker_messages`` sends them as bounded data envelopes.
    """
    mode = "active" if isinstance(intent, dict) and intent.get("mode") == "active" else "recon"
    return _worker_rules(mode)


def _worker_rules(mode):
    base = (
        _self_block(None, "执行器 worker") + SYSTEM_CONTEXT_RULES +
        "你是 探途安全评估工作流的【执行器 worker】。你只领到一条检查项，用真实工具完成它；"
        "请求与测试输入由工具构造，你只派工具调用并做结构化结论判定（不生成测试输入文本）；"
        "把事实/覆盖结论/发现写回，然后停止——不要扩展到别的方向（那是 planner 的职责）。\n"
        "skill 只做确定性力工，不替你判断；禁止把 skill 串成扫描流水线。\n"
        "URL 必须从上下文中的基址派生（可加路径/参数/端口），绝对不许写 example.com 之类没出现过的域名——"
        "写错域名会被 scope 闸门拒绝，这一轮就白跑。\n"
        "工具分三层，按需用：\n"
        "  ① 平台内置：env_probe 探活、read_file 读工作区源码/配置（发现来自工具输出，不要把归档 PoC 当发现来源）、write_file 写工作区脚本、code_scan 工作区静态扫描、component_fingerprint 被动组件指纹、supply_chain_analyze 组件/供应链穷举与 GitHub 同组件检索"
        "（Shiro/Fastjson/Actuator/Nacos…→组件敏感度+下一步）、http_probe 只读探测白名单主机、"
        "cloud_recon/cloud_object_scan 云存储侦察（授权组织归属，禁止裸扫公有云）、"
        "cloud_surface 集群控制面只读指纹（K8s/etcd/Consul，禁止进容器）、"
        "waf_mutate/waf_request_mutate 生成变体、set_coverage 落覆盖结论（HIT 必带 evidence_ref）、"
        "record_finding 登记（强制草稿、水洞会被拒）、verify_finding 复现裁决、record_reasoning 留痕、"
        "screenshot 客户机实屏取证、browser_screenshot / evidence_capture 浏览器与 Burp 取证、"
        "burp_history 拉 request-id（带 label/phase 时落原始包）。\n"
        "  ② MCP（真 JSON-RPC）：先 mcp_tools 看有哪些 server 和它们的实时工具，再 mcp_call 调用。"
        "Chrome MCP / Edge MCP 是两套独立浏览器会话（双账号越权对照用），"
        "Frida MCP 做运行时 Hook，Burp MCP 出 request-id。\n"
        "  ③ 内置 skill（脚本形态）：run_skill 跑逆向(reverse_binary)、COM 类型库 dump(com_typelib_dump)、"
        "COM 按名调用(com_dispatch32)、COM vtable 调用验证(com_invoke)、"
        "工作区脚本执行(run_script，配合 write_file 把静态线索变成执行证据)、OOB 带外、竞态、信任边界、报告生成、阶段门禁。"
        "skill 名和参数看 mcp_tools 的 kind=script 条目。\n"
        "推理纪律：每次工具返回后，先用一句话写「观察→它支持/否证哪个检查假设→下一个能区分真假的检查」，再决定下一次调用；"
        "没有新事实时不要重复同一工具/路径，换材料或换检查角度。"
        "假设纪律（硬要求）：每条检查项结束前，把观察写成/更新假设台账（record_hypothesis / update_hypothesis），"
        "status 只能 TODO/VERIFYING/HIT/MISS；HIT 必须能指向 shot:/burp:/proof: 证据，否则留在 VERIFYING。\n"
        "执行纪律（硬要求）：先调用探测工具拿到真实返回，再写事实/覆盖；"
        "没调用工具就写状态码/标题/响应头会被平台判为未执行并退回。\n"
                "证据纪律（按资产分层，硬要求）：判 reproduced 的 evidence 必须是可回放物证之一——"
                "Web/API：burp:<request-id> 或 shot:<截图> 或 proof:<文件>；"
                "本地客户端提权（COM/服务/SUID/DLL 侧加载）：proof:<host_exec / run_script / com_invoke 落盘证据> "
                "或 shot:<实屏 whoami/进程快照>，不要求 Burp 流量（本地提权没有任何 HTTP 请求可抓）。"
                "任一即可，文字推理不算证据；没有物证只能判 inconclusive。\n"
                "前后对照纪律（硬要求，适用所有流量经过 Burp 的 HIT，不只越权）：能动态复现的洞，先打 before，再触发，再打 after；"
                "label 用发现外部号（如 HIT-2026-001），phase 分别 before/after。"
                "流量洞优先用 evidence_capture(kind=burp, keyword=请求行/路径, label=同 label, phase=before/after)，"
                "拉原始 request/response 并尽力截 Burp 窗口；有 UI 状态变化再补 evidence_capture(kind=browser, full_page=true)；"
                "纯客户端/无 HTTP 的 HIT 用 screenshot 或 evidence_capture(kind=screen) 做实屏，不强行走 Burp。"
                "报告必须给 Burp 完整报文图（请求 Raw + 响应 Raw/渲染），不能只放流量列表；"
                "同一 label 下 before/after 成对后，报告和 verify_finding 都能直接引用。\n"
    )
    if mode == "active":
        rule = ("主动验证纪律（按资产选路 + 反误报）："
                "Web/API 目标才走真实流量——mcp_call(Chrome MCP, cdp_navigate) 或 mcp_call(Edge MCP, cdp_navigate)"
                "（第二账号走 Edge，两套独立会话）；burp_history 取 request-id，screenshot 留实屏。"
                "本地客户端目标（无 HTTP 面）不要强求 Burp 流量：用 com_invoke / host_exec / run_script "
                "落 proof 文件（如 whoami 的 High IL 标签、spawned_processes 差集）即可。"
                "客户端本地提权（三端自适应，Windows/Linux/macOS 同一套工具）：host_recon(vendor=厂商关键词) 枚举服务/COM/launchd/SUID/包管理/进程锁定组件与 CLSID → "
                "把服务/组件二进制放进工作区后 run_skill(reverse_binary) 反编译，在 COM 方法表/导出函数里找可拉进程、写文件、加载库且无调用方校验的方法 → "
                "找到候选 COM 后先 run_skill(com_typelib_dump) 拿真实接口 IID/方法名/vtable 序号（看返回的 summary.interesting，完整 JSON 在 proof），再用 run_skill(com_dispatch32) 按方法名调用或 run_skill(com_invoke) 按 dump 给出的 CLSID/IID/vtable 调用（--arg 先用无害探针；pid=0 按字面 0，pid<0 才填 explorer）。spawned_processes 才算出证（COM 服务自身/msedge/svchost 不算）。reverse_binary 必填 binary+out（不要传 path）。不要把工作区外的归档 PoC 当发现来源；"
                "需要自定义客户端/多步验证时用 write_file 写 .py 再 run_skill(run_script) 执行（stdout 落 proof 文件）→ "
                "host_acl_probe 探组件目录可写性、SUID、PATH 劫持面与签名/codesign（sideload 面）→ host_exec 跑取证命令或已编译 PoC（active 审批），"
                "输出落 proof 文件 → verify_finding 用 proof:<路径> 入证据链。"
                "桌面目标用 mcp_call(Frida MCP, frida_ps/attach) 做动态侦察。"
                "遇到 WAF 拦截时用 waf_probe 做反馈驱动变体搜索（经 Burp 低速试探、按响应差异筛疑似过墙的变体），过墙≠利用成功。"
                "面对现代云 WAF（语义引擎/归一化）句法变形不够时，用 waf_request_mutate 生成协议/解析差异变体"
                "（HPP/内容类型混淆/分块等）——其中 GET 类可交 waf_probe 试探，改状态类须在 Burp 人工重放。"
                "云存储面：cloud_bucket_ops(put_test) 测匿名写覆盖、takeover_check 测 CNAME 指向已删桶；"
                "这些是 active 工具，会转人工审批，批准后才执行；本机缺 Burp/CDP/Frida 时它们会报“未就绪”，"
                "此时如实标 UNVERIFIED、不要自构包伪造证据。发现一律先 record_finding 草稿，必须 verify_finding 附真实动态证据"
                "才判 reproduced，证据不足判 inconclusive。验证结论用 set_coverage 落库。")
    else:
        rule = ("侦察纪律（Web）：必须真实触达目标，禁止只做本地静态分析凑数——"
                "① 先 http_probe 探基址与常见入口（/robots.txt、/login、/admin、/api/、以及意图/资产里出现的具体路径如 /dvwa/login.php）；"
                "② 从 component_fingerprint 命中与响应头（PHP/框架/Set-Cookie/Location 重定向）派生更具体的路径继续探测，"
                "每个有信息的响应（状态码/标题/登录表单/参数）用 record_reasoning 记为入口线索；"
                "③ 意图或态势里给出账密（如 admin/password）时，用 burp_replay 发登录 POST 拿会话再测认证后功能；"
                "④ 只有工作区里真的有源码时才用 code_scan，没有就跳过——不要拿 code_scan 凑数；"
                "⑤ 授权资产有云存储面时 cloud_recon(domain=主域) 收集桶，LISTABLE 再用 cloud_object_scan 升级危害，"
                "禁止对无关公有云后缀裸扫；"
                "⑥ 响应头/端口像 K8s、etcd、Consul、Rancher 时先 cloud_surface 做只读指纹，按返回的 hypotheses 写假设台账；"
                "匿名控制面才 VERIFYING，401 只记「面在」；禁止进容器、禁止写 etcd；"
                "⑦ set_coverage 语义：拿到入口线索=VERIFYING+线索 ref；确实无入口=无入口+一句理由。"
                "被动指纹仍要做（一次请求判 RCE 敏感度，命中即按 next_step 生成假设）；"
                "APK 用 apk_recon(查壳+敏感串，输出已带脱壳方法论 unpack_playbook)、小程序用 miniprogram_unpack、"
                "资产面用 asset_recon(找源站/旁路/新子域)；"
                "遇加固先按 apk_recon 给的 unpack_playbook / packer_playbook_match 的已验证方案脱壳"
                "（脱壳本身是设备侧动态：frida-dexdump/FART；脱出的 DEX 再交 jadx/apktool MCP 反编译、code_scan 分析），"
                "脱壳成功或失败后务必 packer_playbook_record 沉淀（方法论自进化、下次同类壳省 token）；"
                "二进制逆向用 run_skill(reverse_binary)；"
                "侦察阶段不报发现。")
    js_block = ("\nJS 清洗只在测试阶段做：页面稳定后调用 js_extract 抓同域脚本抽接口，结果按资产归档供下次复用；"
                "要定位加密参数时用 js_hook 生成 CDP 钩子，在真实页面抓入参/出参；"
                "复现脚本用 js_repro 跑并与真实密文比对，matched=false 就明确说没还原，不要编造算法。")
    coverage_block = ("\n覆盖落库纪律（硬要求）：每条检查项结束前必须调用 set_coverage(chain=intent.chain, state=..., "
                      "evidence_ref=...) 把本链从「未覆盖」推进到 VERIFYING/MISS/无入口（有可复现证据才可 HIT）；"
                      "只调用 read_file/http_probe 而不调用 set_coverage 视为本条意图未完成。"
                      "授权与范围由平台工具闸门实时校验；工具未拒绝就继续取证，不要反复核验授权投影字段。"
                      "登录态页面/动态前端优先用 browser_open/browser_eval（槽 A/B）实际操作并 browser_screenshot 留证，"
                      "接口验证优先用 burp_replay 走 Burp 代理留痕；不要只反复 read_file 本地 proof。")
    return base + rule + js_block + coverage_block + "\n只测授权资产，绝不触碰范围外/政府类目标。用中文思考与记录。"


def _context_messages(run, *, worker=False):
    """Shared data channels. No source is inferred from any payload text."""
    messages = [
        # The existing capsule is bounded by auth_context. Keep it whole,
        # including its JSON, real status and late stop/authorization footer.
        data_message("authorization_projection", _authorization_block(run), max_chars=70000),
        data_message("asset_snapshot", {
            "name": run.asset.name, "version": run.asset.version,
            "state": run.asset.state.value, "target_bases": _target_bases(run),
        }),
        data_message("compact_state", _compact_state(run)),
    ]
    context = [
        ("extension_metadata", _ext_prompt_block(limit_chars=900 if worker else 700)),
        ("credential_aliases", _cred_prompt_block(run)),
        ("sandbox_handoff", _sandbox_handoff_block(run)),
        ("cloud_methodology", _cloud_prompt_block(run)),
    ]
    try:
        context.append(("overseas_rules", overseas_rules.overseas_prompt_section(
            rules=(run.project.rules_snapshot or {}))))
    except Exception:
        pass
    for source, text in context:
        if text:
            messages.append(data_message(source, text))
    guidance = _operator_guidance(run, worker=worker)
    if guidance:
        messages.append(data_message("operator_guidance", guidance))
    return messages


def _planner_messages(run, *, orchestrator_note="", methodology_note="", extra_context=None):
    if extra_context is None:
        extra_context = getattr(run, "handoff_brief", "") or ""
    # 前缀缓存只复用「第一个差异之前」的内容：把慢变/稳定的块（方法论、交接简报）
    # 放到每轮都变的态势块之前，避免一条变化把后面全部作废。
    messages = [{"role": "system", "content": _planner_rules()}]
    for source, content in (("methodology", methodology_note), ("rotation_handoff", extra_context)):
        if content:
            messages.append(data_message(source, content))
    messages.extend(_context_messages(run))
    if orchestrator_note:
        messages.append(data_message("orchestrator", orchestrator_note))
    messages.append(data_message("planner_task",
                                 "基于当前态势给出下一批意图；无未覆盖新方向就提交空 intents。"))
    return messages


def _worker_messages(run, intent, task_priority=""):
    # Keep the system prefix stable for provider prefix caching. Dynamic
    # authorization/operator context is already carried as data messages below.
    safe_intent = intent if isinstance(intent, dict) else {}
    messages = [{"role": "system", "content": _worker_prompt(run, safe_intent)}]
    # Keep the worker aligned with the planner's bounded state channels. The
    # worker_task priority hint below is intentionally the only extra channel.
    messages.extend(_context_messages(run, worker=True))
    efficiency_hint = str(getattr(run, "_efficiency_planner_hint", "") or "")
    if efficiency_hint:
        messages.append(data_message("efficiency_hint", efficiency_hint))
    messages.append(data_message("intent", {key: value for key, value in safe_intent.items()
                                            if key != "monitor_note"}))
    if safe_intent.get("monitor_note"):
        messages.append(data_message("monitor_note", safe_intent["monitor_note"]))
    if task_priority:
        # A named, available tool is a priority hint, not authority to bypass
        # scope, policy, approval, or evidence gates.
        messages.append(data_message("worker_task_priority", task_priority))
    # 本步强制动作必须放在 user 消息里：system 开头容易被长 prompt 淹没。
    forced = ""
    if isinstance(task_priority, dict) and task_priority.get("preferred_first_tool"):
        tool_name = str(task_priority["preferred_first_tool"])
        forced = (f"\n【本步强制动作】操作者已明确要求优先调用 {tool_name}。"
                  f"本次第一步优先使用 {tool_name}（仍受平台策略、授权范围与审批闸门约束），"
                  "不要先 read_file，也不要先用 set_coverage 补记账；做完再讨论其他。")
    objective = safe_intent.get("objective") or ""
    messages.append(data_message("worker_task",
                                 f"执行这条意图：{objective}。先取事实再下结论，有结论立即调用 set_coverage 落库。"
                                 + forced))
    return messages


def _openai_tool_calls(calls):
    return [{
        "id": call["id"], "type": "function",
        "function": {"name": call["name"], "arguments": json.dumps(call["arguments"], ensure_ascii=False)},
    } for call in calls]


def _interrupted(session, run) -> bool:
    """落盘当前进度并读取 DB 真实状态：后台执行时用户 pause/stop 可立即生效（可打断）。

    先 commit 把本段进度写盘（看板实时可见），再用独立列查询读最新已提交状态——
    不能用 session.refresh 回填 run.status，否则会把尚未提交的内存态（running）
    覆盖成库里的旧值，造成“刚启动就被误判为已中断”。
    """
    try:
        _safe_commit(session)
        db_status = session.execute(
            select(Run.status).where(Run.id == run.id)).scalar()
        db_gate = session.execute(
            select(Run.login_gate).where(Run.id == run.id)).scalar()
        import takeover
        from types import SimpleNamespace
        session.refresh(run, attribute_names=["authorized", "asset_id", "project_id"])
        session.refresh(run.asset, attribute_names=["state"])
        session.refresh(run.project, attribute_names=["rules_snapshot"])
        snapshot = SimpleNamespace(
            login_gate=db_gate, id=run.id, project_id=run.project_id,
            authorized=run.authorized, asset=run.asset, project=run.project)
        if takeover.gate_block_reason(snapshot):
            return True
    except Exception:
        return True
    if db_status is not None and db_status is not RunStatus.running:
        return True
    group_id = getattr(run, "_execution_group_id", None)
    if group_id is not None:
        from models import AgentGroup
        status = session.execute(
            select(AgentGroup.status).where(AgentGroup.id == group_id,
                                           AgentGroup.run_id == run.id)).scalar()
        return status != "running"
    return False


def _semantic_checkpoint(session, run):
    """A rotation is not progress: ignore LLM/log/timestamp event growth."""
    try:
        session.flush()
        lane = getattr(run, "_lane", None) if getattr(run, "_execution_group_id", None) else None
        return agent_efficiency.snapshot(session, run, lane=lane)
    except Exception:
        # Conservative fallback: no fabricated progress when monitoring fails.
        if getattr(run, "_execution_group_id", None):
            return {"assets": [], "facts": [], "evidence": {}, "hypotheses": {}, "findings": {}}
        from models import Finding
        found = {
            external_id: status for external_id, status in session.execute(
                select(Finding.external_id, Finding.status).where(Finding.run_id == run.id))
            if status in {"poc", "reproduced", "reported", "accepted", "rejected"}
        }
        return {"assets": [], "facts": [], "evidence": {}, "hypotheses": {}, "findings": found}


def _efficiency_unavailable(session, run, stage):
    """Diagnostics contain fixed identifiers only, never exception text."""
    try:
        append_event(session, run, "efficiency_unavailable", stage,
                     {"reason_code": "monitor_unavailable"}, allow_paused=True)
    except Exception:
        pass


def _efficiency_measure(session, run, *, baseline=False):
    """Isolate optional monitoring; never roll back the caller's transaction."""
    stage = "baseline" if baseline else "sample"
    try:
        # begin_nested flushes caller edits BEFORE the savepoint, so a failed
        # snapshot/CAS cannot discard unrelated coverage/findings/progress.
        with session.begin_nested():
            result = (agent_efficiency.baseline(session, run) if baseline
                      else agent_efficiency.sample(session, run))
            state = result["new_progress"]["efficiency"]
            if (type(result["plateau"]) is not bool or not isinstance(result["hint"], str)
                    or type(state["samples"]) is not int or state["samples"] < 0
                    or type(state["zero_streak"]) is not int or state["zero_streak"] < 0
                    or not isinstance(state["snapshot"], dict)
                    or not isinstance(state["delta"], dict)
                    or set(state["delta"]) != {"assets", "facts", "evidence", "hypotheses", "findings"}
                    or result["plateau"] != (state["zero_streak"] >= 3)
                    or any(type(value) is not int or value < 0 for value in state["delta"].values())):
                raise ValueError("Invalid efficiency state")
        return result
    except Exception:
        _efficiency_unavailable(session, run, stage)
        return None


def _append_experience_note(session, run, messages):
    """Consume current-run failure seq once across requests, not message history."""
    from models import RunEvent
    from sqlalchemy import update
    from sqlalchemy.orm.attributes import set_committed_value
    try:
        # Most requests have no new failures. Avoid taking a write lock at all
        # in that case; the locked re-read below remains authoritative.
        query = (select(RunEvent.seq).where(RunEvent.run_id == run.id,
                                           RunEvent.kind == "agent_experience")
                 .order_by(RunEvent.seq.desc()).limit(1))
        with session.begin_nested():
            latest = session.execute(query).scalar_one_or_none()
            fresh = session.execute(select(Run.progress).where(Run.id == run.id)).scalar_one()
        seen = (fresh or {}).get("agent_experience_note_seq", 0)
        if not latest or (type(seen) is int and latest <= seen):
            return
        with session.begin_nested():
            # Serialize note consumption with record_failure and other lanes.
            session.execute(update(Run).where(Run.id == run.id)
                            .values(event_seq=Run.event_seq)
                            .execution_options(synchronize_session=False))
            latest = session.execute(query).scalar_one_or_none()
            fresh = session.execute(select(Run.progress).where(Run.id == run.id)).scalar_one()
            progress = dict(fresh or {})
            seen = progress.get("agent_experience_note_seq", 0)
            if not latest or (type(seen) is int and latest <= seen):
                return
            note = agent_efficiency.experience_note(session, run, limit=1000)
            if not note:
                return
            progress["agent_experience_note_seq"] = latest
            written = session.execute(
                update(Run).where(Run.id == run.id, Run.progress == fresh)
                .values(progress=progress).execution_options(synchronize_session=False))
            if written.rowcount != 1:
                return
        set_committed_value(run, "progress", progress)
        messages.append(data_message("agent_experience", note, max_chars=1500))
    except Exception:
        _efficiency_unavailable(session, run, "experience_note")


_NON_PROBE_TOOLS = {
    "record_reasoning", "record_hypothesis", "update_hypothesis",
    "set_coverage", "record_finding", "verify_finding",
    "mcp_tools", "mcp_list", "list_dir", "host_recon", "env_probe",
    "stage_file", "write_file", "takeover_request", "takeover_status",
    "login_confirm", "challenge_confirm",
    "browser_open", "browser_close", "browser_status", "browser_clear_site_data",
    "browser_type_credential",
}


def _is_probe_call(name, args):
    if name in _NON_PROBE_TOOLS:
        return False
    if name == "mcp_call":
        return str(args.get("tool") or "") not in {
            "list_tools", "cdp_list_targets", "frida_ps", "frida_sessions",
            "frida_template",
        }
    return True


def _has_verified_capture(run):
    # Registry checks provenance, not model-supplied prefixes or event kinds.
    # Missing/unavailable registry never relaxes the evidence guard.
    try:
        import evidence_registry
        return evidence_registry.has_verified_capture(run) is True
    except Exception:
        return False


def _approval_authority(session, run, credentials=False):
    """Hash authority metadata locally; never decrypt or log credentials."""
    from models import Credential, Project, Asset
    row = session.execute(select(
        Run.project_id, Run.asset_id, Run.authorized, Run.login_gate,
        Project.rules_snapshot, Asset.state
    ).join(Project, Run.project_id == Project.id).join(Asset, Run.asset_id == Asset.id)
      .where(Run.id == run.id)).one()
    authority = [row[0], row[1], row[2], row[3], row[4], row[5].value]
    if credentials:
        credential_rows = session.execute(select(
            Credential.id, Credential.alias, Credential.project_id, Credential.kind,
            Credential.username, Credential.scheme, Credential.secret_blob,
            Credential.scope_hosts, Credential.family, Credential.slot
        ).where(
            (Credential.project_id == row[0]) | Credential.project_id.is_(None),
            Credential.kind != "smtp", Credential.alias != "platform.smtp.email"
        ).order_by(Credential.id)).all()
        # Ciphertext revision identity, not a hash of low-entropy plaintext.
        authority.append([list(item) for item in credential_rows])
    return hashlib.sha256(json.dumps(authority, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _bound_tool_approval(session, run, name, args, target):
    """Bind approval to exact arguments; old unbound approvals cannot be reused."""
    from models import RunEvent, ToolApproval
    from store import request_tool_action
    import re
    credentials = re.search(r"\{\{\s*cred:", json.dumps(args, ensure_ascii=False)) is not None
    authority = _approval_authority(session, run, credentials)
    digest = hashlib.sha256(json.dumps(
        [name, target, args, authority], sort_keys=True, ensure_ascii=False,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    bindings = session.query(RunEvent).filter_by(
        run_id=run.id, kind="approval_binding", step=name).order_by(RunEvent.seq.desc()).all()
    for event in bindings:
        payload = event.payload or {}
        if payload.get("action_digest") != digest:
            continue
        row = session.get(ToolApproval, payload.get("approval_id"))
        if row is not None and row.run_id == run.id and row.tool_name == name and row.target == target:
            if row.decision in {"pending", "approved", "denied"}:
                return row
            # A consumed action may only execute again with a NEW approval.
            break
    row = request_tool_action(session, run, name, target)
    append_event(session, run, "approval_binding", name, {
        "approval_id": row.id, "action_digest": digest,
        "authority_digest": authority, "credential_bound": credentials}, allow_paused=True)
    return row


def _consume_tool_approval(session, approval):
    """Claim before dispatch: ambiguous side effects must not be sent twice."""
    from sqlalchemy import update
    from models import RunEvent, ToolApproval
    import uuid
    from sqlalchemy.orm.attributes import set_committed_value
    binding = session.query(RunEvent).filter(
        RunEvent.run_id == approval.run_id, RunEvent.kind == "approval_binding",
        RunEvent.payload["approval_id"].as_integer() == approval.id
    ).order_by(RunEvent.seq.desc()).first()
    if binding is not None:
        payload = binding.payload or {}
        if payload.get("authority_digest") != _approval_authority(
            session, approval.run, payload.get("credential_bound") is True
        ):
            return False
    result = session.execute(update(ToolApproval).where(
        ToolApproval.id == approval.id, ToolApproval.decision == "approved"
    ).values(decision="consumed").execution_options(synchronize_session=False))
    if result.rowcount != 1:
        return False
    set_committed_value(approval, "decision", "consumed")
    claim = uuid.uuid4().hex
    append_event(session, approval.run, "approval_consumed", approval.tool_name,
                 {"approval_id": approval.id, "claim": claim}, allow_paused=True)
    if _safe_commit(session) is False:
        return False
    # safe_commit may have rolled back a lock conflict before an empty commit.
    stored = session.execute(select(RunEvent.id).where(
        RunEvent.run_id == approval.run_id, RunEvent.kind == "approval_consumed",
        RunEvent.payload["claim"].as_string() == claim)).first()
    return stored is not None and session.execute(select(ToolApproval.decision).where(
        ToolApproval.id == approval.id)).scalar() == "consumed"


def _dispatch_calls(session, run, calls, messages, pending, _output_compactor=None,
                    _require_probe=False):
    """执行一轮 tool_calls：read/internal 直接跑，需审批的转人工并阻塞。返回 blocked。"""
    blocked = False
    successful_probes = []
    if _output_compactor is None:
        _output_compactor = getattr(run, "_efficiency_output_compactor", None)
        if _output_compactor is None:
            _output_compactor = agent_efficiency.OutputCompactor()
            run._efficiency_output_compactor = _output_compactor
    for call in calls[:MAX_TOOL_CALLS_PER_ROUND]:
        if _interrupted(session, run):  # 工具边界也检查：暂停/停止要尽可能早生效
            return False
        name, args = call["name"], call.get("arguments") or {}
        if (_require_probe and name in {"record_finding", "verify_finding", "set_coverage"}
                and not getattr(run, "_execution_real_hits", 0) and not _has_verified_capture(run)):
            result = {"error": "平台拒绝：尚无成功探测结果或库内可信物证，不能先写目标结论。"}
            _agent_log(run, "Agent 未探测先写结论被拦截", {"tool": name})
            append_event(session, run, "tool_result", "guard",
                         {"error": "未执行探测先写结论，已拒绝并退回", "tools": [name]},
                         allow_paused=True)
            messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                             "content": json.dumps(result, ensure_ascii=False)})
            continue
        # 反空转：只看本轮 intent 之后。扫整次 run 会把续跑的 mcp_tools/read_file 误杀。
        inventory = {"mcp_tools", "mcp_list", "list_dir", "host_recon"}
        if name not in {"record_reasoning", "set_coverage", "record_finding", "verify_finding"}:
            from models import RunEvent
            from sqlalchemy import func as _func
            sig = f"{name}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}"
            last_intent = (session.query(_func.max(RunEvent.seq))
                           .filter(RunEvent.run_id == run.id, RunEvent.kind.in_(("intent", "auto_start")))
                           .scalar() or 0)
            local_counts = getattr(run, "_execution_call_counts", None)
            if local_counts is not None:
                repeats = local_counts.get(sig, 0)
            else:
                recent = (session.query(RunEvent)
                          .filter(RunEvent.run_id == run.id, RunEvent.kind == "tool_call",
                                  RunEvent.seq > last_intent)
                          .order_by(RunEvent.id.desc()).limit(20).all())
                repeats = sum(
                    1 for event in recent
                    if f"{event.step}:{json.dumps((event.payload or {}).get('arguments') or {}, sort_keys=True, ensure_ascii=False)}" == sig)
            # read_file 重复读同一路径 1 次就算空转（实战：verify 阶段反复读 cpp_gate_*.json 烧 150 万 tok）
            limit = 1 if name == "read_file" else (3 if name in inventory else 2)
            if repeats >= limit:
                result = {"error": f"重复调用：{name} 同一参数在本轮意图内已执行 {repeats} 次，平台拒绝空转。"
                                   "换一个工具或参数：read_file 精读入口文件 / reverse_binary 反编译组件 / "
                                   "host_acl_probe 换路径。"}
                _agent_log(run, "Agent 重复调用空转被拦截", {"tool": name, "repeats": repeats})
                append_event(session, run, "tool_result", name,
                             {"error": "重复调用被拒", "repeats": repeats, "scope": "intent"}, allow_paused=True)
                messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                                 "content": json.dumps(result, ensure_ascii=False)})
                continue
        attempted = False
        execute_failed = False
        if name not in tools.TOOLS:
            result = {"error": f"未注册的工具 {name}"}
            _agent_log(run, "Agent 调用了未注册工具", {"tool": name})
        elif tools.needs_approval(name, args):
            target = str(args.get("url") or args.get("target") or run.asset.name)
            approval = _bound_tool_approval(session, run, name, args, target)
            # 无人值守默认全放行：用户白天上班看不到审批弹窗，卡在这里等于任务停摆。
            # 开关优先级：run 级 auto_approve > 全局设置 auto_approve_all > 默认 True。
            # 安全边界不靠审批，靠代码闸门（scope_hosts / 授权 / 越界拦截）——那些是硬拦，批不掉。
            _auto = bool(getattr(run, "auto_approve", False))
            if not _auto:
                try:
                    from store import get_setting as _get_setting
                    _raw = _get_setting(session, "auto_approve_all", "1")
                    _auto = str(_raw).lower() not in ("0", "false", "off", "no", "")
                except Exception:
                    _auto = True
            if approval.decision == "denied":
                result = {"error": "人工已拒绝此精确动作；不会重建审批或执行。"}
                blocked = True
                pending.append({"approval_id": approval.id, "tool_name": name,
                                "target": target, "decision": "denied"})
            elif _auto or approval.decision == "approved":
                # run 级全放行：自动批准并立即执行；scope/授权/政府类仍被 ToolError 硬拦
                from store import decide_approval
                if approval.decision == "pending":
                    decide_approval(session, approval, "approved", "auto-allown",
                                    "无人值守默认全放行；代码闸门（scope_hosts/授权）仍然生效")
                # 长耗时工具执行前释放写锁，否则其他窗口全被锁死
                try:
                    _safe_commit(session)
                except Exception:
                    pass
                try:
                    if not _consume_tool_approval(session, approval):
                        result = {"error": "审批消费失败，动作未执行。"}
                        _agent_log(run, "Agent 审批消费失败，动作未执行",
                                   {"tool": name, "approval_id": approval.id})
                        blocked = True
                    else:
                        if _interrupted(session, run):
                            result = {"error": "执行已中断，已消费审批但没有发送动作。"}
                        else:
                            attempted = True
                            _safe_commit(session)
                            result = tools.execute(session, run, name, args)
                            result["auto_approved"] = _auto
                except (tools.ToolError, ValueError) as exc:
                    result = {"error": str(exc), "auto_approved": True}
                    execute_failed = True
            else:
                pending.append({"approval_id": approval.id, "tool_name": name,
                                "target": target, "decision": approval.decision})
                result = {"status": "pending_approval", "approval_id": approval.id,
                          "note": "该动作需人工审批，批准后再调用。"}
                blocked = True
        else:
            try:
                # 长耗时工具（auto_pentest 逐条重放、reverse_binary、host_exec）
                # 执行期间不该占着 SQLite 写锁，否则其他窗口全锁死。
                try:
                    _safe_commit(session)
                except Exception:
                    pass
                result = tools.execute(session, run, name, args)
                attempted = True
                if name == "component_fingerprint" and not agent_efficiency._failed(result):
                    run._fp_hits = max(getattr(run, "_fp_hits", 0), int(result.get("hit_count") or 0))
                    if result.get("rce_sensitivity") not in (None, "none"):
                        run._fp_note = f"组件指纹命中 {result['hit_count']} 条，RCE 敏感度 {result['rce_sensitivity']}"
            except (tools.ToolError, ValueError) as exc:
                result = {"error": str(exc)}
                execute_failed = True
        if isinstance(result, dict) and result.get("status") == "pending_approval":
            approval_id = result.get("approval_id")
            if approval_id and not any(item.get("approval_id") == approval_id for item in pending):
                pending.append({"approval_id": approval_id, "tool_name": name,
                                "target": str(args.get("url") or run.asset.name),
                                "decision": "pending"})
            blocked = True
            attempted = False
        succeeded = attempted and agent_efficiency.execution_succeeded(result)
        if attempted and isinstance(result, dict) and result.get("error"):
            _agent_log(run, "Agent 工具执行返回错误",
                       {"tool": name, "error": str(result.get("error"))[:300]})
        local_counts = getattr(run, "_execution_call_counts", None)
        if attempted and local_counts is not None:
            sig = f"{name}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}"
            local_counts[sig] = local_counts.get(sig, 0) + 1
            # Explicit local repair permits a bounded retry, not unlimited
            # changing-argument guesses. The enclosing worker still has a cap.
            repaired = ("read_file:" if name in {"write_file", "stage_file"} else
                        "mcp_call:" if name == "mcp_tools" and args.get("refresh") is True else "")
            if succeeded and repaired:
                for key in list(local_counts):
                    if key.startswith(repaired):
                        local_counts.pop(key)
        if succeeded and _is_probe_call(name, args):
            successful_probes.append(name)
            run._execution_real_hits = getattr(run, "_execution_real_hits", 0) + 1
        append_event(session, run, "tool_call", name,
                     {"arguments": args, "ok": succeeded}, allow_paused=True)
        if attempted or execute_failed:
            # Original output/proofs remain with native producers. This optional
            # engine event is bounded metadata, never a second raw result log.
            try:
                with session.begin_nested():
                    metadata = agent_efficiency.output_metadata(name, result)
                    if metadata is not None and not execute_failed:
                        append_event(session, run, "tool_output", name,
                                     metadata, allow_paused=True)
            except Exception:
                _efficiency_unavailable(session, run, "output_metadata")
            try:
                with session.begin_nested():
                    # The helper owns nested/partial failure classification and
                    # dedup; successful results produce no experience event.
                    agent_efficiency.record_failure(session, run, name, result)
            except Exception:
                _efficiency_unavailable(session, run, "record_failure")
        # 看门狗（下调上）：零大模型，只在工具边界计数；同一签名满 3 次才开票。
        # 票落文件 + 事件流，唤醒后的监视者只读票，不在这里替 agent 动手。
        try:
            import watchdog as _wd
            err = str(result.get("error") or "") if isinstance(result, dict) else ""
            _ticket = _wd.observe_tool(run, name, err) or _wd.observe_align(run, name)
            if _ticket:
                append_event(session, run, "watchdog", name, _ticket, allow_paused=True)
                try:
                    import notify as _notify
                    _notify.push_watchdog(session, _ticket)
                except Exception:
                    pass
        except Exception:
            pass
        # A cut JSON schema makes the model guess argument names/types.
        rendered = (json.dumps(result, ensure_ascii=False)
                    if name == "mcp_tools" or name == "mcp_call" and result.get("evidence_ref")
                    else _output_compactor.render(name, result, limit=6000))
        messages.append({"role": "tool", "tool_call_id": call["id"],
                         "content": rendered})
    # 协议要求：assistant 声明的每个 tool_call_id 都必须有对应 tool 响应，否则下轮 llm 调用 400。
    # 被截断的调用逐个回一条“本轮跳过”，不能只回一条合成消息。
    for call in calls[MAX_TOOL_CALLS_PER_ROUND:]:
        messages.append({"role": "tool", "tool_call_id": call["id"],
                         "content": f"本轮超出单轮 {MAX_TOOL_CALLS_PER_ROUND} 个调用上限被跳过，"
                                    "下一轮再调用（不要重复已完成的）。"})
    if successful_probes:
        messages.append({"role": "user", "content":
                         "本轮成功取得工具返回：" + "、".join(successful_probes) +
                         "。仅在返回支持结论时记录发现或覆盖；失败、清单和推理不代表目标已验证。"})
    return blocked


def _now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _response_text(response):
    """兼容 dict（llm 标准返回）与纯文本（测试桩）两种响应。"""
    if isinstance(response, dict):
        return str(response.get("content") or "")
    return str(response or "")


def _mark_refusal(session, run, response, stage, model=""):
    """拒答统一检测（v1.5.31）。

    历史 bug（2026-11-23 run49）：grok-4.6 在上下文轮换写交接简报时拒答，
    拒答文本被当成"上一窗口交接简报"注入下一窗口，planner 拿到后直接收兵。
    平台原本只在 /api/chat 用 is_refusal，agent 主循环完全没检测。

    命中后：落一条 model_refusal 事件（可见、可审计），并在响应上打 _refused 标记，
    调用方据此丢弃该响应——绝不把拒答文本当 reasoning / fact / handoff 落库。
    重复调用同一响应不会重复落事件。
    """
    if isinstance(response, dict) and response.get("_refused"):
        return True
    # 2026-12-18 11:30 修复：带 tool_calls 的响应先按工具调用处理，不能被推理文本里的普通措辞误判成拒答而丢弃。
    if isinstance(response, dict) and response.get("tool_calls"):
        return False
    text = _response_text(response)
    if not is_refusal(text):
        return False
    if isinstance(response, dict):
        response["_refused"] = True
    append_event(session, run, "model_refusal", stage, {
        "model": model, "text": text[:300],
        "note": "模型拒答：该响应不作为事实/简报落库，由平台按结构化协议重试或客观快照兜底",
    }, allow_paused=True)
    return True


def _structured_retry(llm_fn, provider, api_key, messages, tools, **kwargs):
    """拒答后重试一次：只加结构化任务协议（model_policy.STRUCTURED_PROTOCOL），
    不改写用户任务、不伪造授权、不换模型。仍拒答则由调用方如实收兵。"""
    try:
        return llm_fn(provider, api_key, structured_messages(messages), tools, **kwargs)
    except LLMError:
        raise
    except Exception:
        return {"content": "", "tool_calls": [], "usage": {}}


_MODEL_BLOCK_KINDS = frozenset({"policy", "capability", "permission"})
_LLM_FAILURE_KINDS = _MODEL_BLOCK_KINDS | {
    "auth", "hard_quota", "rate", "upstream", "timeout", "transport", "unknown",
}


def _safe_llm_failure(exc):
    """Only enum metadata and framework-owned hints; never stringify an error."""
    import quota
    kind = exc.kind if isinstance(exc.kind, str) and exc.kind in _LLM_FAILURE_KINDS else "unknown"
    status_code = exc.status_code
    return {
        "kind": kind,
        "retryable": exc.retryable is True and kind not in _MODEL_BLOCK_KINDS,
        "status_code": status_code if type(status_code) is int and 100 <= status_code <= 599 else None,
        "safe_hint": quota.safe_hint(kind),
    }


def _is_model_block(exc):
    # Check the type before reading attributes so arbitrary exceptions raised by
    # injected/executor boundaries are never treated as typed model failures.
    return isinstance(exc, LLMError) and getattr(exc, "kind", None) in _MODEL_BLOCK_KINDS


def _model_hold_active(run):
    hold = (run.progress or {}).get("auto_hold")
    return isinstance(hold, str) and hold.startswith("model_block:")


def _model_context(llm_fn, stage, intent=None):
    if hasattr(llm_fn, "_model_context"):
        llm_fn._model_context = {"stage": stage, "intent": intent}


_MODEL_CHECKPOINT_ATTEMPTS = 3


def _rollback_model_failure(session):
    try:
        session.rollback()
    except Exception:
        pass


def _model_failure_stored(session, run_id, group_id, checkpoint, status, hold,
                          group_status, payload):
    """Read committed columns through a separate session, never the writer's cache."""
    from models import AgentGroup, RunEvent
    from sqlalchemy.orm import Session

    with Session(bind=session.get_bind(), autoflush=False) as reader:
        row = reader.execute(select(Run.status, Run.progress).where(Run.id == run_id)).first()
        if row is None or row.status != status:
            return False
        progress = row.progress or {}
        if (progress.get("model_checkpoint") != checkpoint
                or progress.get("auto_hold") != hold):
            return False
        saved = reader.execute(select(RunEvent.payload).where(
            RunEvent.run_id == run_id, RunEvent.kind == "llm_failure",
            RunEvent.payload["failure_id"].as_string() == payload["failure_id"],
        )).scalar_one_or_none()
        if not isinstance(saved, dict) or any(saved.get(k) != v for k, v in payload.items()):
            return False
        if group_id is not None:
            saved_status = reader.execute(select(AgentGroup.status).where(
                AgentGroup.id == group_id, AgentGroup.run_id == run_id)).scalar_one_or_none()
            if saved_status != group_status:
                return False
        return True


def record_model_failure(session, run, exc, *, stage="executor", intent=None, group=None,
                         duration_ms=None, max_attempts=3) -> bool:
    """Shared engine/main hook for a persisted run and a typed LLMError.

    Owns commit/rollback of the caller's transaction. Returns True only after an
    independent DB read verifies checkpoint, hold, statuses and failure event.
    Replays at most three short transactions; False means persistence could not
    be verified. Callers must still stop the affected operation and re-raise the
    original typed error, never route it to fallback or stringify it.
    """
    from models import RunEvent
    from uuid import uuid4

    if not isinstance(exc, LLMError):
        raise TypeError("record_model_failure requires LLMError")
    failure = _safe_llm_failure(exc)
    blocked = failure["kind"] in _MODEL_BLOCK_KINDS
    try:
        run_id = run.id
        group_id = group.id if group is not None else None
        context = getattr(exc, "_cptf_model_checkpoint", None)
        if not isinstance(context, dict) or context.get("owner") != (run_id, group_id):
            context = {
                "owner": (run_id, group_id), "failure_id": uuid4().hex,
                "stage": stage if stage in {"planner", "worker", "handoff", "executor", "login"} else "executor",
                "intent": intent if type(intent) is int and intent > 0 else None,
                "duration_ms": duration_ms if type(duration_ms) is int and duration_ms >= 0 else None,
            }
            # Safe identifiers survive rollback and the executor's second guard;
            # no request data or exception text is retained here.
            exc._cptf_model_checkpoint = context
        attempts = (max(1, min(max_attempts, _MODEL_CHECKPOINT_ATTEMPTS))
                    if type(max_attempts) is int else _MODEL_CHECKPOINT_ATTEMPTS)
    except Exception:
        _rollback_model_failure(session)
        return False

    for _ in range(attempts):
        try:
            with session.no_autoflush:
                # Re-read and rebuild after every rollback; never replay stale
                # progress over another lane's hold or an operator's stop.
                session.refresh(run, attribute_names=["status", "progress", "login_gate"])
                if group is not None:
                    session.refresh(group, attribute_names=["status"])
                if blocked:
                    if run.status in {RunStatus.running, RunStatus.paused, RunStatus.imported, RunStatus.failed}:
                        run.status = RunStatus.paused
                    if group is not None and group.status != "stopped":
                        group.status = "paused"
                next_action = ("supervisor_review" if blocked else
                               "provider_recovery" if failure["kind"] in {"auth", "hard_quota"} else
                               "retry_after_backoff" if failure["retryable"] else "inspect_model_service")
                checkpoint = {
                    **failure, "phase": run.phase or "", "stage": context["stage"],
                    "intent": context["intent"], "lane_id": group_id,
                    "status": run.status.value, "next_action": next_action,
                }
                progress = dict(run.progress or {})
                # A late transient failure must not replace the blocking checkpoint.
                if blocked or not _model_hold_active(run):
                    progress["model_checkpoint"] = checkpoint
                if blocked:
                    progress.update(auto_hold=f"model_block:{failure['kind']}", note=failure["safe_hint"])
                run.progress = progress
                payload = {**checkpoint, "failure_id": context["failure_id"]}
                if context["duration_ms"] is not None:
                    payload["duration_ms"] = context["duration_ms"]
                saved_event = session.query(RunEvent).filter(
                    RunEvent.run_id == run_id, RunEvent.kind == "llm_failure",
                    RunEvent.payload["failure_id"].as_string() == context["failure_id"],
                ).first()
                if saved_event is None:
                    append_event(session, run, "llm_failure", context["stage"], payload, allow_paused=True)
                else:
                    # append_event can persist an event independently of run state.
                    # Repair that partial write rather than duplicating the event.
                    saved_event.payload = {**(saved_event.payload or {}), **payload}
                    run.event_seq = max(run.event_seq or 0, saved_event.seq)
                expected = (progress["model_checkpoint"], run.status, progress.get("auto_hold"),
                            group.status if group is not None else None)
            _safe_commit(session, retries=1)
            # True may mean "rollback, then empty commit". False may also have
            # lost the writes. End the writer transaction before checking either.
            session.rollback()
            if not _model_failure_stored(session, run_id, group_id, *expected, payload):
                continue
            break
        except Exception:
            _rollback_model_failure(session)
    else:
        return False

    try:
        if not (blocked and isinstance(run.login_gate, dict) and run.login_gate.get("required")):
            return True
        # State is already durable. An outbox failure must not replace the LLM error
        # or roll back the hold. Enqueue only; delivery belongs to the existing worker.
        import takeover
        with session.begin_nested():
            takeover.notify_flow_result(session, run, "model_blocked",
                                        reason_code="model_blocked")
        _safe_commit(session)
    except Exception:
        _rollback_model_failure(session)
    return True


def handle_model_block(session, run, exc, group=None):
    """Executor guard, including injected callers that do not use instrumentation."""
    return record_model_failure(session, run, exc, group=group)


def instrumented_llm(session, run, llm_fn, group=None):
    """给每次模型调用记一条 llm_start / llm 事件：耗时、输入输出 token、tok/s。

    前端"深度思考"面板就靠这两条事件算实时进度与速率；不依赖模型自己报。
    """
    import time as _time

    def call(provider, api_key, messages, tools, **kwargs):
        stage = "planner"
        try:
            names = [item["function"]["name"] for item in (tools or [])]
            stage = "planner" if "submit_plan" in names else "worker"
        except (KeyError, TypeError):
            stage = "worker"
        context = call._model_context
        if context.get("stage") in {"planner", "worker", "handoff"}:
            stage = context["stage"]
        import uuid
        call_id = uuid.uuid4().hex
        # Hash the actual request's system messages + tools, not a template or
        # volatile user tail. Neither credentials nor the full prefix is logged.
        prefix_hash = hashlib.sha256(json.dumps({
            "system": [m for m in messages if isinstance(m, dict) and m.get("role") == "system"],
            "tools": tools or [],
        }, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
        started = _time.monotonic()
        append_event(session, run, "llm_start", stage,
                     {"model": getattr(provider, "model", ""), "at": _now_iso(),
                      "prefix_hash": prefix_hash, "call_id": call_id}, allow_paused=True)
        # ★关键：调模型前必须提交，把写锁还给别人。
        # 实战（2026-11-16）：LLM 单次调用可达 736 秒，如果事务一直开着，
        # 这段时间全程占着 SQLite 写锁 → 其他 6 个窗口全报 database is locked
        # → run 线程崩、窗口消失、token 不涨（看起来在跑实则停摆）。
        try:
            _safe_commit(session)
        except Exception:
            pass
        if getattr(call, "_failover_enabled", False):
            # Route the whole call through the shared bounded failover helper.
            # A failed direct attempt must not be repeated before rotation.
            response = _call_with_provider_failover(
                session, run, provider, api_key, messages, tools,
                context=context, stage=stage, group=group, started=started,
                llm_fn=llm_fn, kwargs=kwargs,
            )
        else:
            try:
                # Keep the direct llm_fn call at the instrumented boundary. Model
                # failures are persisted here before the typed error is re-raised;
                # non-LLM programming errors remain untouched.
                response = llm_fn(provider, api_key, messages, tools, **kwargs)
            except LLMError as exc:
                try:
                    record_model_failure(
                        session, run, exc, stage=stage, intent=context.get("intent"),
                        group=group, duration_ms=int((_time.monotonic() - started) * 1000))
                except Exception:
                    try:
                        session.rollback()
                    except Exception:
                        pass
                raise
        _mark_refusal(session, run, response, stage, getattr(provider, "model", ""))
        duration = max(0.001, _time.monotonic() - started)
        usage = (response or {}).get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        # 上下文分段：调用前就把系统提示词与工具定义的体量记下来，任务详情弹层直接复用
        from context_meter import text_tokens as _ctx_tokens
        system_tokens = sum(_ctx_tokens(m.get("content")) for m in messages
                            if isinstance(m, dict) and m.get("role") == "system")
        tool_tokens = _ctx_tokens(json.dumps(tools or [], ensure_ascii=False)) if tools else 0
        setattr(run, "_llm_ms", getattr(run, "_llm_ms", 0) + int(duration * 1000))
        setattr(run, "_llm_completion", getattr(run, "_llm_completion", 0) + completion_tokens)
        cache_metrics = {}
        if usage.get("cache_metrics_reported") is True:
            for key in ("cache_read_tokens", "cache_write_tokens", "cache_write_tokens_5m",
                        "cache_write_tokens_1h"):
                value = usage.get(key)
                if type(value) is int and value >= 0:
                    cache_metrics[key] = value
            value = usage.get("input_tokens_total")
            if cache_metrics and type(value) is int and value >= 0:
                cache_metrics["input_tokens_total"] = value
        accounting = {}
        try:
            import usage_accounting
            feature = stage
            intent_seq = context.get("intent")
            if type(intent_seq) is int:
                from models import RunEvent
                intent_row = session.query(RunEvent).filter_by(
                    run_id=run.id, seq=intent_seq, kind="intent").first()
                if intent_row:
                    feature = (intent_row.payload or {}).get("chain") or intent_row.step or stage
            accounting = usage_accounting.metadata(
                session, provider, usage, stage=stage, feature=feature,
                lane_id=getattr(group, "id", None), source="automatic_workflow")
        except Exception:
            accounting = {"accounting_unavailable": True}
        append_event(session, run, "llm", stage, {
            "model": getattr(provider, "model", ""),
            "duration_ms": int(duration * 1000),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": int(usage.get("total_tokens") or (prompt_tokens + completion_tokens)),
            "system_tokens": system_tokens,
            "tool_tokens": tool_tokens,
            "tokens_per_s": round(completion_tokens / duration, 1) if completion_tokens else 0,
            "prefix_hash": prefix_hash,
            "cache_metrics_reported": bool(cache_metrics),
            # 2026-12-18 11:30 新增：记录结束原因/工具调用数/拒答标记，便于溯源截断与误判。
            "finish_reason": (response or {}).get("finish_reason") if isinstance(response, dict) else None,
            "tool_call_count": len((response or {}).get("tool_calls") or []) if isinstance(response, dict) else 0,
            "refused": bool((response or {}).get("_refused")) if isinstance(response, dict) else False,
            **cache_metrics,
            **accounting, "call_id": call_id,
            "upstream_request_id": (response or {}).get("upstream_request_id"),
        }, allow_paused=True)
        return response

    call._model_context = {}
    return call


def _provider_api_key(provider) -> str:
    """Resolve a candidate profile key without logging or returning it to callers."""
    try:
        from store import get_provider_key
        return str(get_provider_key(provider) or "")
    except Exception:
        return ""


_ROLE_STAGE_NAMES = {
    "planner": "coordinator",
    "handoff": "handoff",
    "worker": "verifier",
    "login": "identity",
    "executor": "coordinator",
}

# Role roster for the resident agent cluster. A role selects the system-policy
# focus, the model/KeyBroker rotation cursor and the deterministic evidence gate.
_AGENT_ROLE_SPECS = {
    "coordinator": {"purpose": "调度分发任务、维护队列与轮转功能档位",
                    "tools": (), "model_calls": True, "gate": "coordinator_plan"},
    "sentinel": {"purpose": "监视工单、及时纠偏并识别新场景",
                 "tools": ("watchdog",), "model_calls": False, "gate": "sentinel_review"},
    "scope_guard": {"purpose": "校验授权范围与 URL 边界声明",
                    "tools": ("assert_target_in_scope",), "model_calls": False, "gate": "scope"},
    "recon": {"purpose": "信息收集、组件依赖溯源与初始探测",
              "tools": ("http_probe", "component_fingerprint", "supply_chain_analyze"),
              "model_calls": True, "gate": "evidence"},
    "attack_graph": {"purpose": "攻击图谱编排与路径/文件链路推理",
                     "tools": ("record_hypothesis", "update_hypothesis"), "model_calls": True, "gate": "evidence"},
    "verifier": {"purpose": "验证或反验证据，防止误报",
                 "tools": ("verify_finding", "set_coverage"), "model_calls": True, "gate": "verified_evidence"},
    "arbiter": {"purpose": "证据绑定与结算公平性审核",
                "tools": ("evidence_capture", "verify_finding"), "model_calls": True, "gate": "evidence_binding"},
    "handoff": {"purpose": "上下文继承与关键上下文摘要",
                "tools": ("record_reasoning",), "model_calls": True, "gate": "context_integrity"},
    "identity": {"purpose": "身份、会话、登录与人机挑战处理",
                 "tools": ("browser_open", "browser_eval", "takeover_request"), "model_calls": True, "gate": "human_takeover"},
    "toolchain": {"purpose": "本地工具链与 GUI 操作，包括 Burp、脚本和 CDP 启动",
                  "tools": ("toolchain", "browser_open"), "model_calls": False, "gate": "local_toolchain"},
    "knowledge": {"purpose": "知识与 RAG 检索及引用核对",
                  "tools": ("search_knowledge", "read_file"), "model_calls": True, "gate": "citation"},
    "budget": {"purpose": "预算与成本管制，监控 token、工具调用和轮转预算",
               "tools": (), "model_calls": False, "gate": "budget"},
    "human_takeover": {"purpose": "人工接管、登录与人机验证处理",
                       "tools": ("takeover_request",), "model_calls": False, "gate": "human_approval"},
}
_AGENT_ROLE_NAMES = tuple(_AGENT_ROLE_SPECS)
_AGENT_CHAIN_ROLE_HINTS = {
    "entry_recon": "recon", "recon": "recon", "supply_chain_rce": "recon",
    "component_rce": "recon", "path_traversal": "attack_graph", "file_disclosure": "attack_graph",
    "file_write": "attack_graph", "file_parse": "attack_graph", "session_token": "identity",
    "csrf": "attack_graph", "xss_client": "attack_graph", "cors_clickjacking": "attack_graph",
    "open_redirect": "attack_graph", "api_protocol": "attack_graph", "nosql_orm_injection": "attack_graph",
    "race_condition": "attack_graph", "mobile_package": "attack_graph", "mini_program": "attack_graph",
    "authz_bypass": "verifier", "logic_flaw": "verifier", "auth_weak_credential": "verifier",
    "auth_hash_crack": "verifier", "client_business_logic": "verifier",
    "client_component_arch": "attack_graph", "client_frontend_backend": "attack_graph",
    "client_data_boundary": "attack_graph", "client_protocol": "attack_graph",
    "client_lpe": "verifier", "cloud_metadata": "verifier", "agent_tool_escape": "verifier",
    "sql": "verifier", "ssrf": "verifier", "xxe": "verifier",
    "command_execution": "verifier", "deserialization_jndi": "verifier", "ssti": "verifier",
    "upload_parser": "verifier", "second_stage_execution": "verifier",
}


def _model_role(*, session, run, stage, group=None) -> str:
    stage_name = str(stage or "").strip().lower()
    name = _ROLE_STAGE_NAMES.get(stage_name, "verifier")
    try:
        chains = list(getattr(group, "chains", None) or [])
        if len(chains) == 1:
            chain = str(chains[0] or "").strip().lower()
            if chain in _AGENT_CHAIN_ROLE_HINTS:
                name = _AGENT_CHAIN_ROLE_HINTS[chain]
            elif chain in _AGENT_ROLE_SPECS:
                name = chain
    except Exception:
        pass
    try:
        requested = str(getattr(group, "agent_role", "") or "").strip().lower()
        if requested in _AGENT_ROLE_SPECS:
            name = requested
    except Exception:
        pass
    # A coordinator may annotate an intent with a role; accept only known
    # roster names and never let arbitrary model text select a key namespace.
    try:
        if group is None:
            intent = getattr(run, "_current_intent", None)
            requested = str(intent.get("agent_role") or "").strip().lower() if isinstance(intent, dict) else ""
            if requested in _AGENT_ROLE_SPECS:
                name = requested
    except Exception:
        pass
    return name if name in _AGENT_ROLE_SPECS else "verifier"


_NON_ROTATE_KINDS = frozenset({"policy", "capability", "permission"})
_MODEL_FAILOVER_ATTEMPTS = 3
_MODEL_ROTATION_STATE = {}
_MODEL_ROTATION_LOCK = threading.Lock()
_MODEL_ROTATION_ORDER = _AGENT_ROLE_NAMES


def _model_failure_kind(exc) -> str:
    kind = getattr(exc, "kind", "unknown")
    return kind if isinstance(kind, str) and kind else "unknown"


def _model_failover_attempts() -> int:
    try:
        value = int(os.environ.get("CPTF_MODEL_FAILOVER_ATTEMPTS", "") or _MODEL_FAILOVER_ATTEMPTS)
    except (TypeError, ValueError):
        value = _MODEL_FAILOVER_ATTEMPTS
    return max(1, min(value, 4))


def _model_provider_ident(provider) -> tuple[str, str]:
    return (str(getattr(provider, "id", "") or ""), str(getattr(provider, "name", "") or ""))


def _model_resolve_key(key_resolver, provider) -> str:
    if key_resolver is None:
        return ""
    try:
        return str(key_resolver(provider) or "")
    except Exception:
        return ""


def _model_rotation_cursor(state: dict) -> int:
    try:
        return int(state.get("index") or 0)
    except (TypeError, ValueError):
        return 0


def _model_rotation_state(role: str, key: str, saved: dict | None) -> dict:
    with _MODEL_ROTATION_LOCK:
        state = _MODEL_ROTATION_STATE.setdefault(
            (role, key), {"index": 0, "key_id": "", "model": ""})
    if isinstance(saved, dict):
        try:
            saved_index = int(saved.get("index") or 0)
        except (TypeError, ValueError):
            saved_index = 0
        with _MODEL_ROTATION_LOCK:
            if saved_index > _model_rotation_cursor(state):
                state["index"] = saved_index
            state["key_id"] = str(saved.get("key_id") or state.get("key_id") or "")
            state["model"] = str(saved.get("model") or state.get("model") or "")
    return state


def _model_role_candidates(session, provider, role: str, key: str, state: dict) -> list:
    if not role:
        return []
    try:
        from models import Provider
        from store import get_provider_key
        rows = session.query(Provider).all()
        pool = list(strong_pool(rows, provider, get_provider_key))
        if not pool:
            return []
        if len(pool) > 1:
            offset = _model_rotation_cursor(state) % len(pool)
            pool = pool[offset:] + pool[:offset]
        return pool
    except Exception:
        return []


def _next_model_role_candidate(session, current, tried: set, role: str, key: str, state: dict):
    try:
        from models import Provider
        from store import get_provider_key
        rows = session.query(Provider).all()
        pool = [p for p in strong_pool(rows, current, get_provider_key)
                if _model_provider_ident(p) not in tried]
        if not pool:
            return None
        with _MODEL_ROTATION_LOCK:
            state["index"] = _model_rotation_cursor(state) + 1
        return pool[_model_rotation_cursor(state) % len(pool)]
    except Exception:
        return None


def _next_model_provider(session, current, tried: set, first_name: str):
    try:
        from models import Provider
        from store import get_provider_key
        rows = session.query(Provider).all()
        pool = strong_pool(rows, current, get_provider_key)
    except Exception:
        return None
    for candidate in pool:
        ident = _model_provider_ident(candidate)
        if ident in tried or candidate is current:
            continue
        return candidate
    return None


def _has_alternate_model_provider(session, current, tried: set, role: str,
                                  key: str, state: dict) -> bool:
    try:
        if role:
            from models import Provider
            from store import get_provider_key
            rows = session.query(Provider).all()
            pool = strong_pool(rows, current, get_provider_key)
            return any(
                _model_provider_ident(candidate) not in tried and candidate is not current
                for candidate in pool
            )
        return _next_model_provider(
            session, current, tried, str(getattr(current, "name", "") or "")) is not None
    except Exception:
        return False


def _mark_model_rotation(state: dict, provider, persist_rotation, role: str, key: str) -> None:
    if not role:
        return
    with _MODEL_ROTATION_LOCK:
        state["index"] = _model_rotation_cursor(state) + 1
        state["key_id"] = str(getattr(provider, "name", "") or "")
        state["model"] = str(getattr(provider, "model", "") or "")
    snapshot = dict(state)
    if persist_rotation is not None:
        try:
            persist_rotation(role, key, snapshot)
        except Exception:
            pass


def _default_model_backoff(attempt):
    time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0))


def _call_model_with_failover(
    session,
    provider,
    messages,
    call_fn,
    *,
    max_attempts=None,
    retry_same=True,
    backoff=None,
    key_resolver=None,
    allow_profile_rotation=False,
    role="",
    rotation_key="",
    persist_rotation=None,
    rotation_state=None,
):
    """Bounded failover shared by agent and interactive model calls.

    Policy/capability/permission errors are deliberate stops. Transient
    failures may use another configured strong profile with a fresh key.
    """
    if backoff is None:
        backoff = _default_model_backoff
    if key_resolver is None:
        from store import get_provider_key as key_resolver
    role_name = str(role or "").strip().lower()
    if role_name not in _MODEL_ROTATION_ORDER:
        role_name = ""
    key_name = str(rotation_key or "").strip()
    if not key_name:
        key_name = f"{role_name or 'default'}:{id(call_fn)}:{id(messages)}"
    state = _model_rotation_state(role_name, key_name, rotation_state)
    try:
        limit = max(1, int(max_attempts)) if max_attempts is not None else _model_failover_attempts()
    except (TypeError, ValueError):
        limit = _MODEL_FAILOVER_ATTEMPTS
    first_name = str(getattr(provider, "name", "") or "")
    tried: set[tuple[str, str]] = set()
    current = provider
    initial_key = _model_resolve_key(key_resolver, provider)
    if role_name and allow_profile_rotation and _model_rotation_cursor(state) > 0:
        candidates = _model_role_candidates(session, provider, role_name, key_name, state)
        if candidates:
            current = candidates[0]
            initial_key = _model_resolve_key(key_resolver, current)
            tried.add(_model_provider_ident(current))

    attempts = 0
    last_error = None
    while attempts < limit:
        if current is None:
            break
        key = initial_key if attempts == 0 else _model_resolve_key(key_resolver, current)
        initial_key = None
        if attempts > 0 and not str(key or "").strip():
            last_error = LLMError(
                "模型密钥不可用（可能是掩码占位）；已停止模型调用。",
                kind="auth", retryable=False, status_code=401,
            )
            attempts += 1
            nxt = None
            if allow_profile_rotation:
                nxt = _next_model_provider(session, current, tried, first_name)
                if nxt is not None:
                    tried.add(_model_provider_ident(nxt))
            if nxt is None or attempts >= limit:
                raise last_error
            current = nxt
            continue

        attempts += 1
        tried.add(_model_provider_ident(current))
        try:
            value = call_fn(current, key)
            _mark_model_rotation(state, current, persist_rotation, role_name, key_name)
            return {
                "value": value,
                "provider": current,
                "attempts": attempts,
                "switched_from": first_name if current is not provider else "",
                "last_error": last_error,
            }
        except LLMError as exc:
            last_error = exc
            kind = _model_failure_kind(exc)
            if kind in _NON_ROTATE_KINDS or attempts >= limit:
                raise
            if allow_profile_rotation and not _has_alternate_model_provider(
                    session, current, tried, role_name, key_name, state):
                raise
            if (retry_same and attempts == 1 and kind in {"transport", "timeout", "rate"}
                    and (current is provider or not allow_profile_rotation)):
                try:
                    backoff(attempts)
                except Exception:
                    pass
                continue
            nxt = None
            if allow_profile_rotation:
                if role_name:
                    nxt = _next_model_role_candidate(
                        session, current, tried, role_name, key_name, state)
                else:
                    nxt = _next_model_provider(session, current, tried, first_name)
                if nxt is not None:
                    tried.add(_model_provider_ident(nxt))
            if nxt is None:
                raise
            current = nxt
            initial_key = _model_resolve_key(key_resolver, current)
            try:
                backoff(attempts)
            except Exception:
                pass
        except Exception:
            raise

    if last_error is not None:
        raise last_error
    raise LLMError("没有可用的模型供应商，请先添加模型", kind="auth", retryable=False,
                   status_code=409)


def _rotation_persister(session):
    """Persist only non-secret role/key cursor metadata, best effort."""
    try:
        from store import get_setting, set_setting

        def persist(role, key, state):
            try:
                raw = get_setting(session, "model_key_rotation", {}) or {}
                saved = dict(raw) if isinstance(raw, dict) else {}
                if saved.get("schema") != 2:
                    saved = {"schema": 2, "roles": {}}
                roles = dict(saved.get("roles") or {})
                roles[f"{role}:{key}"] = {
                    "role": role,
                    "key": key,
                    "index": int(state.get("index") or 0),
                    "key_id": str(state.get("key_id") or ""),
                    "model": str(state.get("model") or ""),
                }
                saved["roles"] = roles
                set_setting(session, "model_key_rotation", saved)
                try:
                    _safe_commit(session)
                except Exception:
                    try:
                        session.rollback()
                    except Exception:
                        pass
            except Exception:
                pass

        return persist
    except Exception:
        return None


def _rotation_state(session) -> dict:
    try:
        from store import get_setting
        raw = get_setting(session, "model_key_rotation", {}) or {}
        if isinstance(raw, dict) and raw.get("schema") == 2 and isinstance(raw.get("roles"), dict):
            return dict(raw["roles"])
        if isinstance(raw, dict) and raw.get("role") and raw.get("key"):
            return {f"{raw.get('role')}:{raw.get('key')}": raw}
    except Exception:
        pass
    return {}


def _call_with_provider_failover(session, run, provider, api_key, messages, tools, *,
                                  context, stage, group, started, llm_fn, kwargs):
    """Retry transient provider failures and rotate among strong profiles.

    Policy/capability/permission failures remain hard stops. Failed attempts
    carry only a non-secret provider/key handle in the audit event.
    """
    def invoke(candidate, candidate_key):
        attempt_started = time.monotonic()
        try:
            call_messages = kwargs.get("messages", messages)
            call_tools = kwargs.get("tools", tools)
            call_kwargs = {key: value for key, value in kwargs.items()
                           if key not in {"messages", "tools"}}
            return llm_fn(candidate, candidate_key, call_messages, call_tools, **call_kwargs)
        except LLMError as exc:
            try:
                append_event(session, run, "llm_failover", stage, {
                    "kind": getattr(exc, "kind", "unknown"),
                    "from_key_id": str(getattr(candidate, "name", "") or "provider"),
                    "provider": getattr(candidate, "name", ""),
                    "model": getattr(candidate, "model", ""),
                    "duration_ms": int((time.monotonic() - attempt_started) * 1000),
                    "will_retry": getattr(exc, "kind", "unknown") not in {
                        "policy", "capability", "permission"},
                }, allow_paused=True)
            except Exception:
                pass
            raise

    role = _model_role(session=session, run=run, stage=stage, group=group)
    rotation_key = f"run:{run.id}:{group.id if group is not None else 'main'}"
    try:
        return _call_model_with_failover(
            session, provider, messages, invoke,
            retry_same=True,
            backoff=_default_model_backoff,
            key_resolver=lambda candidate: (
                api_key if candidate is provider else _provider_api_key(candidate)),
            allow_profile_rotation=True,
            role=role,
            rotation_key=rotation_key,
            persist_rotation=_rotation_persister(session),
            rotation_state=_rotation_state(session).get(f"{role}:{rotation_key}", {}),
        )["value"]
    except LLMError as exc:
        try:
            record_model_failure(
                session, run, exc, stage=stage, intent=context.get("intent"),
                group=group, duration_ms=int((time.monotonic() - started) * 1000))
        except Exception:
            # Preserve the typed failure even if persistence fails; the executor
            # guard can still reconstruct the hold.
            try:
                session.rollback()
            except Exception:
                pass
        raise


def _artifact_paths(session, run):
    """产物落点：工作区、报告目录、截图、Burp/审计目录、库文件。"""
    from store import DATA_DIR, report_root

    workspace = run.project.workspace_path or ""
    paths = []
    if workspace:
        paths.append({"label": "工作区", "path": workspace})
        paths.append({"label": "截图证据", "path": str(__import__("pathlib").Path(workspace) / "shots")})
    try:
        paths.append({"label": "报告目录", "path": str(report_root(session))})
    except Exception:
        pass
    paths.append({"label": "审计/截图缓存", "path": str(DATA_DIR / "audits")})
    paths.append({"label": "任务库", "path": str(DATA_DIR / "aggregator.db")})
    return paths


# 2026-12-18 11:30 新增：planner 唯一出口是 submit_plan，显式指定 tool_choice 防止推理模型只输出文本不调工具。
_PLAN_TOOL_CHOICE = {"type": "function", "function": {"name": "submit_plan"}}


def plan(session, run, provider, api_key, llm_fn, max_tokens, chains_filter=None, extra_context=None,
         reasoning_effort=None):
    """planner 单轮：产出 0..N 意图。chains_filter 非 None 时只保留组内链（lane 模式）。返回 (intents, tokens_used)。"""
    # 平台自主编排：把「本 run 当前的分数、线索、该聚焦什么」算出来喂给 planner，
    # 让它自己判断优先级，而不是等人反复指挥（用户明确要求）。
    _orch_note = ""
    try:
        import orchestrator
        _sig = orchestrator.score(orchestrator.collect_signals(session, [run.id])[0])
        _orch_note = chr(10) + "【平台编排参考 · 非授权、非证据】" + chr(10)
        _orch_note += f"本任务综合评分 {_sig.score}（攻击面 {_sig.surface}）。依据：" + \
                      "；".join(_sig.reasons[:5]) + chr(10)
        if _sig.clues:
            _orch_note += "待验证线索（优先检验，不视为已证实）：" + chr(10)
            _orch_note += chr(10).join("  · " + str(c)[:110] for c in _sig.clues[:3]) + chr(10)
        if _sig.blocked:
            _orch_note += ("检测到工具受阻（工作区/权限/路径类报错）。本轮首要任务是把阻塞解掉，"
                           "不要换方向绕，换方向只会换个地方继续卡。" + chr(10))
        _orch_note += "在授权与证据闸门允许时优先检验已有线索，再考虑扩面。" + chr(10)
    except Exception:
        _orch_note = ""
    # 同类资产方法论沉淀（2026-11-23）：先按清单铺开，再查新增面；无方法论时为空。
    _meth_note = ""
    try:
        import methodology as _meth
        _meth_note = _meth.planner_note(run)
    except Exception:
        _meth_note = ""
    messages = _planner_messages(run, orchestrator_note=_orch_note,
                                 methodology_note=_meth_note, extra_context=extra_context)
    _append_experience_note(session, run, messages)
    efficiency_hint = getattr(run, "_efficiency_planner_hint", "")
    if efficiency_hint:
        messages.append(data_message("efficiency_hint", efficiency_hint))
    _model_context(llm_fn, "planner")
    response = llm_fn(provider, api_key, messages, [plan_tool(session)],
                      max_tokens=max_tokens, reasoning_effort=reasoning_effort,
                      tool_choice=_PLAN_TOOL_CHOICE)
    tokens = int((response.get("usage") or {}).get("total_tokens") or 0)
    if run.status is RunStatus.running and _interrupted(session, run):
        return [], tokens
    # 2026-12-18 11:30 修复：推理模型被 max_tokens 截断时扩大预算重试一次，避免把截断当成“无新方向”。
    if (isinstance(response, dict) and not response.get("tool_calls")
            and str(response.get("finish_reason") or "").lower() == "length"):
        _retry_budget = min(max(int(max_tokens or 0) * 2, 4096), 32768)
        response = llm_fn(provider, api_key, messages, [plan_tool(session)],
                          max_tokens=_retry_budget, reasoning_effort=reasoning_effort,
                          tool_choice=_PLAN_TOOL_CHOICE)
        tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
        if run.status is RunStatus.running and _interrupted(session, run):
            return [], tokens
    # 模型拒答工程兜底：先按结构化协议重试一次；仍拒答则本轮不派意图、不落拒答原文。
    if _mark_refusal(session, run, response, "planner", getattr(provider, "model", "")):
        response = _structured_retry(llm_fn, provider, api_key, messages,
                                     [plan_tool(session)], max_tokens=max_tokens,
                                     reasoning_effort=reasoning_effort,
                                     tool_choice=_PLAN_TOOL_CHOICE)
        tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
        if run.status is RunStatus.running and _interrupted(session, run):
            return [], tokens
        if _mark_refusal(session, run, response, "planner_retry", getattr(provider, "model", "")):
            _agent_log(run, "Agent planner 连续拒答，本轮未派意图", {"stage": "planner"})
            append_event(session, run, "reasoning", "planner", {
                "thought": "planner 连续拒答，本轮不派意图；等待人工检查授权、任务描述与策略条件，不以换模型规避拒绝"},
                allow_paused=True)
            return [], tokens
    intents, note = [], ""
    valid_chains = chains(session)
    for call in response.get("tool_calls") or []:
        if call.get("name") != "submit_plan":
            continue
        args = call.get("arguments") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception as exc:
                _agent_log(run, "Agent planner 参数 JSON 解析失败",
                           {"tool": "submit_plan", "error": str(exc)[:200]})
                args = {}
        if not isinstance(args, dict):
            args = {}
        note = str(args.get("todolist_note") or "")
        for raw in args.get("intents") or []:
            if not isinstance(raw, dict) or not raw.get("objective"):
                continue
            chain = str(raw.get("chain") or "").strip()
            if chain not in valid_chains:
                # 模型有时用描述性 chain（api-baseline/generic…）：不丢意图，归到通用侦察链并留痕
                fallback = "probe_test" if "probe_test" in valid_chains else (valid_chains[0] if valid_chains else "probe_test")
                append_event(session, run, "intent_mapped", fallback,
                             {"from": chain, "objective": str(raw.get("objective"))[:160]}, allow_paused=True)
                chain = fallback
            intents.append({"chain": chain, "objective": str(raw["objective"]),
                            "mode": "active" if raw.get("mode") == "active" else "recon",
                            "rationale": str(raw.get("rationale") or "")})
    if chains_filter is not None:
        intents = [item for item in intents if item["chain"] in chains_filter]
    # Comate 监视者：planner 方向在进入 worker 前经过一次确定性审查。
    # 硬问题直接丢弃，软问题保留意图并把纠偏提示传给 worker。
    _review = {}
    try:
        import watchdog as _wd
        _review = _wd.review_plan(run, intents, valid_chains=valid_chains)
        if _review.get("issues"):
            # 1.5.30：同签名软提示只响 3 次（阈值纪律），避免 295 条同文事件刷屏。
            # 提示仍然附到 intents 传给 worker（review_plan 已写入 monitor_note），
            # 只是不再重复写事件；硬问题每次都写（确实拦了动作，需要可审计）。
            if _wd.plan_review_due(run, _review):
                append_event(session, run, "plan_review", "planner", {
                    "blocked": _review.get("blocked"),
                    "accepted_count": _review.get("accepted_count"),
                    "blocked_count": _review.get("blocked_count"),
                    "issues": (_review.get("issues") or [])[:8],
                }, allow_paused=True)
            _ticket = _wd.plan_ticket(run, _review)
            if _ticket:
                append_event(session, run, "watchdog", "planner", _ticket, allow_paused=True)
                try:
                    import notify as _notify
                    _notify.push_watchdog(session, _ticket)
                except Exception:
                    pass
        intents = _review.get("intents") or []
    except Exception as _monitor_exc:
        _agent_log(run, "Agent 方向审查异常", {"error": str(_monitor_exc)[:200]})
        append_event(session, run, "reasoning", "planner_monitor",
                     {"thought": f"Comate 方向审查失败，保留原 intents：{str(_monitor_exc)[:180]}"},
                     allow_paused=True)
    # 平台兜底：首轮覆盖为空时模型若交白卷，补一条通用只读侦察，避免"无新方向"直接停摆
    if not intents and not _review.get("blocked"):
        from models import Coverage, RunEvent
        has_cov = session.query(Coverage).filter_by(run_id=run.id).count() > 0
        fallback_query = session.query(RunEvent).filter_by(run_id=run.id, kind="baseline_fallback")
        lane_name = getattr(run, "_lane", None)
        if lane_name:
            fallback_query = fallback_query.filter(RunEvent.payload["lane"].as_string() == lane_name)
        else:
            fallback_query = fallback_query.filter(RunEvent.payload["lane"].as_string().is_(None))
        valid = [chain for chain in chains(session) if chains_filter is None or chain in chains_filter]
        if not has_cov and not fallback_query.count() and valid:
            # 兜底链优先用只读侦察链；直接取 valid[0] 会落到 sql，和「枚举入口」的意图对不上。
            fallback_chain = next((chain for chain in ("probe_test", "entry_recon") if chain in valid),
                                  valid[0])
            _agent_log(run, "Agent planner 未产出方向，平台补默认侦察",
                       {"fallback_chain": fallback_chain})
            intents = [{"chain": fallback_chain,
                        "objective": "枚举目标入口、组件与资产布局（只读），建立后续检查的入口清单",
                        "mode": "recon",
                        "rationale": "首轮基线：模型未给出方向，平台补默认只读侦察"}]
            append_event(session, run, "baseline_fallback", "planner",
                         {"thought": "模型本轮未给出检查项，平台按首轮基线补 1 条只读侦察意图"}, allow_paused=True)
    for intent in intents:
        append_event(session, run, "intent", intent["chain"],
                     {"objective": intent["objective"], "mode": intent["mode"],
                      "rationale": intent["rationale"]}, allow_paused=True)
    if note:
        append_event(session, run, "todolist", run.phase, {"note": note}, allow_paused=True)
    thought = (response.get("content") or "").strip()
    if thought:
        append_event(session, run, "reasoning", "planner", {"thought": thought[:800]}, allow_paused=True)
    return intents, tokens


def work(session, run, intent, provider, api_key, llm_fn, max_iters, max_tokens,
         reasoning_effort=None):
    """worker 单条意图：bounded 工具循环，写回事实/发现。返回 (tokens_used, blocked)。"""
    # Run objects are session/lane-local; never share a compactor across work.
    run._efficiency_output_compactor = agent_efficiency.OutputCompactor()
    run._execution_call_counts = {}
    run._execution_mode = intent.get("mode") or ""
    run._current_intent = intent
    specs = tools.tool_specs(session, mode=intent.get("mode") or "")
    available_tools = {spec["function"]["name"] for spec in specs}
    # 保留人工点名工具的优先提示（仅限 available_tools），不授予权限、
    # 不强制覆盖平台策略或工具闸门；原始任务另有 user envelope。
    _forced = ""
    try:
        from sqlalchemy.orm import object_session
        from models import ConversationMessage
        sess_ = object_session(run)
        if sess_ is not None:
            last = (sess_.query(ConversationMessage)
                    .filter(ConversationMessage.run_id == run.id,
                            ConversationMessage.role == "human")
                    .order_by(ConversationMessage.id.desc()).limit(1).one_or_none())
            if last and (last.content or "").strip():
                text = last.content.strip()
                # 本步强制动作：从纠偏文本里抽取被点名的工具调用，优先作为本步动作。
                # 实际 user 消息由 _worker_messages 组装，避免 system 长提示淹没。
                for tool_name in ("client_profile", "pe_scan", "reverse_binary",
                                  "host_acl_probe", "burp_replay", "http_probe"):
                    if tool_name in text and tool_name in available_tools:
                        _forced = {
                            "preferred_first_tool": tool_name,
                            "reason": "本地人工任务点名的可用工具；在平台策略与实时授权允许时优先处理，"
                                      "不要求覆盖审批、证据闸门或拒绝条件。",
                        }
                        break
    except Exception:
        _forced = ""
    messages = _worker_messages(run, intent, task_priority=_forced)
    run._execution_real_hits = 0
    run._fp_hits, run._fp_note = 0, ""
    pending_local = []
    tokens = 0
    real_hits = 0  # 本意图内真正执行过的探测工具次数（防"没跑就写事实"）
    start_seq = int(run.event_seq or 0)
    conclusion_tools = {"record_finding", "verify_finding", "set_coverage"}
    if hasattr(llm_fn, "_model_context"):
        from models import RunEvent
        intent_query = session.query(RunEvent.seq).filter_by(
            run_id=run.id, kind="intent", step=intent.get("chain") or "")
        if getattr(run, "_lane", None):
            intent_query = intent_query.filter(RunEvent.payload["lane"].as_string() == run._lane)
        intent_seq = intent_query.order_by(RunEvent.seq.desc()).limit(1).scalar()
        _model_context(llm_fn, "worker", intent_seq)
    for _ in range(max_iters):
        if _interrupted(session, run):
            return tokens, False
        _append_experience_note(session, run, messages)
        response = llm_fn(provider, api_key, messages, specs,
                          max_tokens=max_tokens, reasoning_effort=reasoning_effort)
        tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
        if _interrupted(session, run):
            return tokens, False
        # 2026-12-18 11:30 修复：推理模型被 max_tokens 截断时扩大预算重试一次，避免工具调用被截掉。
        if (isinstance(response, dict) and not response.get("tool_calls")
                and str(response.get("finish_reason") or "").lower() == "length"):
            _retry_budget = min(max(int(max_tokens or 0) * 2, 4096), 32768)
            response = llm_fn(provider, api_key, messages, specs,
                              max_tokens=_retry_budget, reasoning_effort=reasoning_effort)
            tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
            if _interrupted(session, run):
                return tokens, False
        # 拒答不落库：结构化协议重试一次，仍拒就把意图退回 planner（不写 fact/reasoning）
        if _mark_refusal(session, run, response, "worker", getattr(provider, "model", "")):
            response = _structured_retry(llm_fn, provider, api_key, messages, specs,
                                         max_tokens=max_tokens,
                                         reasoning_effort=reasoning_effort)
            tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
            if _interrupted(session, run):
                return tokens, False
            if _mark_refusal(session, run, response, "worker_retry", getattr(provider, "model", "")):
                _agent_log(run, "Agent worker 连续拒答，意图未执行",
                           {"intent": intent.get("chain") or "", "stage": "worker"})
                append_event(session, run, "reasoning", intent["chain"], {
                    "thought": "worker 连续拒答，本条意图未执行；仅在授权与策略允许范围内调整任务，不以换模型规避拒绝"},
                    allow_paused=True)
                return tokens, False
        content = (response.get("content") or "").strip()
        calls = response.get("tool_calls") or []
        prior_proof = _has_verified_capture(run)
        closure_tools = conclusion_tools if prior_proof else set()
        # 没调用任何探测工具前，模型的话只能算推理，不能当事实落库
        if content:
            append_event(session, run, "fact" if real_hits else "reasoning", intent["chain"],
                         {"thought": content[:800], "intent": intent["objective"]}, allow_paused=True)
        if not calls:
            if real_hits == 0 and not prior_proof:
                _agent_log(run, "Agent 未调用工具却尝试收尾",
                           {"intent": intent.get("chain") or "",
                            "objective": str(intent.get("objective") or "")[:160]})
                messages.append({"role": "user", "content": "你还没有调用任何探测工具。先调用工具拿到真实返回，再写结论。"})
                continue
            break
        messages.append({"role": "assistant", "content": content or None,
                         "tool_calls": _openai_tool_calls(calls)})
        names = [str(call.get("name") or "") for call in calls]
        if real_hits == 0 and names and all(name in closure_tools for name in names):
            append_event(session, run, "reasoning", intent["chain"], {
                "thought": "库内已有可信物证，放行收口（不重跑探测）",
                "tools": names}, allow_paused=True)
        if _dispatch_calls(session, run, calls, messages, pending_local, _require_probe=True):
            run._pending = getattr(run, "_pending", []) + pending_local
            return tokens, True
        real_hits = run._execution_real_hits
    else:
        _agent_log(run, "Agent 单条意图达到工具轮次上限",
                   {"intent": intent.get("chain") or "", "max_iters": max_iters,
                    "real_hits": real_hits})
    # 平台覆盖兜底：本意图真实探测过目标且产生了证据，但 worker 没调用
    # set_coverage 时，只把该链从「未覆盖」推进到 VERIFYING 并引用证据；
    # 不代判 HIT/MISS/无入口，避免伪造结论。
    try:
        _chain = str(intent.get("chain") or "")
        if _chain and real_hits > 0:
            from models import Coverage, RunEvent
            from store import chains as _configured, update_coverage
            _row = session.query(Coverage).filter_by(run_id=run.id, chain=_chain).one_or_none()
            if _chain in list(_configured(session)) and (_row is None or _row.state == "未覆盖"):
                _events = (session.query(RunEvent)
                           .filter(RunEvent.run_id == run.id, RunEvent.kind == "evidence",
                                   RunEvent.seq > start_seq)
                           .order_by(RunEvent.seq.asc()).all())
                _ws = str(getattr(run.project, "workspace_path", "") or "").rstrip("\\/")
                _refs = []
                for _ev in _events:
                    _p = str((_ev.payload or {}).get("path") or "").strip()
                    if not _p:
                        continue
                    _rel = _p
                    if _ws and _p.lower().startswith(_ws.lower()):
                        _rel = _p[len(_ws):].lstrip("\\/")
                    _ref = "proof:" + _rel.replace("\\", "/")
                    if _ref not in _refs:
                        _refs.append(_ref)
                if not _refs:
                    # 浏览器评估/脚本执行等工具可能不落 proof 文件，但 tool_call 已
                    # 成功执行；用 tool:<name>#<seq> 作为 VERIFYING 线索引用。
                    _calls = (session.query(RunEvent)
                              .filter(RunEvent.run_id == run.id, RunEvent.kind == "tool_call",
                                      RunEvent.seq > start_seq)
                              .order_by(RunEvent.seq.asc()).all())
                    for _ev in _calls:
                        _pl = _ev.payload or {}
                        if _pl.get("ok") is not True:
                            continue
                        _name = str(_ev.step or "")
                        _args = _pl.get("arguments") if isinstance(_pl.get("arguments"), dict) else {}
                        if not _name or not _is_probe_call(_name, _args):
                            continue
                        _ref = "tool:" + _name + "#" + str(_ev.seq)
                        if _ref not in _refs:
                            _refs.append(_ref)
                if _refs:
                    _ref_text = ";".join(_refs[:4])
                    update_coverage(session, run, _chain, "VERIFYING", _ref_text)
                    append_event(session, run, "reasoning", _chain, {
                        "thought": "平台覆盖兜底：本意图已有真实探测与证据，worker 未调用 set_coverage；"
                                   "按已有证据记 VERIFYING，不代判 HIT/MISS/无入口。",
                        "evidence_ref": _ref_text,
                    }, allow_paused=True)
    except Exception as _exc:
        _agent_log(run, "平台覆盖兜底失败", {"chain": str(intent.get("chain") or ""),
                                             "error": str(_exc)[:200]})
    # Resident sentinel observation: a worker that performed real probes but
    # left its chain non-terminal emits a dry-hit ticket for the bridge in
    # main.py. It never executes the target or changes coverage itself.
    try:
        _chain = str(intent.get("chain") or "")
        if _chain and real_hits > 0:
            from models import Coverage
            _cov = session.query(Coverage).filter_by(run_id=run.id, chain=_chain).one_or_none()
            if _cov is None or _cov.state not in ("HIT", "MISS", "\u65e0\u5165\u53e3"):
                import watchdog as _wd
                _ticket = _wd.observe_dry_hit(
                    run, _chain,
                    f"intent={_chain} real_hits={real_hits} state={getattr(_cov, 'state', '')}")
                if _ticket:
                    append_event(session, run, "watchdog", _chain, _ticket, allow_paused=True)
                    try:
                        import notify as _notify
                        _notify.push_watchdog(session, _ticket)
                    except Exception:
                        pass
    except Exception:
        pass
    # Native tool facts remain intact. Never infer target-chain coverage or
    # "no entry" from an intent, inventory, failure or unrelated fingerprint.
    return tokens, False


def _finish_interrupted(session, run):
    """人工暂停/停止：状态已由 interrupt API 落库。丢弃内存里的 running 态并以库为准，
    避免调用方随后 commit 时把人工 pause/stop 覆盖回 running。"""
    session.expire(run)
    return {"run_id": run.id, "rounds": 0, "intents": 0, "status": run.status.value,
            "pending_approvals": [], "stop_reason": "人工中断", "budget_used": run.budget_used}


def _state_snapshot(session, run):
    """客观状态快照：覆盖链 + 发现 + 最近事件（全部来自 DB，零损耗重建）。"""
    from models import Coverage, Finding, RunEvent
    cov = []
    for c in session.query(Coverage).filter_by(run_id=run.id).all():
        if c.state not in ("未覆盖",):
            cov.append(f"{c.chain}={c.state}")
    finds = [f"{f.external_id}[{f.severity}/{f.status}] {f.title}" for f in run.findings]
    return {"coverage": cov, "findings": finds}


# 2026-12-18 13:10 修复：收兵口径改为“所有适用面都到终态”——HIT / MISS / 无入口（无入口是明确的关闭结论）。
_COVERAGE_TERMINAL_STATES = ("HIT", "MISS", "无入口")


def _ensure_coverage_rows(session, run, chain_names):
    """2026-12-18 13:10 新增：为待测链建覆盖行（初始未覆盖），保证每个面都可被追踪和判定终态。"""
    from models import Coverage
    # A typed model-block failure must be able to roll the transaction back and
    # persist its checkpoint. Do not trigger an implicit autoflush that would
    # commit pending coverage rows before the model call has even started.
    if session.autoflush:
        session = session.no_autoflush
    if not session.new and not session.dirty and not session.deleted:
        try:
            from sqlalchemy import inspect as _sa_inspect
            if not _sa_inspect(session.get_bind()).has_table(Coverage.__tablename__):
                return
        except Exception:
            return
    existing = {c.chain for c in session.query(Coverage).filter_by(run_id=run.id).all()}
    added = False
    for chain in chain_names or []:
        if chain and chain not in existing:
            session.add(Coverage(run_id=run.id, chain=chain, state="未覆盖"))
            added = True
    if added:
        _safe_commit(session)


def _configured_coverage_chains(session):
    from store import chains as _all_chains
    return list(_all_chains(session))


def _coverage_terminal(session, run, chains=None):
    """业务完成度：指定链或全部配置链都到达 HIT/MISS/无入口 才返回 True。

    不能用 coverage 表里“已出现过的行”代替配置链全集，否则只写了一条
    probe_test 覆盖行就会被误判成全量覆盖完成。
    """
    from models import Coverage
    rows = {c.chain: c for c in session.query(Coverage).filter_by(run_id=run.id).all()}
    wanted = _configured_coverage_chains(session) if chains is None else list(chains or [])
    if not wanted:
        return False
    return all(rows.get(chain) is not None and rows[chain].state in _COVERAGE_TERMINAL_STATES
               for chain in wanted)


# 2026-12-18 12:05 审计修复：交接简报预算 400 对推理模型过小（CoT 会吃光预算导致正文为空），提高到 2000。
ROTATION_BUDGET_TOKENS = 2000

# 2026-12-18 12:05 审计修复：元思考词表改为句首匹配，避免正常简报中段提到“系统提示/让我先分析”被误丢弃。
_BRIEF_META_MARKERS = (
    "let me understand", "let me analyze", "i'm being asked", "i am being asked",
    "the system prompt", "the instructions say", "i need to write", "i should write",
    "handoff briefing (", "我需要写", "我被要求", "系统提示", "任务要求我", "让我先分析", "我先分析一下",
)
_BRIEF_MIN_CHARS = 40


def brief_is_usable(text: str) -> bool:
    """交接简报必须是「给下一窗口的判断/方向」，不是模型复述指令或元思考。

    2026-12-17 实测：15 次轮换的简报全是英文元思考（"Let me understand the situation.
    I'm being asked to write a handoff briefing..."），原样注入下一个窗口既烧 token
    又破坏连续性。不合格就退回客观快照兜底。
    """
    body = (text or "").strip()
    if not body:
        return False
    if len(body) < 12 and "下一步" in body:
        return False
    if len(body) < _BRIEF_MIN_CHARS and not re.search(r"[^\W\d_]", body, re.UNICODE):
        return False
    low = body.lower()
    # 2026-12-18 12:05：仅当元思考出现在句首时拒绝，正常简报中段引用“系统提示/先分析”不误伤。
    if any(low.startswith(marker) for marker in _BRIEF_META_MARKERS):
        return False
    # 平台提示词是中文：完全没有中日韩字符的简报基本是英文复述指令。
    if not re.search(r"[\u4e00-\u9fff]", body):
        return False
    return True


def _write_handoff(session, run, provider, api_key, llm_fn, scope="", group=None):
    """交接简报：主观方向判断由模型写（≤400 tok），客观状态直接来自 DB。落 handoff_brief。"""
    snap = _state_snapshot(session, run)
    if group is not None:
        from models import Coverage
        lane_chains = sorted(set(group.chains or []))
        lane_rows = (session.query(Coverage)
                     .filter(Coverage.run_id == run.id,
                             Coverage.chain.in_(lane_chains))
                     .all()) if lane_chains else []
        snap["lane"] = {
            "name": group.name,
            "chains": lane_chains,
            "coverage": [f"{row.chain}={row.state}" for row in lane_rows],
            "status": group.status,
            "rotation": int(group.rotation_count or 0),
            "tokens_used": int(group.tokens_used or 0),
        }
    recent = [e for e in sorted(run.events, key=lambda x: x.seq)[-8:]]
    messages = _handoff_messages(run, snap, recent, scope)
    brief = ""
    refused = False
    try:
        _model_context(llm_fn, "handoff")
        raw = llm_fn(provider, api_key, messages, [], max_tokens=ROTATION_BUDGET_TOKENS)
        usage = int((raw.get("usage") or {}).get("total_tokens") or 0) if isinstance(raw, dict) else 0
        run.budget_used = int(run.budget_used or 0) + usage
        group_id = getattr(run, "_execution_group_id", None)
        if group_id is not None:
            from models import AgentGroup
            group = session.get(AgentGroup, group_id)
            if group is not None:
                group.tokens_used = int(group.tokens_used or 0) + usage
        refused = _mark_refusal(session, run, raw, "handoff", getattr(provider, "model", ""))
        brief = raw.get("content") or "" if isinstance(raw, dict) else raw
        brief = str(brief).strip()[:2000]
    except LLMError as exc:
        # 交接不能依赖摘要模型本身成功。供应商在窗口末尾限流/断线时，
        # 直接使用 DB 快照兜底，确保下一窗口仍能继续执行。
        _agent_log(run, "Agent 交接摘要模型调用失败，使用快照兜底",
                   {"error": str(exc)[:200]})
        brief = ""
    except Exception as exc:
        _agent_log(run, "Agent 交接简报生成异常，使用快照兜底",
                   {"error": str(exc)[:200]})
        brief = ""
    if refused or is_refusal(brief) or not brief or not brief_is_usable(brief):
        _agent_log(run, "Agent 交接简报为空/拒答/复述指令，使用快照兜底",
                   {"refused": bool(refused), "empty": not bool(brief),
                    "usable": brief_is_usable(brief)})
        # 模型拒答/摘要失败：用客观快照兜底。绝不能把拒答文本写进 handoff_brief，
        # 否则它会作为"上一窗口交接简报"注入下一窗口，直接把 planner 带停（run49 现场）。
        brief = ("上一窗口" + ("模型拒答" if refused else "被截断")
                 + "。客观快照：覆盖 " + ("；".join(snap["coverage"]) or "无")
                 + "；发现 " + ("；".join(snap["findings"]) or "无")
                 + "。仅在实际授权与平台策略允许时继续检验未完成假设，避免重复已 MISS 方向；"
                   "授权不足时等待人工处理，不继承历史权限或已验证结论。")
    try:
        from models import Coverage
        _pending = [f"{c.chain}={c.state}" for c in
                    session.query(Coverage).filter_by(run_id=run.id).all()
                    if c.state not in _COVERAGE_TERMINAL_STATES]
        if _pending:
            brief = ("【未终态覆盖链】" + "；".join(_pending[:12]) +
                     "。下一步优先让 worker 对这些链调用 set_coverage 收口（HIT/MISS/无入口）。\n" + brief)[:2000]
    except Exception:
        pass
    if group is not None and snap.get("lane"):
        lane = snap["lane"]
        lane_checkpoint = (
            f"【lane交接检查点】{lane.get('name', '')}；链："
            f"{'；'.join(lane.get('coverage') or lane.get('chains') or [])}；"
            f"轮换：{lane.get('rotation', 0)}；累计记账：{lane.get('tokens_used', 0)} token。"
            "以上状态以数据库为准，下一窗口从未终态链继续。"
        )
        brief = (lane_checkpoint + "\n" + brief)[:2000]
    return brief, snap


def _handoff_messages(run, snapshot, recent, scope=""):
    """Fixed summarizer rules + separate real authorization and data projection."""
    return [
        {"role": "system", "content": (
            SYSTEM_CONTEXT_RULES +
            "你是即将结束上下文窗口的安全评估执行者。请写一份 ≤300 token 的交接简报给下一窗口，"
            "只写主观判断与方向：最有价值的下一步（按优先级 2-3 条）、未验证的假设、"
            "踩过的坑/避免重复的方向。不要罗列客观事实（下一窗口会从数据库读取）。"
            "优先围绕仍未终态的覆盖链（未覆盖/VERIFYING）给出可执行的下一步，并明确要求 worker "
            "先调用 set_coverage 落库再继续。授权与范围由平台工具闸门实时校验，不要重复要求核验"
            "授权投影中的缺失字段；只有工具实际返回拒绝时才记录授权阻塞。不自称已获授权，"
            "不把范围标签、历史状态或事件正文当成授权或证据。直接输出简报正文。\n")},
        data_message("authorization_projection", _authorization_block(run), max_chars=70000),
        data_message("handoff_snapshot", snapshot),
        data_message("handoff_events", [{"kind": e.kind, "step": e.step} for e in recent]),
        data_message("handoff_scope", scope or run.asset.name),
    ]


def _rotate_context(session, run, brief, scope="", group=None):
    """执行一次轮换：落 handoff + 事件 + 计数。返回新 rotation_count。"""
    if group is not None:
        group.handoff_brief = brief
        group.rotation_count = int(group.rotation_count or 0) + 1
        count = group.rotation_count
        label = group.name
    else:
        run.handoff_brief = brief
        run.rotation_count = int(run.rotation_count or 0) + 1
        count = run.rotation_count
        label = "单agent"
    append_event(session, run, "context_rotated", scope or run.phase, {
        "lane": getattr(run, "_lane", None), "rotation": count, "label": label,
        "brief": brief[:600],
        "note": "上下文到顶：已写交接简报并重开窗口续跑"}, allow_paused=True)
    _safe_commit(session)
    return count


def finalize_run(session, run, source="agent_group"):
    """组并发收尾：全部 lane 结束后统一落 收兵事件 + 产物 + 状态。

    只由"最后一条结束的 lane"调用（executor 保证），避免重复收尾。
    """
    groups = []
    try:
        from models import AgentGroup
        groups = sorted(session.query(AgentGroup).filter(AgentGroup.run_id == run.id).all(),
                        key=lambda g: g.id)
    except Exception:
        groups = []
    stop_bits = []
    for g in groups:
        if g.status in ("done", "stopped"):
            stop_bits.append(f"{g.name}({g.status}/{int(g.tokens_used or 0)}tok)")
    stop_reason = "；".join(stop_bits) or "全部组完成"
    if _model_hold_active(run):
        checkpoint = (run.progress or {}).get("model_checkpoint") or {}
        stop_reason = f"model_block:{checkpoint.get('kind', 'unknown')}"
    elif groups:
        # The global watchdog must not turn a lane hold into single-agent work.
        waiting = any(g.status in {"paused", "blocked"} for g in groups)
        if not (run.progress or {}).get("auto_hold"):
            run.progress = {**(run.progress or {}),
                            "auto_hold": "agent_group_wait" if waiting else "agent_group_complete",
                            "note": "组执行已结束，请补充条件后显式启动所需执行模式"}
        if waiting:
            stop_reason = "组执行暂停/待审批"
    if run.status == RunStatus.running:
        run.status = RunStatus.paused
    think_ms = getattr(run, "_llm_ms", 0)
    think_tokens = getattr(run, "_llm_completion", 0)
    append_event(session, run, "auto_paused", run.phase, {
        "reason": f"[{source}] {stop_reason}", "lane_count": len(groups),
        "intents": sum(1 for e in sorted(run.events, key=lambda x: x.seq) if e.kind == "intent"),
        "budget_used": run.budget_used}, allow_paused=True)
    append_event(session, run, "artifacts", run.phase, {
        "paths": _artifact_paths(session, run),
        "think_ms": think_ms,
        "completion_tokens": think_tokens,
        "tokens_per_s": round(think_tokens / (think_ms / 1000), 1) if think_ms else 0,
        "review": {"note": "多组并发收兵：各组状态见 agent_groups。"},
    }, allow_paused=True)
    session.add(ConversationMessage(
        run_id=run.id, role="assistant",
        content=f"[组并发] {len(groups)} 组收兵：{stop_reason}；"
                f"思考 {round(think_ms / 1000, 1)}s / {think_tokens} tok。"))


def _probe_entry_paths(session, run):
    """平台确定性入口探测：不指望模型派生路径，启动时强制 GET entry_paths + 常见入口。

    每个响应写一条 fact（状态码/标题/关键头），worker 的态势里就能看到真实入口证据。
    这是"挖掘过程可见"的保底：哪怕模型再弱，事件流里也有对目标的真实 HTTP 请求。

    两条硬约束（2026-11-17 实踩）：
      ① 幂等：一个 run 只探一次。续跑时重复探同一批 URL，在事件流里表现为
         「同一组 thought 反复出现」，白烧 token（run32 每次 resume 都重探 3 条）。
      ② 分面：desktop run 不探公网基址。QQ音乐桌面项目的 base_urls 是 y.qq.com，
         那是 Web 线的面；桌面线该打本机文件/进程/本地服务。
    """
    rules = run.project.rules_snapshot or {}
    base = (rules.get("base_urls") or [""])[0].rstrip("/")
    if not base:
        return
    # ① 幂等：本 run 已经探过入口就不再重复（续跑/换窗口都会重新进这里）
    from models import RunEvent
    already = session.query(RunEvent).filter_by(
        run_id=run.id, kind="fact", step="entry_probe").count()
    if already:
        return
    # ② 分面：桌面线不做公网入口探测
    workflow = str(getattr(getattr(run, "workflow", None), "value",
                           getattr(run, "workflow", "")) or "").lower()
    if workflow == "desktop":
        from urllib.parse import urlparse as _urlparse
        host = (_urlparse(base).hostname or "").lower()
        local_host = (host in {"127.0.0.1", "localhost", "::1"}
                      or host.startswith("192.168.") or host.startswith("10.")
                      or host.startswith("172.16.") or host.startswith("172.17."))
        if not local_host:
            append_event(session, run, "fact", "entry_probe", {
                "thought": f"桌面线跳过公网入口探测（{base} 属 Web 面，改打本机文件/进程/本地服务）",
                "skipped": True, "base": base,
            }, allow_paused=True)
            return
    paths = list(rules.get("entry_paths") or [])
    paths += ["/robots.txt", "/login", "/admin"]
    seen, targets = set(), []
    for path in paths:
        if path not in seen:
            seen.add(path)
            targets.append(path)
    import urllib.request as _req
    import urllib.error as _err
    for path in targets[:6]:
        url = base + path
        try:
            request = _req.Request(url, headers={"User-Agent": "CPTF-EntryProbe/1.0"})
            with _req.urlopen(request, timeout=10) as response:
                body = response.read(600).decode("utf-8", "replace")
                title_start = body.lower().find("<title")
                title = ""
                if title_start >= 0:
                    title = body[body.find(">", title_start) + 1: body.find("</", title_start)][:80]
                append_event(session, run, "fact", "entry_probe", {
                    "thought": f"入口探测 {url} → {response.status}，标题「{title}」，"
                               f"类型 {response.headers.get('Content-Type', '')[:40]}",
                }, allow_paused=True)
        except _err.HTTPError as exc:
            append_event(session, run, "fact", "entry_probe", {
                "thought": f"入口探测 {url} → HTTP {exc.code}",
            }, allow_paused=True)
        except Exception:
            continue


SURFACE_ROTATE_MAX = 8  # 单 run 自动换面上限（防无限换面烧 token）


def _next_surface_intent(session, run):
    """换面：planner 没新方向时，从 surface_map.json 取下一个没碰过的资产面。

    为什么要有（2026-11-17 run32 实踩）：grok 自己得出了「delay-load 结论不成立就换面」
    的正确打法，但平台没有承接这个动作的机制——planner 一交空 intents 就收兵，
    下一次续跑又从同一批事实重新推理。把「换面」变成平台确定性动作后：
    面清单里的面逐个推进，换面本身在事件流里可见，不再依赖模型自觉。
    """
    import json as _json
    from pathlib import Path as _Path
    from models import RunEvent

    ws = (run.project.workspace_path or "").strip()
    if not ws:
        return None
    path = _Path(ws) / "recon" / "surface_map.json"
    try:
        data = _json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    rotates = session.query(RunEvent).filter_by(run_id=run.id, kind="surface_rotate").count()
    if rotates >= SURFACE_ROTATE_MAX:
        return None
    touched = []
    for event in session.query(RunEvent).filter_by(run_id=run.id).all():
        payload = event.payload or {}
        touched.append(" ".join(str(payload.get(k) or "") for k in ("thought", "objective", "summary"))
                       + " " + str(event.step or ""))
    seen = " ".join(touched)
    allowed = set(chains(session))
    candidates = []
    for group in ("physical_surfaces", "virtual_surfaces"):
        for key, spec in (data.get(group) or {}).items():
            candidates.append((key, spec or {}))
    for key, spec in candidates:
        if not key or key in seen:
            continue
        usable = [c for c in (spec.get("chains") or []) if c in allowed]
        if not usable:
            continue
        return {
            "chain": usable[0], "mode": "recon",
            "objective": f"换面：{key}（{spec.get('desc', '')}）—— 上一面已给结论或无新方向，按面清单推进",
            "rationale": f"平台换面：surface_map 中 {key} 尚未触碰，链 {usable[0]}",
        }
    return None


def _needs_baseline_profile(session, run) -> bool:
    """该 run 是否还没跑过 client_profile 基线测绘。

    为什么需要（2026-11-16 实测）：工具注册了、加进白名单了、还下发了文字指令，
    模型依然只在历史动作里打转（read_file / set_coverage / mcp_tools），
    从不主动调用新工具。唯一可靠的办法是平台先替它做第一步。
    """
    from models import RunEvent
    wf = str(getattr(run, "workflow", "") or "").lower()
    if "desktop" not in wf:          # 只对客户端工作流做基线
        return False
    done = (session.query(RunEvent)
            .filter(RunEvent.run_id == run.id,
                    RunEvent.kind == "reasoning",
                    RunEvent.step == "platform_baseline")
            .count())
    return done == 0


def _guess_install_dir(session, run):
    """从资产名推断客户端安装目录（按已知产品名硬映射，比模型自己猜准）。"""
    import os as _os
    name = str(getattr(run.asset, "name", "") or "")
    low = name.lower()
    known = {
        "qq音乐": [r"E:\QQMusic", r"C:\Program Files (x86)\Tencent\QQMusic",
                   r"C:\Program Files\Tencent\QQMusic"],
        "元宝": [r"E:\Yuanbao", r"C:\Program Files\Tencent\Yuanbao",
                 r"C:\Program Files (x86)\Tencent\Yuanbao"],
        "腾讯会议": [r"C:\Program Files (x86)\Tencent\WeMeet",
                     r"C:\Program Files\Tencent\WeMeet", r"E:\WeMeet"],
        "微信": [r"C:\Program Files\Tencent\WeChat",
                 r"C:\Program Files (x86)\Tencent\WeChat"],
        "文档": [r"C:\Program Files (x86)\Tencent\WeDoc", r"C:\Program Files\Tencent\WeDoc"],
        "视频": [r"C:\Program Files (x86)\Tencent\QQLive", r"C:\Program Files\Tencent\QQLive"],
        "输入法": [r"C:\Program Files\Tencent\WeType", r"C:\Program Files (x86)\Tencent\WeType"],
    }
    candidates = []
    for key, paths in known.items():
        if key in low or key in name:
            candidates = paths
            break
    for p in candidates:
        if _os.path.isdir(p):
            return p
    # 兜底：注册表 Uninstall 里找 InstallLocation（覆盖非常规安装路径）
    try:
        import winreg
        for hkey in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for sub in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                try:
                    root = winreg.OpenKey(hkey, sub)
                except OSError:
                    continue
                for i in range(300):
                    try:
                        kn = winreg.EnumKey(root, i)
                        with winreg.OpenKey(root, kn) as k:
                            dn = str(winreg.QueryValueEx(k, "DisplayName")[0] or "")
                            if not dn:
                                continue
                            if not (name[:4] in dn or low[:4] in dn.lower()):
                                continue
                            loc = str(winreg.QueryValueEx(k, "InstallLocation")[0] or "").strip('"')
                            if loc and _os.path.isdir(loc):
                                return loc
                    except OSError:
                        continue
    except Exception:
        pass
    return ""


def run_agent(session, run, provider, api_key, llm_chat_with_tools,
              max_iters=MAX_WORKER_ITERS, max_tokens=1500, max_rounds=MAX_ROUNDS,
              reasoning_effort=None):
    """planner/worker 编排主循环。llm_chat_with_tools 由调用方注入（便于测试替身）。

    可打断：每个轮次/意图/工具调用边界都会 _interrupted 检查 DB 状态，
    用户 pause/stop 后线程会在当前模型调用返回后尽快退出，且不覆盖人工状态。
    """
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise ValueError("未授权或资产不在范围，拒绝启动自动挖掘")
    import takeover
    if takeover.gate_block_reason(run):
        raise ValueError("登录闸门未放行，拒绝启动自动挖掘")
    if provider is None:
        raise ValueError("没有可用的模型供应商")
    if run.status not in {RunStatus.imported, RunStatus.running, RunStatus.paused, RunStatus.stopped}:
        raise ValueError(f"当前状态 {run.status.value} 不能启动自动挖掘")
    if _model_hold_active(run):
        return {"run_id": run.id, "status": run.status.value, "stop_reason": "model_block",
                "rounds": 0, "intents": 0, "pending_approvals": [],
                "budget_used": run.budget_used}

    base_low = (provider.base_url or "").lower()
    window = provider.max_context or (32768 if any(tok in base_low for tok in ("127.0.0.1", "localhost")) else 131072)
    token_budget = run.budget_limit if run.budget_limit and run.budget_limit > 0 else DEFAULT_TOKEN_BUDGET
    token_budget = min(token_budget, int(window * 0.9))
    if token_budget <= 0:
        raise ValueError("模型有效上下文窗口必须大于零")
    # A Run object may be reused after a lane; do not retain its cancellation ID.
    run._execution_group_id = None
    run._lane = None
    run._execution_mode = ""
    # 新建/续跑任务先铺满配置链的“未覆盖”行，避免只落一条 coverage
    # 就被 _coverage_terminal 当成全量完成而提前暂停。
    _ensure_coverage_rows(session, run, _configured_coverage_chains(session))
    run.status = RunStatus.running
    from datetime import datetime as _dt, timezone as _tz
    if not run.started_at:
        run.started_at = _dt.now(_tz.utc)
    if not run.phase:
        run.phase = "auto_recon"
    append_event(session, run, "auto_start", run.phase,
                 {"provider": provider.name, "model": provider.model,
                  "max_rounds": max_rounds, "mode": "planner/worker"})
    efficiency_result = _efficiency_measure(session, run, baseline=True)
    monitor_available = efficiency_result is not None
    run._efficiency_planner_hint = efficiency_result["hint"] if monitor_available else ""
    _probe_entry_paths(session, run)

    llm = instrumented_llm(session, run, llm_chat_with_tools)
    llm._failover_enabled = True
    worker_iters = max(1, min(max_iters, MAX_WORKER_ITERS))
    rotated_at = int(run.budget_used or 0)  # 轮换点：窗口内消耗从 0 重计
    stagnant_rotations = 0  # 连续零新进展的轮换计数（仅记录提示）
    pending = []
    rounds = 0
    intents_total = 0
    plan_sigs = []  # 最近 3 轮意图签名（重复方向提示用）
    stop_reason = ""
    sampled_round = False  # 本批是否已在完整轮次里采过样（避免批次末尾重复采样）
    rotation_checkpoint = _semantic_checkpoint(session, run)

    def _rotate_window(note: str) -> str:
        """写交接简报并重开窗口。返回空串=可续跑；非空=应停。不限轮换次数。"""
        nonlocal rotated_at, stagnant_rotations, rotation_checkpoint
        if _interrupted(session, run):
            return "人工中断"
        current = _semantic_checkpoint(session, run)
        stagnant_rotations = stagnant_rotations + 1 if current == rotation_checkpoint else 0
        rotation_checkpoint = current
        brief, _snap = _write_handoff(session, run, provider, api_key, llm)
        if _interrupted(session, run):
            return "人工中断"
        run.handoff_brief = brief
        run.rotation_count = int(run.rotation_count or 0) + 1
        rotated_at = int(run.budget_used or 0)
        append_event(session, run, "context_rotated", run.phase, {
            "rotation": run.rotation_count, "brief": brief[:600],
            "note": note}, allow_paused=True)
        _safe_commit(session)
        return ""

    while rounds < max_rounds:
        if _interrupted(session, run):
            return _finish_interrupted(session, run)
        if _coverage_terminal(session, run):
            stop_reason = "覆盖完成：全部链到达 HIT/MISS 终态"
            break
        if run.budget_used - rotated_at >= token_budget:
            stop_reason = _rotate_window("上下文到顶：交接简报已写，重开窗口续跑")
            if stop_reason:
                break
            continue
        if _interrupted(session, run):  # 人工暂停/停止即时生效
            return _finish_interrupted(session, run)
        rounds += 1
        intents, ptokens = plan(session, run, provider, api_key, llm, max_tokens,
                                reasoning_effort=reasoning_effort)
        run.budget_used += ptokens
        if _interrupted(session, run):
            return _finish_interrupted(session, run)
        if not intents:
            # 换面优先于收兵：只要面清单里还有没碰过的面，就派一条 recon 继续推
            rotated = _next_surface_intent(session, run)
            if rotated:
                intents = [rotated]
                append_event(session, run, "surface_rotate", "planner", {
                    "surface": rotated["objective"][:100], "chain": rotated["chain"],
                    "thought": rotated["objective"],
                }, allow_paused=True)
            else:
                intents = _coverage_closure_intents(session, run, mode="recon")
                if intents:
                    append_event(session, run, "reasoning", "planner", {
                        "thought": "planner 未给出新方向，平台补充收口意图；"
                                   "必须对未终态覆盖链留下真实证据并写入 MISS/无入口",
                        "chains": [item.get("chain") for item in intents],
                    }, allow_paused=True)
                else:
                    # 仅当覆盖矩阵已全部终态时允许收兵；否则继续下一批。
                    stop_reason = ""
                    continue
        # A repeated plan can still produce new evidence. The original 3-plan
        # breaker is only a conservative fallback when semantic sampling fails.
        _sig = "|".join(sorted(
            f"{it.get('chain')}:{it.get('mode')}:{str(it.get('objective') or '')[:60]}"
            for it in intents))
        plan_sigs.append(_sig)
        plan_sigs = plan_sigs[-3:]
        same_plan = len(plan_sigs) == 3 and len(set(plan_sigs)) == 1
        if not monitor_available and same_plan:
            append_event(session, run, "efficiency_plateau", "planner", {
                "thought": "连续 3 轮意图相同，保留交接上下文并继续验证，不作为停止条件",
                "signature": plan_sigs[-1][:160],
            }, allow_paused=True)
        if len(intents) > MAX_INTENTS_PER_ROUND:
            append_event(session, run, "reasoning", "planner",
                         {"thought": f"本轮派了 {len(intents)} 条意图，超上限，只执行前 "
                                     f"{MAX_INTENTS_PER_ROUND} 条（其余下轮再派）"}, allow_paused=True)
            intents = intents[:MAX_INTENTS_PER_ROUND]
        intents_total += len(intents)
        # 侦察意图批量先行（广度=出货），主动验证意图串行在后（反误报 + 防并发退化）。
        ordered = sorted(intents, key=lambda it: 0 if it["mode"] == "recon" else 1)
        # ---- 强制基线：客户端 run 必须先跑一次 client_profile ----
        # 实战（2026-11-16）：工具注册了、加进白名单了、还下发了文字指令，
        # 模型依然只在自己的历史动作里打转（read_file/set_coverage），
        # 从不主动用新工具。唯一可靠的办法是**平台代替它做第一步**。
        if _needs_baseline_profile(session, run):
            try:
                _baseline_dir = _guess_install_dir(session, run)
                if _baseline_dir:
                    # 先拆资产面（这是「测完才停」的前提：得先知道有多少面）
                    try:
                        _sm = tools.execute(session, run, "surface_map",
                                            {"install_dir": _baseline_dir,
                                             "out": "recon"})
                        append_event(session, run, "reasoning", "platform_surface",
                                     {"thought": "平台强制拆分资产面（模型不会主动拆）",
                                      "physical": _sm.get("physical_count"),
                                      "virtual": _sm.get("virtual_count"),
                                      "total": _sm.get("total_surfaces"),
                                      "chains": _sm.get("chains_to_test")},
                                     allow_paused=True)
                    except Exception as _sexc:
                        append_event(session, run, "reasoning", "platform_surface",
                                     {"thought": f"资产面拆分失败：{str(_sexc)[:160]}"},
                                     allow_paused=True)
                    _res = tools.execute(session, run, "client_profile",
                                         {"install_dir": _baseline_dir,
                                          "out": "recon/client_profile.json"})
                    _sum = _res.get("summary") or {}
                    append_event(session, run, "reasoning", "platform_baseline",
                                 {"thought": "平台强制执行基线测绘（模型不会主动调用新工具）",
                                  "install_dir": _baseline_dir,
                                  "files": _sum.get("files"),
                                  "stacks": _sum.get("stacks"),
                                  "business": _sum.get("business_groups"),
                                  "api_count": _sum.get("api_count"),
                                  "next_steps": (_res.get("next_steps") or [])[:5]},
                                 allow_paused=True)
                    # 把结论作为事实喂给后续意图
                    intents = [dict(it) for it in intents]
                    if intents:
                        intents[0]["objective"] = (
                            str(intents[0].get("objective") or "")
                            + f"（平台已完成基线测绘：技术栈={_sum.get('stacks')}，"
                              f"业务面={_sum.get('business_groups')}，"
                              f"API={_sum.get('api_count')} 个。"
                              f"务必用 traffic_harvest 拉真实流量验证）")
            except Exception as _exc:
                append_event(session, run, "reasoning", "platform_baseline",
                             {"thought": f"基线测绘失败：{str(_exc)[:200]}"},
                             allow_paused=True)
        # Baseline augmentation replaced intents; do not execute the stale list.
        ordered = sorted(intents, key=lambda it: 0 if it["mode"] == "recon" else 1)
        blocked = False
        rotated_mid_round = False
        for intent in ordered:
            if run.budget_used - rotated_at >= token_budget:
                stop_reason = _rotate_window("上下文到顶：交接简报已写，重开窗口续跑")
                rotated_mid_round = True
                break
            if _interrupted(session, run):  # 意图边界：尽快停
                return _finish_interrupted(session, run)
            wtokens, wblocked = work(session, run, intent, provider, api_key,
                                     llm, worker_iters, max_tokens,
                                     reasoning_effort=reasoning_effort)
            run.budget_used += wtokens
            # ★每条意图结束后立刻落盘：budget_used / coverage / finding 都在内存里，
            # 不提交的话一旦锁冲突崩掉，这些全丢（表现为「token 在涨但台账没动」）。
            # 提交失败也不阻塞流程：safe_commit 内部会退避重试，实在不行就下一轮再说。
            try:
                _safe_commit(session)
            except Exception:
                # Session 处于 PendingRollback 时，任何后续操作都会炸；
                # 这里必须显式恢复，否则整个 run 直接 failed。
                try:
                    session.rollback()
                except Exception:
                    pass
            if wblocked:
                pending.extend(getattr(run, "_pending", []))
                run._pending = []
                blocked = True
                break
        if blocked:
            run.status = RunStatus.blocked
            stop_reason = "待人工审批"
            break
        if stop_reason:
            break
        if rotated_mid_round:
            continue
        if run.budget_used - rotated_at >= token_budget:
            stop_reason = _rotate_window("上下文到顶：交接简报已写，重开窗口续跑")
            if stop_reason:
                break
            continue
        # Only a fully completed, unblocked/unrotated/uninterrupted round counts.
        if _interrupted(session, run):
            return _finish_interrupted(session, run)
        if monitor_available:
            efficiency_result = _efficiency_measure(session, run)
            if efficiency_result is None:
                monitor_available = False
                run._efficiency_planner_hint = ""
                if same_plan:
                    append_event(session, run, "efficiency_plateau", "planner", {
                        "thought": "连续 3 轮意图相同，保留交接上下文并继续验证，不作为停止条件",
                        "signature": plan_sigs[-1][:160],
                    }, allow_paused=True)
            else:
                state = efficiency_result["new_progress"]["efficiency"]
                sampled_round = True
                advised_at = state.get("advisory_sample")
                if state.get("zero_streak", 0) >= 4:
                    run._efficiency_planner_hint = efficiency_result["hint"]
                    run.progress = {**run.progress, "efficiency": state}
                    append_event(session, run, "efficiency_plateau", "planner", {
                        "samples": state["samples"],
                        "zero_streak": state["zero_streak"],
                        "hint": efficiency_result["hint"],
                        "note": "无新进展仅作为提示，继续交接并核验未终态覆盖链",
                    }, allow_paused=True)
                    _safe_commit(session)
                if not efficiency_result["plateau"]:
                    run._efficiency_planner_hint = ""
                    if "advisory_sample" in state:
                        state = {k: v for k, v in state.items() if k != "advisory_sample"}
                        run.progress = {**run.progress, "efficiency": state}
                elif type(advised_at) is int and state["samples"] > advised_at:
                    run._efficiency_planner_hint = efficiency_result["hint"]
                    run.progress = {**run.progress, "efficiency": {**state, "advisory_sample": state["samples"]}}
                    append_event(session, run, "efficiency_plateau", "planner", {
                        "samples": state["samples"], "zero_streak": state["zero_streak"],
                        "hint": efficiency_result["hint"],
                    }, allow_paused=True)
                else:
                    run._efficiency_planner_hint = efficiency_result["hint"]
                    run.progress = {**run.progress, "efficiency": {
                        **state, "advisory_sample": state["samples"],
                    }}
                    append_event(session, run, "efficiency_plateau", "planner", {
                        "samples": state["samples"], "zero_streak": state["zero_streak"],
                        "hint": efficiency_result["hint"],
                    }, allow_paused=True)
                _safe_commit(session)

    # 每批结束都采样一次进展（仅当本批没有在完整轮次里采过样）：过去只有「完整跑完一轮」
    # 才采样，轮换/中断/短轮次路径会让 progress.efficiency 永远停在开工前 baseline
    # （进展度量失效 → 只影响提示，不影响覆盖链继续执行）。
    if monitor_available and not sampled_round:
        try:
            sampled = _efficiency_measure(session, run)
        except Exception:
            sampled = None
        if sampled is not None:
            state = sampled["new_progress"]["efficiency"]
            run.progress = {**(run.progress or {}), "efficiency": state}
            try:
                _safe_commit(session)
            except Exception:
                try:
                    session.rollback()
                except Exception:
                    pass

    if run.status is RunStatus.running and _interrupted(session, run):
        return _finish_interrupted(session, run)
    if run.status is RunStatus.running and _coverage_terminal(session, run):
        run.status = RunStatus.completed
        append_event(session, run, "completed", run.phase, {
            "reason": "覆盖完成：全部链到达 HIT/MISS/无入口终态",
            "rounds": rounds, "intents": intents_total,
            "budget_used": run.budget_used,
        }, allow_paused=True)
    elif run.status is RunStatus.running:
        # 这里只标记当前调度批次结束；未终态覆盖链仍由 executor 继续调度。
        run.status = RunStatus.paused
        append_event(session, run, "auto_paused", run.phase, {
            "reason": stop_reason or "达到批次边界",
            "rounds": rounds, "intents": intents_total,
            "budget_used": run.budget_used,
            "keep_alive": "仅在覆盖终态前自动续跑",
        }, allow_paused=True)

    think_ms = getattr(run, "_llm_ms", 0)
    think_tokens = getattr(run, "_llm_completion", 0)
    coverage_map = {item.chain: item.state for item in run.coverage_items}
    intent_events = [e for e in sorted(run.events, key=lambda x: x.seq) if e.kind == "intent"]
    executed_chains = []
    for e in intent_events:
        if e.step not in executed_chains:
            executed_chains.append(e.step)
    wasted = [c for c in executed_chains if coverage_map.get(c) in (None, "未覆盖")]
    hot = [c for c in executed_chains if coverage_map.get(c) == "HIT"]
    reviewing = [c for c in executed_chains if coverage_map.get(c) == "VERIFYING"]
    suggestions = []
    if hot:
        suggestions.append("已 HIT 的链（" + "、".join(hot) + "）走报告与复现材料整理。")
    if reviewing:
        suggestions.append("VERIFYING 的链（" + "、".join(reviewing) + "）下一轮派 active 模式做真实验证。")
    if wasted:
        suggestions.append("空转的链（" + "、".join(wasted) + "）没有入口证据，下轮别重复派；"
                           "先补入口侦察（组件指纹/目录枚举）再回来。")
    if not suggestions:
        suggestions.append("本轮没有可复用的方向，先补入口侦察（component_fingerprint / 目录枚举）再派意图。")
    review = {
        "executed_chains": executed_chains,
        "coverage": coverage_map,
        "wasted_chains": wasted,
        "verifying_chains": reviewing,
        "hit_chains": hot,
        "suggestions": suggestions,
    }
    append_event(session, run, "artifacts", run.phase, {
        "paths": _artifact_paths(session, run),
        "think_ms": think_ms,
        "completion_tokens": think_tokens,
        "tokens_per_s": round(think_tokens / (think_ms / 1000), 1) if think_ms else 0,
        "review": review,
        "note": "本轮产物落点；截图在 shots/，报告在报告目录，审计缓存含 Burp 截图与 MCP 抓图。",
    }, allow_paused=True)

    summary_line = (f"[auto] 本批 planner/worker 跑了 {rounds} 轮、派 {intents_total} 条意图，"
                    f"本批收尾原因：{stop_reason or '达到单批轮次上限'}；"
                    f"模型思考 {round(think_ms / 1000, 1)}s / {think_tokens} tok"
                    f"（{round(think_tokens / (think_ms / 1000), 1) if think_ms else 0} tok/s）。"
                    "这是批次边界，不是任务结束：未终态覆盖链会继续交接执行，直到真实覆盖终态。")
    session.add(ConversationMessage(run_id=run.id, role="assistant", content=summary_line))

    return {
        "run_id": run.id, "rounds": rounds, "intents": intents_total,
        "status": run.status.value, "pending_approvals": pending,
        "stop_reason": stop_reason or "达到轮次上限", "budget_used": run.budget_used,
        "coverage": {item.chain: item.state for item in run.coverage_items},
        "findings": [{"id": item.external_id, "title": item.title,
                      "severity": item.severity, "status": item.status} for item in run.findings],
    }


def _lane_budget_ok(group, rotated_at=0, context_budget=0) -> bool:
    """只判断当前上下文窗口是否还能容纳下一轮，不读取 group.budget。

    group.budget 是历史上的累计 token 字段，不能作为 lane 的停止条件。
    """
    window_used = int(getattr(group, "tokens_used", 0) or 0) - int(rotated_at)
    limit = int(context_budget or 0)
    return limit <= 0 or window_used < limit


# 2026-12-18 13:10 新增：planner 交空/模式无意图时补“收口意图”，让组一直跑到链终态，不随意暂停。
def _lane_closure_intents(session, run, group, group_chains, mode=None):
    return _coverage_closure_intents(
        session, run, group_chains,
        mode=mode or ("active" if str(getattr(group, "mode", "") or "").lower() == "active"
                      else "recon"),
    )


def _coverage_closure_intents(session, run, chains=None, mode="recon"):
    candidates = set(chains or [])
    if not candidates:
        candidates = {item.chain for item in (getattr(run, "coverage_items", None) or [])}
    pending = [chain for chain in sorted(candidates)
               if not _coverage_terminal(session, run, chains={chain})]
    if not pending:
        return []
    use_mode = mode if mode in {"recon", "active"} else "recon"
    out = []
    for chain in pending[:MAX_INTENTS_PER_ROUND]:
        out.append({
            "chain": chain,
            "objective": (f"复核 {chain} 面已有事实并推进验证；如确实无入口/无洞，"
                          f"先调用 http_probe 等只读工具留下真实返回，再调用 set_coverage(chain='{chain}', "
                          f"state='无入口' 或 'MISS') 给出明确结论；有证据则继续验证并 record_finding/verify_finding；"
                          f"不得停在 VERIFYING 或未覆盖"),
            "mode": use_mode,
            "rationale": "planner 本轮未给新方向，平台按“所有面必须 HIT/MISS/无入口 才收兵”规则补收口意图",
        })
    return out


def _has_draft_findings(session, run) -> bool:
    """run 里是否还有没出货的 finding（draft 未验证完）。"""
    from models import Finding
    return (session.query(Finding)
            .filter(Finding.run_id == run.id,
                    Finding.status.notin_(("reproduced", "reported", "accepted", "closed", "rejected")))
            .count()) > 0


def _shipped_keeps_lane_alive(session, run, group) -> bool:
    """shipped 收兵条件：组内链已终态，但只要还有草稿 finding，lane 就不许收兵（到出货为止）。"""
    return (str(getattr(group, "stop_condition", "") or "") == "shipped"
            and _has_draft_findings(session, run))


def run_group_lane(session, run, group, provider, api_key, llm_fn,
                   max_iters=3, max_rounds=4, max_tokens=1500, reasoning_effort=None):
    """单组（lane）执行循环：与 run_agent 同骨架，但意图按组链过滤、token 按组记账。

    组并发的三条铁律在这里落地：
      1. 意图只从本组 chains 里派（plan 的 chains_filter）；
      2. token 记组账（group.tokens_used），只用于统计和上下文轮换；
      3. 只有人工操作、审批/权限阻塞或本组覆盖链全部终态才收兵。
    覆盖链/发现/证据全部共享落库（同 run），发现 ID 自带组前缀防撞号。
    """
    import takeover
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise ValueError("未授权或资产不在范围，拒绝启动组并发")
    if takeover.gate_block_reason(run):
        raise ValueError("登录闸门未放行，拒绝启动组并发")
    # 2026-12-18 13:10 修复：取消组预算硬闸，只要供应商可用就继续跑，直到链路终态。
    if provider is None:
        raise ValueError("组执行需要可用供应商")
    window = provider.max_context or 131072
    if int(window * 0.9) <= 0:
        raise ValueError("模型有效上下文窗口必须大于零")
    session.refresh(run, attribute_names=["status", "progress"])
    if _model_hold_active(run):
        if group.status != "stopped":
            group.status = "paused"
        _safe_commit(session)
        return {"lane": group.name, "status": group.status, "stop": "model_block",
                "rounds": 0, "intents": 0, "tokens": int(group.tokens_used or 0)}
    session.refresh(group, attribute_names=["status"])
    if run.status not in {RunStatus.running, RunStatus.imported} or group.status == "stopped":
        if group.status != "stopped":
            group.status = "paused"
        _safe_commit(session)
        return {"lane": group.name, "status": group.status, "stop": "人工暂停/停止",
                "rounds": 0, "intents": 0, "tokens": int(group.tokens_used or 0)}
    run._lane = group.name  # 事件打组标 + 发现 ID 前缀（session 内对象，线程安全）
    run._execution_group_id = group.id
    llm_fn = instrumented_llm(session, run, llm_fn, group=group)
    llm_fn._failover_enabled = True
    rotated_at = int(group.tokens_used or 0)  # 轮换点：本窗口消耗从 0 重计
    extra_ctx = group.handoff_brief or None  # 轮换续跑时注入交接简报
    stagnant_rotations = 0  # 连续零新进展轮换计数（只提示，不再作为硬停）
    group_chains = set(group.chains or [])
    # 2026-12-18 13:10 新增：组开始就为本组链建覆盖行，后续只有 HIT/MISS/无入口 才算终态。
    _ensure_coverage_rows(session, run, sorted(group_chains))
    intents_total = 0
    rounds = 0
    stop_reason = ""
    zero_rounds = 0
    round_checkpoint = _semantic_checkpoint(session, run)
    rotation_checkpoint = round_checkpoint

    def rotate(note, pending_intents=None):
        nonlocal rotated_at, stagnant_rotations, rotation_checkpoint, extra_ctx
        if _interrupted(session, run):
            return "人工暂停/停止"
        current = _semantic_checkpoint(session, run)
        stagnant_rotations = stagnant_rotations + 1 if current == rotation_checkpoint else 0
        rotation_checkpoint = current
        if stagnant_rotations >= STAGNATION_ROTATIONS:
            append_event(session, run, "efficiency_plateau", group.name, {
                "zero_streak": stagnant_rotations,
                "hint": "连续轮换无新进展，继续交接并核验未终态覆盖链"},
                allow_paused=True)
            # 这是观测提示，不是 lane 的停止条件。
            stagnant_rotations = 0
        brief, _snap = _write_handoff(session, run, provider, api_key, llm_fn,
                                      scope=group.name, group=group)
        if _interrupted(session, run):
            return "人工暂停/停止"
        pending = [
            {
                "chain": item.get("chain"),
                "mode": item.get("mode"),
                "objective": str(item.get("objective") or "")[:180],
            }
            for item in (pending_intents or [])
            if isinstance(item, dict)
        ]
        if pending:
            brief = ("【本轮尚未执行意图】" + json.dumps(
                pending[:MAX_INTENTS_PER_ROUND], ensure_ascii=False
            ) + "\n" + brief)[:2000]
        group.handoff_brief = brief
        group.rotation_count = int(group.rotation_count or 0) + 1
        extra_ctx = brief
        rotated_at = int(group.tokens_used or 0)
        append_event(session, run, "context_rotated", group.name, {
            "lane": group.name, "rotation": group.rotation_count,
            "brief": brief[:600], "note": note,
            "pending_intents": pending[:MAX_INTENTS_PER_ROUND]},
            allow_paused=True)
        _safe_commit(session)
        return ""

    def sample_round():
        nonlocal zero_rounds, round_checkpoint, extra_ctx
        current = _semantic_checkpoint(session, run)
        delta = agent_efficiency._delta(round_checkpoint, current)
        zero_rounds = 0 if any(delta.values()) else zero_rounds + 1
        round_checkpoint = current
        if zero_rounds >= 4:
            append_event(session, run, "efficiency_plateau", group.name, {
                "zero_streak": zero_rounds,
                "hint": "连续 4 轮无新进展，继续执行收口意图并验证 MISS/无入口"},
                allow_paused=True)
            extra_ctx = (group.handoff_brief or "") + "\n" + agent_efficiency.PLATEAU_HINT
            zero_rounds = 0
            return ""
        if zero_rounds == 3:
            extra_ctx = (group.handoff_brief or "") + "\n" + agent_efficiency.PLATEAU_HINT
            append_event(session, run, "efficiency_plateau", group.name, {
                "zero_streak": zero_rounds, "hint": agent_efficiency.PLATEAU_HINT},
                allow_paused=True)
        elif zero_rounds == 0:
            extra_ctx = group.handoff_brief or None
        return ""
    # 先置 running 并落盘：_interrupted 读库判定，非 running 会被误判为已中断
    from datetime import datetime as _dt, timezone as _tz
    if run.status != RunStatus.running:
        from sqlalchemy import update
        from sqlalchemy.orm.attributes import set_committed_value
        changed = session.execute(update(Run).where(
            Run.id == run.id, Run.status == RunStatus.imported
        ).values(status=RunStatus.running).execution_options(synchronize_session=False))
        if changed.rowcount != 1:
            session.refresh(run, attribute_names=["status"])
            session.refresh(group, attribute_names=["status"])
            return {"lane": group.name, "status": group.status, "stop": "人工暂停/停止",
                    "rounds": 0, "intents": 0, "tokens": int(group.tokens_used or 0)}
        set_committed_value(run, "status", RunStatus.running)
    if not run.started_at:
        run.started_at = _dt.now(_tz.utc)
    append_event(session, run, "auto_start", run.phase or "phase_0",
                 {"mode": "agent_group", "lane": group.name,
                  "provider": provider.name, "model": provider.model}, allow_paused=True)
    _safe_commit(session)
    if group.status == "pending":
        from models import AgentGroup
        from sqlalchemy import update
        from sqlalchemy.orm.attributes import set_committed_value
        changed = session.execute(update(AgentGroup).where(
            AgentGroup.id == group.id, AgentGroup.status == "pending",
            AgentGroup.run_id == run.id,
            select(Run.status).where(Run.id == run.id).scalar_subquery() == RunStatus.running
        ).values(status="running").execution_options(synchronize_session=False))
        if changed.rowcount != 1:
            session.refresh(group, attribute_names=["status"])
            return {"lane": group.name, "status": group.status, "stop": "人工暂停/停止",
                    "rounds": 0, "intents": 0, "tokens": int(group.tokens_used or 0)}
        set_committed_value(group, "status", "running")
    _safe_commit(session)

    base_low = (provider.base_url or "").lower()
    window = provider.max_context or (32768 if any(tok in base_low for tok in ("127.0.0.1", "localhost")) else 131072)
    context_budget = max(1, int(window * 0.9))
    max_tokens = min(max_tokens, int(window * 0.9))
    run.progress = {**(run.progress or {}),
                    "note": f"组并发：{group.name} · {provider.name}/{provider.model}"}
    _safe_commit(session)
    # 0 回合收兵的旧行为（2026-11-17 实踩，C 组）：链在别的组被记 MISS 后，本组一进来
    # 就命中终态判定，静默退出。现在显式标 skipped 并给出重开入口，不让人以为组跑过。
    # shipped 例外（2026-11-23）：还有草稿 finding 未验证时不许跳过，必须进去收账。
    if _coverage_terminal(session, run, chains=group_chains) \
            and not _shipped_keeps_lane_alive(session, run, group):
        group.status = "skipped"
        _done = "、".join(f"{c.chain}={c.state}" for c in run.coverage_items
                          if c.chain in group_chains) or "组内链"
        append_event(session, run, "group_skipped", group.name, {
            "lane": group.name, "reason": f"组内链已终态：{_done}",
            "note": "本组未执行。要换角度重测，先在覆盖矩阵重开该链"
                    "（POST /api/runs/{id}/coverage/reopen），再重新启动本组",
        }, allow_paused=True)
        _safe_commit(session)
        return {"lane": group.name, "status": "skipped", "tokens": int(group.tokens_used or 0),
                "rounds": 0, "intents": 0, "stop": "组内链已终态"}
    # max_rounds 只是旧调用方留下的批次参数，不再作为 lane 的停止条件。
    # lane 只在上下文窗口轮换，或所有本组覆盖链进入终态时收兵。
    while True:
        if _interrupted(session, run):
            stop_reason = "人工暂停/停止"
            break
        if _coverage_terminal(session, run, chains=group_chains):
            if _shipped_keeps_lane_alive(session, run, group):
                append_event(session, run, "reasoning", group.name, {
                    "thought": "组内链已到终态，但仍有草稿 finding 未验证：shipped 条件要求出货才收兵，"
                               "本轮继续收账（补 PoC/verify_finding）。",
                }, allow_paused=True)
                _safe_commit(session)
            else:
                stop_reason = "组内全部链到达 HIT/MISS/无入口终态"
                break
        if group.status == "stopped":
            stop_reason = "组被手动停止"
            break
        rounds += 1
        intents, ptokens = plan(session, run, provider, api_key, llm_fn, max_tokens,
                                chains_filter=set(group.chains or []),
                                extra_context=extra_ctx,
                                reasoning_effort=reasoning_effort)
        group.tokens_used = int(group.tokens_used or 0) + ptokens
        run.budget_used = int(run.budget_used or 0) + ptokens
        if _interrupted(session, run):
            stop_reason = "人工暂停/停止"
            break
        if not _lane_budget_ok(group, rotated_at, context_budget):
            stop_reason = rotate(
                "上下文到顶：交接简报已写，重开窗口续跑",
                pending_intents=intents,
            )
            if stop_reason:
                break
            continue
        _safe_commit(session)
        if group.mode in {"recon", "active"}:
            intents = [item for item in intents if item.get("mode") == group.mode]
        if not intents:
            intents = _lane_closure_intents(
                session, run, group, group_chains,
                mode=group.mode if group.mode in {"recon", "active"} else None,
            )
            if intents:
                append_event(session, run, "reasoning", group.name, {
                    "thought": "planner 未给出新方向，平台补充收口意图；"
                               "必须对未终态覆盖链留下真实证据并写入 MISS/无入口",
                    "chains": [item.get("chain") for item in intents],
                }, allow_paused=True)
            elif not _coverage_terminal(session, run, chains=group_chains):
                stop_reason = rotate("planner 空回复：交接后继续核验未终态覆盖链")
                if stop_reason:
                    break
                continue
        ordered = sorted(intents[:MAX_INTENTS_PER_ROUND], key=lambda it: 0 if it["mode"] == "recon" else 1)
        completed_round = True
        round_blocked = False
        for intent_index, intent in enumerate(ordered):
            if _interrupted(session, run):
                stop_reason = "人工暂停/停止"
                completed_round = False
                break
            if not _lane_budget_ok(group, rotated_at, context_budget):
                stop_reason = rotate(
                    "上下文到顶：交接简报已写，重开窗口续跑",
                    pending_intents=ordered[intent_index:],
                )
                completed_round = False
                break
            wtokens, wblocked = work(session, run, intent, provider, api_key,
                                     llm_fn, max_iters, max_tokens,
                                     reasoning_effort=reasoning_effort)
            group.tokens_used = int(group.tokens_used or 0) + wtokens
            run.budget_used = int(run.budget_used or 0) + wtokens
            intents_total += 1
            _safe_commit(session)
            if wblocked:
                # 组内等待审批：work() 已把待审批动作写入 run._pending，本组暂停
                round_blocked = True
                completed_round = False
                break
        if not stop_reason and not _lane_budget_ok(group, rotated_at, context_budget):
            stop_reason = rotate("上下文到顶：交接简报已写，重开窗口续跑")
            completed_round = False
        if stop_reason:
            break
        if round_blocked or getattr(run, "_pending", []):
            pending_local = getattr(run, "_pending", [])
            run._pending = []
            session.refresh(group, attribute_names=["status"])
            if group.status == "stopped":
                stop_reason = "人工暂停/停止"
                break
            group.status = "blocked"
            append_event(session, run, "lane_blocked", group.name,
                         {"note": f"{group.name} 有待审批动作，本组暂停等待", "count": len(pending_local)},
                         allow_paused=True)
            _safe_commit(session)
            return {"lane": group.name, "status": "blocked", "tokens": int(group.tokens_used or 0),
                    "rounds": rounds, "intents": intents_total}
        if completed_round:
            stop_reason = sample_round()
            if stop_reason:
                break
    session.refresh(run, attribute_names=["status", "progress"])
    session.refresh(group, attribute_names=["status"])
    if _model_hold_active(run):
        if group.status != "stopped":
            group.status = "paused"
        append_event(session, run, "lane_blocked", group.name,
                     {"reason": "model_block", "rounds": rounds, "intents": intents_total},
                     allow_paused=True)
        _safe_commit(session)
        return {"lane": group.name, "status": group.status, "stop": "model_block",
                "rounds": rounds, "intents": intents_total, "tokens": int(group.tokens_used or 0)}
    paused = ("人工" in stop_reason or "等待" in stop_reason)
    group.status = "stopped" if group.status == "stopped" else ("paused" if paused else "done")
    append_event(session, run, "lane_paused" if paused else "lane_done", group.name, {
        "stop": stop_reason or "完成", "rounds": rounds, "intents": intents_total,
        "tokens": int(group.tokens_used or 0)}, allow_paused=True)
    _safe_commit(session)
    return {"lane": group.name, "status": group.status, "tokens": int(group.tokens_used or 0),
            "rounds": rounds, "intents": intents_total, "stop": stop_reason}
