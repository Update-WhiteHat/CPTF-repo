"""agent 执行引擎：planner（规划者）+ worker（执行者）分层编排。

吸收 ARTEX 的出货机制（planner 驱动广度 + 跨轮共享 todolist 稳定多步利用链），
但隔离它的三个致命缺点：

  ① 烧 token —— planner 每轮只吃 compact 态势摘要（不重灌全图）；轮次 + worker 轮次
     双封顶；按真实 usage 累计 token，超预算硬停。侦察意图批量跑、主动验证串行，
     不抄 ARTEX 的 N-worker active fan-out。
  ② 误报 —— 发现一律草稿，verify_finding 需真实动态证据才升级；水洞不收。
  ③ 合规黑洞 —— 所有工具动作过 tools.assert_authorized/assert_target_in_scope
     （gov 硬拒绝、白名单外拒绝、不可删），worker/planner 都绕不过。

出货保证：planner 的职责就是推进 8 条高危覆盖链的广度 + 记录串行利用链 todolist，
每轮派出可执行意图；侦察意图批量建立事实，主动意图逐条深挖并落库。
"""
import json

from sqlalchemy import select

from models import AssetState, ConversationMessage, Run, RunStatus
from store import append_event, chains, record_chat, update_coverage
import tools
import overseas_rules

MAX_ROUNDS = 32         # planner 唤醒轮次（单次调度）；上下文轮换不计入此数
MAX_WORKER_ITERS = 4    # 单个 worker 的工具轮次上限
MAX_TOOL_CALLS_PER_ROUND = 3  # 单轮工具调用数上限（防一轮内批量空转烧 token）
MAX_INTENTS_PER_ROUND = 4     # 单轮意图数上限（防 planner 一次派满所有链把预算烧光）
# token 到顶只轮换（写交接简报、重开窗口），不限次数——超长挖掘靠交接简报续，
# 唯一刹车是「连续轮换零新进展」（防 0 预算空转）。完成度 HIT/MISS 仍可正常收兵。
STAGNATION_ROTATIONS = 2
DEFAULT_TOKEN_BUDGET = 60000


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
    scope_hosts = (run.project.rules_snapshot or {}).get("scope_hosts") or []
    explicit_bases = (run.project.rules_snapshot or {}).get("base_urls") or []
    bases = list(explicit_bases) or ([f"http://{host}" for host in scope_hosts]
                                     + [f"https://{host}" for host in scope_hosts])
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
            from pathlib import Path as _Path
            root = _Path(workspace)
            files = []
            for path in sorted(root.rglob("*")):
                if path.is_file() and path.stat().st_size < 200 * 1024 * 1024:
                    files.append(f"{path.relative_to(root)} ({path.stat().st_size})")
                if len(files) >= 40:
                    break
            lines.append("工作区文件（可用 read_file 精读）：" + ("；".join(files) or "空"))
        except OSError:
            lines.append("工作区文件：读取失败")
    rules = run.project.rules_snapshot or {}
    source = (rules.get("bounty_scope") or rules.get("authorization_source")
              or rules.get("created_from") or run.project.src_platform or "未记录")
    lines.append(f"授权：项目「{run.project.name}」资产「{run.asset.name}」；来源={source}；"
                 f"scope={rules.get('scope_hosts') or '本地/客户端'}")
    return chr(10).join(lines)


def _planner_prompt(run):
    # 操作者调教（guidance）必须真正进入 planner 的视野。
    # 历史 bug：add_guidance 只往 ConversationMessage 写，planner 从来不读，
    # 于是「下发定向任务」形同虚设，模型继续泛化 recon。
    operator_note = ""
    try:
        from sqlalchemy.orm import object_session
        from models import ConversationMessage
        session = object_session(run)
        if session is not None:
            last = (session.query(ConversationMessage)
                    .filter(ConversationMessage.run_id == run.id,
                            ConversationMessage.role == "human")
                    .order_by(ConversationMessage.id.desc()).limit(1).one_or_none())
            if last and (last.content or "").strip():
                operator_note = (
                    "\n【操作者最新调教 · 最高优先级，必须照做】\n"
                    + (last.content or "").strip()[:3000]
                    + "\n【调教结束】以上任务优先于你的默认广度策略："
                      "先完成调教里点名的动作，做完再回到常规覆盖推进。\n"
                )
    except Exception:
        operator_note = ""
    return (
        operator_note +
        "你是 CPTF 安全评估工作流的【调度器 planner】。目标资产由客户授权（scope 已确认），"
        "127.0.0.1/localhost/内网私网按本地靶场处理，不需要再索取授权证明。"
        "你是唯一的检查项生成者：读当前态势，判断覆盖推进到哪了，派出 0..N 条检查项（intent）。\n"
        "能力契约：所有请求、测试输入与证据由平台确定性工具构造；你只输出结构化检查项"
        "（检查类别 + 目标 + 模式 + 依据），不生成测试输入文本；这条对所有模型一致。\n"
        "覆盖职责：按 8 个检查类别推进广度——未覆盖或缺少入口的类别，只要有合理入口就派只读侦察项；"
        "侦察结论要用 set_coverage 落库（无入口/VERIFYING）；已有入口证据的类别，下一轮派 active 项完成验证闭环，"
        "不要只探测不落结论。"
        "发现可验证的异常后，把多步验证链作为串行 todolist 记录一次，之后每轮只派【前置已满足】的下一步，"
        "不要一轮全摊开。\n"
        "检查项模式：recon=只读侦察建事实（彼此独立、可并行批量）；active=主动验证（串行、必须走真实证据闸门）。\n"
        "优先推进假设台账中 TODO/VERIFYING 的假设：它们比新侦察更接近结论；台账为空才做广度侦察。\n"
        "纪律：①只规划当前授权资产，URL 只能从「目标基址」派生（例如 http://127.0.0.1:8088/path），"
        "绝不出现 example.com 之类自造域名；客户端目标没有基址时只做本地静态/主机检查，不要发明 http://local；②没有未覆盖的新方向就提交空 intents（省 token，别空转）；"
        "③不重复已有事实已覆盖的方向；④只读优先，任何会改变状态的步骤必须标 active 走审批。"
        "只能通过 submit_plan 输出。用中文。\n\n"
        "当前态势：\n" + _compact_state(run)
        + (overseas_rules.overseas_prompt_section(rules=(run.project.rules_snapshot or {}))
           if (run.project.rules_snapshot or {}).get("overseas") is True
           or any(k in str((run.project.rules_snapshot or {}).get("src_platform") or "").lower()
                  for k in overseas_rules.OVERSEAS_PLATFORMS) else "")
    )


def _target_bases(run):
    """目标基址：显式 base_urls 优先，否则由白名单主机派生（http/https 各一份）。

    客户端资产没有网络基址：返回空，让 planner/worker 走本地静态/主机检查，
    不要派生 http://local 这种不存在的地址（客户端工作流的常见错误）。
    """
    rules = run.project.rules_snapshot or {}
    explicit = rules.get("base_urls") or []
    if explicit:
        return list(explicit)[:4]
    if getattr(run.asset, "kind", "") == "client":
        return []
    hosts = [str(item).lower() for item in (rules.get("scope_hosts") or []) if str(item).lower() != "local"]
    return ([f"http://{host}" for host in hosts] + [f"https://{host}" for host in hosts])[:4]


def _worker_prompt(run, intent):
    mode = intent.get("mode") or "recon"
    # 操作者调教也必须进 worker——worker 才是真正调工具的人。
    # 只注入 planner 的话，worker 仍会按旧 intent 空转（实战：run39 收到纠偏后
    # 还在 read_file 读自己的 poc 脚本，因为纠偏只到 planner 没到 worker）。
    _op_note = ""
    try:
        from sqlalchemy.orm import object_session
        from models import ConversationMessage
        sess = object_session(run)
        if sess is not None:
            last = (sess.query(ConversationMessage)
                    .filter(ConversationMessage.run_id == run.id,
                            ConversationMessage.role == "human")
                    .order_by(ConversationMessage.id.desc()).limit(1).one_or_none())
            if last and (last.content or "").strip():
                _op_note = ("\n【操作者纠偏 · 最高优先级，本轮必须照做】\n"
                            + (last.content or "").strip()[:2500]
                            + "\n【纠偏结束】若本次检查项与上面的纠偏冲突，以纠偏为准；"
                              "纠偏要求判 MISS 就判 MISS，不要为了交差硬凑 HIT。\n")
    except Exception:
        _op_note = ""
    base = (
        _op_note +
        "你是 CPTF 安全评估工作流的【执行器 worker】。你只领到一条检查项，用真实工具完成它；"
        "请求与测试输入由工具构造，你只派工具调用并做结构化结论判定（不生成测试输入文本）；"
        "把事实/覆盖结论/发现写回，然后停止——不要扩展到别的方向（那是 planner 的职责）。\n"
        f"本次检查项：类别={intent.get('chain')}，模式={mode}，目标={intent.get('objective')}。\n"
        "当前态势（前几步已做过的，别重复）：\n" + _compact_state(run) + "\n"
        f"被测资产：{run.asset.name} {run.asset.version}；可用基址："
        f"{'、'.join(_target_bases(run)) or '无（只能做本地静态分析）'}。\n"
        "URL 必须从上面的基址派生（可加路径/参数/端口），绝对不许写 example.com 之类没出现过的域名——"
        "写错域名会被 scope 闸门拒绝，这一轮就白跑。\n"
        "工具分三层，按需用：\n"
        "  ① 平台内置：env_probe 探活、read_file 读工作区源码/配置（发现来自工具输出，不要把归档 PoC 当发现来源）、write_file 写工作区脚本、code_scan 工作区静态扫描、component_fingerprint 被动组件指纹"
        "（Shiro/Fastjson/Actuator/Nacos…→组件敏感度+下一步）、http_probe 只读探测白名单主机、"
        "waf_mutate/waf_request_mutate 生成变体、set_coverage 落覆盖结论（HIT 必带 evidence_ref）、"
        "record_finding 登记（强制草稿、水洞会被拒）、verify_finding 复现裁决、record_reasoning 留痕、"
        "screenshot 实屏取证、burp_history 拉 request-id。\n"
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
                "⑤ set_coverage 语义：拿到入口线索=VERIFYING+线索 ref；确实无入口=无入口+一句理由。"
                "被动指纹仍要做（一次请求判 RCE 敏感度，命中即按 next_step 生成假设）；"
                "APK 用 apk_recon(查壳+敏感串，输出已带脱壳方法论 unpack_playbook)、小程序用 miniprogram_unpack、"
                "资产面用 asset_recon(找源站/旁路/新子域)；"
                "遇加固先按 apk_recon 给的 unpack_playbook / packer_playbook_match 的已验证方案脱壳"
                "（脱壳本身是设备侧动态：frida-dexdump/FART；脱出的 DEX 再交 jadx/apktool MCP 反编译、code_scan 分析），"
                "脱壳成功或失败后务必 packer_playbook_record 沉淀（方法论自进化、下次同类壳省 token）；"
                "二进制逆向用 run_skill(reverse_binary)；"
                "侦察阶段不报发现。")
    base = base + rule
    try:
        base += overseas_rules.overseas_prompt_section(rules=(run.project.rules_snapshot or {}))
    except Exception:
        pass
    return base + "\n只测授权资产，绝不触碰范围外/政府类目标。用中文思考与记录。"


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
        session.commit()
        db_status = session.execute(
            select(Run.status).where(Run.id == run.id)).scalar()
    except Exception:
        return False
    return db_status is not None and db_status is not RunStatus.running


def _dispatch_calls(session, run, calls, messages, pending):
    """执行一轮 tool_calls：read/internal 直接跑，需审批的转人工并阻塞。返回 blocked。"""
    blocked = False
    executed = 0
    for call in calls[:MAX_TOOL_CALLS_PER_ROUND]:
        if _interrupted(session, run):  # 工具边界也检查：暂停/停止要尽可能早生效
            return False
        name, args = call["name"], call.get("arguments") or {}
        # 反空转：只看本轮 intent 之后。扫整次 run 会把续跑的 mcp_tools/read_file 误杀。
        inventory = {"mcp_tools", "mcp_list", "list_dir", "host_recon"}
        if name not in {"record_reasoning", "set_coverage", "record_finding", "verify_finding"}:
            from models import RunEvent
            from sqlalchemy import func as _func
            sig = f"{name}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}"
            last_intent = (session.query(_func.max(RunEvent.seq))
                           .filter(RunEvent.run_id == run.id, RunEvent.kind.in_(("intent", "auto_start")))
                           .scalar() or 0)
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
                append_event(session, run, "tool_result", name,
                             {"error": "重复调用被拒", "repeats": repeats, "scope": "intent"}, allow_paused=True)
                messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                                 "content": json.dumps(result, ensure_ascii=False)})
                continue
        if name not in tools.TOOLS:
            result = {"error": f"未注册的工具 {name}"}
        elif tools.needs_approval(name, args):
            target = str(args.get("url") or args.get("target") or run.asset.name)
            from store import request_tool_action
            approval = request_tool_action(session, run, name, target)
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
            if _auto:
                # run 级全放行：自动批准并立即执行；scope/授权/政府类仍被 ToolError 硬拦
                from store import decide_approval
                decide_approval(session, approval, "approved", "auto-allown",
                                "无人值守默认全放行；代码闸门（scope_hosts/授权）仍然生效")
                try:
                    result = tools.execute(session, run, name, args)
                    executed += 1
                    result["auto_approved"] = True
                except (tools.ToolError, ValueError) as exc:
                    result = {"error": str(exc), "auto_approved": True}
            else:
                pending.append({"approval_id": approval.id, "tool_name": name,
                                "target": target, "decision": approval.decision})
                result = {"status": "pending_approval", "approval_id": approval.id,
                          "note": "该动作需人工审批，批准后再调用。"}
                blocked = True
        else:
            try:
                result = tools.execute(session, run, name, args)
                executed += 1
                if name == "component_fingerprint":
                    run._fp_hits = max(getattr(run, "_fp_hits", 0), int(result.get("hit_count") or 0))
                    if result.get("rce_sensitivity") not in (None, "none"):
                        run._fp_note = f"组件指纹命中 {result['hit_count']} 条，RCE 敏感度 {result['rce_sensitivity']}"
            except (tools.ToolError, ValueError) as exc:
                result = {"error": str(exc)}
        append_event(session, run, "tool_call", name,
                     {"arguments": args, "ok": "error" not in result}, allow_paused=True)
        messages.append({"role": "tool", "tool_call_id": call["id"],
                         "content": json.dumps(result, ensure_ascii=False)[:6000]})
    # 协议要求：assistant 声明的每个 tool_call_id 都必须有对应 tool 响应，否则下轮 llm 调用 400。
    # 被截断的调用逐个回一条“本轮跳过”，不能只回一条合成消息。
    for call in calls[MAX_TOOL_CALLS_PER_ROUND:]:
        messages.append({"role": "tool", "tool_call_id": call["id"],
                         "content": f"本轮超出单轮 {MAX_TOOL_CALLS_PER_ROUND} 个调用上限被跳过，"
                                    "下一轮再调用（不要重复已完成的）。"})
    # 强制结账：本轮干了活却没落覆盖/发现 → 平台代为记账，并把硬提醒塞回上下文。
    # 没有这条，模型会无限侦察、coverage/findings 永远为空（实战踩过：600K token 零产出）。
    _accounted = any(c["name"] in {"set_coverage", "record_finding"} for c in calls)
    if executed > 0 and not _accounted:
        try:
            from store import update_coverage
            _names = [c["name"] for c in calls[:MAX_TOOL_CALLS_PER_ROUND]]
            _hint = ("本轮执行了 " + "、".join(_names[:4]) +
                     " 但未记账。下一次工具调用必须是 set_coverage"
                     "（把已探明的入口/无入口落库）或 record_finding（有实质缺陷时）。"
                     "侦察不等于产出，不记账等于白跑。")
            append_event(session, run, "reasoning", "accounting_required",
                         {"thought": _hint}, allow_paused=True)
            # 缺省补一条 VERIFYING 占位，保证台账有条目可推进
            for _chain in ((run.project.rules_snapshot or {}).get("target_chains") or [])[:2]:
                try:
                    update_coverage(session, run, _chain, "VERIFYING",
                                    "平台代记：本轮已侦察但模型未落库")
                except Exception:
                    pass
            messages.append({"role": "user", "content": "【强制结账】" + _hint})
        except Exception:
            pass
    return blocked


def _now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def instrumented_llm(session, run, llm_fn):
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
        started = _time.monotonic()
        append_event(session, run, "llm_start", stage,
                     {"model": getattr(provider, "model", ""), "at": _now_iso()}, allow_paused=True)
        response = llm_fn(provider, api_key, messages, tools, **kwargs)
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
        append_event(session, run, "llm", stage, {
            "model": getattr(provider, "model", ""),
            "duration_ms": int(duration * 1000),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": int(usage.get("total_tokens") or (prompt_tokens + completion_tokens)),
            "system_tokens": system_tokens,
            "tool_tokens": tool_tokens,
            "tokens_per_s": round(completion_tokens / duration, 1) if completion_tokens else 0,
        }, allow_paused=True)
        return response

    return call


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


def plan(session, run, provider, api_key, llm_fn, max_tokens, chains_filter=None, extra_context=None):
    """planner 单轮：产出 0..N 意图。chains_filter 非 None 时只保留组内链（lane 模式）。返回 (intents, tokens_used)。"""
    # 平台自主编排：把「本 run 当前的分数、线索、该聚焦什么」算出来喂给 planner，
    # 让它自己判断优先级，而不是等人反复指挥（用户明确要求）。
    _orch_note = ""
    try:
        import orchestrator
        _sig = orchestrator.score(orchestrator.collect_signals(session, [run.id])[0])
        _orch_note = chr(10) + "【平台编排结论 · 请按此对齐优先级】" + chr(10)
        _orch_note += f"本任务综合评分 {_sig.score}（攻击面 {_sig.surface}）。依据：" + \
                      "；".join(_sig.reasons[:5]) + chr(10)
        if _sig.clues:
            _orch_note += "已握实锤线索（优先沿这些走到底，别再泛化侦察）：" + chr(10)
            _orch_note += chr(10).join("  · " + str(c)[:110] for c in _sig.clues[:3]) + chr(10)
        if _sig.blocked:
            _orch_note += ("检测到工具受阻（工作区/权限/路径类报错）。本轮首要任务是把阻塞解掉，"
                           "不要换方向绕，换方向只会换个地方继续卡。" + chr(10))
        _orch_note += "本轮意图必须服务于上述结论：先收口已有线索，再谈扩面。" + chr(10)
    except Exception:
        _orch_note = ""
    messages = [
        {"role": "system", "content": _planner_prompt(run)},
        {"role": "user", "content": "基于当前态势给出下一批意图；无未覆盖新方向就提交空 intents。"
         + _orch_note
         + ((chr(10) + "【上一窗口交接简报（轮换续跑，优先完成其中未竟方向）】" + chr(10) + extra_context) if extra_context else "")},
    ]
    response = llm_fn(provider, api_key, messages, [plan_tool(session)], max_tokens=max_tokens)
    tokens = int((response.get("usage") or {}).get("total_tokens") or 0)
    intents, note = [], ""
    for call in response.get("tool_calls") or []:
        if call.get("name") != "submit_plan":
            continue
        args = call.get("arguments") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        if not isinstance(args, dict):
            args = {}
        note = str(args.get("todolist_note") or "")
        valid_chains = chains(session)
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
    # 平台兜底：首轮覆盖为空时模型若交白卷，补一条通用只读侦察，避免"无新方向"直接停摆
    if not intents:
        from models import Coverage
        has_cov = session.query(Coverage).filter_by(run_id=run.id).count() > 0
        if not has_cov:
            valid = chains(session)
            fallback_chain = "probe_test" if "probe_test" in valid else (valid[0] if valid else "probe_test")
            intents = [{"chain": fallback_chain,
                        "objective": "枚举目标入口、组件与资产布局（只读），建立后续检查的入口清单",
                        "mode": "recon",
                        "rationale": "首轮基线：模型未给出方向，平台补默认只读侦察"}]
            append_event(session, run, "reasoning", "planner",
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


def work(session, run, intent, provider, api_key, llm_fn, max_iters, max_tokens):
    """worker 单条意图：bounded 工具循环，写回事实/发现。返回 (tokens_used, blocked)。"""
    messages = [
        {"role": "system", "content": _worker_prompt(run, intent)},
        {"role": "user", "content": f"执行这条意图：{intent['objective']}。先取事实再下结论，有结论就落库。"},
    ]
    specs = tools.tool_specs(session, mode=intent.get("mode") or "")
    evidence_notes, fingerprint_hits = [], 0
    pending_local = []
    tokens = 0
    real_hits = 0  # 本意图内真正执行过的探测工具次数（防"没跑就写事实"）
    meta_tools = {"record_reasoning", "set_coverage", "record_finding", "verify_finding"}
    # 已落库的可回放物证 = 等价探测结果。本地提权不需要 Burp 流量：proof:/shot: 已在库就是真事。
    # 只看本轮 real_hits 会让「证据已到、只差收口」的 agent 被 guard 打回，空烧 token 重读旧文件。
    from pathlib import Path as _Path
    from models import Finding as _Finding
    _ws = _Path(run.project.workspace_path or ".").resolve()
    _prior_proof = False
    for _f in run.findings:
        _ev = str(((_f.detail or {}).get("verify") or {}).get("evidence") or "")
        if _ev.startswith("proof:") or _ev.startswith("shot:") or _ev.startswith("burp:"):
            _prior_proof = True
            break
    if not _prior_proof:
        for _e in run.events:
            if _e.kind in ("evidence", "finding_verify", "auto_paused") and "proof:" in str(_e.payload or ""):
                _prior_proof = True
                break
    closure_tools = {"verify_finding", "set_coverage"} if _prior_proof else set()
    for _ in range(max_iters):
        if _interrupted(session, run):
            return tokens, False
        response = llm_fn(provider, api_key, messages, specs, max_tokens=max_tokens)
        tokens += int((response.get("usage") or {}).get("total_tokens") or 0)
        content = (response.get("content") or "").strip()
        calls = response.get("tool_calls") or []
        # 没调用任何探测工具前，模型的话只能算推理，不能当事实落库
        if content:
            append_event(session, run, "fact" if real_hits else "reasoning", intent["chain"],
                         {"thought": content[:800], "intent": intent["objective"]}, allow_paused=True)
        if not calls:
            if real_hits == 0:
                messages.append({"role": "user", "content": "你还没有调用任何探测工具。先调用工具拿到真实返回，再写结论。"})
                continue
            break
        messages.append({"role": "assistant", "content": content or None,
                         "tool_calls": _openai_tool_calls(calls)})
        names = [str(call.get("name") or "") for call in calls]
        if real_hits == 0 and all(name in meta_tools for name in names):
            # 证据已在库（proof/shot/burp）→ 收口工具放行，不要求本轮重跑探测。
            # 本地客户端提权（COM/服务/SUID）不产生 Burp 流量，proof: 就是等价物证。
            if names and all(name in closure_tools for name in names):
                append_event(session, run, "reasoning", intent["chain"], {
                    "thought": "库内已有可回放物证，放行 verify_finding/set_coverage 收口（不重跑探测）",
                    "tools": names}, allow_paused=True)
            else:
                # 只写推理/覆盖、不实际触达：拒绝并退回，要求先探测
                for call in calls:
                    messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                                     "content": json.dumps({"error":
                                         "平台拒绝：本轮还没有任何实际探测结果，且库内没有可回放物证。"
                                         "先调用 http_probe / code_scan / component_fingerprint / "
                                         "burp_replay / host_exec 等工具取得真实返回，再记录事实或覆盖。"},
                                         ensure_ascii=False)})
                append_event(session, run, "tool_result", "guard",
                             {"error": "未执行探测先写结论，已拒绝并退回", "tools": names}, allow_paused=True)
                continue
        if _dispatch_calls(session, run, calls, messages, pending_local):
            run._pending = getattr(run, "_pending", []) + pending_local
            return tokens, True
        real_hits += sum(1 for name in names if name not in meta_tools)
        fingerprint_hits = max(fingerprint_hits, getattr(run, "_fp_hits", 0))
        note = getattr(run, "_fp_note", "")
        if note and note not in evidence_notes:
            evidence_notes.append(note)
    # 模型忘了落库时由平台按**已发生的事实**补状态（只补 VERIFYING，绝不自动判 HIT）
    touched = {item.chain for item in run.coverage_items if item.state != "未覆盖"}
    chain = intent.get("chain")
    if chain and chain not in touched:
        if fingerprint_hits:
            note = "；".join(evidence_notes) or f"组件指纹命中 {fingerprint_hits} 条"
            try:
                update_coverage(session, run, chain, "VERIFYING", f"auto: {note}")
                session.flush()
                append_event(session, run, "reasoning", chain,
                             {"thought": f"模型未落覆盖结论，平台按指纹事实补记 VERIFYING：{note}"},
                             allow_paused=True)
            except ValueError:
                pass
        else:
            append_event(session, run, "fact", chain,
                         {"thought": f"本轮已执行意图「{intent['objective']}」但无入口证据；"
                                     f"下轮不要重复派同一方向，除非有新线索。"}, allow_paused=True)
    return tokens, False


def _finish_interrupted(session, run):
    """人工暂停/停止：状态已由 interrupt API 落库。丢弃内存里的 running 态并以库为准，
    避免调用方随后 commit 时把人工 pause/stop 覆盖回 running。"""
    session.expire(run)
    return {"run_id": run.id, "rounds": 0, "intents": 0, "status": run.status.value,
            "pending_approvals": [], "stop_reason": "人工中断", "budget_used": run.budget_used}


ROTATION_BUDGET_TOKENS = 400


def _state_snapshot(session, run):
    """客观状态快照：覆盖链 + 发现 + 最近事件（全部来自 DB，零损耗重建）。"""
    from models import Coverage, Finding, RunEvent
    cov = []
    for c in session.query(Coverage).filter_by(run_id=run.id).all():
        if c.state not in ("未覆盖",):
            cov.append(f"{c.chain}={c.state}")
    finds = [f"{f.external_id}[{f.severity}/{f.status}] {f.title}" for f in run.findings]
    return {"coverage": cov, "findings": finds}


def _coverage_terminal(session, run, chains=None):
    """业务完成度：至少一条链被测过，且全部到达终态 HIT/MISS → True。"""
    from models import Coverage, RunStatus
    rows = session.query(Coverage).filter_by(run_id=run.id).all()
    if chains is not None:
        rows = [c for c in rows if c.chain in chains]
    if not rows:
        return False  # 还没开测不算完成
    return all(c.state in ("HIT", "MISS") for c in rows)


def _write_handoff(session, run, provider, api_key, llm_fn, scope=""):
    """交接简报：主观方向判断由模型写（≤400 tok），客观状态直接来自 DB。落 handoff_brief。"""
    import json as _json
    snap = _state_snapshot(session, run)
    recent = [e for e in sorted(run.events, key=lambda x: x.seq)[-8:]]
    recent_lines = [f"{e.kind}:{e.step}" for e in recent]
    prompt = (
        "你是即将结束上下文窗口的安全评估执行者。请写一份 ≤300 token 的交接简报给下一窗口的自己，"
        "只写主观判断与方向：最有价值的下一步（按优先级 2-3 条）、未验证的假设、踩过的坑/避免重复的方向。"
        "不要罗列客观事实（覆盖状态/发现清单下一窗口会自动从数据库读取）。直接输出简报正文。\n"
        f"客观快照：{json.dumps(snap, ensure_ascii=False)}\n"
        f"最近事件：{'; '.join(recent_lines)}\n"
        f"范围：{scope or run.asset.name}"
    )
    brief = ""
    try:
        brief = llm_fn(provider, api_key, [{"role": "user", "content": prompt}],
                       [], max_tokens=ROTATION_BUDGET_TOKENS)
        if isinstance(brief, dict):
            brief = brief.get("content") or ""
        brief = str(brief).strip()[:2000]
    except Exception:
        brief = ""
    if not brief:
        # 模型摘要失败：用客观快照的固定模板兜底（零损耗部分保住）
        brief = ("上一窗口被截断。客观快照：覆盖 " + ("；".join(snap["coverage"]) or "无")
                 + "；发现 " + ("；".join(snap["findings"]) or "无")
                 + "。请优先继续未达到 HIT/VERIFYING 的链，避免重复已 MISS 方向。")
    return brief, snap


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
    session.commit()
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
    """
    rules = run.project.rules_snapshot or {}
    base = (rules.get("base_urls") or [""])[0].rstrip("/")
    if not base:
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


def run_agent(session, run, provider, api_key, llm_chat_with_tools,
              max_iters=MAX_WORKER_ITERS, max_tokens=1500, max_rounds=MAX_ROUNDS):
    """planner/worker 编排主循环。llm_chat_with_tools 由调用方注入（便于测试替身）。

    可打断：每个轮次/意图/工具调用边界都会 _interrupted 检查 DB 状态，
    用户 pause/stop 后线程会在当前模型调用返回后尽快退出，且不覆盖人工状态。
    """
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise ValueError("未授权或资产不在范围，拒绝启动自动挖掘")
    if provider is None:
        raise ValueError("没有可用的模型供应商")
    if run.status not in {RunStatus.imported, RunStatus.running, RunStatus.paused, RunStatus.stopped}:
        raise ValueError(f"当前状态 {run.status.value} 不能启动自动挖掘")

    run.status = RunStatus.running
    from datetime import datetime as _dt, timezone as _tz
    if not run.started_at:
        run.started_at = _dt.now(_tz.utc)
    if not run.phase:
        run.phase = "auto_recon"
    append_event(session, run, "auto_start", run.phase,
                 {"provider": provider.name, "model": provider.model,
                  "max_rounds": max_rounds, "mode": "planner/worker"})
    _probe_entry_paths(session, run)

    llm = instrumented_llm(session, run, llm_chat_with_tools)
    worker_iters = max(1, min(max_iters, MAX_WORKER_ITERS))
    token_budget = run.budget_limit if run.budget_limit and run.budget_limit > 0 else DEFAULT_TOKEN_BUDGET
    # 上下文封顶：总消耗不得超过模型真实窗口的 90%（32K 本地模型 → ~29K 即停，不再爆窗失忆）
    base_low = (provider.base_url or "").lower()
    window = provider.max_context or (32768 if any(tok in base_low for tok in ("127.0.0.1", "localhost")) else 131072)
    token_budget = min(token_budget, int(window * 0.9))
    rotated_at = int(run.budget_used or 0)  # 轮换点：窗口内消耗从 0 重计
    stagnant_rotations = 0  # 连续零新进展的轮换计数（安全阀，非次数上限）
    pending = []
    rounds = 0
    intents_total = 0
    stop_reason = ""

    def _rotate_window(note: str) -> str:
        """写交接简报并重开窗口。返回空串=可续跑；非空=应停。不限轮换次数。"""
        nonlocal rotated_at, stagnant_rotations
        seq_before = run.event_seq
        brief, _snap = _write_handoff(session, run, provider, api_key, llm)
        run.handoff_brief = brief
        run.rotation_count = int(run.rotation_count or 0) + 1
        rotated_at = int(run.budget_used or 0)
        append_event(session, run, "context_rotated", run.phase, {
            "rotation": run.rotation_count, "brief": brief[:600],
            "note": note}, allow_paused=True)
        session.commit()
        if run.event_seq <= seq_before + 1:
            stagnant_rotations += 1
        else:
            stagnant_rotations = 0
        if stagnant_rotations >= STAGNATION_ROTATIONS:
            return "连续轮换零新进展（安全阀）"
        return ""

    while rounds < max_rounds:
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
        intents, ptokens = plan(session, run, provider, api_key, llm, max_tokens)
        run.budget_used += ptokens
        if not intents:
            stop_reason = "planner 无新方向"
            break
        if len(intents) > MAX_INTENTS_PER_ROUND:
            append_event(session, run, "reasoning", "planner",
                         {"thought": f"本轮派了 {len(intents)} 条意图，超上限，只执行前 "
                                     f"{MAX_INTENTS_PER_ROUND} 条（其余下轮再派）"}, allow_paused=True)
            intents = intents[:MAX_INTENTS_PER_ROUND]
        intents_total += len(intents)
        # 侦察意图批量先行（广度=出货），主动验证意图串行在后（反误报 + 防并发退化）。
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
                                     llm, worker_iters, max_tokens)
            run.budget_used += wtokens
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

    if run.status is RunStatus.running:
        # 未 HIT 时 executor 会按纪律续跑；这里只把本轮调度标成 paused，不视为收兵。
        run.status = RunStatus.paused
    append_event(session, run, "auto_paused", run.phase,
                 {"reason": stop_reason or "达到最大轮次", "rounds": rounds,
                  "intents": intents_total, "budget_used": run.budget_used,
                  "keep_alive": "未HIT则由 executor 强制续跑"}, allow_paused=True)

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

    summary_line = (f"[auto] planner/worker 跑了 {rounds} 轮，派 {intents_total} 条意图，"
                    f"停因：{stop_reason or '达到轮次上限'}；"
                    f"模型思考 {round(think_ms / 1000, 1)}s / {think_tokens} tok"
                    f"（{round(think_tokens / (think_ms / 1000), 1) if think_ms else 0} tok/s）")
    session.add(ConversationMessage(run_id=run.id, role="assistant", content=summary_line))

    return {
        "run_id": run.id, "rounds": rounds, "intents": intents_total,
        "status": run.status.value, "pending_approvals": pending,
        "stop_reason": stop_reason or "达到轮次上限", "budget_used": run.budget_used,
        "coverage": {item.chain: item.state for item in run.coverage_items},
        "findings": [{"id": item.external_id, "title": item.title,
                      "severity": item.severity, "status": item.status} for item in run.findings],
    }


def _lane_budget_ok(group, rotated_at=0) -> bool:
    window_used = int(getattr(group, "tokens_used", 0) or 0) - int(rotated_at)
    return window_used < int(group.budget or 0)


def run_group_lane(session, run, group, provider, api_key, llm_fn,
                   max_iters=3, max_rounds=4, max_tokens=1500):
    """单组（lane）执行循环：与 run_agent 同骨架，但意图按组链过滤、预算按组计、收兵按组条件。

    组并发的三条铁律在这里落地：
      1. 意图只从本组 chains 里派（plan 的 chains_filter）；
      2. token 记组账（group.tokens_used），单组爆了只停本组；
      3. 停止条件由编制决定（recon_done=打完一轮侦察即收兵）。
    覆盖链/发现/证据全部共享落库（同 run），发现 ID 自带组前缀防撞号。
    """
    run._lane = group.name  # 事件打组标 + 发现 ID 前缀（session 内对象，线程安全）
    rotated_at = int(group.tokens_used or 0)  # 轮换点：本窗口消耗从 0 重计
    extra_ctx = group.handoff_brief or None  # 轮换续跑时注入交接简报
    stagnant_rotations = 0  # 连续零新进展轮换计数（安全阀）
    group_chains = set(group.chains or [])
    intents_total = 0
    rounds = 0
    stop_reason = ""
    # 先置 running 并落盘：_interrupted 读库判定，非 running 会被误判为已中断
    from datetime import datetime as _dt, timezone as _tz
    if run.status != RunStatus.running:
        run.status = RunStatus.running
    if not run.started_at:
        run.started_at = _dt.now(_tz.utc)
    append_event(session, run, "auto_start", run.phase or "phase_0",
                 {"mode": "agent_group", "lane": group.name,
                  "provider": provider.name, "model": provider.model}, allow_paused=True)
    session.commit()
    if group.status == "pending":
        group.status = "running"
    session.commit()

    base_low = (provider.base_url or "").lower()
    window = provider.max_context or (32768 if any(tok in base_low for tok in ("127.0.0.1", "localhost")) else 131072)
    max_tokens = min(max_tokens, int(window * 0.9))
    max_r = 1 if group.stop_condition == "recon_done" else max(1, max_rounds)
    while rounds < max_r:
        if _interrupted(session, run):
            stop_reason = "人工暂停/停止"
            break
        if _coverage_terminal(session, run, chains=group_chains):
            stop_reason = "组内全部链到达 HIT/MISS 终态"
            break
        if not _lane_budget_ok(group, rotated_at):
            seq_before = run.event_seq
            brief, _snap = _write_handoff(session, run, provider, api_key, llm_fn,
                                          scope=group.name)
            group.handoff_brief = brief
            group.rotation_count = int(group.rotation_count or 0) + 1
            rotated_at = int(group.tokens_used or 0)
            append_event(session, run, "context_rotated", group.name, {
                "lane": group.name, "rotation": group.rotation_count,
                "brief": brief[:600],
                "note": "上下文到顶：交接简报已写，本组重开窗口续跑（完成度驱动，无轮换上限）"}, allow_paused=True)
            session.commit()
            if run.event_seq <= seq_before + 1:
                stagnant_rotations += 1
            else:
                stagnant_rotations = 0
            if stagnant_rotations >= STAGNATION_ROTATIONS:
                stop_reason = "连续轮换零新进展（安全阀）"
                break
            continue
        if group.status == "stopped":
            stop_reason = "组被手动停止"
            break
        rounds += 1
        intents, ptokens = plan(session, run, provider, api_key, llm_fn, max_tokens,
                                chains_filter=set(group.chains or []),
                                extra_context=extra_ctx)
        group.tokens_used = int(group.tokens_used or 0) + ptokens
        run.budget_used = int(run.budget_used or 0) + ptokens
        session.commit()
        if not _lane_budget_ok(group, rotated_at):
            stop_reason = "组预算耗尽"
            break
        if not intents:
            stop_reason = "planner 对本组链路无新方向"
            break
        ordered = sorted(intents, key=lambda it: 0 if it["mode"] == "recon" else 1)
        for intent in ordered:
            if _interrupted(session, run) or group.status == "stopped" or not _lane_budget_ok(group):
                break
            wtokens, wblocked = work(session, run, intent, provider, api_key,
                                     llm_fn, max_iters, max_tokens)
            group.tokens_used = int(group.tokens_used or 0) + wtokens
            run.budget_used = int(run.budget_used or 0) + wtokens
            intents_total += 1
            session.commit()
            if wblocked:
                # 组内等待审批：work() 已把待审批动作写入 run._pending，本组暂停
                break
        if getattr(run, "_pending", []):
            pending_local = getattr(run, "_pending", [])
            run._pending = []
            append_event(session, run, "lane_blocked", group.name,
                         {"note": f"{group.name} 有待审批动作，本组暂停等待", "count": len(pending_local)},
                         allow_paused=True)
            session.commit()
            return {"lane": group.name, "status": "blocked", "tokens": int(group.tokens_used or 0),
                    "rounds": rounds, "intents": intents_total}
    group.status = "stopped" if group.status == "stopped" else "done"  # done=完成度收兵或预算轮换安全阀
    append_event(session, run, "lane_done", group.name, {
        "stop": stop_reason or "完成", "rounds": rounds, "intents": intents_total,
        "tokens": int(group.tokens_used or 0)}, allow_paused=True)
    session.commit()
    return {"lane": group.name, "status": group.status, "tokens": int(group.tokens_used or 0),
            "rounds": rounds, "intents": intents_total, "stop": stop_reason}
