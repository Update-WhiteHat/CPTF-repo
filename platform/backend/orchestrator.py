"""项目优先级自主编排：让平台自己决定该打谁、打多深，而不是等人反复指挥。

设计意图（用户要求 2026-11-16）：
  「优先级编排要更新到系统里，让它自己抉择，光靠人一直反问来调度浪费 token 还耽搁时间。」

所以这里内置一套**可解释的打分模型**，每轮自动重排：
  1. 出货概率 —— 攻击面结构决定（Web 接口 > Agent 工具 > 客户端二进制）
  2. 已有线索 —— 手里已握实锤线索的，加成最高（这是最容易被忽略但最值钱的一项）
  3. 进展速率 —— 单位 token 产生的覆盖率，低效的降权
  4. 沉没成本衰减 —— 烧了很多 token 仍零覆盖的，自动降级（防无底洞）
  5. 资产覆盖均衡 —— 长期未动的资产小幅回升（防饿死）

对外只暴露两个动作：
  rank_runs()       -> 排好序的 [(run_id, score, reasons)]
  decide_focus(n)   -> 该开哪 n 个，该停哪些
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

# ---- 攻击面基价值：结构决定的天花板 -------------------------------------
# 依据：agent 在 HTTP 接口上的成功率远高于二进制本地分析；
# 客户端本地提权链通常需要人工构造 PoC，自动化的投入产出比最低。
SURFACE_BASE = {
    "web": 62,          # Web 接口面：越权/IDOR/SSRF/上传，接口可枚举，可自动化验证
    "agent": 58,        # Agent 工具面：注入/工具越权，新面、防护薄
    "client": 34,       # 客户端二进制：需要逆向+构造，自动化性价比低
}

# 漏洞链难度修正：越难越扣分（agent 走不通就是白烧）
CHAIN_DIFFICULTY = {
    "authz_bypass": 4, "logic_flaw": 4, "sql": 0, "ssrf": 2, "ssti": 2,
    "upload_parser": 2, "xxe": 2, "cloud_metadata": 0,
    "deserialization_jndi": -4, "command_execution": -3,
    "client_lpe": -6, "component_rce": -6, "supply_chain_rce": -5,
    "agent_tool_escape": 2,
}

# 有实锤线索的关键词：命中即高加成（这是最该优先做的）
CONCRETE_CLUE_MARKERS = (
    "writable=true", "可写=True", "可写=true", "Authenticated Users", "proof:",
    "burp:", "shot:", "无签名", "未签名", "NotSigned",
    "缺失", "未校验", "可绕过",
)

# 明确「受阻」的信号：这类 run 不该被当成「已在推进」，也不该因效率低被重罚，
# 它需要的是先解决阻塞（如工作区未设、工具报错），而不是被降权换掉。
BLOCKED_MARKERS = (
    "尚未设置工作区", "无法定位", "已拒绝", "tool_not_found", "证书错误",
    "连接失败", "未安装", "不存在", "权限不足",
)


@dataclass
class Signal:
    """单个 run 的评分依据。"""
    run_id: int
    project: str
    surface: str                    # web / agent / client
    status: str
    tokens: int = 0
    events: int = 0
    coverage_total: int = 0
    coverage_hit: int = 0
    coverage_verifying: int = 0
    coverage_none: int = 0           # 无入口
    clues: list = field(default_factory=list)
    blocked: bool = False
    last_activity: str = ""
    score: float = 0.0
    reasons: list = field(default_factory=list)


def _classify_surface(workflow: str, asset_name: str, chains) -> str:
    wf = str(workflow or "").lower()
    name = str(asset_name or "").lower()
    if "agent" in wf or "元宝" in name or "yuanbao" in name:
        return "agent"
    if "web" in wf:
        return "web"
    return "client"


def collect_signals(session, run_ids):
    """从库里取每个 run 的评分原始信号。"""
    from models import Run, Coverage, Finding, RunEvent

    out = []
    for rid in run_ids:
        run = session.get(Run, rid)
        if run is None:
            continue
        covs = session.query(Coverage).filter(Coverage.run_id == rid).all()
        hit = sum(1 for c in covs if str(c.state) == "HIT")
        ver = sum(1 for c in covs if str(c.state) == "VERIFYING")
        none_ = sum(1 for c in covs if str(c.state) == "无入口")
        # 线索来源 1：coverage 的 evidence_ref
        clues, blocked = [], False
        for c in covs:
            ref = str(c.evidence_ref or "")
            if any(m in ref for m in CONCRETE_CLUE_MARKERS):
                clues.append(f"{c.chain}: {ref[:80]}")
            if any(m in ref for m in BLOCKED_MARKERS):
                blocked = True
        # 线索来源 2：run 的 fact 事件（agent 摸到的真实事实，往往比 coverage 更早、更细）
        try:
            facts = (session.query(RunEvent)
                     .filter(RunEvent.run_id == rid, RunEvent.kind == "fact")
                     .order_by(RunEvent.seq.desc()).limit(40).all())
            for ev in facts:
                blob = str((ev.payload or {}).get("thought") or "")
                if any(m in blob for m in CONCRETE_CLUE_MARKERS):
                    snippet = blob[:90]
                    if snippet not in clues:
                        clues.append(snippet)
                if any(m in blob for m in BLOCKED_MARKERS):
                    blocked = True
        except Exception:
            pass
        try:
            if session.query(Finding).filter(Finding.run_id == rid).count() > 0:
                clues.append("已有 finding 记录")
        except Exception:
            pass
        out.append(Signal(
            run_id=rid,
            project=(run.project.name if run.project else ""),
            surface=_classify_surface(run.workflow, run.asset.name if run.asset else "",
                                      (run.project.rules_snapshot or {}).get("target_chains") if run.project else []),
            status=str(run.status.value if hasattr(run.status, "value") else run.status),
            tokens=int(run.budget_used or 0),
            events=int(run.event_seq or 0),
            coverage_total=len(covs), coverage_hit=hit,
            coverage_verifying=ver, coverage_none=none_,
            clues=clues[:6], blocked=blocked,
            last_activity="",
        ))
    return out


def score(sig: Signal) -> Signal:
    """给一个 run 打分，并把理由写进 reasons（可解释，便于前端展示和人复核）。"""
    s = float(SURFACE_BASE.get(sig.surface, 30))
    sig.reasons.append(f"攻击面[{sig.surface}] 基础分 {s:.0f}")

    # 2) 实锤线索：最高权重，一条线索抵掉大量侦察
    if sig.clues:
        bonus = min(45, 20 * len(sig.clues))
        s += bonus
        sig.reasons.append(f"握有 {len(sig.clues)} 条实锤线索 +{bonus}")

    # 3) 已出货
    if sig.coverage_hit:
        s += 30 * sig.coverage_hit
        sig.reasons.append(f"已有 HIT {sig.coverage_hit} 条 +{30*sig.coverage_hit}")

    # 4) 推进中的类别（有 VERIFYING 说明入口已打通，值得继续）
    if sig.coverage_verifying:
        s += 6 * sig.coverage_verifying
        sig.reasons.append(f"VERIFYING {sig.coverage_verifying} 条 +{6*sig.coverage_verifying}")

    # 5) 效率：token 花在覆盖率上的密度（受阻型不按效率罚，它卡在工具不在方向）
    if sig.tokens > 0 and not sig.blocked:
        eff = sig.coverage_total / max(1.0, sig.tokens / 100000.0)
        if eff >= 6:
            s += 12; sig.reasons.append(f"效率高 {eff:.1f} 覆盖/10万tok +12")
        elif eff < 1.5 and sig.tokens > 300000:
            s -= 18; sig.reasons.append(f"效率低 {eff:.1f} 覆盖/10万tok -18")

    # 6) 沉没成本衰减：烧了 40 万 token 还是零覆盖零线索 → 降级
    #    但「受阻型」不降级：它的问题是要先解阻塞，不是方向错
    if sig.tokens > 400000 and sig.coverage_total <= 1 and not sig.clues and not sig.blocked:
        s -= 28
        sig.reasons.append("烧 40 万 token 仍无覆盖无线索 -28")

    # 6b) 受阻型：加分并标注需先解阻塞（换掉它只会换个地方继续卡）
    if sig.blocked:
        s += 8
        sig.reasons.append("检测到工具受阻（工作区/权限/路径），应先解阻塞 +8")

    # 7) 全是「无入口」→ 该面确实打不动
    if sig.coverage_none >= 3 and sig.coverage_verifying == 0:
        s -= 22
        sig.reasons.append(f"{sig.coverage_none} 类判为无入口 -22")

    sig.score = round(s, 1)
    return sig


def rank_runs(session, run_ids):
    """返回按优先级降序排好的 Signal 列表。"""
    signals = [score(s) for s in collect_signals(session, run_ids)]
    signals.sort(key=lambda x: -x.score)
    return signals


def decide_focus(session, run_ids, slots):
    """自主决策：该开哪 slots 个、该停哪些。

    返回 {"run": [run_id...], "pause": [run_id...], "plan": [...]}
    plan 里带每个 run 的分数与理由，前端可直接展示「为什么选它」。
    """
    ranked = rank_runs(session, run_ids)
    keep = ranked[:max(1, slots)]
    pause = ranked[max(1, slots):]
    plan = [{"run_id": s.run_id, "project": s.project, "surface": s.surface,
             "score": s.score, "reasons": s.reasons,
             "clues": s.clues[:3], "tokens": s.tokens,
             "coverage": f"{s.coverage_total} 类 / HIT {s.coverage_hit}"}
            for s in ranked]
    return {"run": [s.run_id for s in keep], "pause": [s.run_id for s in pause], "plan": plan}


def directive_for(sig: Signal) -> str:
    """根据 run 的现状，自动生成下一步该干什么的定向指令。

    这就是替代「用户反复指挥」的核心：平台自己判断该往哪个方向使力。
    """
    parts = [f"【平台自主编排 · {sig.project}（{sig.surface} 面，评分 {sig.score}）】"]
    if sig.clues:
        parts.append("你手上已有实锤线索，不要再泛化侦察，直接沿这条链走到可复现：")
        parts.extend(f"  · {c}" for c in sig.clues[:3])
        parts.append("按「定位入口→构造触发→取证→verify_finding reproduced→set_coverage HIT」推进。")
    elif sig.coverage_verifying:
        parts.append("已有多条 VERIFYING 但无 HIT。选其中一条入口最明确的，"
                     "本轮只做这一条，做到出证据或明确判误报。禁止再开新面。")
    elif sig.coverage_none >= 3:
        parts.append("多数类别已判无入口，换个方向：优先 Web/接口面（越权、IDOR、导出、上传），"
                     "不要再在本地文件中找入口。")
    else:
        parts.append("还没有任何覆盖结论。先用只读侦察把入口摸清并立即 set_coverage 落库，"
                     "不要连续多轮只探不记。")
    if sig.surface == "client":
        parts.append("注意：客户端面成本高，若 2 轮内拿不到可复现证据，主动判 MISS 换下一个类别。")
    return "\n".join(parts)
