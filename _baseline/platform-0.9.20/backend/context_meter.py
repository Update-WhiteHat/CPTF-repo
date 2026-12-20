"""上下文计量：全局对话与任务详情共用同一套口径。

用户裁决（v0.4.25 / v0.4.26）：窗口不按模型推断钳制，配置值即实际使用窗口。

两类数据源：
- 全局对话：运行时拿不到 usage，按字符估算（中文约 1.6 字符/token）+ MCP/技能/系统固定开销；
- 任务详情：engine 每次调用都记了真实 prompt/completion_tokens，优先用真实值（最近一次调用）；
  历史任务没有细分字段时，按当时的 stage/intent 回放估算系统提示词与工具定义，余量归本轮结果。

分段只是拆分展示，总量恒等于 used；累计消耗（budget_used）是计费口径，不参与上下文百分比。
"""
from __future__ import annotations

import json

from llm import infer_context_window

CHARS_PER_TOKEN = 1.6
MCP_SERVER_TOKENS = 220
SKILL_TOKENS = 180
SYSTEM_TOKENS = 260

COLOR_SYSTEM = "#7a5af8"
COLOR_TOOLS = "#12b76a"
COLOR_CHAT = "#f79009"
COLOR_SKILL = "#0ba5ec"


def text_tokens(text) -> int:
    """字符数换算 token：中文约 1.6 字符/token，ASCII/JSON 约 3.8 字符/token。

    全局对话与任务详情共用这一口径；工具定义是英文 JSON，若按 1.6 一刀切会高估 2~3 倍。
    """
    s = str(text or "")
    if not s:
        return 0
    cjk = 0
    for ch in s:
        code = ord(ch)
        if 0x4E00 <= code <= 0x9FFF or 0x3000 <= code <= 0x303F or 0xFF00 <= code <= 0xFFEF:
            cjk += 1
    other = len(s) - cjk
    return int(cjk / 1.6 + other / 3.8)


def messages_tokens(messages) -> int:
    total = 0
    for item in messages or []:
        if isinstance(item, dict):
            total += text_tokens(item.get("content"))
            for call in item.get("tool_calls") or []:
                total += text_tokens(json.dumps(call, ensure_ascii=False))
        else:
            total += text_tokens(item)
    return total


def window_of(provider) -> dict:
    """窗口解析（不钳制）：配置值优先，其次模型推断；本地部署给 32K 真实档位。"""
    if provider is None:
        return {"window": 128000, "model_max": 0, "local": False}
    base = (provider.base_url or "").lower()
    is_local = any(tok in base for tok in ("127.0.0.1", "localhost", "0.0.0.0"))
    model_max = (32768 if is_local else infer_context_window(provider.model)) or 32768
    window = provider.max_context or model_max
    return {"window": int(window or 128000), "model_max": int(model_max), "local": is_local}


def _parts(used: int, items) -> list:
    used = max(int(used or 0), 0)
    out = []
    for name, tokens, color in items:
        tokens = max(int(tokens or 0), 0)
        out.append({"name": name, "tokens": tokens,
                    "percent": round(tokens * 100.0 / used, 2) if used else 0.0,
                    "color": color})
    return out


def compose(used: int, window: int, items, *, provider=None, model_max=0, local=False,
            source="estimate", extra=None) -> dict:
    used = max(int(used or 0), 0)
    window = max(int(window or 0), 1)
    percent = min(100.0, round(used * 100.0 / window, 1))
    data = {
        "provider_id": provider.id if provider is not None else None,
        "provider": getattr(provider, "name", "") if provider is not None else "",
        "model": getattr(provider, "model", "") if provider is not None else "",
        "used": used,
        "window": window,
        "pct": percent,
        "percent": percent,
        "parts": _parts(used, items),
        "model_max": int(model_max or 0),
        "local": bool(local),
        "source": source,
    }
    if extra:
        data.update(extra)
    return data


def global_usage(session, provider, history) -> dict:
    """全局对话上下文（估算口径）。前端圆环与弹层共用。"""
    info = window_of(provider)
    chat_tokens = messages_tokens(history)
    from models import McpServer
    mcp_enabled = session.query(McpServer).filter_by(enabled=True).count()
    mcp_tokens = mcp_enabled * MCP_SERVER_TOKENS
    used = chat_tokens + mcp_tokens + SKILL_TOKENS + SYSTEM_TOKENS
    data = compose(used, info["window"], [
        ("系统提示词", SYSTEM_TOKENS, COLOR_SYSTEM),
        ("工具与 MCP", mcp_tokens, COLOR_TOOLS),
        ("对话消息", chat_tokens, COLOR_CHAT),
        ("技能", SKILL_TOKENS, COLOR_SKILL),
    ], provider=provider, model_max=info["model_max"], local=info["local"], source="estimate")
    data["enabled_mcp"] = mcp_enabled
    return data


def _last_call(session, run):
    from models import RunEvent
    row = (session.query(RunEvent)
           .filter(RunEvent.run_id == run.id, RunEvent.kind == "llm")
           .order_by(RunEvent.id.desc()).first())
    return row


def _replay_overhead(session, run, event):
    """历史事件没有细分字段：按当时的 stage/intent 回放估系统提示词与工具定义。"""
    try:
        import engine
        import tools as tools_mod
        stage = (event.step or "").strip()
        if stage == "planner":
            system = text_tokens(engine._planner_prompt(run))
            tool = text_tokens(json.dumps([engine.plan_tool(session)], ensure_ascii=False))
            return system, tool
        intent = None
        for item in sorted(run.events, key=lambda x: x.seq, reverse=True):
            if item.kind == "intent" and item.seq < event.seq:
                payload = item.payload or {}
                intent = {"chain": payload.get("chain") or item.step,
                          "mode": payload.get("mode") or "recon",
                          "objective": payload.get("objective") or ""}
                break
        if intent is None:
            intent = {"chain": "", "mode": "recon", "objective": ""}
        system = text_tokens(engine._worker_prompt(run, intent))
        tool = text_tokens(json.dumps(tools_mod.tool_specs(session, mode=intent.get("mode") or ""),
                                      ensure_ascii=False))
        return system, tool
    except Exception:
        return 0, 0


def run_usage(session, run, provider) -> dict:
    """任务上下文：最近一次真实调用的 prompt+completion（真实 usage），无调用才估算。"""
    info = window_of(provider)
    from models import RunEvent
    from store import chat_messages

    try:
        thread = messages_tokens(chat_messages(run, "", [], session))
    except Exception:
        thread = 0
    calls = (session.query(RunEvent)
             .filter(RunEvent.run_id == run.id, RunEvent.kind == "llm").count())
    spent = int(run.budget_used or 0)
    last = _last_call(session, run)

    if last is not None:
        payload = last.payload or {}
        prompt = int(payload.get("prompt_tokens") or 0)
        completion = int(payload.get("completion_tokens") or 0)
        used = prompt + completion
        stage = (last.step or "").strip()
        system_tokens = payload.get("system_tokens")
        tool_tokens = payload.get("tool_tokens")
        if system_tokens is None or tool_tokens is None:
            system_tokens, tool_tokens = _replay_overhead(session, run, last)
        system_tokens = min(max(int(system_tokens or 0), 0), used)
        tool_tokens = min(max(int(tool_tokens or 0), 0), max(0, used - system_tokens))
        rest = max(0, used - system_tokens - tool_tokens)
        label = "对话消息" if stage == "conversation" else "本轮任务与工具结果"
        parts = [("系统提示词", system_tokens, COLOR_SYSTEM),
                 ("工具与 MCP", tool_tokens, COLOR_TOOLS),
                 (label, rest, COLOR_CHAT)]
        data = compose(used, info["window"], parts, provider=provider,
                       model_max=info["model_max"], local=info["local"], source="real",
                       extra={"stage": stage, "calls": calls, "spent": spent, "thread": thread,
                              "prompt": prompt, "completion": completion})
        return data

    # 尚未发生挖掘调用：与全局同一套估算兜底（系统 + MCP + 会话线程 + 技能）
    from models import McpServer
    mcp_enabled = session.query(McpServer).filter_by(enabled=True).count()
    mcp_tokens = mcp_enabled * MCP_SERVER_TOKENS
    used = thread + mcp_tokens + SKILL_TOKENS + SYSTEM_TOKENS
    data = compose(used, info["window"], [
        ("系统提示词", SYSTEM_TOKENS, COLOR_SYSTEM),
        ("工具与 MCP", mcp_tokens, COLOR_TOOLS),
        ("对话消息", thread, COLOR_CHAT),
        ("技能", SKILL_TOKENS, COLOR_SKILL),
    ], provider=provider, model_max=info["model_max"], local=info["local"], source="estimate",
        extra={"calls": 0, "spent": spent, "thread": thread, "prompt": 0, "completion": 0})
    return data
