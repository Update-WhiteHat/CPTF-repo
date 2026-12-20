from pathlib import Path
import os
import re
import threading
import time
from typing import Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from models import AgentGroup, AgentProfile, Asset, AssetState, Attachment, GlobalChatMessage, McpServer, Project, Provider, Run, RunStatus, Setting, ToolApproval, WorkflowKind
from llm import LLMError, chat as llm_chat, chat_stream as llm_chat_stream, balance as llm_balance, infer_context_window, supports_reasoning
from model_policy import is_refusal, structured_messages, strong_pool
from chat_context import build_context
import context_meter
import authz
import toolchain
import executor
import threading as _threading


def _trash_reaper():
    import time as _time
    _time.sleep(90)
    while True:
        try:
            from store import SessionLocal, purge_expired_trash
            session = SessionLocal()
            try:
                purge_expired_trash(session)
            finally:
                session.close()
        except Exception:
            pass
        _time.sleep(3600)


_threading.Thread(target=_trash_reaper, daemon=True, name="cptf-trash-reaper").start()


def _keep_alive_watchdog():
    """未 HIT 且非人工停止的 run，被 pause/failed 后自动再 dispatch。
    进程内 executor 续跑是第一道；这一道兜住「线程已退出但纪律要求继续」的缝。"""
    import time as _time
    _time.sleep(20)
    while True:
        try:
            from store import SessionLocal as _SL
            from models import Coverage, Finding, Run, RunStatus as _RS
            session = _SL()
            try:
                rows = session.query(Run).filter(Run.status.in_(
                    {_RS.paused, _RS.failed}), Run.authorized.is_(True)).all()
                for run in rows:
                    if not run.event_seq:
                        continue
                    if not getattr(run, "auto_approve", False):
                        continue
                    cov_hit = session.query(Coverage).filter_by(run_id=run.id, state="HIT").count()
                    if cov_hit:
                        continue
                    empty, _wallet = executor._wallet_empty(session, run)
                    if empty:
                        continue
                    if executor.lanes_alive(run.id) or (
                            run.id in executor._running and executor._running[run.id].is_alive()):
                        continue
                    run.status = _RS.running
                    session.commit()
                    executor.dispatch(run.id, 6, 8, 4000)
            finally:
                session.close()
        except Exception:
            pass
        _time.sleep(45)


_threading.Thread(target=_keep_alive_watchdog, daemon=True, name="cptf-keep-alive").start()
import notify
from store import (
    DATA_DIR,
    SessionLocal,
    add_chain,
    import_providers,
    delete_provider_key,
    build_report,
    append_event,
    sanitize_reply,
    add_guidance,
    board_payload,
    reasoning_metrics,
    chat_messages,
    create_report,
    chains,
    decide_approval,
    delete_run,
    ensure_provider,
    ensure_workspace,
    effort_tokens,
    chat_tokens,
    get_provider_key,
    global_history,
    global_messages,
    mcp_catalog,
    heartbeat_node,
    import_cc_switch,
    import_assets,
    export_project,
    import_project_bundle,
    import_desktop_state,
    import_web_run,
    init_db,
    node_states,
    pause_run,
    pick_provider,
    record_chat,
    record_global_chat,
    record_reasoning,
    probe_mcp,
    refresh_mcp,
    remove_chain,
    report_root,
    request_tool_action,
    resume_run,
    rollback_run,
    run_detail,
    save_attachment,
    set_auto_run,
    set_default_profile,
    set_report_root,
    set_thinking_effort,
    reasoning_effort,
    set_workspace,
    stop_run,
    switch_run_profile,
    thinking_effort,
    toggle_mcp,
    update_coverage,
    trash_list,
    purge_run,
chat_sessions_list,
chat_session_create,
chat_session_delete,
chat_session_archive,
chat_session_rename,
archived_projects_list,
archive_project,
    ensure_dual_profiles,
    profile_snapshot,
full_access_enabled,
set_full_access,
    ui_prefs,
    set_ui_prefs,
    windows_autostart_enabled,
    set_windows_autostart,
    DATA_DIR as STORE_DATA_DIR,
)

app = FastAPI(title="CPTF Aggregator", version="0.4.11")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8787"],
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)



def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@app.on_event("startup")
def startup():
    init_db()
    threading.Thread(target=_local_node_heartbeat, daemon=True).start()


def _local_node_heartbeat():
    """本机即执行节点：平台用 in-process 执行器跑自动挖掘，自己上报心跳，
    让「节点未连接」正确反映"本机执行器在线"，而不是空等一个外部节点。
    接入远程节点时，远程心跳会按工作流覆盖本条。"""
    while True:
        try:
            session = SessionLocal()
            for workflow in (WorkflowKind.desktop, WorkflowKind.web):
                heartbeat_node(session, workflow, name="本机执行节点",
                               detail="平台内置执行器（in-process）")
            session.commit()
            session.close()
        except Exception:
            pass
        time.sleep(60)


def get_run(session: Session, run_id: int) -> Run:
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "执行记录不存在")
    return run


# ---------- 模型供应商与配置档 ----------
class ProviderRequest(BaseModel):
    name: str
    model: str
    base_url: str = ""
    api_key: str


class SwitchRequest(BaseModel):
    profile_id: int


@app.get("/api/agent-profiles")
def agent_profiles(session: Session = Depends(db)):
    ensure_dual_profiles(session)  # 幂等：存量供应商补齐两个工作流的配置档
    rows = session.query(AgentProfile).order_by(AgentProfile.id).all()
    return [{
        "id": row.id,
        "name": row.name,
        "provider": row.provider.name if row.provider else "",
        "model": row.provider.model if row.provider else "",
        "context_window": (int(row.provider.max_context or 0) or infer_context_window(row.provider.model))
        if row.provider else 0,
        "workflow": row.workflow.value,
        "coverage": row.coverage,
        "is_default": row.is_default,
    } for row in rows]


@app.post("/api/agent-profiles/{profile_id}/default")
def make_default(profile_id: int, session: Session = Depends(db)):
    profile = session.get(AgentProfile, profile_id)
    if profile is None:
        raise HTTPException(404, "Agent 配置档不存在")
    set_default_profile(session, profile)
    session.commit()
    return {"default_profile_id": profile.id}


@app.post("/api/providers")
def create_provider(body: ProviderRequest, session: Session = Depends(db)):
    if not body.api_key.strip():
        raise HTTPException(422, "API Key 不能为空")
    provider, profile = ensure_provider(session, body.name, body.model, body.base_url, body.api_key)
    session.commit()
    return {"provider_id": provider.id, "profile_id": profile.id,
            "api_style": provider.api_style, "credential_stored": True}


@app.get("/api/providers")
def list_providers(session: Session = Depends(db)):
    rows = session.query(Provider).order_by(Provider.id).all()
    return [{
        "id": row.id, "name": row.name, "model": row.model,
        "base_url": row.base_url, "api_style": row.api_style, "max_context": row.max_context,
        # 实际窗口 = 配置值优先，否则模型真实能力（供"已配置"列表与下拉直接显示）
        "context_window": int(row.max_context or 0) or infer_context_window(row.model),
        "has_key": bool(get_provider_key(row)), "enabled": row.enabled,
    } for row in rows]


class ContextRequest(BaseModel):
    max_context: int


@app.put("/api/providers/{provider_id}/context")
def set_provider_context(provider_id: int, body: ContextRequest, session: Session = Depends(db)):
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    provider.max_context = max(0, int(body.max_context))
    session.commit()
    return {"id": provider.id, "max_context": provider.max_context}


@app.delete("/api/providers/{provider_id}")
def provider_delete(provider_id: int, session: Session = Depends(db)):
    """删掉一个模型配置（连带它的档案与本地密钥），用于导入错了要能撤回。"""
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    name = provider.name
    session.query(AgentProfile).filter(AgentProfile.provider_id == provider.id).delete()
    session.delete(provider)
    session.commit()
    try:
        delete_provider_key(name)
    except Exception:
        pass
    return {"deleted": provider_id, "provider": name}


@app.get("/api/providers/{provider_id}/balance")
def provider_balance(provider_id: int, session: Session = Depends(db)):
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    return {"provider": provider.name, "model": provider.model,
            "balance": llm_balance(provider, get_provider_key(provider))}


@app.get("/api/metrics/reasoning")
def metrics_reasoning(session: Session = Depends(db)):
    """退化探针：推理 vs 套路占比、方法论学习进度。"""
    return reasoning_metrics(session)


CONTEXT_PRESETS = [
    (32768, "32K"), (65536, "64K"), (131072, "128K"),
    (200000, "200K"), (256000, "256K"), (1000000, "1M"),
]


@app.get("/api/context-usage")
def context_usage(session_id: int = 1, session: Session = Depends(db)):
    """全局对话上下文（估算）+ 窗口档位。前端圆环和弹层都用这一份。

    与任务详情共用 context_meter 的同一套口径：窗口不钳制，用量按字符估算，
    再叠加 MCP 工具定义、技能描述、系统提示的固定开销——用于提示"快满了"，不做计费。
    """
    provider = pick_provider(session)
    history = global_history(session, limit=200, session_id=session_id)
    data = context_meter.global_usage(session, provider, history)
    data["options"] = [{"value": value, "label": label} for value, label in CONTEXT_PRESETS]
    return data


@app.get("/api/model-status")
def model_status(refresh: bool = False, session: Session = Depends(db)):
    """全局模型状态：默认 Agent 的供应商 + 余额 + 上下文窗口 + 思考强度。供全局圆环展示。"""
    provider = pick_provider(session)
    effort = thinking_effort(session)
    if provider is None:
        return {"provider": "", "model": "", "has_key": False, "context_window": 0,
                "thinking_effort": effort, "supports_reasoning": False, "balance": {"available": False}}
    is_local = any(tok in (provider.base_url or "").lower() for tok in ("127.0.0.1", "localhost", "0.0.0.0"))
    config_window = int(provider.max_context or 0)   # 用户/导入配置的实际使用窗口
    model_max = (32768 if is_local else infer_context_window(provider.model)) or 0
    return {
        "provider_id": provider.id, "provider": provider.name, "model": provider.model,
        "has_key": bool(get_provider_key(provider)),
        "base_url": provider.base_url,
        # 本地部署：llama.cpp 的 -c 才是真实档位（max_context），未配置才按 32K 兜底
        "context_window": config_window or model_max or 32768,
        "context_window_source": "manual" if config_window else ("heuristic" if model_max else "unknown"),
        "model_max": model_max,
        "thinking_effort": effort, "supports_reasoning": supports_reasoning(provider.model),
        "balance": _provider_balance_cached(provider, force=refresh),
    }


_BALANCE_CACHE = {}  # provider_id -> (timestamp, result)；60s TTL，避免每次渲染都打网关
_BALANCE_TTL = 60


def _provider_balance_cached(provider, force: bool = False):
    import time as _time
    key = provider.id
    cached = _BALANCE_CACHE.get(key)
    if not force and cached and (_time.time() - cached[0]) < _BALANCE_TTL:
        return cached[1]
    result = _provider_balance(provider)
    # 失败不缓存：启动时 JWT/网络抖一下会把圆环钉死成「余额不可用」
    if result.get("available"):
        _BALANCE_CACHE[key] = (_time.time(), result)
    else:
        _BALANCE_CACHE.pop(key, None)
    return result


def _balance_headers(jwt: str):
    token = (jwt or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return {"authorization": f"Bearer {token}", "accept": "application/json",
            "x-user-ui-request": "1"}


def _fetch_balance_json(url: str, jwt: str):
    import json as _json
    import urllib.request as _u
    req = _u.Request(url, headers=_balance_headers(jwt))
    with _u.urlopen(req, timeout=12) as response:
        return _json.loads(response.read(262144).decode("utf-8", "replace"))


def _walk_json_path(data, path: str):
    node = data
    for part in [seg for seg in (path or "").split(".") if seg]:
        node = (node.get(part) if isinstance(node, dict) else None)
        if node is None:
            return None
    return node


def parse_daycard_balance(data):
    """ntrapi /keys 与 /subscriptions：日卡剩余 = daily_limit_usd − daily_usage_usd。"""
    if not isinstance(data, dict):
        return None
    payload = data.get("data") if "data" in data else data
    items = payload if isinstance(payload, list) else (
        payload.get("items") if isinstance(payload, dict) else None)
    if not isinstance(items, list) or not items:
        return None
    best = None
    for item in items:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").lower()
        if status and status not in ("active", "ok", "enabled"):
            continue
        group = item.get("group") if isinstance(item.get("group"), dict) else {}
        limit = group.get("daily_limit_usd")
        if limit is None:
            limit = item.get("daily_limit_usd")
        used = item.get("daily_usage_usd")
        if used is None:
            used = group.get("daily_usage_usd")
        if used is None:
            used = item.get("usage_1d") or 0
        if limit is None:
            continue
        remaining = max(float(limit) - float(used or 0), 0.0)
        rec = {"available": True, "currency": "USD", "remaining": round(remaining, 2),
               "total": round(float(limit), 2), "used": round(float(used or 0), 2),
               "source": "daycard",
               "note": f"{group.get('name') or '日卡'} 日额度 ${round(float(limit), 2)} − 已用 ${round(float(used or 0), 2)}"}
        if best is None or rec["remaining"] > best["remaining"]:
            best = rec
    return best


def _provider_balance(provider):
    """余额来源：manual｜profile（含 ntrapi 日卡 keys/subscriptions）｜dashboard。"""
    kind = (provider.balance_kind or "").lower()
    if kind == "manual":
        raw = (provider.balance_manual or "").strip()
        try:
            value = float(raw.replace("USD", "").replace("$", "").strip())
            return {"available": True, "currency": "USD", "remaining": round(value, 2),
                    "source": "manual"}
        except ValueError:
            return {"available": False, "note": "手动余额格式无效"}
    if kind in ("profile", "daycard", "keys"):
        url = (provider.balance_url or "").strip()
        jwt = (provider.balance_jwt or "").strip()
        path = (provider.balance_path or "data.balance").strip()
        if not url or not jwt:
            return {"available": False,
                    "note": "需要完整查询 URL + JWT。日卡用 /api/v1/keys 或 /api/v1/subscriptions。"}
        try:
            data = _fetch_balance_json(url, jwt)
        except Exception as exc:
            return {"available": False, "note": f"查询失败（JWT 可能过期）: {str(exc)[:90]}"}
        if "/keys" in url or "/subscriptions" in url or kind in ("daycard", "keys"):
            parsed = parse_daycard_balance(data)
            # /keys 的 usage_1d 经常是 0，真实当日用量在 /subscriptions
            if parsed and ("/keys" in url or (parsed.get("used") or 0) == 0):
                try:
                    from urllib.parse import urlparse as _up
                    origin = f"{_up(url).scheme}://{_up(url).netloc}"
                    sub = _fetch_balance_json(origin + "/api/v1/subscriptions", jwt)
                    better = parse_daycard_balance(sub)
                    if better and better.get("used", 0) >= parsed.get("used", 0):
                        parsed = better
                except Exception:
                    pass
            if parsed:
                return parsed
        node = _walk_json_path(data, path)
        if node is not None and not isinstance(node, (dict, list)):
            try:
                return {"available": True, "currency": "USD",
                        "remaining": round(float(node), 2), "source": "profile"}
            except (TypeError, ValueError):
                pass
        parsed = parse_daycard_balance(data)
        if parsed:
            return parsed
        # ntrapi：profile 钱包≈0 时自动改查订阅日卡
        if "ntrapi." in url or "/user/profile" in url:
            try:
                from urllib.parse import urlparse as _up
                origin = f"{_up(url).scheme}://{_up(url).netloc}"
                sub = _fetch_balance_json(origin + "/api/v1/subscriptions", jwt)
                parsed = parse_daycard_balance(sub)
                if parsed:
                    return parsed
            except Exception:
                pass
        return {"available": False, "note": f"字段路径 {path} 未命中，也不是日卡 keys/订阅结构"}
    return llm_balance(provider, get_provider_key(provider))


@app.get("/api/providers/{provider_id}/balance-config")
def get_balance_config(provider_id: int, session: Session = Depends(db)):
    """回填余额配置（小窗编辑态）。JWT 脱敏显示前 12 位。"""
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    jwt = provider.balance_jwt or ""
    return {"kind": provider.balance_kind or "",
            "url": provider.balance_url or "",
            "jwt_masked": (jwt[:12] + "…") if len(jwt) > 12 else jwt,
            "has_jwt": bool(jwt),
            "path": provider.balance_path or "data.balance",
            "manual": provider.balance_manual or ""}


@app.put("/api/providers/{provider_id}/balance-config")
def set_balance_config(provider_id: int, body: dict, session: Session = Depends(db)):
    """余额来源配置：kind=profile/dashboard/manual + JWT/手动金额。"""
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    provider.balance_kind = str(body.get("kind") or "").strip().lower()
    jwt_in = str(body.get("jwt") or "").strip()
    if jwt_in == "__KEEP__":
        pass  # 前端回填态：JWT 留空表示保持已保存值
    else:
        provider.balance_jwt = jwt_in or None
    provider.balance_manual = str(body.get("manual") or "").strip() or None
    provider.balance_url = str(body.get("url") or "").strip() or None
    provider.balance_path = str(body.get("path") or "").strip() or None
    _BALANCE_CACHE.pop(provider_id, None)  # 配置变更立即失效缓存
    session.commit()
    return {"id": provider_id, "balance": _provider_balance(provider)}


@app.post("/api/providers/{provider_id}/test")
def test_provider(provider_id: int, session: Session = Depends(db)):
    provider = session.get(Provider, provider_id)
    if provider is None:
        raise HTTPException(404, "供应商不存在")
    try:
        reply = llm_chat(provider, get_provider_key(provider),
                         [{"role": "user", "content": "只回复两个字：可用"}],
                         timeout=45, max_tokens=256)
    except LLMError as exc:
        raise HTTPException(502, str(exc)) from exc
    return {"provider": provider.name, "model": provider.model,
            "api_style": provider.api_style, "reply": reply}


@app.post("/api/providers/import-cc-switch")
def import_provider_config(config: dict, session: Session = Depends(db)):
    try:
        return {"imported": import_cc_switch(session, config)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


class ProviderImportRequest(BaseModel):
    config: object = None          # 直接给 JSON 对象/数组
    text: str = ""                 # 或者给一段 JSON 文本（前端粘贴框）
    set_default: bool = False


@app.post("/api/providers/import")
def providers_import(body: ProviderImportRequest, session: Session = Depends(db)):
    """手工粘贴导入模型配置（中转站 / cc-switch / Claude Code / 本地 llama.cpp 都吃）。

    本地端点可不填 Key；导入后可选直接设为默认模型，agent 立刻用它。
    """
    payload = body.config
    if payload is None and body.text.strip():
        payload = body.text
    if payload is None:
        raise HTTPException(422, "缺少 config / text")
    try:
        result = import_providers(session, payload, set_default=body.set_default)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(422, f"JSON 解析失败：{exc}") from exc
    result["providers"] = [{"id": p.id, "name": p.name, "model": p.model,
                            "base_url": p.base_url, "api_style": p.api_style}
                           for p in session.query(Provider).order_by(Provider.id).all()]
    return result


# ---------- 看板与执行 ----------
@app.get("/api/board")
def board(session: Session = Depends(db)):
    return board_payload(session)


@app.get("/api/runs/{run_id}")
def read_run(run_id: int, session: Session = Depends(db)):
    run = get_run(session, run_id)
    detail = run_detail(session, run)
    provider = None
    if run.frozen_profile and run.frozen_profile.get("provider_id"):
        provider = session.get(Provider, run.frozen_profile["provider_id"])
    if provider is None:
        provider = pick_provider(session)
    # 与全局对话共用同一套口径：窗口不钳制；用量优先取最近一次真实调用的 usage，
    # 不再把 budget_used（累计消耗，计费口径）当成上下文占用（旧逻辑会虚高十几倍）。
    detail["context"] = context_meter.run_usage(session, run, provider)
    return detail


@app.delete("/api/runs/{run_id}")
def remove_run(run_id: int, session: Session = Depends(db)):
    """软删除：进平台废纸篓（产物原地不动），7 天后自动进系统回收站；可随时恢复。"""
    run = get_run(session, run_id)
    if executor.lanes_alive(run_id) or (run_id in executor._running and executor._running[run_id].is_alive()):
        raise HTTPException(409, "执行进行中，先暂停再删除")
    from datetime import datetime as _dtm, timezone as _tz
    run.trashed_at = _dtm.now(_tz.utc)
    append_event(session, run, "trash", run.phase, {"note": "移入平台废纸篓，7 天后自动彻底删除"}, allow_paused=True)
    session.commit()
    return {"trashed": run_id, "days": 7}




@app.get("/api/trash")
def trash_view(session: Session = Depends(db)):
    return {"items": trash_list(session)}


@app.post("/api/runs/{run_id}/restore")
def restore_run(run_id: int, session: Session = Depends(db)):
    run = get_run(session, run_id)
    run.trashed_at = None
    append_event(session, run, "trash", run.phase, {"note": "从废纸篓恢复"}, allow_paused=True)
    session.commit()
    return {"restored": run_id}


@app.delete("/api/runs/{run_id}/purge")
def purge_run_route(run_id: int, session: Session = Depends(db)):
    """彻底删除：工作区产物进系统回收站（可从系统回收站二次找回），DB 级联清除。"""
    run = get_run(session, run_id)
    if run.trashed_at is None:
        raise HTTPException(409, "该记录不在废纸篓中（先软删除）")
    purge_run(session, run)
    session.commit()
    return {"purged": run_id}


class InterruptRequest(BaseModel):
    action: str
    to_seq: Optional[int] = None


@app.post("/api/runs/{run_id}/interrupt")
def interrupt(run_id: int, body: InterruptRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        if body.action == "pause":
            pause_run(run)
            result = {"status": run.status.value, "event_seq": run.event_seq}
        elif body.action == "resume":
            resume_run(session, run)
            session.commit()
            # 恢复 = 重新拉起后台执行线程，从已落盘的覆盖链/发现续跑。
            executor.dispatch(run_id, 6, 4, max(effort_tokens(session), 1200))
            result = {"status": run.status.value, "event_seq": run.event_seq, "resumed": True}
        elif body.action == "stop":
            stop_run(session, run)
            result = {"status": run.status.value, "event_seq": run.event_seq}
        elif body.action == "rollback":
            if body.to_seq is None:
                raise ValueError("回滚需要指定 to_seq")
            successor = rollback_run(session, run, body.to_seq)
            result = {"status": successor.status.value, "new_run_id": successor.id,
                      "to_seq": successor.event_seq}
        else:
            raise ValueError("action 只支持 pause / resume / stop / rollback")
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return result


@app.post("/api/runs/{run_id}/pause")
def pause(run_id: int, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        pause_run(run)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"status": run.status.value, "event_seq": run.event_seq}


@app.post("/api/runs/{run_id}/resume")
def resume(run_id: int, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        resume_run(session, run)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"status": run.status.value, "event_seq": run.event_seq}


class CoverageRequest(BaseModel):
    chain: str
    state: str
    evidence_ref: str = ""


@app.post("/api/runs/{run_id}/coverage")
def coverage(run_id: int, body: CoverageRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        update_coverage(session, run, body.chain, body.state, body.evidence_ref)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"event_seq": run.event_seq, "chain": body.chain, "state": body.state}


class ToolActionRequest(BaseModel):
    tool_name: str
    target: str


class ApprovalDecision(BaseModel):
    decision: str
    operator: str
    reason: str = ""


@app.post("/api/runs/{run_id}/tool-actions")
def tool_action(run_id: int, body: ToolActionRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        approval = request_tool_action(session, run, body.tool_name, body.target)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"approval_id": approval.id, "decision": approval.decision, "risk": approval.risk}


@app.get("/api/approvals")
def approvals(run_id: Optional[int] = None, session: Session = Depends(db)):
    query = session.query(ToolApproval).order_by(ToolApproval.id.desc())
    if run_id is not None:
        query = query.filter(ToolApproval.run_id == run_id)
    return [{
        "id": row.id, "run_id": row.run_id, "tool_name": row.tool_name,
        "target": row.target, "risk": row.risk, "decision": row.decision,
        "reason": row.reason, "decided_by": row.decided_by,
    } for row in query.limit(100)]


@app.post("/api/approvals/{approval_id}/decision")
def approval_decision(approval_id: int, body: ApprovalDecision, session: Session = Depends(db)):
    approval = session.get(ToolApproval, approval_id)
    if approval is None:
        raise HTTPException(404, "审批记录不存在")
    try:
        decide_approval(session, approval, body.decision, body.operator, body.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"approval_id": approval.id, "decision": approval.decision}


class GuidanceRequest(BaseModel):
    content: str
    attachment_ids: list = Field(default_factory=list)
    stream: bool = False


class ReasoningRequest(BaseModel):
    stage: str = ""
    thought: str
    action: str = ""
    result: str = ""
    finding_ref: str = ""


@app.post("/api/runs/{run_id}/chat")
def chat(run_id: int, body: GuidanceRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务不能调用模型")
    content = authz.redact_secrets(body.content.strip())
    if not content:
        raise HTTPException(422, "消息不能为空")
    provider = None
    if run.frozen_profile and run.frozen_profile.get("provider_id"):
        provider = session.get(Provider, run.frozen_profile["provider_id"])
    if provider is None:
        profile = (session.query(AgentProfile).filter_by(is_default=True).one_or_none()
                   or session.query(AgentProfile).order_by(AgentProfile.id).first())
        provider = profile.provider if profile else None
    if provider is None:
        raise HTTPException(409, "没有可用的模型供应商，请先添加模型")
    _ctx, _meta = build_context(session, content,
                                (run.project.workspace_path,), full_access_enabled(session))
    if body.stream:
        import json as _json
        from datetime import datetime as _dt, timezone as _tz
        from fastapi.responses import StreamingResponse

        # 先把消息与参数固化：流式生成在线程池里跑，request session 可能已关闭，
        # 在生成器里再访问 run 的懒加载关系会 DetachedInstanceError。
        _chat_msgs = chat_messages(run, content, body.attachment_ids, session) + _ctx
        _max_tokens = chat_tokens(session)
        _effort = reasoning_effort(session)

        def _gen():
            full = []
            yield "data: " + _json.dumps({"type": "start"}) + "\n\n"
            try:
                for piece in llm_chat_stream(provider, get_provider_key(provider), _chat_msgs,
                                             max_tokens=_max_tokens,
                                             reasoning_effort=_effort):
                    if piece["type"] == "delta":
                        full.append(piece["text"])
                        yield "data: " + _json.dumps({"type": "delta", "text": piece["text"]}) + "\n\n"
                    elif piece["type"] == "done":
                        reply = sanitize_reply(piece["reply"])
                        usage = piece.get("usage") or {}
                        prog = dict(run.progress or {})
                        prog["chat_tokens"] = int(prog.get("chat_tokens") or 0) + int(usage.get("completion_tokens") or 0)
                        run.progress = prog
                        record_chat(session, run, content, reply, provider, provider.model)
                        session.commit()
                        yield "data: " + _json.dumps({"type": "done", "reply": reply,
                                                      "at": _dt.now(_tz.utc).astimezone().isoformat(),
                                                      "usage": usage}) + "\n\n"
            except LLMError as exc:
                yield "data: " + _json.dumps({"type": "error", "detail": str(exc)}) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    try:
        reply = llm_chat(provider, get_provider_key(provider),
                         chat_messages(run, content, body.attachment_ids, session) + _ctx,
                         max_tokens=chat_tokens(session), reasoning_effort=reasoning_effort(session))
    except LLMError as exc:
        raise HTTPException(502, str(exc)) from exc
    reply = sanitize_reply(reply)
    prog = dict(run.progress or {})
    prog["chat_tokens"] = int(prog.get("chat_tokens") or 0) + (len(content) + len(reply)) // 2
    run.progress = prog
    record_chat(session, run, content, reply, provider, provider.model)
    session.commit()
    return {"reply": reply, "provider": provider.name, "model": provider.model}


@app.post("/api/runs/{run_id}/guidance")
def guidance(run_id: int, body: GuidanceRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    content = authz.redact_secrets(body.content.strip())
    try:
        reply = add_guidance(session, run, content)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"reply": reply}


@app.post("/api/runs/{run_id}/reasoning")
def reasoning(run_id: int, body: ReasoningRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        seq = record_reasoning(session, run, body.stage, body.thought, body.action, body.result, body.finding_ref)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"event_seq": seq}


@app.post("/api/runs/{run_id}/switch-agent")
def switch_agent(run_id: int, body: SwitchRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    profile = session.get(AgentProfile, body.profile_id)
    if profile is None:
        raise HTTPException(404, "Agent 配置档不存在")
    try:
        successor = switch_run_profile(session, run, profile)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"old_run_id": run.id, "old_status": run.status.value, "new_run_id": successor.id,
            "resumed_from_seq": run.event_seq}


# ---------- 自动挖掘（function-calling 闭环） ----------
class AutoAgentRequest(BaseModel):
    max_iters: int = 6
    max_rounds: int = 4
    auto_toolchain: bool = True


@app.post("/api/runs/{run_id}/auto")
def auto_agent(run_id: int, body: AutoAgentRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务或资产不在范围，不能启动自动挖掘")
    if run.status not in {RunStatus.imported, RunStatus.paused, RunStatus.running,
                          RunStatus.failed, RunStatus.stopped}:
        raise HTTPException(409, f"当前状态 {run.status.value} 不能启动自动挖掘"
                                 "（已完成无需再跑）")
    if run.status in {RunStatus.failed, RunStatus.stopped, RunStatus.imported, RunStatus.paused}:
        run.status = RunStatus.running
        session.commit()
    max_iters = max(1, min(body.max_iters, 12))
    # 单次调度 planner 醒几次的软顶；未 HIT 时 executor 会自动续跑，不靠这个数字收兵。
    max_rounds = max(1, min(body.max_rounds, 64))
    max_tokens = max(effort_tokens(session), 1200)
    toolchain_info = toolchain.ensure_toolchain(session, run, body.auto_toolchain)
    if not executor.dispatch(run_id, max_iters, max_rounds, max_tokens):
        raise HTTPException(409, "该执行正在后台运行中，请先暂停或等待结束")
    # 系统日志：记录「什么时候、跑了哪个项目」——前端系统日志栏目用
    try:
        import syslog as syslog_mod
        syslog_mod.log("info", "work", f"启动挖掘 · {run.project.name}",
                       project_id=run.project_id, project_name=run.project.name,
                       run_id=run.id,
                       detail={"workflow": str(run.workflow), "max_rounds": max_rounds,
                               "max_iters": max_iters, "asset": run.asset.name})
    except Exception:
        pass
    # 同步落一条启动事件：接口返回时前端即可刷出第一条进度，不必等模型首轮输出（30-90s）。
    provider = pick_provider(session, (run.frozen_profile or {}).get("profile_id"))
    append_event(session, run, "auto_queued", run.phase or "auto_recon", {
        "provider": provider.name if provider else "", "model": provider.model if provider else "",
        "max_rounds": max_rounds,
        "note": "自动挖掘已启动，等待首个思考 / 命令事件",
    }, allow_paused=True)
    session.commit()
    return {"run_id": run_id, "started": True, "status": "running", "toolchain": toolchain_info,
            "event_seq": run.event_seq,
            "note": "自动挖掘已在后台线程启动，进度实时可见；可随时 pause/stop，回滚请先暂停。"}


# 功能点目录：按链动态生成 + 跨链侦察功能点，组随功能点走（不再写死四个）
_RECON_FP = {"key": "__recon__", "label": "入口打点（全链侦察）",
             "mode": "recon", "stop_condition": "recon_done", "budget": 20000,
             "desc": "跨链广度打点：所有链的侦察意图归入本组，拿到入口线索即收兵"}
_CHAIN_META = {
    "sql": {"desc": "SQL 注入：注入点识别 → 布尔/时间盲注验证 → 数据外带"},
    "ssrf": {"desc": "SSRF → 内网探测 → OOB 验证"},
    "xxe": {"desc": "XXE：外部实体注入与文件读取"},
    "command_execution": {"desc": "命令执行（RCE）：注入点 → 执行验证"},
    "deserialization_jndi": {"desc": "反序列化 / JNDI 注入利用链"},
    "ssti": {"desc": "模板注入（SSTI）→ RCE"},
    "upload_parser": {"desc": "上传解析漏洞：马/解析差异"},
    "second_stage_execution": {"desc": "第二阶段执行（二次投递）"},
    "越权": {"desc": "垂直/水平越权与账号接管，A/B 账号对照"},
    "race_condition": {"desc": "竞争条件：并发窗口利用"},
}
_DEFAULT_FP_BUDGET = {"__recon__": 20000}


@app.get("/api/function-points")
def function_points(session: Session = Depends(db)):
    """功能点目录：随链动态增删；跨链侦察是常驻功能点。每组一个功能点，预算/停止条件可调。"""
    points = [_RECON_FP.copy()]
    for chain in chains(session):
        meta = _CHAIN_META.get(chain, {})
        points.append({"key": chain, "label": f"{chain}（验证）",
                       "mode": "both", "stop_condition": "budget_or_done",
                       "budget": _DEFAULT_FP_BUDGET.get(chain, 30000),
                       "desc": meta.get("desc", "按该链意图执行侦察与验证")})
    return {"function_points": points}


@app.get("/api/runs/{run_id}/groups")
def run_groups(run_id: int, session: Session = Depends(db)):
    groups = sorted(session.query(AgentGroup).filter(AgentGroup.run_id == run_id).all(),
                    key=lambda g: g.id)
    return {"groups": [{"id": g.id, "name": g.name, "chains": g.chains, "mode": g.mode,
                        "stop_condition": g.stop_condition, "budget": g.budget,
                        "tokens_used": g.tokens_used, "status": g.status} for g in groups]}


class GroupSpec(BaseModel):
    name: str
    chains: list
    mode: str = "both"
    stop_condition: str = "budget_or_done"
    budget: int = 20000


class GroupsRequest(BaseModel):
    groups: list[GroupSpec]


@app.post("/api/runs/{run_id}/groups")
def define_groups(run_id: int, body: GroupsRequest, session: Session = Depends(db)):
    """定义/重置编制（仅运行前可改：imported / paused / failed）。"""
    run = get_run(session, run_id)
    if run.status == RunStatus.running:
        raise HTTPException(409, "执行中不能改编制；先暂停或停止")
    if executor.lanes_alive(run_id):
        raise HTTPException(409, "组并发进行中，不能改编制")
    session.query(AgentGroup).filter(AgentGroup.run_id == run_id).delete()
    created = []
    for spec in body.groups:
        chain_list = list(spec.chains or [])
        if "打点" in spec.name and not chain_list:
            chain_list = chains(session)  # 打点组不指定链 = 全链侦察
        for chain in chain_list:
            if chain not in chains(session):
                add_chain(session, chain)  # 编制里的自定义链（如「越权」）自动落库
        group = AgentGroup(run_id=run_id, name=spec.name, chains=spec.chains,
                           mode=spec.mode, stop_condition=spec.stop_condition,
                           budget=max(2000, int(spec.budget)), status="pending")
        session.add(group)
        created.append(group)
    session.commit()
    return {"groups": [{"id": g.id, "name": g.name, "budget": g.budget,
                        "chains": g.chains, "mode": g.mode,
                        "stop_condition": g.stop_condition} for g in created]}


@app.post("/api/runs/{run_id}/groups/launch")
def launch_groups(run_id: int, body: dict, session: Session = Depends(db)):
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务或资产不在范围，不能启动组并发")
    if run.status not in {RunStatus.imported, RunStatus.paused, RunStatus.failed,
                          RunStatus.stopped, RunStatus.blocked}:
        raise HTTPException(409, f"当前状态 {run.status.value} 不能启动组并发")
    # 与单 agent 工作流一致：接口返回前就置 running，前端立刻进入「过程流」刷新态。
    run.status = RunStatus.running
    session.commit()
    groups = session.query(AgentGroup).filter(AgentGroup.run_id == run_id).all()
    if not groups:
        raise HTTPException(409, "还没有编制：先 POST /api/runs/{id}/groups 定义各组")
    for group in groups:
        if group.status == "stopped":
            group.status = "pending"  # 停止过的组允许重新拉起
    session.commit()
    max_iters = max(1, min(int(body.get("max_iters") or 3), 12))
    max_rounds = max(1, min(int(body.get("max_rounds") or 4), 8))
    max_tokens = max(effort_tokens(session), 1200)
    toolchain_info = toolchain.ensure_toolchain(session, run, bool(body.get("auto_toolchain", True)))
    result = executor.dispatch_groups(run_id, [g.id for g in groups],
                                      max_iters=max_iters, max_rounds=max_rounds,
                                      max_tokens=max_tokens)
    if not result["started"]:
        raise HTTPException(409, "组并发已在运行中")
    append_event(session, run, "auto_start", run.phase,
                 {"provider": pick_provider(session).name if pick_provider(session) else "",
                  "mode": "agent_group", "lanes": len(result["started"])}, allow_paused=True)
    session.commit()
    return {"run_id": run_id, "lanes": result["started"], "rejected": result["rejected"],
            "toolchain": toolchain_info}


@app.post("/api/groups/{group_id}/stop")
def stop_group(group_id: int, session: Session = Depends(db)):
    group = session.get(AgentGroup, group_id)
    if group is None:
        raise HTTPException(404, "组不存在")
    group.status = "stopped"
    session.commit()
    return {"id": group_id, "status": "stopped"}


@app.get("/api/runs/{run_id}/events/stream")
def events_stream(run_id: int, last_seq: int = 0, session: Session = Depends(db)):
    """事件流 SSE：新事件发生即推送（含 lane 标），比轮询实时。心跳保活。"""
    from fastapi.responses import StreamingResponse
    import asyncio, json as _json

    async def _gen():
        last = last_seq
        idle = 0
        yield "data: " + _json.dumps({"type": "open", "last_seq": last}) + "\n\n"
        while True:
            run = get_run(session, run_id)
            events = [e for e in sorted(run.events, key=lambda x: x.seq) if e.seq > last]
            for item in events:
                payload = dict(item.payload or {})
                payload["lane"] = payload.get("lane") or getattr(run, "_lane", None)
                yield "data: " + _json.dumps({
                    "seq": item.seq, "kind": item.kind, "step": item.step,
                    "payload": payload, "at": item.created_at.isoformat()}) + "\n\n"
                last = max(last, item.seq)
            if run.status.value in {"paused", "blocked", "failed", "stopped"} and not events:
                yield "data: " + _json.dumps({"type": "status", "status": run.status.value,
                                              "seq": run.event_seq}) + "\n\n"
            idle += 1
            if idle % 15 == 0:
                yield ": ping\n\n"
            if idle > 1800:
                yield "data: " + _json.dumps({"type": "bye"}) + "\n\n"
                return
            await asyncio.sleep(1)

    return StreamingResponse(_gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/projects/archived")
def archived_projects_view(session: Session = Depends(db)):
    return {"items": archived_projects_list(session)}


@app.post("/api/projects/{project_id}/archive")
def project_archive_route(project_id: int, body: dict = None, session: Session = Depends(db)):
    body = body or {}
    try:
        return archive_project(session, project_id, bool(body.get("archived", True)))
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/chat/sessions")
def chat_sessions_view(session: Session = Depends(db)):
    return {"items": chat_sessions_list(session)}


@app.post("/api/chat/sessions")
def chat_session_new(body: dict = None, session: Session = Depends(db)):
    body = body or {}
    return chat_session_create(session, str(body.get("title") or "新对话"))


@app.post("/api/chat/sessions/{sid}/archive")
def chat_session_archive_route(sid: int, body: dict, session: Session = Depends(db)):
    return chat_session_archive(session, sid, bool(body.get("archived", True)))


@app.post("/api/chat/sessions/{sid}/rename")
def chat_session_rename_route(sid: int, body: dict, session: Session = Depends(db)):
    return chat_session_rename(session, sid, str(body.get("title") or ""))


@app.delete("/api/chat/sessions/{sid}")
def chat_session_delete_route(sid: int, session: Session = Depends(db)):
    chat_session_delete(session, sid)
    return {"deleted": sid}


@app.post("/api/global/compact")
def global_compact(session: Session = Depends(db)):
    """全局对话压缩为新对话：历史摘要成会话纪要 → 存 Setting → 清空历史。用户手动触发。"""
    provider = pick_provider(session)
    if provider is None:
        raise HTTPException(409, "未配置模型供应商")
    session_id = int((session.query(Setting).filter_by(key="compact_session_id").first().value
                      if session.query(Setting).filter_by(key="compact_session_id").first()
                      else 1) or 1)
    history = global_history(session, limit=200, session_id=session_id)
    if not history:
        return {"compacted": False, "note": "对话为空"}
    lines = [f"{m['role']}: {m['content'][:200]}" for m in history]
    prompt = (
        "把以下 AI 安全平台的对话历史压缩成一份 ≤400 token 的会话纪要，供开启新对话时作为背景。"
        "保留：用户的意图与偏好、已做决定、未完成事项、关键结论。直接输出纪要正文。\n\n"
        + "\n".join(lines)
    )
    try:
        brief = llm_chat(provider, get_provider_key(provider),
                         [{"role": "user", "content": prompt}],
                         timeout=90, max_tokens=500)
    except LLMError as exc:
        raise HTTPException(502, f"摘要失败: {exc}") from exc
    from models import Setting
    row = session.query(Setting).filter_by(key="global_summary").first()
    if row is None:
        row = Setting(key="global_summary", value=brief)
        session.add(row)
    else:
        row.value = brief
    session.query(GlobalChatMessage).filter_by(session_id=session_id).delete()
    session.commit()
    return {"compacted": True, "summary": brief[:600]}


class RunModelRequest(BaseModel):
    profile_id: int


@app.put("/api/runs/{run_id}/model")
def set_run_model(run_id: int, body: RunModelRequest, session: Session = Depends(db)):
    """当前执行记录直接换模型（通用：任何已配置 profile 均可，不新建 successor）。"""
    run = get_run(session, run_id)
    if executor.lanes_alive(run_id) or (run_id in executor._running and executor._running[run_id].is_alive()):
        raise HTTPException(409, "执行进行中，先暂停再换模型")
    profile = session.get(AgentProfile, body.profile_id)
    if profile is None:
        raise HTTPException(404, "Agent 配置档不存在")
    if profile.workflow != run.workflow:
        raise HTTPException(409, "配置档工作流与当前执行不一致")
    if not profile.provider or not profile.provider.enabled:
        raise HTTPException(409, "该配置档的供应商未启用")
    run.profile_id = profile.id
    run.frozen_profile = profile_snapshot(profile)
    append_event(session, run, "model_switched", run.phase, {
        "profile_id": profile.id, "provider": profile.provider.name,
        "model": profile.provider.model,
        "note": "运行页切换模型（当前执行记录直接生效）"}, allow_paused=True)
    session.commit()
    return {"run_id": run_id, "profile_id": profile.id,
            "provider": profile.provider.name, "model": profile.provider.model}


@app.post("/api/runs/{run_id}/report")
def generate_report(run_id: int, session: Session = Depends(db)):
    """一键生成 SRC 报告（Markdown）：发现+证据+覆盖+深度思考统计+复盘+产物落点。"""
    run = get_run(session, run_id)
    result = build_report(session, run)
    session.commit()
    return result


class AutoApproveRequest(BaseModel):
    enabled: bool


@app.post("/api/runs/{run_id}/auto-approve")
def set_auto_approve(run_id: int, body: AutoApproveRequest, session: Session = Depends(db)):
    """run 级全放行：开启后需审批的危险动作自动批准；scope/授权/政府类仍被代码闸门硬拦。"""
    run = get_run(session, run_id)
    run.auto_approve = bool(body.enabled)
    append_event(session, run, "auto_approve", run.phase,
                 {"enabled": run.auto_approve,
                  "note": "全放行开启" if run.auto_approve else "全放行关闭（恢复逐个审批）"},
                 allow_paused=True)
    session.commit()
    return {"run_id": run.id, "auto_approve": run.auto_approve}


# ---------- 导入与任务 ----------
@app.post("/api/import/desktop-state")
def import_desktop(path: str, session: Session = Depends(db)):
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise HTTPException(400, "state 文件不存在")
    return {"run_id": import_desktop_state(session, source)}


@app.post("/api/import/web-run")
def import_web(path: str, session: Session = Depends(db)):
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise HTTPException(400, "run.json 不存在")
    try:
        return {"run_id": import_web_run(session, source)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


class TaskRequest(BaseModel):
    project_id: int
    asset_id: int
    workflow: WorkflowKind
    authorized: bool = Field(description="仅表示本次工作流已由人工确认，不继承另一条工作流")


@app.post("/api/tasks")
def create_task(body: TaskRequest, session: Session = Depends(db)):
    project = session.get(Project, body.project_id)
    asset = session.get(Asset, body.asset_id)
    if project is None or asset is None or asset.project_id != project.id:
        raise HTTPException(404, "项目或资产不存在")
    if asset.state is not AssetState.in_scope:
        raise HTTPException(409, "资产未进入当前项目范围，不能建任务")
    if body.authorized is not True:
        raise HTTPException(409, "缺少本次工作流的人工开工确认")
    # 本机执行器常驻（main 启动时起心跳线程），新任务直接是 imported，可立即 /auto；
    # 只有等外部节点的部署才需要 blocked。
    run = Run(project_id=project.id, asset_id=asset.id, workflow=body.workflow,
              status=RunStatus.imported, phase="phase_0", authorized=True,
              progress={"note": "本机执行器在线，可启动自动挖掘"})
    session.add(run)
    session.commit()
    return {"run_id": run.id, "status": run.status.value}


class TargetTaskRequest(BaseModel):
    target: str
    name: str = ""
    workflow: WorkflowKind = WorkflowKind.web
    src_platform: str = "自定义"
    auto_start: bool = False
    authorized: bool = True


@app.post("/api/tasks/from-target")
def create_task_from_target(body: TargetTaskRequest, session: Session = Depends(db)):
    """给一个目标（URL 或域名）就直接建项目 + in_scope 资产 + 任务，可选立即开跑。

    这是"在工作流页输入目标就能开工"的入口：省掉导状态包/手填工作区那几步。
    """
    raw = (body.target or "").strip()
    if not raw:
        raise HTTPException(422, "目标不能为空")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise HTTPException(422, f"解析不出主机名：{body.target}")
    if body.authorized is not True:
        raise HTTPException(409, "需要勾选授权确认才能建任务")
    base = f"{parsed.scheme}://{parsed.netloc}"
    safe = re.sub(r"[^0-9A-Za-z._-]+", "-", host)[:60] or "target"
    name = (body.name or host).strip()

    entry_path = parsed.path or "/"
    # 底层逻辑：用户提示词里带 HackerOne/Bugcrowd 等 → 平台确定性判为海外，
    # 写进 rules_snapshot.overseas；之后闸门/提示词/报告全读这个布尔值。
    import overseas_rules as _ov
    _rules = {"scope_hosts": [host], "base_urls": [base],
              "entry_paths": [entry_path], "created_from": "target"}
    _hint = " ".join([str(body.src_platform or ""), str(body.name or ""), str(body.target or "")])
    _rules, _oversea_note = _ov.annotate_rules(_rules, _hint)
    if _oversea_note:
        append_event_future = _oversea_note  # 供下方任务 note 回显
    else:
        append_event_future = ""
    project = Project(name=name, src_platform=body.src_platform, rules_snapshot=_rules)
    session.add(project)
    session.flush()
    workspace = DATA_DIR / "workspaces" / safe
    workspace.mkdir(parents=True, exist_ok=True)
    project.workspace_path = str(workspace)
    asset = Asset(project_id=project.id, name=host, version="", kind="web",
                  state=AssetState.in_scope, source="target-input")
    session.add(asset)
    session.flush()
    run = Run(project_id=project.id, asset_id=asset.id, workflow=body.workflow,
              status=RunStatus.imported, phase="phase_0", authorized=True,
              progress={"note": f"由目标 {base} 手工创建 · {append_event_future}"})
    session.add(run)
    session.commit()

    started = False
    if body.auto_start:
        started = executor.dispatch(run.id, 2, 2, max(effort_tokens(session), 1500))
    return {"project_id": project.id, "asset_id": asset.id, "run_id": run.id,
            "name": name, "host": host, "base_url": base,
            "workspace": str(workspace), "auto_started": started}


# ---------- 全局对话 ----------
class GlobalChatRequest(BaseModel):
    content: str
    profile_id: Optional[int] = None
    attachment_ids: list = Field(default_factory=list)
    stream: bool = False
    session_id: int = 1


@app.post("/api/attachments/upload")
async def upload_global_attachment(file: UploadFile = File(...), session: Session = Depends(db)):
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "附件不能超过 20MB")
    row = save_attachment(session, None, file.filename or "attachment", data)
    session.commit()
    return {"id": row.id, "filename": row.filename, "kind": row.kind, "size": row.size}


@app.post("/api/runs/{run_id}/attachments")
async def upload_run_attachment(run_id: int, file: UploadFile = File(...), session: Session = Depends(db)):
    run = get_run(session, run_id)
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "附件不能超过 20MB")
    row = save_attachment(session, run, file.filename or "attachment", data)
    session.commit()
    return {"id": row.id, "filename": row.filename, "kind": row.kind, "size": row.size}


@app.get("/api/attachments/{attachment_id}")
def read_attachment(attachment_id: int, session: Session = Depends(db)):
    row = session.get(Attachment, attachment_id)
    if row is None or not Path(row.path or "").is_file():
        raise HTTPException(404, "附件不存在")
    return FileResponse(row.path, filename=row.filename)


@app.get("/api/chat/history")
def chat_history(session_id: int = 1, session: Session = Depends(db)):
    return {"messages": global_history(session, session_id=session_id),
            "session_id": session_id}


def _apply_workflow_action(session, reply: str) -> str:
    """解析模型输出的 start_workflow JSON 块；目标在授权清单才建任务，并去掉原始块。"""
    action, cleaned = authz.extract_workflow_action(reply)
    if not action:
        return reply
    try:
        note = authz.handle_workflow_action(session, action)
    except Exception as exc:
        note = f"创建任务失败：{exc}"
    return (cleaned + chr(10) + chr(10) + note).strip()


@app.post("/api/chat")
def global_chat(body: GlobalChatRequest, session: Session = Depends(db)):
    content = authz.redact_secrets(body.content.strip())
    if not content:
        raise HTTPException(422, "消息不能为空")
    # 工作流路由请求不走流式：模型会输出 start_workflow JSON 块，流式会先闪一下
    _route_intent = any(k in content for k in ("工作流", "workflow", "开工", "启动自动", "跑一遍"))
    provider = pick_provider(session, body.profile_id)
    if provider is None:
        raise HTTPException(409, "还没有可用的模型供应商，请先在左侧添加模型")
    session_id = int(body.session_id or 1)
    from datetime import datetime as _sent_dt, timezone as _sent_tz
    sent_at = _sent_dt.now(_sent_tz.utc)
    _ctx, _meta = build_context(session, content, (), full_access_enabled(session))
    if body.stream and not _route_intent:
        import json as _json
        from datetime import datetime as _dt, timezone as _tz
        from fastapi.responses import StreamingResponse

        def _gen():
            full = []
            yield "data: " + _json.dumps({"type": "start"}) + "\n\n"
            try:
                _msgs = global_messages(session, content, body.attachment_ids,
                                        session_id=session_id) + _ctx
                for piece in llm_chat_stream(provider, get_provider_key(provider), _msgs,
                                             timeout=180, max_tokens=chat_tokens(session),
                                             reasoning_effort=reasoning_effort(session)):
                    if piece["type"] == "delta":
                        full.append(piece["text"])
                        yield "data: " + _json.dumps({"type": "delta", "text": piece["text"]}) + "\n\n"
                    elif piece["type"] == "done":
                        reply = sanitize_reply(piece["reply"])
                        if is_refusal(reply):
                            yield "data: " + _json.dumps({
                                "type": "model_refusal", "provider": provider.name,
                                "model": provider.model}) + "\n\n"
                            try:
                                retry = llm_chat(provider, get_provider_key(provider),
                                                 structured_messages(global_messages(
                                                     session, content, body.attachment_ids,
                                                     session_id=session_id) + _ctx),
                                                 timeout=180, max_tokens=chat_tokens(session),
                                                 reasoning_effort=reasoning_effort(session))
                                retry = sanitize_reply(retry)
                                if not is_refusal(retry):
                                    reply = retry
                            except Exception:
                                pass
                            if is_refusal(reply):
                                pool = strong_pool(session.query(Provider).all(), provider, get_provider_key)
                                for candidate in pool:
                                    try:
                                        alt = llm_chat(candidate, get_provider_key(candidate),
                                                       structured_messages(global_messages(
                                                           session, content, body.attachment_ids,
                                                           session_id=session_id) + _ctx),
                                                       timeout=180, max_tokens=chat_tokens(session),
                                                       reasoning_effort=reasoning_effort(session))
                                        alt = sanitize_reply(alt)
                                        if not is_refusal(alt):
                                            reply = alt
                                            yield "data: " + _json.dumps({
                                                "type": "model_switched", "provider": candidate.name,
                                                "model": candidate.model}) + "\n\n"
                                            break
                                    except Exception:
                                        continue
                        reply = _apply_workflow_action(session, reply)
                        record_global_chat(session, content, reply, session_id=session_id, sent_at=sent_at)
                        session.commit()
                        yield "data: " + _json.dumps({"type": "done", "reply": reply,
                                                      "at": _dt.now(_tz.utc).astimezone().isoformat(),
                                                      "usage": piece.get("usage"), "refused": is_refusal(reply)}) + "\n\n"
            except LLMError as exc:
                yield "data: " + _json.dumps({"type": "error", "detail": str(exc)}) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    _ctx2, _meta2 = _ctx, _meta
    try:
        reply = llm_chat(provider, get_provider_key(provider),
                         global_messages(session, content, body.attachment_ids,
                                         session_id=session_id) + _ctx2,
                         timeout=180, max_tokens=chat_tokens(session),
                         reasoning_effort=reasoning_effort(session))
    except LLMError as exc:
        raise HTTPException(502, str(exc)) from exc
    reply = sanitize_reply(reply)
    used = provider
    if is_refusal(reply):
        # 同模型：结构化任务重试（模型无关协议）
        try:
            retry = llm_chat(provider, get_provider_key(provider),
                             structured_messages(global_messages(
                                 session, content, body.attachment_ids,
                                 session_id=session_id) + _ctx2),
                             timeout=180, max_tokens=chat_tokens(session),
                             reasoning_effort=reasoning_effort(session))
            retry = sanitize_reply(retry)
            if not is_refusal(retry):
                reply = retry
        except Exception:
            pass
        if is_refusal(reply):
            # 强模型池轮换：用户配置的其他强模型，不降级本地
            pool = strong_pool(session.query(Provider).all(), provider, get_provider_key)
            for candidate in pool:
                try:
                    alt = llm_chat(candidate, get_provider_key(candidate),
                                   structured_messages(global_messages(
                                       session, content, body.attachment_ids,
                                       session_id=session_id) + _ctx2),
                                   timeout=180, max_tokens=chat_tokens(session),
                                   reasoning_effort=reasoning_effort(session))
                    alt = sanitize_reply(alt)
                    if not is_refusal(alt):
                        reply, used = alt, candidate
                        break
                except Exception:
                    continue
    reply = _apply_workflow_action(session, reply)
    record_global_chat(session, content, reply, session_id=session_id, sent_at=sent_at)
    session.commit()
    return {"reply": reply, "provider": used.name, "model": used.model,
            "model_switched": used.id != provider.id,
            "refused": is_refusal(reply), "context": _meta2}


# ---------- 执行节点 ----------
class NodeHeartbeat(BaseModel):
    workflow: WorkflowKind
    name: str = ""
    detail: str = ""


@app.post("/api/nodes/heartbeat")
def node_heartbeat(body: NodeHeartbeat, session: Session = Depends(db)):
    node = heartbeat_node(session, body.workflow, body.name, body.detail)
    session.commit()
    return {"workflow": node.workflow.value, "name": node.name, "last_seen": node.last_seen}


@app.get("/api/nodes")
def node_list(session: Session = Depends(db)):
    return node_states(session)


# ---------- 设置 / 报告目录 / MCP ----------
class ReportRootRequest(BaseModel):
    path: str


class ReportRequest(BaseModel):
    name: str


class McpRequest(BaseModel):
    name: str
    workflow: WorkflowKind = WorkflowKind.web
    scope: str = "web"          # global / web / desktop
    transport: str = "stdio"
    command: str = ""
    endpoint: str = ""
    env: dict = Field(default_factory=dict)
    skill: str = ""


@app.get("/api/orchestrate/plan")
def orchestrate_plan(slots: int = 6, project_id: Optional[int] = None):
    """平台自主编排：按打分模型给出「谁先打、为什么、谁暂停」。

    这就是替代人工反复指挥的入口：前端可直接展示 plan 与理由，
    也可被 fleet/窗口自动消费（传 slots 即按分数取前 N）。
    """
    import orchestrator
    session = SessionLocal()
    try:
        q = session.query(Run)
        if project_id:
            q = q.filter(Run.project_id == int(project_id))
        runs = q.all()
        ids = [r.id for r in runs
               if r.status.value not in ("completed",) and r.authorized is True]
        if not ids:
            return {"run": [], "pause": [], "plan": [],
                    "note": "没有可编排的授权任务"}
        return orchestrator.decide_focus(session, ids, max(1, min(slots, 12)))
    finally:
        session.close()


@app.post("/api/orchestrate/apply")
def orchestrate_apply(slots: int = 6):
    """按自主编排结果自动执行：该跑的跑起来、该停的停掉，并下发定向指令。"""
    import orchestrator
    from store import add_guidance
    session = SessionLocal()
    try:
        runs = session.query(Run).all()
        ids = [r.id for r in runs
               if r.status.value not in ("completed",) and r.authorized is True]
        if not ids:
            raise HTTPException(404, "没有可编排的授权任务")
        decision = orchestrator.decide_focus(session, ids, max(1, min(slots, 12)))
        started, paused, guided = [], [], []
        for s_run in orchestrator.rank_runs(session, decision["run"]):
            run = session.get(Run, s_run.run_id)
            if run is None:
                continue
            run.status = RunStatus.running
            session.commit()
            if executor.dispatch(run.id, max_iters=10, max_rounds=80,
                                 max_tokens=effort_tokens(session)):
                started.append(run.id)
                try:
                    add_guidance(session, run, orchestrator.directive_for(s_run))
                    guided.append(run.id)
                except Exception:
                    pass
        for rid in decision["pause"]:
            run = session.get(Run, rid)
            if run and run.status == RunStatus.running:
                run.status = RunStatus.stopped
                session.commit()
                paused.append(rid)
        try:
            import syslog as syslog_mod
            syslog_mod.log("info", "work", "平台自主编排已执行",
                           detail={"started": started, "paused": paused,
                                   "slots": slots,
                                   "plan": [p["run_id"] for p in decision["plan"]][:12]})
        except Exception:
            pass
        return {"started": started, "paused": paused, "guided": guided,
                "plan": decision["plan"]}
    finally:
        session.close()


@app.get("/api/syslog")
def syslog_list(limit: int = 200, level: str = "", category: str = "",
                project_id: Optional[int] = None, run_id: Optional[int] = None,
                keyword: str = ""):
    """系统日志：记录软件自身的工作时间、跑了哪些项目、崩溃与原因。

    与 run 事件流分开看：run 是「挖洞过程」，这里是「软件本身健不健康」。
    """
    import syslog as syslog_mod
    return syslog_mod.query(limit=limit, level=level, category=category,
                            project_id=project_id, run_id=run_id, keyword=keyword)


@app.get("/api/syslog/summary")
def syslog_summary():
    """系统日志概览：最近一次崩溃、累计崩溃数、最近工作过的项目。"""
    import syslog as syslog_mod
    data = syslog_mod.query(limit=1)
    stats = data.get("stats") or {}
    last_crash = None
    try:
        conn = syslog_mod._conn()
        try:
            conn.row_factory = __import__("sqlite3").Row
            row = conn.execute(
                "SELECT at,event,detail,traceback,role,pid FROM system_logs "
                "WHERE level='crash' ORDER BY id DESC LIMIT 1").fetchone()
            if row:
                last_crash = dict(row)
            works = [dict(r) for r in conn.execute(
                "SELECT project_name, COUNT(*) n, MAX(at) last_at FROM system_logs "
                "WHERE category='work' AND project_name IS NOT NULL "
                "GROUP BY project_name ORDER BY last_at DESC LIMIT 10").fetchall()]
        finally:
            conn.close()
    except Exception:
        works = []
    return {"stats": stats, "last_crash": last_crash, "recent_projects": works}


@app.get("/api/settings")
def settings(session: Session = Depends(db)):
    prefs = ui_prefs(session)
    return {"report_root": str(report_root(session)), "thinking_effort": thinking_effort(session),
            "full_access": full_access_enabled(session), "version": "0.9.20",
            "data_dir": str(STORE_DATA_DIR),
            "chat_tokens": chat_tokens(session),
            "effort_tokens": effort_tokens(session),
            "theme": prefs["theme"], "font_scale": prefs["font_scale"],
            "autostart": windows_autostart_enabled() if os.name == "nt" else prefs["autostart"],
            "minimize_to_tray": prefs["minimize_to_tray"],
            "report_email": prefs.get("report_email") or ""}


class UiPrefsRequest(BaseModel):
    theme: Optional[str] = None
    font_scale: Optional[int] = None
    autostart: Optional[bool] = None
    minimize_to_tray: Optional[bool] = None
    report_email: Optional[str] = None


@app.put("/api/settings/ui")
def update_ui_prefs(body: UiPrefsRequest, session: Session = Depends(db)):
    try:
        prefs = set_ui_prefs(session, theme=body.theme, font_scale=body.font_scale,
                             autostart=body.autostart, minimize_to_tray=body.minimize_to_tray,
                             report_email=body.report_email)
        if body.autostart is not None:
            prefs["autostart"] = set_windows_autostart(bool(body.autostart))
            set_ui_prefs(session, autostart=prefs["autostart"])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return prefs


class FullAccessRequest(BaseModel):
    enabled: bool


@app.put("/api/settings/full-access")
def settings_full_access(body: FullAccessRequest, session: Session = Depends(db)):
    """显式开关：开启需用户在对话框确认风险；关闭立即收敛。"""
    return set_full_access(session, bool(body.enabled))


class EffortRequest(BaseModel):
    level: str


@app.put("/api/settings/thinking-effort")
def update_effort(body: EffortRequest, session: Session = Depends(db)):
    try:
        level = set_thinking_effort(session, body.level)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"thinking_effort": level}


class WorkspaceRequest(BaseModel):
    path: str


class AutoRunRequest(BaseModel):
    enabled: bool


@app.get("/api/projects/{project_id}")
def read_project(project_id: int, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    workspace = ensure_workspace(session, project)
    session.commit()
    return {"id": project.id, "name": project.name,
            "workspace_path": str(workspace), "auto_run": project.auto_run}


# ---------- 资产同步 ----------
class AssetImportRequest(BaseModel):
    assets: list = Field(default_factory=list)
    default_in_scope: bool = False


@app.post("/api/projects/{project_id}/assets/import")
def import_project_assets(project_id: int, body: AssetImportRequest, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    if not body.assets:
        raise HTTPException(422, "assets 不能为空")
    result = import_assets(session, project, body.assets, body.default_in_scope)
    session.commit()
    return result


# ---------- 离线数据同步：导出 / 导入项目数据包 ----------
class BundleImportRequest(BaseModel):
    bundle: dict
    workspace_root: str = ""


@app.get("/api/projects/{project_id}/export")
def export_project_bundle(project_id: int, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    return export_project(session, project)


@app.post("/api/import/project-bundle")
def import_bundle(body: BundleImportRequest, session: Session = Depends(db)):
    try:
        result = import_project_bundle(session, body.bundle, body.workspace_root)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return result


# ---------- 漏洞 IM 推送 ----------
class NotifyChannelRequest(BaseModel):
    id: Optional[str] = None
    type: str
    url: str = ""
    enabled: bool = True
    min_severity: str = "high"


class NotifyTestRequest(BaseModel):
    title: str = "测试推送（CPTF）"
    severity: str = "high"


@app.get("/api/notify")
def notify_list(session: Session = Depends(db)):
    return {"channels": notify.channels(session)}


@app.put("/api/notify")
def notify_configure(body: NotifyChannelRequest, session: Session = Depends(db)):
    try:
        result = notify.configure(session, body.model_dump())
    except notify.NotifyError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return result


@app.post("/api/notify/test")
def notify_test(body: NotifyTestRequest, session: Session = Depends(db)):
    results = notify.push_finding(session, {"id": "TEST", "title": body.title,
                                            "severity": body.severity, "status": "draft"}, "测试项目")
    return {"results": results}


@app.get("/api/notify/inbox")
def notify_inbox():
    return {"items": notify.drain_inbox()}


class InboxSentRequest(BaseModel):
    path: str


@app.post("/api/notify/inbox/sent")
def notify_inbox_sent(body: InboxSentRequest):
    notify.mark_inbox_sent(body.path)
    return {"ok": True}


@app.put("/api/projects/{project_id}/workspace")
def update_workspace(project_id: int, body: WorkspaceRequest, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    try:
        path = set_workspace(session, project, body.path)
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"workspace_path": str(path)}


@app.post("/api/projects/{project_id}/auto-run")
def update_auto_run(project_id: int, body: AutoRunRequest, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    set_auto_run(session, project, body.enabled)
    session.commit()
    return {"auto_run": project.auto_run}


@app.put("/api/settings/report-root")
def update_report_root(body: ReportRootRequest, session: Session = Depends(db)):
    try:
        path = set_report_root(session, body.path)
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"report_root": str(path)}


@app.get("/api/mcp")
def mcp_list(workflow: Optional[WorkflowKind] = None, session: Session = Depends(db)):
    """全部工具入口：kind=mcp（真 JSON-RPC）/ kind=script（内置 skill）。
    列表本身不触发探活（避免每次刷新页面都起子进程）；要看实时工具清单走 /probe。"""
    items = mcp_catalog(session)
    for item in items:
        server = session.get(McpServer, item["id"])
        item["command"] = server.command if server else ""
    if workflow is not None:
        items = [item for item in items if item["workflow"] == workflow.value]
    return items


@app.get("/api/mcp/{server_id}/probe")
def mcp_probe(server_id: int, session: Session = Depends(db)):
    """真握手：initialize → tools/list。返回实时工具清单（不是端口探活）。"""
    server = session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(404, "MCP 配置不存在")
    status, detail, tools = probe_mcp(server)
    server.status = status
    server.detail = detail
    server.tool_count = len(tools)
    server.tools = [{"name": item["name"], "description": (item.get("description") or "")[:160]}
                    for item in tools][:40]
    from datetime import datetime, timezone
    server.last_checked = datetime.now(timezone.utc).isoformat()
    session.commit()
    return {"id": server.id, "status": status, "detail": detail,
            "tool_count": len(tools), "tools": tools}


@app.get("/api/skills")
def skills_list():
    """内置 skill 清单（无 MCP 封装的脚本都固化在这里，agent 用 run_skill 调）。"""
    import skills as skills_module
    return {"skills": skills_module.list_skills()}


@app.get("/api/chains")
def chains_get(session: Session = Depends(db)):
    return {"chains": chains(session)}


class ChainRequest(BaseModel):
    name: str


@app.post("/api/chains")
def chains_add(body: ChainRequest, session: Session = Depends(db)):
    try:
        result = add_chain(session, body.name)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"chains": result}


@app.delete("/api/chains/{name}")
def chains_remove(name: str, session: Session = Depends(db)):
    try:
        result = remove_chain(session, name)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"chains": result}


def _validate_mcp(body: McpRequest):
    if body.transport not in {"stdio", "sse", "http"}:
        raise HTTPException(422, "transport 只支持 stdio / sse / http")
    if body.scope not in {"global", "web", "desktop"}:
        raise HTTPException(422, "scope 只支持 global / web / desktop")
    if body.transport == "stdio" and not body.command.strip():
        raise HTTPException(422, "stdio 需要启动命令")
    if body.transport != "stdio" and not body.endpoint.strip():
        raise HTTPException(422, "sse/http 需要端点地址")


@app.post("/api/mcp")
def mcp_create(body: McpRequest, session: Session = Depends(db)):
    _validate_mcp(body)
    server = McpServer(name=body.name.strip(), workflow=body.workflow, scope=body.scope,
                       transport=body.transport, command=body.command.strip(),
                       endpoint=body.endpoint.strip(), env=body.env or {}, skill=body.skill,
                       enabled=False, status="disconnected")
    session.add(server)
    session.commit()
    return {"id": server.id}


@app.put("/api/mcp/{server_id}")
def mcp_update(server_id: int, body: McpRequest, session: Session = Depends(db)):
    """用户自己改配置：名称/归属/传输/命令/端点/环境变量。"""
    server = session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(404, "MCP 配置不存在")
    _validate_mcp(body)
    server.name = body.name.strip()
    server.workflow = body.workflow
    server.scope = body.scope
    server.transport = body.transport
    server.command = body.command.strip()
    server.endpoint = body.endpoint.strip()
    server.env = body.env or {}
    if body.skill:
        server.skill = body.skill
    server.status = "disconnected"
    server.tool_count = 0
    server.tools = []
    server.detail = "配置已更新，需重新探活"
    session.commit()
    return {"id": server.id, "status": server.status}


@app.delete("/api/mcp/{server_id}")
def mcp_delete(server_id: int, session: Session = Depends(db)):
    server = session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(404, "MCP 配置不存在")
    session.delete(server)
    session.commit()
    return {"deleted": server_id}


class McpImportRequest(BaseModel):
    servers: dict = Field(default_factory=dict)
    workflow: WorkflowKind = WorkflowKind.web
    scope: str = "web"


@app.post("/api/mcp/import")
def mcp_import(body: McpImportRequest, session: Session = Depends(db)):
    """导入 MCP 配置。兼容 Claude/Cursor 的 {"名字": {"command","args","env"}} 与 {"url","type"} 两种写法。
    同名覆盖（不动启用状态）。"""
    created, updated, skipped = 0, 0, []
    for name, raw in (body.servers or {}).items():
        if not isinstance(raw, dict):
            skipped.append(f"{name}: 不是对象")
            continue
        name = str(name).strip()
        if not name:
            continue
        command = str(raw.get("command") or "").strip()
        args = raw.get("args") or []
        if isinstance(args, list) and args:
            command = " ".join([command] + [str(item) for item in args]).strip()
        endpoint = str(raw.get("url") or raw.get("endpoint") or "").strip()
        transport = str(raw.get("transport") or raw.get("type") or "").strip().lower()
        if not transport:
            transport = "stdio" if command else ("sse" if endpoint else "stdio")
        if transport in {"streamable-http", "http-stream", "streamablehttp"}:
            transport = "http"
        if transport not in {"stdio", "sse", "http"}:
            skipped.append(f"{name}: 传输 {transport} 不支持")
            continue
        if transport == "stdio" and not command:
            skipped.append(f"{name}: 缺 command")
            continue
        if transport != "stdio" and not endpoint:
            skipped.append(f"{name}: 缺 url")
            continue
        env = raw.get("env") if isinstance(raw.get("env"), dict) else {}
        row = session.query(McpServer).filter_by(name=name).one_or_none()
        if row is None:
            row = McpServer(name=name, workflow=body.workflow, scope=body.scope, enabled=False)
            session.add(row)
            created += 1
        else:
            updated += 1
        row.transport = transport
        row.command = command
        row.endpoint = endpoint
        row.env = env
        row.status = "disconnected"
        row.detail = "刚导入，需探活"
        row.tool_count = 0
        row.tools = []
    session.commit()
    return {"created": created, "updated": updated, "skipped": skipped}


@app.post("/api/mcp/{server_id}/toggle")
def mcp_toggle(server_id: int, enabled: bool = True, session: Session = Depends(db)):
    server = session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(404, "MCP 配置不存在")
    toggle_mcp(server, enabled)
    session.commit()
    return {"id": server.id, "enabled": server.enabled, "status": server.status, "detail": server.detail}


@app.post("/api/mcp/{server_id}/test")
def mcp_test(server_id: int, session: Session = Depends(db)):
    server = session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(404, "MCP 配置不存在")
    refresh_mcp(server)
    session.commit()
    return {"id": server.id, "status": server.status, "detail": server.detail}


@app.post("/api/runs/{run_id}/reports")
def add_report(run_id: int, body: ReportRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    try:
        created = create_report(session, run, body.name)
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return created


# ---------- 页面 ----------
frontend = Path(os.environ.get("CPTF_FRONTEND_DIR")
                or Path(__file__).resolve().parents[1] / "frontend")


@app.get("/")
def home():
    return FileResponse(frontend / "index.html")


app.mount("/static", StaticFiles(directory=frontend / "assets"), name="frontend")
