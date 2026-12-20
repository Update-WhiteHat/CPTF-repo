"""后台执行器：把 /api/runs/{id}/auto 从同步请求改为独立线程执行。

为什么需要：模型调用一轮 30-90 秒，同步执行时用户点暂停/停止/回滚根本插不进去。
后台线程 + engine 的边界中断检查后：
  - pause/stop 写入 DB，引擎在下一个轮次/意图/工具边界读到即停，不覆盖人工状态；
  - 进度实时可见：engine 启用了 WAL，主线程/看板读到的都是已提交进度；
  - 同一 run 幂等：已有线程在跑时拒绝重复启动。

恢复纪律：轮次只是批次边界；达到模型上下文窗口后由 engine 写交接简报并继续。
  人工暂停/停止、审批、登录、策略、永久错误和供应商不可用才会阻断自动执行。
  token、时长和重派次数不作为任务终止条件；结束时保存原因，不能留下 running
  但没有 worker 的状态。
"""
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone

import engine
import quota
from llm import LLMError, QuotaExhausted, chat_with_tools
from models import AgentGroup, Coverage, Finding, Run, RunStatus
from store import (SessionLocal, append_event, get_provider_key, pick_run_provider,
                   reasoning_effort as effort_for, resume_run)

logger = logging.getLogger("cptf.executor")

_lock = threading.RLock()  # 可重入：dispatch 持锁时会调 lanes_alive
_running = {}  # run_id -> thread（单 agent 模式，启动中即登记，防重复）
_lanes = {}    # run_id -> {"total": n, "alive": set(group_id)}（组并发模式）
# keep 计数只用于运行日志和诊断，不再作为任务停止条件。
_TRANSIENT_BACKOFF = (8, 20, 45, 90, 180, 300)  # 502/上游/DNS 抖动退避秒数（2026-11-23 夜 DNS 断 5 小时实踩：2s 空转烧 48 轮）
# 旧版本曾把累计 token/时长作为自动暂停闸门。累计账本字段继续保留用于统计，
# 但不得阻止 lane 或 run 在覆盖链终态前继续执行。
# 仅为旧数据和历史报表保留，不能作为当前执行策略的上限。
DEFAULT_CUMULATIVE_TOKEN_CAP = 2_000_000
DEFAULT_CUMULATIVE_HOURS_CAP = 12
BUDGET_HOLD = "cumulative_budget_exhausted"


def _clear_legacy_budget_hold(run) -> bool:
    """清理旧版本留下的累计预算暂停标记。

    该标记曾经阻止任务自动续跑。新逻辑只把累计 token/时长作为统计信息，
    所以历史任务重新调度时应直接恢复，不要求再次人工追加额度。
    """
    progress = dict(run.progress or {})
    if progress.get("auto_hold") != BUDGET_HOLD:
        return False
    progress.pop("auto_hold", None)
    if progress.get("note", "").startswith("累计预算达上限"):
        progress.pop("note", None)
    run.progress = progress
    return True


def cumulative_caps(run) -> tuple:
    """读取旧版本累计字段，仅供历史统计。"""
    progress = run.progress or {}
    token_cap = progress.get("cumulative_token_cap")
    hours_cap = progress.get("cumulative_hours_cap")
    return (token_cap if type(token_cap) is int and token_cap > 0 else DEFAULT_CUMULATIVE_TOKEN_CAP,
            hours_cap if type(hours_cap) is int and hours_cap > 0 else DEFAULT_CUMULATIVE_HOURS_CAP)


def cumulative_gate(run) -> tuple:
    """(exhausted, detail)。兼容旧报表的只读诊断，不得用于停止任务。"""
    used = int(getattr(run, "budget_used", 0) or 0)
    token_cap, hours_cap = cumulative_caps(run)
    detail = {"budget_used": used, "token_cap": token_cap, "hours_cap": hours_cap}
    if used >= token_cap:
        return True, {**detail, "kind": "token"}
    started = str(getattr(run, "started_at", "") or "")
    if started:
        try:
            begin = datetime.fromisoformat(started.replace("Z", "+00:00"))
            if begin.tzinfo is None:
                begin = begin.replace(tzinfo=timezone.utc)
            hours = (datetime.now(timezone.utc) - begin).total_seconds() / 3600
            detail["hours_used"] = round(hours, 2)
            if hours >= hours_cap:
                return True, {**detail, "kind": "wall_clock"}
        except (ValueError, TypeError):
            pass
    return False, detail


def _agent_log(run, event, detail=None, level="warn", category="agent"):
    """把 Agent 运行中的小 bug/模型异常写入系统日志；日志本身永不抛。"""
    try:
        import syslog
        project = getattr(run, "project", None)
        syslog.log(level, category, event, detail=detail,
                   project_id=getattr(run, "project_id", None),
                   project_name=(getattr(project, "name", "") or "") if project is not None else "",
                   run_id=getattr(run, "id", None))
    except Exception:
        pass


def _has_hit(session, run) -> bool:
    cov_hit = session.query(Coverage).filter_by(run_id=run.id, state="HIT").count() > 0
    finding_hit = session.query(Finding).filter(
        Finding.run_id == run.id, Finding.status.in_(("reproduced", "reported", "accepted"))
    ).count() > 0 and cov_hit
    return bool(finding_hit)


def _wallet_empty(session, run) -> tuple:
    """True=确认没钱必须停；查不到额度视为还有钱（用户明确：余额还有钱，查不到不准当没钱停）。"""
    try:
        from llm import balance as llm_balance
        provider = pick_run_provider(session, run)
        if provider is None:
            return False, {"available": False, "note": "无供应商"}
        info = llm_balance(provider, get_provider_key(provider)) or {}
        if not info.get("available"):
            return False, info
        if info.get("unlimited"):
            return False, info
        remaining = float(info.get("remaining") or 0)
        if remaining <= 0.01:
            return True, info
        return False, info
    except Exception as exc:
        return False, {"available": False, "note": str(exc)[:160]}


def _should_keep_alive(session, run, stop_reason: str) -> str:
    """覆盖未完成时继续执行；只有终态、人工操作或外部阻塞才收兵。"""
    if run is None or run.status not in {
        RunStatus.running, RunStatus.paused, RunStatus.imported,
    }:
        return ""
    _clear_legacy_budget_hold(run)
    if "人工" in (stop_reason or ""):
        return ""
    # Holds are durable, not a hint to clear on the next automatic dispatch.
    # Check all local stop conditions before any external wallet request.
    if _worker_hold_active(run):
        return ""
    import takeover
    if takeover.gate_block_reason(run):
        return ""
    # 硬额度/鉴权不是「没钱」，重试只会继续撞墙（2026-11-17 run32 实踩）
    if quota.classify(stop_reason)["kind"] in ("hard_quota", "auth"):
        return ""
    if engine._coverage_terminal(session, run):
        return ""
    empty, wallet = _wallet_empty(session, run)
    if empty:
        append_event(session, run, "auto_paused", run.phase or "", {
            "reason": "账户余额耗尽，按纪律停机", "wallet": wallet,
        }, allow_paused=True)
        return ""
    return stop_reason or "覆盖链未全部终态，自动续跑"


def _refresh_worker_run(session, run_id):
    """Only at committed/rolled-back boundaries: discard cached state/transactions."""
    session.rollback()
    run = session.get(Run, run_id)
    if run is not None:
        session.refresh(run)
    return run


def _worker_hold_active(run) -> bool:
    import takeover
    progress = run.progress or {}
    hold = progress.get("auto_hold")
    # These are legacy automatic holds from versions that used budget or
    # stagnation as a task stop. They must not prevent a resumed run from
    # continuing to its coverage terminal states.
    legacy_non_terminal = {
        BUDGET_HOLD,
        "planner 空转/无新方向",
        "覆盖完成但无已复现 finding",
        "executor_retry_exhausted",
    }
    return bool(engine._model_hold_active(run)
                or (hold and hold not in legacy_non_terminal)
                or takeover.gate_block_reason(run))


def _wait_for_retry(session, run_id: int, seconds: float) -> bool:
    """Bounded, read-only wait; a fresh DB pause must never become a resume.

    The caller has already committed the automatic resume. End each read
    transaction so independent API sessions' changes are visible, including
    with expire_on_commit=False. Recheck even for a zero-length wait.
    """
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        run = _refresh_worker_run(session, run_id)
        if run is None or run.status != RunStatus.running or _worker_hold_active(run):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return True
        time.sleep(min(1.0, remaining))


def _run_worker(run_id: int, max_iters: int, max_rounds: int, max_tokens: int):
    """单 agent 模式主循环：覆盖链未终态时持续续跑。

    2026-11-17 实踩：429 WEEKLY_LIMIT_EXCEEDED 被当成瞬时抖动，余额接口又显示
    「还有钱」，于是 8 轮 / 48 次 keep 反复撞墙。现在把「硬额度 / 鉴权」单独处理：
    给供应商打冷却 → 自动换线 → 全死才 blocked（不是 failed），并写清恢复时间。
    """
    session = SessionLocal()
    keep = 0
    backoff_i = 0
    blocked_ids = set()
    try:
        while True:
            retryable = False
            run = _refresh_worker_run(session, run_id)
            if run is None:
                logger.error("executor: run %s 不存在", run_id)
                return
            if run.status not in {RunStatus.running, RunStatus.imported}:
                logger.info("executor: run %s status=%s，退出", run_id, run.status.value)
                return
            _clear_legacy_budget_hold(run)
            if _worker_hold_active(run):
                return
            import takeover as _takeover
            gate_reason = _takeover.gate_block_reason(run)
            if gate_reason:
                run.status = RunStatus.paused
                run.progress = {**(run.progress or {}),
                                "note": f"登录闸门未放行：{gate_reason}"}
                append_event(session, run, "login_gate", "blocked",
                             {"reason": gate_reason}, allow_paused=True)
                session.commit()
                return
            provider = pick_run_provider(session, run, exclude=blocked_ids)
            if provider is None or not get_provider_key(provider):
                run.status = RunStatus.blocked
                run.progress = {**(run.progress or {}),
                                "note": "无可用模型供应商（全部冷却或未配置 Key），补 Key / 等额度恢复后可续跑"}
                append_event(session, run, "blocked", run.phase or "", {
                    "reason": "无可用模型供应商", "blocked_ids": sorted(blocked_ids),
                    "note": "不是任务失败：模型线路问题。修好供应商后点续跑即可",
                }, allow_paused=True)
                session.commit()
                logger.error("executor: run %s 无可用模型供应商，置 blocked", run_id)
                return
            cooling = quota.status(provider)
            if cooling:
                run.status = RunStatus.blocked
                run.progress = {**(run.progress or {}),
                                "note": f"供应商 {provider.name} 额度冷却至 {cooling.get('until_text')}"}
                append_event(session, run, "blocked", run.phase or "", {
                    "reason": f"供应商 {provider.name} 冷却中",
                    "cooldown": cooling,
                    "note": "不是任务失败：额度/鉴权问题，恢复后点续跑",
                }, allow_paused=True)
                session.commit()
                logger.error("executor: run %s 供应商全冷却，置 blocked", run_id)
                return
            run = _refresh_worker_run(session, run_id)
            if (run is None or run.status not in {RunStatus.running, RunStatus.imported}
                    or _worker_hold_active(run)):
                return
            run.progress = {**(run.progress or {}),
                            "note": f"自动挖掘中：{provider.name}/{provider.model} · keep={keep}"}
            logger.info("executor: run %s 开始 keep=%s status=%s provider=%s",
                        run_id, keep, run.status.value, provider.name)
            keep += 1  # 仅用于日志，不限制自动续跑次数。
            try:
                summary = engine.run_agent(session, run, provider, get_provider_key(provider),
                                           chat_with_tools, max_iters=max_iters, max_rounds=max_rounds,
                                           max_tokens=max_tokens,
                                           reasoning_effort=effort_for(session, provider))
                session.commit()
                stop_reason = summary.get("stop_reason") or ""
                retryable = summary.get("retryable") is True
            except QuotaExhausted as exc:
                if engine._is_model_block(exc):
                    if not engine.handle_model_block(session, run, exc):
                        raise
                    return
                logger.warning("executor: run %s 供应商硬额度 keep=%s provider=%s",
                               run_id, keep, provider.name)
                run = _refresh_worker_run(session, run_id)
                if (run is None or run.status not in {RunStatus.running, RunStatus.imported}
                        or _worker_hold_active(run)):
                    return
                safe_reason = engine._safe_llm_failure(exc)["safe_hint"]
                info = quota.mark(provider, exc.kind, safe_reason, reset_at=getattr(exc, "reset_at", 0.0))
                blocked_ids.add(provider.id)
                append_event(session, run, "provider_blocked", run.phase or "", {
                    "provider": provider.name, "kind": exc.kind,
                    "reason": safe_reason,
                    "cooldown_until": info.get("until_text") or "",
                    "note": "硬额度/鉴权错误不重试，已冷却该供应商",
                }, allow_paused=True)
                session.commit()
                alt = pick_run_provider(session, run, exclude=blocked_ids)
                run = _refresh_worker_run(session, run_id)
                if (run is None or run.status not in {RunStatus.running, RunStatus.imported}
                        or _worker_hold_active(run)):
                    return
                if (alt is not None and alt.id not in blocked_ids
                        and get_provider_key(alt) and not quota.blocked(alt)):
                    run.status = RunStatus.running
                    append_event(session, run, "provider_switch", run.phase or "", {
                        "from": provider.name, "to": alt.name,
                        "model": alt.model,
                        "note": "自动换线续跑（原供应商额度/鉴权不可用）",
                    }, allow_paused=True)
                    session.commit()
                    if not _wait_for_retry(session, run_id, 2):
                        return
                    continue
                run.status = RunStatus.blocked
                run.progress = {**(run.progress or {}),
                                "note": f"额度熔断：{provider.name} 冷却至 {info.get('until_text')}，无备用供应商"}
                append_event(session, run, "blocked", run.phase or "", {
                    "reason": safe_reason, "provider": provider.name,
                    "cooldown_until": info.get("until_text") or "",
                    "note": "不是任务失败：额度/鉴权问题，恢复后点续跑",
                }, allow_paused=True)
                session.commit()
                return
            except Exception as exc:
                if engine._is_model_block(exc):
                    if not engine.handle_model_block(session, run, exc):
                        raise
                    return
                if isinstance(exc, LLMError):
                    logger.warning("executor: run %s 模型异常 keep=%s kind=%s",
                                   run_id, keep, engine._safe_llm_failure(exc)["kind"])
                else:
                    logger.exception("executor: run %s 异常 keep=%s", run_id, keep)
                    _agent_log(run, "Agent 主循环异常", {"error": str(exc)[:300]}, level="error")
                run = _refresh_worker_run(session, run_id)
                if (run is None or run.status not in {RunStatus.running, RunStatus.imported}
                        or _worker_hold_active(run)):
                    return
                failure = engine._safe_llm_failure(exc) if isinstance(exc, LLMError) else None
                msg = f"[llm:{failure['kind']}] {failure['safe_hint']}" if failure else str(exc)
                kind = failure["kind"] if failure else "unknown"
                retryable = failure is not None and failure["retryable"] is True
                if failure is not None:
                    _agent_log(run, "模型调用异常", {"kind": kind, "retryable": retryable,
                                                       "safe_hint": failure["safe_hint"]},
                               category="model")
                stop_reason = msg[:200]
                if kind in ("hard_quota", "auth"):
                    # Typed base LLMError callers also retain provider recovery;
                    # only the quota/auth path below may switch, never model blocks.
                    retryable = False
                else:
                    run.status = RunStatus.paused if retryable else RunStatus.failed
                    run.updated_at = datetime.now(timezone.utc)
                    if not retryable:
                        # The external watchdog also respects auto_hold.
                        run.progress = {**(run.progress or {}), "auto_hold": "executor_nonretryable"}
                    checkpoint = getattr(exc, "_cptf_model_checkpoint", None)
                    failure_id = checkpoint.get("failure_id") if isinstance(checkpoint, dict) else None
                    append_event(session, run, "auto_paused" if retryable else "error", run.phase or "",
                                 {"reason": msg[:400], "transient": retryable,
                                  "retryable": retryable, "kind": kind, "failure_id": failure_id},
                                 allow_paused=True)
                    session.commit()
                    if not retryable:
                        return

            run = _refresh_worker_run(session, run_id)
            if (run is None or run.status not in {
                    RunStatus.running, RunStatus.paused, RunStatus.imported,
            } or _worker_hold_active(run) or "人工" in stop_reason):
                return
            # engine 内部若把 429 吞成 stop_reason（没抛异常），这里补一刀熔断
            if run is not None:
                kind = quota.classify(stop_reason)["kind"]
                if kind in ("hard_quota", "auth"):
                    before_switch = (run.status, run.event_seq, run.updated_at)
                    info = quota.mark(provider, kind, stop_reason)
                    blocked_ids.add(provider.id)
                    alt = pick_run_provider(session, run, exclude=blocked_ids)
                    run = _refresh_worker_run(session, run_id)
                    if (run is None or (run.status, run.event_seq, run.updated_at) != before_switch
                            or _worker_hold_active(run)):
                        return
                    append_event(session, run, "provider_blocked", run.phase or "", {
                        "provider": provider.name, "kind": kind,
                        "reason": stop_reason[:240], "cooldown_until": info.get("until_text") or "",
                    }, allow_paused=True)
                    if (alt is not None and alt.id not in blocked_ids
                            and get_provider_key(alt) and not quota.blocked(alt)):
                        run.status = RunStatus.running
                        append_event(session, run, "provider_switch", run.phase or "", {
                            "from": provider.name, "to": alt.name, "model": alt.model,
                            "note": "自动换线续跑",
                        }, allow_paused=True)
                        session.commit()
                        if not _wait_for_retry(session, run_id, 2):
                            return
                        continue
                    run.status = RunStatus.blocked
                    run.progress = {**(run.progress or {}),
                                    "note": f"额度熔断：{provider.name} 冷却至 {info.get('until_text')}"}
                    append_event(session, run, "blocked", run.phase or "", {
                        "reason": stop_reason[:240], "provider": provider.name,
                    }, allow_paused=True)
                    session.commit()
                    return
            before_probe = (run.status, run.event_seq, run.updated_at)
            why = _should_keep_alive(session, run, stop_reason)
            if not why:
                logger.info("executor: run %s 收兵 status=%s stop=%s",
                            run_id, run.status.value if run else "?", stop_reason)
                session.commit()  # Persist only holds/events created by the local checks.
                return
            # A wallet request can take time. Do not resume over a concurrent
            # operator change, even when both engine and operator used "paused".
            run = _refresh_worker_run(session, run_id)
            if (run is None or (run.status, run.event_seq, run.updated_at) != before_probe
                    or _worker_hold_active(run)):
                return
            wait = _TRANSIENT_BACKOFF[min(backoff_i, len(_TRANSIENT_BACKOFF) - 1)]
            # Typed adapter metadata alone controls error backoff, never message keywords.
            if retryable:
                backoff_i += 1
            else:
                backoff_i = 0
                wait = 2
            if run.status == RunStatus.paused:
                resume_run(session, run)
            elif run.status != RunStatus.running:
                run.status = RunStatus.running
            append_event(session, run, "auto_queued", run.phase or "", {
                "note": "覆盖链未完成，自动续跑", "keep": keep, "wait": wait,
                "from": stop_reason[:200], "retryable": retryable,
            }, allow_paused=True)
            session.commit()
            logger.info("executor: run %s 续跑 keep=%s wait=%ss because=%s",
                        run_id, keep, wait, why[:80])
            if not _wait_for_retry(session, run_id, wait):
                return
    finally:
        session.close()
        with _lock:
            _running.pop(run_id, None)


def lanes_alive(run_id: int) -> bool:
    with _lock:
        state = _lanes.get(run_id)
        return bool(state and state["alive"])


def _lane_worker(run_id: int, group_id: int, max_iters: int, max_rounds: int, max_tokens: int):
    session = SessionLocal()
    model_block_write_failed = False
    try:
        run = session.get(Run, run_id)
        group = session.get(AgentGroup, group_id)
        if run is None or group is None:
            logger.error("executor: lane run=%s group=%s 不存在", run_id, group_id)
            return
        if engine._model_hold_active(run):
            if group.status != "stopped":
                group.status = "paused"
            session.commit()
            return
        _clear_legacy_budget_hold(run)
        import takeover
        gate_reason = takeover.gate_block_reason(run)
        if gate_reason:
            group.status = "blocked"
            append_event(session, run, "blocked", group.name,
                         {"lane": group.name, "reason": gate_reason}, allow_paused=True)
            session.commit()
            return
        provider = pick_run_provider(session, run)
        if provider is None or not get_provider_key(provider):
            group.status = "blocked"
            append_event(session, run, "blocked", group.name, {
                "lane": group.name, "reason": "无可用模型供应商（冷却中或未配置 Key）",
                "note": "不是任务失败：补 Key / 等额度恢复后可重跑该组",
            }, allow_paused=True)
            session.commit()
            logger.error("executor: lane %s 无可用模型供应商", group_id)
            return
        cooling = quota.status(provider)
        if cooling:
            group.status = "blocked"
            append_event(session, run, "blocked", group.name, {
                "lane": group.name,
                "reason": f"供应商 {provider.name} 冷却至 {cooling.get('until_text')}",
                "cooldown": cooling,
            }, allow_paused=True)
            session.commit()
            logger.error("executor: lane %s 供应商冷却中", group_id)
            return
        logger.info("executor: lane %s（%s）开始", group_id, group.name)
        # 2026-12-18 13:25 修复：高并发 lane 下 SQLite 写锁冲突、可重试 LLM 错误（transport/timeout/rate）
        # 不再直接判 lane 异常退出，统一退避重试，直到链路终态。
        _attempt = 0
        while True:
            try:
                engine.run_group_lane(session, run, group, provider, get_provider_key(provider),
                                      chat_with_tools, max_iters=max_iters, max_rounds=max_rounds,
                                      max_tokens=max_tokens,
                                      reasoning_effort=effort_for(session, provider))
                session.commit()
                break
            except Exception as exc:
                _attempt += 1
                # Typed model errors must never be stringified for classification.
                if engine._is_model_block(exc):
                    raise
                lock_conflict = False
                if isinstance(exc, (sqlite3.OperationalError, sqlite3.DatabaseError)):
                    msg = str(exc).lower()
                    lock_conflict = "locked" in msg or "busy" in msg
                retryable_llm = (isinstance(exc, LLMError)
                                 and not isinstance(exc, QuotaExhausted)
                                 and engine._safe_llm_failure(exc)["retryable"] is True)
                if not (lock_conflict or retryable_llm):
                    raise
                logger.warning("executor: lane %s 临时失败，退避重试 attempt=%s kind=%s",
                               group_id, _attempt + 1,
                               "db_lock" if lock_conflict else engine._safe_llm_failure(exc)["kind"])
                try:
                    session.rollback()
                except Exception:
                    pass
                delay = (min(5.0, 0.5 * (_attempt + 1)) if lock_conflict
                         else min(30.0, 1.0 * (2 ** min(_attempt, 5))))
                time.sleep(delay)
                run = session.get(Run, run_id)
                group = session.get(AgentGroup, group_id)
                if run is None or group is None:
                    return
        logger.info("executor: lane %s 结束 status=%s tokens=%s",
                    group_id, group.status, group.tokens_used)
    except QuotaExhausted as exc:
        if engine._is_model_block(exc):
            if not engine.handle_model_block(session, run, exc, group=group):
                model_block_write_failed = True
                raise
            return
        logger.warning("executor: lane %s 硬额度熔断", group_id)
        try:
            session.rollback()
            run = session.get(Run, run_id)
            group = session.get(AgentGroup, group_id)
            provider = pick_run_provider(session, run) if run else None
            safe_reason = engine._safe_llm_failure(exc)["safe_hint"]
            info = quota.mark(provider, exc.kind, safe_reason,
                              reset_at=getattr(exc, "reset_at", 0.0)) if provider else {}
            if group is not None:
                group.status = "blocked"
            if run is not None:
                append_event(session, run, "provider_blocked", group.name if group else "",
                             {"lane": group.name if group else "", "provider": getattr(provider, "name", ""),
                              "kind": exc.kind, "reason": safe_reason,
                              "cooldown_until": info.get("until_text") or ""}, allow_paused=True)
            session.commit()
        except Exception:
            session.rollback()
    except Exception as exc:
        if engine._is_model_block(exc):
            if not engine.handle_model_block(session, run, exc, group=group):
                model_block_write_failed = True
                raise
            return
        if isinstance(exc, LLMError):
            logger.warning("executor: lane %s 模型异常 kind=%s",
                           group_id, engine._safe_llm_failure(exc)["kind"])
        else:
            logger.exception("executor: lane %s 异常", group_id)
        try:
            session.rollback()
            group = session.get(AgentGroup, group_id)
            if group is not None:
                group.status = "stopped"
                session.commit()
        except Exception:
            session.rollback()
    finally:
        session.close()
        with _lock:
            state = _lanes.get(run_id)
            if state:
                state["alive"].discard(group_id)
                alive = len(state["alive"]) == 0
            else:
                alive = True
        if alive and not model_block_write_failed:
            # 最后一条 lane 收兵：统一收尾（状态/收兵事件/产物落点）
            try:
                fin_session = SessionLocal()
                run = fin_session.get(Run, run_id)
                if run is not None:
                    if run.status == RunStatus.running:
                        run.status = RunStatus.paused
                    engine.finalize_run(session=fin_session, run=run, source="agent_group")
                    fin_session.commit()
                fin_session.close()
            except Exception:
                logger.exception("executor: run %s 组收尾失败", run_id)


def dispatch_groups(run_id: int, group_ids: list, max_iters: int = 3,
                    max_rounds: int = 4, max_tokens: int = 1500) -> dict:
    """按编制并发拉起多条 lane。返回 {started: [...], rejected: [...]}。

    同组幂等：已在跑的组拒绝重复；不同组允许并行（共享 run，事件/覆盖/发现落库互不冲突）。
    2026-12-19：启动改为错峰。所有 lane 同时醒会一起抢 SQLite 写锁并同时打到模型端，
    首屏看起来像“卡住”；第一条立即起，后续每条错开 250ms，既保留并发又降低首波争用。
    """
    started, rejected = [], []
    with _lock:
        state = _lanes.setdefault(run_id, {"total": 0, "alive": set()})
        pending = []
        for group_id in group_ids:
            if group_id in state["alive"]:
                rejected.append(group_id)
                continue
            state["alive"].add(group_id)
            state["total"] = max(state["total"], len(state["alive"]))
            pending.append(group_id)

    def _launch_lanes():
        for index, group_id in enumerate(pending):
            if index:
                time.sleep(0.25)
            thread = threading.Thread(
                target=_lane_worker, args=(run_id, group_id, max_iters, max_rounds, max_tokens),
                name=f"cptf-lane-{run_id}-{group_id}", daemon=True)
            thread.start()
        # 首条 lane 在独立启动器里立即创建；后续每条错开 250ms，避免同时抢 SQLite/模型端。
    if pending:
        starter = threading.Thread(target=_launch_lanes,
                                   name=f"cptf-lane-launch-{run_id}", daemon=True)
        starter.start()
        started = pending
    return {"started": started, "rejected": rejected}


def dispatch(run_id: int, max_iters: int, max_rounds: int, max_tokens: int) -> bool:
    """启动后台自动挖掘。返回 True=已启动；False=该 run 已在跑，拒绝重复。"""
    with _lock:
        if lanes_alive(run_id):
            return False
        if run_id in _running and _running[run_id].is_alive():
            return False
        thread = threading.Thread(
            target=_run_worker, args=(run_id, max_iters, max_rounds, max_tokens),
            name=f"cptf-auto-{run_id}", daemon=True)
        _running[run_id] = thread
        thread.start()
        return True
