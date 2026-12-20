"""后台执行器：把 /api/runs/{id}/auto 从同步请求改为独立线程执行。

为什么需要：模型调用一轮 30-90 秒，同步执行时用户点暂停/停止/回滚根本插不进去。
后台线程 + engine 的边界中断检查后：
  - pause/stop 写入 DB，引擎在下一个轮次/意图/工具边界读到即停，不覆盖人工状态；
  - 进度实时可见：engine 启用了 WAL，主线程/看板读到的都是已提交进度；
  - 同一 run 幂等：已有线程在跑时拒绝重复启动。

强制纪律（用户 2026-11-16）：未 HIT 且账户还有余额，模型不得停。
  允许停的只有：人工 stop、覆盖链全部 HIT/MISS、确认没钱、blocked 等审批。
  轮次打满 / planner 空转 / 502 上游抖动 → 退避后续跑，不准收兵。
"""
import logging
import threading
import time
from datetime import datetime, timezone

import engine
from llm import chat_with_tools
from models import AgentGroup, Coverage, Finding, Run, RunStatus
from store import SessionLocal, append_event, get_provider_key, pick_provider, resume_run

logger = logging.getLogger("cptf.executor")

_lock = threading.RLock()  # 可重入：dispatch 持锁时会调 lanes_alive
_running = {}  # run_id -> thread（单 agent 模式，启动中即登记，防重复）
_lanes = {}    # run_id -> {"total": n, "alive": set(group_id)}（组并发模式）
_KEEP_ALIVE_MAX = 48          # 单次调度内自动续跑上限（防死循环）；每轮仍受 HIT/没钱/人工 stop 约束
_TRANSIENT_BACKOFF = (8, 20, 45, 90)  # 502/上游抖动退避秒数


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
        provider = pick_provider(session, (run.frozen_profile or {}).get("profile_id"))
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
    """未 HIT 且有余额 → 返回续跑原因；否则返回空串（允许停）。"""
    reason = (stop_reason or "").lower()
    if "人工" in (stop_reason or "") or run.status == RunStatus.stopped:
        return ""
    if run.status == RunStatus.blocked:
        return ""
    if _has_hit(session, run):
        return ""
    empty, wallet = _wallet_empty(session, run)
    if empty:
        append_event(session, run, "auto_paused", run.phase or "", {
            "reason": "账户余额耗尽，按纪律停机", "wallet": wallet,
        }, allow_paused=True)
        return ""
    if "覆盖完成" in (stop_reason or "") and "HIT/MISS" in (stop_reason or ""):
        # 全部链终态才允许停；单链 VERIFYING 必须续
        from store import chains as chain_list
        items = {c.chain: c.state for c in run.coverage_items}
        pending = [c for c in chain_list(session) if items.get(c) not in {"HIT", "MISS"}]
        if not pending:
            return ""
    return stop_reason or "未HIT且仍有余额，强制续跑"


def _run_worker(run_id: int, max_iters: int, max_rounds: int, max_tokens: int):
    session = SessionLocal()
    keep = 0
    backoff_i = 0
    try:
        while keep < _KEEP_ALIVE_MAX:
            run = session.get(Run, run_id)
            if run is None:
                logger.error("executor: run %s 不存在", run_id)
                return
            if run.status == RunStatus.stopped:
                logger.info("executor: run %s 人工停止，退出", run_id)
                return
            provider = pick_provider(session, (run.frozen_profile or {}).get("profile_id"))
            if provider is None or not get_provider_key(provider):
                run.status = RunStatus.failed
                session.commit()
                logger.error("executor: run %s 无可用模型供应商", run_id)
                return
            logger.info("executor: run %s 开始 keep=%s status=%s provider=%s",
                        run_id, keep, run.status.value, provider.name)
            try:
                summary = engine.run_agent(session, run, provider, get_provider_key(provider),
                                           chat_with_tools, max_iters=max_iters, max_rounds=max_rounds,
                                           max_tokens=max_tokens)
                session.commit()
                stop_reason = summary.get("stop_reason") or ""
            except Exception as exc:
                logger.exception("executor: run %s 异常 keep=%s", run_id, keep)
                session.rollback()
                run = session.get(Run, run_id)
                if run is None:
                    return
                msg = str(exc).lower()
                transient = any(tok in msg for tok in (
                    "timeout", "无法连接模型", "502", "503", "504",
                    "upstream", "forbidden", "temporarily", "rate",
                ))
                if run.status not in {RunStatus.stopped}:
                    run.status = RunStatus.paused if transient else RunStatus.failed
                    run.updated_at = datetime.now(timezone.utc)
                    append_event(session, run, "auto_paused" if transient else "error", run.phase or "",
                                 {"reason": str(exc)[:400], "transient": transient}, allow_paused=True)
                    session.commit()
                stop_reason = str(exc)[:200]
                summary = {"status": run.status.value, "stop_reason": stop_reason}

            run = session.get(Run, run_id)
            why = _should_keep_alive(session, run, stop_reason)
            if not why:
                logger.info("executor: run %s 收兵 status=%s stop=%s",
                            run_id, run.status.value if run else "?", stop_reason)
                return
            wait = _TRANSIENT_BACKOFF[min(backoff_i, len(_TRANSIENT_BACKOFF) - 1)]
            if "502" in stop_reason or "upstream" in stop_reason.lower() or "forbidden" in stop_reason.lower():
                backoff_i += 1
            else:
                backoff_i = 0
                wait = 2
            keep += 1
            append_event(session, run, "auto_queued", run.phase or "", {
                "note": "未HIT且仍有余额，强制续跑", "keep": keep, "wait": wait, "from": stop_reason[:200],
            }, allow_paused=True)
            if run.status in {RunStatus.paused, RunStatus.failed, RunStatus.imported}:
                resume_run(session, run)
            elif run.status != RunStatus.running:
                run.status = RunStatus.running
            session.commit()
            logger.info("executor: run %s 续跑 keep=%s wait=%ss because=%s",
                        run_id, keep, wait, why[:80])
            time.sleep(wait)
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
    try:
        run = session.get(Run, run_id)
        group = session.get(AgentGroup, group_id)
        if run is None or group is None:
            logger.error("executor: lane run=%s group=%s 不存在", run_id, group_id)
            return
        provider = pick_provider(session, (run.frozen_profile or {}).get("profile_id"))
        if provider is None or not get_provider_key(provider):
            group.status = "stopped"
            session.commit()
            logger.error("executor: lane %s 无可用模型供应商", group_id)
            return
        logger.info("executor: lane %s（%s）开始", group_id, group.name)
        engine.run_group_lane(session, run, group, provider, get_provider_key(provider),
                              chat_with_tools, max_iters=max_iters, max_rounds=max_rounds,
                              max_tokens=max_tokens)
        session.commit()
        logger.info("executor: lane %s 结束 status=%s tokens=%s",
                    group_id, group.status, group.tokens_used)
    except Exception:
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
        if alive:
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
    """
    started, rejected = [], []
    with _lock:
        state = _lanes.setdefault(run_id, {"total": 0, "alive": set()})
        for group_id in group_ids:
            if group_id in state["alive"]:
                rejected.append(group_id)
                continue
            state["alive"].add(group_id)
            state["total"] = max(state["total"], len(state["alive"]))
            thread = threading.Thread(
                target=_lane_worker, args=(run_id, group_id, max_iters, max_rounds, max_tokens),
                name=f"cptf-lane-{run_id}-{group_id}", daemon=True)
            thread.start()
            started.append(group_id)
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
