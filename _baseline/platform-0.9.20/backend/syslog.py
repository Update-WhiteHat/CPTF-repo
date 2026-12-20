"""系统运行日志：记录工作时间、跑了哪些项目、有无崩溃、崩溃原因。

设计目标（用户要求）：
  · 前端有独立「系统日志」栏目，一眼看出平台有没有崩、崩在哪
  · 后端统一收口：所有启动/停止/异常/项目动作都写一条结构化记录
  · 落 SQLite（system_logs 表），支持按级别/项目/时间筛选
  · 与 run 事件流分开：run 是「挖洞在干什么」，system_log 是「软件本身在干什么」

三类记录：
  lifecycle  —— 进程启动/退出、窗口打开/关闭、调度器起停
  work       —— 哪些项目/资产被跑起来、跑了多久、花了多少 token
  crash      —— 未捕获异常、LLM 致命错误、工具崩溃，带完整 traceback
"""
from __future__ import annotations

import json
import os
import platform
import socket
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

# 与 store.py 保持同一套数据路径解析（不能直接 import store，会有循环依赖）
def _data_dir() -> Path:
    root = os.environ.get("CPTF_DATA_DIR")
    if root:
        return Path(root)
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    name = "CPTF"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / name
    return Path(base) / name


DATA_DIR = _data_dir()
JSONL_PATH = DATA_DIR / "system.log.jsonl"     # 兜底：DB 写不进时的行式日志
_lock = threading.Lock()

LEVELS = ("info", "warn", "error", "crash")
CATEGORIES = ("lifecycle", "work", "crash", "model", "tool", "install")

# 进程身份，便于区分「哪个窗口进程崩了」
PROCESS_TAG = {
    "pid": os.getpid(),
    "session": -1,
    "role": "backend",
    "started_at": datetime.now(timezone.utc).isoformat(),
}


def set_role(role: str):
    """标记本进程角色：backend / desktop-window / fleet / installer。"""
    PROCESS_TAG["role"] = role


def _session_id() -> int:
    try:
        import ctypes
        return int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())
    except Exception:
        return -1


def _ensure_table(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            level TEXT NOT NULL,
            category TEXT NOT NULL,
            event TEXT NOT NULL,
            project_id INTEGER,
            project_name TEXT,
            run_id INTEGER,
            pid INTEGER,
            role TEXT,
            detail TEXT,
            traceback TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_syslog_at ON system_logs(at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_syslog_level ON system_logs(level)")
    conn.commit()


def _conn():
    import sqlite3
    db = os.environ.get("CPTF_AGGREGATOR_DB")
    if not db:
        db = str(DATA_DIR / "aggregator.db")
    conn = sqlite3.connect(db, timeout=8)
    _ensure_table(conn)
    return conn


def log(level: str, category: str, event: str, *, detail=None,
        project_id=None, project_name=None, run_id=None, exc=None):
    """写一条系统日志。永不抛异常——日志本身不能把主流程搞崩。"""
    level = level if level in LEVELS else "info"
    category = category if category in CATEGORIES else "lifecycle"
    now = datetime.now(timezone.utc).isoformat()
    tb_text = ""
    if exc is not None:
        try:
            tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[:8000]
        except Exception:
            tb_text = repr(exc)[:2000]
    detail_text = ""
    if detail is not None:
        try:
            detail_text = (detail if isinstance(detail, str)
                           else json.dumps(detail, ensure_ascii=False, default=str))[:4000]
        except Exception:
            detail_text = str(detail)[:2000]
    row = {
        "at": now, "level": level, "category": category, "event": event,
        "project_id": project_id, "project_name": project_name, "run_id": run_id,
        "pid": PROCESS_TAG["pid"], "role": PROCESS_TAG["role"],
        "detail": detail_text, "traceback": tb_text,
    }
    # 1) SQLite 主存
    try:
        with _lock:
            conn = _conn()
            try:
                conn.execute(
                    "INSERT INTO system_logs (at,level,category,event,project_id,"
                    "project_name,run_id,pid,role,detail,traceback) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (row["at"], row["level"], row["category"], row["event"],
                     row["project_id"], row["project_name"], row["run_id"],
                     row["pid"], row["role"], row["detail"], row["traceback"]))
                conn.commit()
            finally:
                conn.close()
    except Exception:
        pass
    # 2) JSONL 兜底（DB 锁死/损坏时仍可追溯）
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with _lock:
            with open(JSONL_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass
    if level in ("error", "crash"):
        try:
            print(f"[SYSLOG:{level}] {event} :: {detail_text[:300]}", file=sys.stderr, flush=True)
        except Exception:
            pass
    return row


# ---- 便捷包装 -------------------------------------------------------------
def info(event, **kw):
    return log("info", kw.pop("category", "lifecycle"), event, **kw)


def warn(event, **kw):
    return log("warn", kw.pop("category", "lifecycle"), event, **kw)


def error(event, **kw):
    return log("error", kw.pop("category", "crash"), event, **kw)


def crash(event, exc, **kw):
    return log("crash", kw.pop("category", "crash"), event, exc=exc, **kw)


# ---- 进程级钩子 -----------------------------------------------------------
_installed = False


def install_hooks(role: str = "backend"):
    """装全局钩子：未捕获异常 → crash 日志。幂等。"""
    global _installed
    set_role(role)
    if _installed:
        return
    _installed = True

    def _hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)
            return
        try:
            with _lock:
                conn = _conn()
                try:
                    conn.execute(
                        "INSERT INTO system_logs (at,level,category,event,pid,role,detail,traceback) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (datetime.now(timezone.utc).isoformat(), "crash", "crash",
                         "未捕获异常", os.getpid(), PROCESS_TAG["role"], "",
                         "".join(traceback.format_exception(exc_type, exc, tb))[:8000]))
                    conn.commit()
                finally:
                    conn.close()
        except Exception:
            pass
        try:
            print("".join(traceback.format_exception(exc_type, exc, tb)),
                  file=sys.stderr, flush=True)
        except Exception:
            pass

    sys.excepthook = _hook
    threading.excepthook = lambda args: _hook(args.exc_type, args.exc_value, args.exc_traceback)


def startup_banner(role: str, extra: dict | None = None):
    """进程启动时打一条，含环境信息，方便排查「为什么这台机器崩」。"""
    set_role(role)
    detail = {
        "host": socket.gethostname(),
        "pid": os.getpid(),
        "role": role,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "frozen": bool(getattr(sys, "frozen", False)),
        "data_dir": str(DATA_DIR),
        "argv": sys.argv[:8],
    }
    if extra:
        detail.update(extra)
    return log("info", "lifecycle", f"进程启动 · {role}", detail=detail)


def shutdown_note(role: str, reason: str = "正常退出"):
    return log("info", "lifecycle", f"进程退出 · {role}", detail={"reason": reason})


# ---- 查询给前端用 ---------------------------------------------------------
def query(limit: int = 200, level: str = "", category: str = "",
          project_id=None, run_id=None, keyword: str = ""):
    """返回最近的系统日志。level 支持 'error' 表示只看 error+crash。"""
    sql = ("SELECT id,at,level,category,event,project_id,project_name,run_id,"
           "pid,role,detail,traceback FROM system_logs WHERE 1=1")
    params = []
    if level:
        if level == "error":
            sql += " AND level IN ('error','crash')"
        else:
            sql += " AND level = ?"
            params.append(level)
    if category:
        sql += " AND category = ?"
        params.append(category)
    if project_id:
        sql += " AND project_id = ?"
        params.append(int(project_id))
    if run_id:
        sql += " AND run_id = ?"
        params.append(int(run_id))
    if keyword:
        sql += " AND (event LIKE ? OR detail LIKE ?)"
        params += [f"%{keyword}%", f"%{keyword}%"]
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(2000, int(limit))))
    try:
        conn = _conn()
        try:
            conn.row_factory = __import__("sqlite3").Row
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()
    except Exception as exc:
        return {"items": [], "error": str(exc)[:200]}
    # 统计
    try:
        conn = _conn()
        try:
            stats = {
                "total": conn.execute("SELECT COUNT(*) FROM system_logs").fetchone()[0],
                "crash": conn.execute("SELECT COUNT(*) FROM system_logs WHERE level='crash'").fetchone()[0],
                "error": conn.execute("SELECT COUNT(*) FROM system_logs WHERE level='error'").fetchone()[0],
                "warn": conn.execute("SELECT COUNT(*) FROM system_logs WHERE level='warn'").fetchone()[0],
            }
        finally:
            conn.close()
    except Exception:
        stats = {}
    return {"items": rows, "stats": stats}
