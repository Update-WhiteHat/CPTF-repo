from pathlib import Path
import os
import sys
# 签名快照按字节精确校验；运行期绝不能把 __pycache__ 写进快照目录，
# 否则下一次启动/热更新会因“未列出的文件”被拒绝。
sys.dont_write_bytecode = True
import re
import json
import stat
import sqlite3
import subprocess
import threading
import time
from typing import Literal, Optional
from urllib.parse import urlparse, urlsplit


def _silent_winproc():
    """Resolve the silent subprocess helper without trusting an unrelated module."""
    module = sys.modules.get("winproc")
    if module is None:
        try:
            module = __import__("winproc")
        except Exception:
            module = None
    if module is not None and all(hasattr(module, name) for name in ("run", "popen")):
        return module

    class _SilentWinProc:
        NO_WINDOW = 0x08000000 if os.name == "nt" else 0

        @staticmethod
        def _startupinfo():
            if os.name != "nt":
                return None
            info = subprocess.STARTUPINFO()
            info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            info.wShowWindow = 0
            return info

        @classmethod
        def run(cls, cmd, **kwargs):
            if os.name == "nt":
                kwargs.setdefault("creationflags", cls.NO_WINDOW)
                kwargs.setdefault("startupinfo", cls._startupinfo())
            return subprocess.run(cmd, **kwargs)

        @classmethod
        def popen(cls, cmd, **kwargs):
            if os.name == "nt" and not kwargs.get("creationflags"):
                kwargs["creationflags"] = cls.NO_WINDOW
            kwargs.setdefault("startupinfo", cls._startupinfo())
            return subprocess.Popen(cmd, **kwargs)

    return _SilentWinProc()


winproc = _silent_winproc()

# ---------- instance isolation (multi-open) ----------
# A second 探途 process must not share DB/secrets/workspaces/port/browser
# profiles with the first one. The launcher passes CPTF_INSTANCE_ROOT and an
# APPDATA override so desktop.py's own data-dir/port logic lands inside the
# instance folder too; this block covers direct CLI/dev starts.
_INSTANCE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")


def _discover_instance() -> str:
    name = os.environ.get("CPTF_INSTANCE", "").strip()
    if not name:
        for arg in sys.argv[1:]:
            if arg.startswith("--instance="):
                name = arg.split("=", 1)[1].strip()
                break
    return name if _INSTANCE_RE.fullmatch(name) else ""


CPTF_INSTANCE = _discover_instance()
if CPTF_INSTANCE:
    os.environ["CPTF_INSTANCE"] = CPTF_INSTANCE
    _edition_name = "CPTF-offline" if os.environ.get("CPTF_EDITION", "").lower() == "offline" else "CPTF"
    _root_env = os.environ.get("CPTF_INSTANCE_ROOT", "").strip()
    if _root_env:
        _instance_data = Path(_root_env) / _edition_name
    else:
        _appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        _instance_data = Path(_appdata) / "CPTF-instances" / CPTF_INSTANCE / _edition_name
    _instance_data.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CPTF_DATA_DIR", str(_instance_data))
    os.environ.setdefault("CPTF_AGGREGATOR_DB", str(_instance_data / "aggregator.db"))
    os.environ.setdefault("CPTF_AGGREGATOR_SECRETS", str(_instance_data / "secrets.json"))


def _acquire_instance_lock(timeout: float = 15.0):
    """One process per instance name; fail closed instead of sharing SQLite.

    重启竞态（r19）：自动重启时旧进程可能还在退出，立刻失败会让新进程直接
    SystemExit，表现为「重启后没有监听端口」。这里先有限等待它放锁，超时才拒绝。
    """
    if not CPTF_INSTANCE:
        return None
    import time as _time
    path = Path(os.environ.get("CPTF_DATA_DIR") or ".") / "instance.lock"
    deadline = _time.monotonic() + max(0.0, timeout)
    attempt = 0
    while True:
        handle = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handle = path.open("a+b")
            handle.seek(0)
            if handle.read(1) == b"":
                handle.write(b"1")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return handle
        except (OSError, ImportError):
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            if _time.monotonic() >= deadline:
                raise SystemExit(f"探途 实例已在运行：{CPTF_INSTANCE}") from None
            attempt += 1
            _time.sleep(min(0.5, 0.05 * attempt))


_INSTANCE_LOCK = _acquire_instance_lock()

from fastapi import Body, Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, load_only
from starlette.concurrency import run_in_threadpool

import hotupdate as _hotupdate


def _install_runtime_updates():
    """保护态启动失败必须终止，不能带着未经验证的 fallback 继续导入。"""
    try:
        return _hotupdate.install_to_path()
    except Exception as exc:
        if _hotupdate.is_protected_runtime():
            raise
        return {"applied": False, "error": str(exc)}


# 必须先于应用模块导入和后台线程；desktop 已登记的 signed boot 是幂等调用。
_HOT = _install_runtime_updates()

from models import AgentGroup, AgentProfile, Asset, AssetState, Attachment, GlobalChatMessage, McpServer, Project, Provider, Run, RunStatus, Setting, ToolApproval, WorkflowKind
from llm import (LLMError, chat as llm_chat, chat_stream as llm_chat_stream,
                 chat_with_tools as llm_chat_tools, balance as llm_balance,
                 infer_context_window, reasoning_capability, supports_reasoning,
                 list_remote_models, list_remote_model_catalog)
from model_policy import is_refusal, structured_messages, strong_pool
from chat_context import build_context, ordinary_chat_messages
import context_meter
import login_metrics
import authz
import toolchain
import executor
import engine
import threading as _threading


def _load_runtime_native_core():
    """保护包冷启动即加载八个已校验 native；不执行其工具/目标工作流。"""
    if not _hotupdate.is_protected_runtime():
        return
    import importlib
    import protected_release
    _hotupdate._signed_resources()
    for name in protected_release.CORE_MODULES:
        importlib.import_module(name)
    _hotupdate._signed_resources()


# proof 是只读观察者，不在 GET 时偷偷导入缺失模块。
_load_runtime_native_core()

_login_turn_lock = threading.Lock()
_login_turns = set()
_login_continuations = set()


def _read_deployment_maintenance() -> bool:
    """只读部署门禁：缺失放行，非布尔 active 或读取失败保守阻断。"""
    import json
    try:
        # watchdog 在 DATA_DIR 的顶层导入之前启动，不能依赖导入时缓存。
        base = globals().get("DATA_DIR")
        if base is None:
            base = (os.environ.get("CPTF_DATA_DIR")
                    or Path(__file__).resolve().parents[1] / "data")
        flag = Path(base) / "updates" / "deployment-maintenance.json"
        try:
            content = flag.read_text(encoding="utf-8")
        except FileNotFoundError:
            return False
        payload = json.loads(content)
        if not isinstance(payload, dict) or type(payload.get("active")) is not bool:
            return True
        return payload["active"] is True
    except Exception:
        return True


def _queue_login_verification(session, run):
    """仅续跑登录确认，不调用扫描 executor；活动登录回合优先。"""
    if _read_deployment_maintenance():
        return False
    gate = dict(run.login_gate or {})
    challenge_id = str(gate.get("challenge_id") or "")
    if (gate.get("status") != "verifying" or not gate.get("required")
            or gate.get("auth_confirmed") is True or not challenge_id
            or gate.get("verify_resume_attempted") == challenge_id
            or run.status not in {RunStatus.paused, RunStatus.failed}):
        return False
    with _login_turn_lock:
        if run.id in _login_turns or run.id in _login_continuations:
            return False
        _login_continuations.add(run.id)
    try:
        threading.Thread(target=_login_verification_worker, args=(run.id, challenge_id),
                         daemon=True, name=f"cptf-login-verify-{run.id}").start()
    except Exception:
        with _login_turn_lock:
            _login_continuations.discard(run.id)
        raise
    return True


def _login_verification_worker(run_id, challenge_id):
    session = SessionLocal()
    try:
        run = session.get(Run, run_id)
        if run is None or run.status not in {RunStatus.paused, RunStatus.failed}:
            return
        gate = dict(run.login_gate or {})
        if (gate.get("status") != "verifying" or gate.get("challenge_id") != challenge_id
                or gate.get("verify_resume_attempted") == challenge_id):
            return
        provider = pick_run_provider(session, run)
        if provider is None:
            return
        gate["verify_resume_attempted"] = challenge_id
        run.login_gate = gate
        append_event(session, run, "login_verification", "continuation",
                     {"challenge_id": challenge_id, "origin": "platform_event"},
                     allow_paused=True)
        session.commit()
        content = ("登录挑战输入已通过回调提交。现在由你继续检查当前绑定页面，"
                   "不要重新填凭据、发短信或创建挑战；读取当前可见账号和登录结果，"
                   "browser_screenshot(label=login-confirm,phase=single) 留证，"
                   "然后调用 login_confirm 显式确认成功或失败。只有确认成功才可放行闸门。")
        reply, notes, _steps, _browser = _run_chat_with_tools(
            session, run, provider, content, [])
        record_chat(session, run, content, reply or "登录确认未完成：" + "；".join(notes[:6]),
                    provider, provider.model)
        session.commit()
    except Exception as exc:
        session.rollback()
        run = session.get(Run, run_id)
        if run is not None:
            append_event(session, run, "login_verification", "blocked",
                         {"challenge_id": challenge_id, "error": str(exc)[:200]},
                         allow_paused=True)
            session.commit()
    finally:
        session.close()
        with _login_turn_lock:
            _login_continuations.discard(run_id)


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
    进程内 executor 续跑是第一道；这一道兜住「线程已退出但纪律要求继续」的缝。
    只保留重派冷却，不能用重派次数限制任务直到覆盖终态。"""
    import time as _time
    _WATCHDOG_COOLDOWN_SECONDS = 600     # 同一 run 两次自动重派的最小间隔
    _time.sleep(20)
    while True:
        try:
            if _read_deployment_maintenance():
                _time.sleep(45)
                continue
            from store import SessionLocal as _SL
            from models import Coverage, Finding, Run, RunStatus as _RS
            session = _SL()
            try:
                rows = session.query(Run).filter(Run.status.in_(
                    {_RS.paused, _RS.failed}), Run.authorized.is_(True)).all()
                for run in rows:
                    hold = (run.progress or {}).get("auto_hold")
                    if hold and hold not in {
                        executor.BUDGET_HOLD,
                        "planner 空转/无新方向",
                        "覆盖完成但无已复现 finding",
                        "executor_retry_exhausted",
                    }:
                        continue
                    _queue_login_verification(session, run)
                    with _login_turn_lock:
                        if run.id in _login_turns or run.id in _login_continuations:
                            continue
                    if not run.event_seq:
                        continue
                    if not getattr(run, "auto_approve", False):
                        continue
                    open_coverage = session.query(Coverage).filter(
                        Coverage.run_id == run.id,
                        Coverage.state.notin_(("HIT", "MISS", "无入口")),
                    ).count()
                    if open_coverage == 0:
                        continue
                    try:
                        import takeover as _takeover
                        if _takeover.gate_block_reason(run):
                            continue
                    except Exception:
                        continue
                    hold = (run.progress or {}).get("auto_hold")
                    if hold and hold not in {
                        executor.BUDGET_HOLD,
                        "planner 空转/无新方向",
                        "覆盖完成但无已复现 finding",
                        "executor_retry_exhausted",
                    }:
                        continue
                    empty, _wallet = executor._wallet_empty(session, run)
                    if empty:
                        continue
                    if executor.lanes_alive(run.id) or (
                            run.id in executor._running and executor._running[run.id].is_alive()):
                        continue
                    from datetime import datetime as _dt, timezone as _tz
                    progress = dict(run.progress or {})
                    dispatched = progress.get("auto_dispatch_count")
                    dispatched = dispatched if type(dispatched) is int and dispatched >= 0 else 0
                    last = progress.get("auto_dispatch_at")
                    if last:
                        try:
                            last_at = _dt.fromisoformat(str(last).replace("Z", "+00:00"))
                            if last_at.tzinfo is None:
                                last_at = last_at.replace(tzinfo=_tz.utc)
                            if (_dt.now(_tz.utc) - last_at).total_seconds() < _WATCHDOG_COOLDOWN_SECONDS:
                                continue
                        except (ValueError, TypeError):
                            pass
                    from sqlalchemy import update
                    from sqlalchemy.orm.attributes import set_committed_value
                    expected_status = run.status
                    expected_progress = run.progress
                    expected_event_seq = run.event_seq
                    claimed = None
                    if isinstance(Run, type):
                        try:
                            next_progress = dict(progress)
                            next_progress["auto_dispatch_count"] = dispatched + 1
                            next_progress["auto_dispatch_at"] = _dt.now(_tz.utc).isoformat()
                            claimed = session.execute(update(Run).where(
                                Run.id == run.id, Run.status == expected_status,
                                Run.progress == expected_progress,
                                Run.event_seq == expected_event_seq
                            ).values(status=_RS.running, progress=next_progress).execution_options(
                                synchronize_session=False))
                        except Exception:
                            claimed = None
                    if claimed is not None:
                        if claimed.rowcount != 1:
                            session.rollback()
                            continue
                        set_committed_value(run, "status", _RS.running)
                        set_committed_value(run, "progress", next_progress)
                        session.commit()
                        progress = next_progress
                    else:
                        # AST/内存会话回退：不写回 progress，保持与旧测试/轻量
                        # 控制器兼容；真实 ORM 始终走上面的原子条件更新。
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
    expand_provider_models,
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
    pick_run_provider,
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
    chat_session_clear,
    chat_session_archive,
    chat_session_rename,
    archived_projects_list,
    archive_project,
    ensure_dual_profiles,
    profile_snapshot,
    bind_profile_model,
    full_access_enabled,
    set_full_access,
    ui_prefs,
    set_ui_prefs,
    windows_autostart_enabled,
    set_windows_autostart,
    ensure_chains,
    safe_commit,
    DATA_DIR as STORE_DATA_DIR,
)


# 版本号唯一来源：升级时只改这里，其它地方（接口/响应头/前端）都读它。
# 基线仍是 3.0.0；签名热更新每次发布同步递增 VERSION_TAG，窗口标题和
# /api/settings 的 version 都显示当前生效版本，base_version 保留基线。
BASE_VERSION = "3.0.0"


def _running_hot_version():
    """Use the verified startup snapshot, never a newer staged patch."""
    return str(_HOT.get("version") or "") if _HOT and _HOT.get("applied") is True else ""


def running_version():
    return _running_hot_version() or VERSION_TAG


VERSION_TAG = "3.2.22"
app = FastAPI(title="探途 Aggregator", version=VERSION_TAG)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8787"],
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


# ---------- 用户版在线授权门禁（随 main.py 签名热更新）----------
# 旧版 r20 基线没有 license_gate.py，且该文件不在 immutable noncore_allowlist。
# 因此门禁实现必须内联在 allowlisted main.py；同时注册 sys.modules 兼容垫片，
# 让旧模块/动态 import 也能拿到同一套实现。
import hashlib
import stat as _stat
import threading as _license_threading
import time as _license_time
import types as _types
from dataclasses import dataclass as _dataclass
from http.client import HTTPConnection as _HTTPConnection, HTTPException as _HTTPException
from uuid import UUID as _UUID

_LICENSE_ROLE_ENV = "CPTF_ROLE"
_LICENSE_CONFIG_ENV = "CPTF_LICENSE_CONFIG"
_LICENSE_REQUIRED_MARKER = "license-required"
_LICENSE_TRUST_FILE = "license-trust.json"
_LICENSE_FROZEN_ISSUER = bytes.fromhex("1d81211519c670bd4dc31a02debce0bf49078bc5342f14a36ae6c9a68722f009")
_LICENSE_FROZEN_AUDIENCE = "cptf-desktop-v1"
_LICENSE_GATE_PAGE = "license-gate.html"
_LICENSE_PUBLIC_PATHS = frozenset({
    "/api/license/ready", "/api/license/status", "/api/license/request", "/api/license/activate"})
_LICENSE_PUBLIC_STATIC = frozenset({"license-gate.css", "license-gate.js"})
_LICENSE_RECHECK_MS = 10 * 60 * 1000
_LICENSE_MAX_STALE_MS = 24 * 60 * 60 * 1000
_LICENSE_TEMPORARY_DAYS = 30
_LICENSE_DAY_MS = 24 * 60 * 60 * 1000
_LICENSE_BJ_OFFSET_MS = 8 * 60 * 60 * 1000
_LICENSE_AUTHORITY_HEADER = "X-CPTF-License-Authority"
_LICENSE_AUTHORITY_VERSION = "1"
_LICENSE_MAX_FRAME = 2048
_LICENSE_MAX_CODE_BYTES = 256
_LICENSE_LOOPBACK_AUTHORITY = re.compile(r"(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?\Z")
_LICENSE_AUTHORITY_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_LICENSE_HEX = re.compile(r"[0-9a-f]*\Z", re.ASCII)
_LICENSE_STATE_NAMES = {"no_license": "unlicensed"}
_LICENSE_DEFAULT_AUTHORITY = ("206.187.223.101", 53848)
_LICENSE_AUTHORITY_OVERRIDE_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}):([0-9]{1,5})")
_LICENSE_REQUEST_PREFIX = "CPTF-DEV1-"
_LICENSE_CODE_RE = re.compile(r"LIC1(?:-[0-9A-F]{8}){4}\Z", re.ASCII)
_LICENSE_TEMPORARY_MS = 30 * 24 * 60 * 60 * 1000
_LICENSE_PROOF_DOMAIN = b"standalone-licensing:v1:device-proof\0"
_LICENSE_STATUS_DOMAIN = b"standalone-licensing:v1:authority-status\0"
_LICENSE_ENROLLMENT_DOMAIN = b"cptf-licensing:v1:device-enrollment\0"
_LICENSE_CODE_DOMAIN = b"standalone-licensing:v1:code\0"


def _license_role():
    """user / developer；未声明时返回 None，表示不启用门禁。"""
    if getattr(sys, "frozen", False) and getattr(sys, "_cptf_user_edition", False) is True:
        return "user"
    value = os.environ.get(_LICENSE_ROLE_ENV, "").strip().lower()
    if value in ("user", "developer"):
        return value
    if not value and getattr(sys, "frozen", False):
        marker = Path(sys.executable).resolve().parent / _LICENSE_REQUIRED_MARKER
        try:
            if marker.is_file() and marker.stat().st_size <= 64:
                return "user"
        except OSError:
            pass
    return None


def _license_json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _license_is_bytes(value, length):
    return type(value) is bytes and len(value) == length


def _license_is_time(value):
    return type(value) is int and 0 <= value <= (1 << 47) - 1


def _license_check_audience(value):
    if not isinstance(value, str) or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", value, re.ASCII) is None:
        raise _LicenseError("audience_invalid")


def _license_device_key(value):
    from cryptography.hazmat.primitives.asymmetric import ec
    if not _license_is_bytes(value, 65) or value[0] != 4:
        raise _LicenseError("device_key_invalid")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), value)
    except ValueError as exc:
        raise _LicenseError("device_key_invalid") from exc


def _license_issuer_key(value):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    if not _license_is_bytes(value, 32):
        raise _LicenseError("issuer_key_invalid")
    return ed25519.Ed25519PublicKey.from_public_bytes(value)


class _LicenseError(Exception):
    """授权协议错误或签发服务不可用；绝不把异常当作放行。"""


@_dataclass(frozen=True)
class _LicenseIntent:
    audience: str
    issuer: bytes
    action: str
    device: bytes
    subject: bytes
    client_nonce: bytes

    def fields(self):
        _license_check_audience(self.audience)
        if not _license_is_bytes(self.issuer, 32):
            raise _LicenseError("issuer_key_invalid")
        _license_device_key(self.device)
        if self.action not in ("activate", "check"):
            raise _LicenseError("action_invalid")
        if not _license_is_bytes(self.subject, 32 if self.action == "activate" else 0):
            raise _LicenseError("subject_invalid")
        if not _license_is_bytes(self.client_nonce, 32):
            raise _LicenseError("nonce_invalid")
        return {
            "v": 1, "audience": self.audience, "issuer": self.issuer.hex(),
            "action": self.action, "device": self.device.hex(),
            "subject": self.subject.hex(), "client_nonce": self.client_nonce.hex(),
        }


@_dataclass(frozen=True)
class _LicenseChallenge:
    intent: _LicenseIntent
    server_nonce: bytes

    def message(self):
        if type(self.intent) is not _LicenseIntent or not _license_is_bytes(self.server_nonce, 32):
            raise _LicenseError("challenge_invalid")
        return _LICENSE_PROOF_DOMAIN + _license_json_bytes({
            **self.intent.fields(), "server_nonce": self.server_nonce.hex()})

    def digest(self):
        return hashlib.sha256(self.message()).digest()

    def verify(self, proof, message):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        if type(proof) is not bytes or not 8 <= len(proof) <= 72:
            raise _LicenseError("device_proof_invalid")
        try:
            _license_device_key(self.intent.device).verify(
                proof, message, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError) as exc:
            raise _LicenseError("device_proof_invalid") from exc


@_dataclass(frozen=True)
class _LicenseSignedStatus:
    payload: bytes
    signature: bytes


@_dataclass(frozen=True)
class _LicenseVerdict:
    status: str
    kind: str | None = None
    activated_ms: int | None = None
    expires_ms: int | None = None
    observed_ms: int | None = None

    @property
    def allowed(self):
        return self.status == "active"


def _license_code_subject(code):
    if not isinstance(code, str) or len(code) > 64 or not code.isascii():
        raise _LicenseError("code_format")
    normalized = code.strip().upper()
    if _LICENSE_CODE_RE.fullmatch(normalized) is None:
        raise _LicenseError("code_format")
    return hashlib.sha256(_LICENSE_CODE_DOMAIN + normalized.encode("ascii")).digest()


def _license_hex(value, low, high=None):
    high = low if high is None else high
    if (type(value) is not str or len(value) % 2
            or not low * 2 <= len(value) <= high * 2
            or _LICENSE_HEX.fullmatch(value) is None):
        raise _LicenseError("wire_invalid")
    return bytes.fromhex(value)


def _license_frame(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= _LICENSE_MAX_FRAME:
        raise _LicenseError("wire_invalid")
    try:
        value = json.loads(raw.decode("ascii"))
        if type(value) is not dict or _license_json_bytes(value) != raw:
            raise ValueError
        return value
    except (RecursionError, ValueError) as exc:
        raise _LicenseError("wire_invalid") from exc


class _LicenseHttpAuthority:
    """在线签发服务传输：短连接、无代理、无重定向、帧长有界。"""

    def __init__(self, port, host="127.0.0.1"):
        self._host = host
        self._port = port

    def _post(self, path, data):
        connection = _HTTPConnection(self._host, self._port, timeout=1.5)
        try:
            connection.request("POST", path, _license_json_bytes(data), {
                "Content-Type": "application/json",
                _LICENSE_AUTHORITY_HEADER: _LICENSE_AUTHORITY_VERSION,
                "Connection": "close",
            })
            with connection.getresponse() as response:
                if response.status == 409:
                    raise _LicenseError("authority_refused")
                if (response.status != 200
                        or response.headers.get("Content-Type") != "application/json"):
                    raise _LicenseError("authority_unavailable")
                size = response.headers.get("Content-Length", "")
                if (not size.isascii() or not size.isdigit() or len(size) > 4
                        or not 1 <= int(size) <= _LICENSE_MAX_FRAME
                        or response.headers.get("Transfer-Encoding") is not None):
                    raise _LicenseError("wire_invalid")
                body = response.read(int(size))
                if len(body) != int(size):
                    raise _LicenseError("wire_invalid")
                return _license_frame(body)
        except (OSError, _HTTPException) as exc:
            raise _LicenseError("authority_unavailable") from exc
        finally:
            connection.close()

    def begin(self, intent):
        fields = intent.fields()
        reply = self._post("/license/v1/challenge", fields)
        if (type(reply) is not dict or set(reply) != {"intent", "server_nonce"}
                or reply["intent"] != fields):
            raise _LicenseError("wire_invalid")
        return _LicenseChallenge(intent, _license_hex(reply["server_nonce"], 32))

    def finish(self, challenge, proof):
        reply = self._post("/license/v1/confirm", {
            "challenge": {
                "intent": challenge.intent.fields(),
                "server_nonce": challenge.server_nonce.hex(),
            },
            "proof": proof.hex(),
        })
        if type(reply) is not dict or set(reply) != {"payload", "signature"}:
            raise _LicenseError("wire_invalid")
        return _LicenseSignedStatus(
            _license_hex(reply["payload"], 1, 512), _license_hex(reply["signature"], 64))


class _LicenseClient:
    """在线授权客户端：challenge/response 校验，结论必须由固定 issuer 签名。"""

    MAX_EXCHANGE_MS = 5_000
    _DENIALS = {
        "activate": frozenset({
            "code_used", "unknown_code", "wrong_device", "current_license_active"}),
        "check": frozenset({"no_license"}),
    }

    def __init__(self, *, audience, pinned_issuer, signer, authority, monotonic_ns=time.monotonic_ns):
        _license_check_audience(audience)
        self._audience = audience
        self._issuer = _license_issuer_key(pinned_issuer)
        self._issuer_pin = pinned_issuer
        self._signer = signer
        self._device = signer.public_key
        _license_device_key(self._device)
        self._authority = authority
        self._monotonic_ns = monotonic_ns

    def activate(self, code):
        return self._exchange("activate", _license_code_subject(code))

    def check(self):
        return self._exchange("check", b"")

    def _exchange(self, action, subject):
        start = self._monotonic_ns()
        intent = _LicenseIntent(
            self._audience, self._issuer_pin, action, self._device, subject,
            os.urandom(32))
        try:
            challenge = self._authority.begin(intent)
            if type(challenge) is not _LicenseChallenge or challenge.intent != intent:
                raise _LicenseError("challenge_mismatch")
            proof = self._signer.sign(challenge.message())
            status = self._authority.finish(challenge, proof)
        except OSError as exc:
            raise _LicenseError("authority_unavailable") from exc
        request_digest = challenge.digest()
        data = self._read_status(status, request_digest, action)
        elapsed_ns = self._monotonic_ns() - start
        if not 0 <= elapsed_ns <= self.MAX_EXCHANGE_MS * 1_000_000:
            raise _LicenseError("status_not_fresh")
        result, kind = data["result"], data["kind"]
        activated_ms = data["activated_ms"]
        expires_ms = data["expires_ms"]
        observed_ms = data["observed_ms"]
        if result != "recorded":
            return _LicenseVerdict(result)
        if expires_ms is not None:
            latest_ms = observed_ms + (elapsed_ns + 999_999) // 1_000_000
            if observed_ms >= expires_ms:
                return _LicenseVerdict("expired", kind, activated_ms, expires_ms, observed_ms)
            if latest_ms >= expires_ms:
                return _LicenseVerdict("deadline_unconfirmed", kind, activated_ms, expires_ms, observed_ms)
        return _LicenseVerdict("active", kind, activated_ms, expires_ms, observed_ms)

    def _read_status(self, status, request_digest, action):
        from cryptography.exceptions import InvalidSignature
        if (type(status) is not _LicenseSignedStatus
                or type(status.payload) is not bytes
                or not 1 <= len(status.payload) <= 512
                or not _license_is_bytes(status.signature, 64)):
            raise _LicenseError("status_invalid")
        try:
            self._issuer.verify(status.signature, _LICENSE_STATUS_DOMAIN + status.payload)
        except InvalidSignature as exc:
            raise _LicenseError("status_signature_invalid") from exc
        try:
            data = json.loads(status.payload.decode("ascii"))
            if data["request"] != request_digest.hex():
                raise _LicenseError("status_request_mismatch")
            now, result = data["observed_ms"], data["result"]
            start, end, kind = data["activated_ms"], data["expires_ms"], data["kind"]
            if not _license_is_time(now) or not isinstance(result, str):
                raise ValueError
            if result == "recorded":
                if not _license_is_time(start) or start > now:
                    raise ValueError
                if kind == "temporary":
                    if not _license_is_time(end) or end != start + _LICENSE_TEMPORARY_MS:
                        raise ValueError
                elif kind != "permanent" or end is not None:
                    raise ValueError
            elif result not in self._DENIALS[action] or any(
                    x is not None for x in (start, end, kind)):
                raise ValueError
            expected = {
                "v": 1, "request": request_digest.hex(), "observed_ms": now,
                "result": result, "kind": kind,
                "activated_ms": start, "expires_ms": end,
            }
            if status.payload != _license_json_bytes(expected):
                raise ValueError
        except (TypeError, ValueError, KeyError) as exc:
            raise _LicenseError("status_invalid") from exc
        return data


def _license_make_request(issuer, audience, signer):
    """生成在线申请码 CPTF-DEV1-...；只含设备公钥与设备签名。"""
    import base64
    _license_issuer_key(issuer)
    _license_check_audience(audience)
    _license_device_key(signer.public_key)
    fields = {
        "v": 1, "audience": audience,
        "issuer": issuer.hex(), "device": signer.public_key.hex(),
    }
    proof = signer.sign(_LICENSE_ENROLLMENT_DOMAIN + _license_json_bytes(fields))
    encoded = _license_json_bytes({**fields, "proof": proof.hex()})
    return _LICENSE_REQUEST_PREFIX + base64.urlsafe_b64encode(encoded).decode("ascii").rstrip("=")


def _license_authority_override():
    raw = os.environ.get("CPTF_LICENSE_AUTHORITY", "").strip()
    if not raw:
        return None
    match = _LICENSE_AUTHORITY_OVERRIDE_RE.fullmatch(raw)
    if match is None or not 1 <= int(match[2]) <= 65535:
        raise _LicenseError("authority_override_invalid")
    return match[1], int(match[2])


@_dataclass(frozen=True)
class _LicenseTrustConfig:
    audience: str
    issuer: bytes
    port: int | None
    host: str = "127.0.0.1"


def _license_trust_config_path():
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent / _LICENSE_TRUST_FILE)
    return os.environ.get(_LICENSE_CONFIG_ENV, "")


def _license_load_trust_config(path=None, *, allow_override=True):
    """读取随程序分发的信任配置；任何字段不符都视为无效，不做猜测。"""
    path = path or _license_trust_config_path()
    if not path:
        raise _LicenseError("trust_config_missing")
    try:
        with Path(path).open("rb") as source:
            raw = source.read(1025)
        if not 0 < len(raw) <= 1024:
            raise ValueError
        data = json.loads(raw.decode("ascii"))
        authority = data["authority"] if isinstance(data, dict) else None
        if (type(data) is not dict or set(data) != {"v", "audience", "issuer", "authority"}
                or type(data["v"]) is not int or data["v"] != 1
                or type(authority) is not dict
                or authority.get("kind") not in {"http", "loopback", "offline"}
                or (authority["kind"] == "offline" and set(authority) != {"kind"})
                or (authority["kind"] != "offline"
                    and (type(authority.get("port")) is not int
                         or not 1 <= authority["port"] <= 65535))
                or (authority["kind"] == "http"
                    and (type(authority.get("host")) is not str
                         or _LICENSE_AUTHORITY_HOST.fullmatch(authority["host"]) is None
                         or ".." in authority["host"]))
                or (authority["kind"] == "loopback" and set(authority) != {"kind", "port"})
                or (authority["kind"] == "http"
                    and (set(authority) != {"kind", "host", "port"} or authority["host"] == ""))
                or type(data["issuer"]) is not str or len(data["issuer"]) != 64
                or _LICENSE_HEX.fullmatch(data["issuer"]) is None):
            raise ValueError
        _license_check_audience(data["audience"])
        issuer = bytes.fromhex(data["issuer"])
        _license_issuer_key(issuer)
        if (getattr(sys, "frozen", False)
                and (issuer != _LICENSE_FROZEN_ISSUER or data["audience"] != _LICENSE_FROZEN_AUDIENCE)):
            raise _LicenseError("trust_issuer_mismatch")
        host = authority.get("host", "127.0.0.1")
        port = authority.get("port")
        override = _license_authority_override() if allow_override and port is not None else None
        if override is not None:
            host, port = override
        return _LicenseTrustConfig(data["audience"], issuer, port, host)
    except _LicenseError:
        raise
    except (OSError, RecursionError, ValueError, TypeError, KeyError) as exc:
        raise _LicenseError("trust_config_invalid") from exc


def _license_data_root():
    return Path(os.environ.get("CPTF_DATA_DIR")
                or os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "CPTF"))


def _license_machine_scope():
    """按 Windows 安装实例命名设备密钥，漫游 AppData 下也不会串设备。"""
    try:
        import winreg
        with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
            value, kind = winreg.QueryValueEx(key, "MachineGuid")
        if kind != winreg.REG_SZ:
            raise ValueError("Invalid Windows installation ID")
        return _UUID(value).hex
    except Exception:
        import platform as _platform
        seed = (f"{_platform.node()}|{os.environ.get('COMPUTERNAME', '')}|"
                f"{os.environ.get('USERNAME', '')}").encode("utf-8", "replace")
        return hashlib.sha256(seed).hexdigest()[:32]


class _LicenseDeviceKey:
    """Windows 下 DPAPI 包裹的软件设备密钥；其他平台使用权限 0600 的本地密钥。"""

    ENTROPY = b"CPTF:user-edition:device:v1"

    def __init__(self, root):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / "device-online.dpapi"
        raw = self._load_or_create(self.path)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self._key = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())
        self.public_key = self._key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def _load_or_create(self, path):
        try:
            return self._unwrap(path)
        except FileNotFoundError:
            pass
        from cryptography.hazmat.primitives.asymmetric import ec
        private = ec.generate_private_key(ec.SECP256R1())
        raw = private.private_numbers().private_value.to_bytes(32, "big")
        blob, protected = self._protect(raw)
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(path, flags, 0o600)
            try:
                os.write(fd, blob)
            finally:
                os.close(fd)
            return raw if protected else self._unwrap(path)
        except FileExistsError:
            return self._unwrap(path)

    def _protect(self, raw):
        if os.name == "nt":
            try:
                import win32crypt
                return win32crypt.CryptProtectData(
                    raw, "CPTF online license device", self.ENTROPY, None, None, 1), True
            except Exception:
                # Windows 上必须失败关闭；否则会把原始私钥落盘并伪装成 DPAPI 密文。
                raise _LicenseError("device_key_protect_failed")
        # 非 Windows 仅用文件权限 0600 保存原始私钥；不伪装成 DPAPI 密文。
        return raw, False

    def _unwrap(self, path):
        info = path.lstat()
        if (not _stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096):
            raise _LicenseError("device_key_path_unsafe")
        blob = path.read_bytes()
        if os.name == "nt":
            try:
                import win32crypt
                _, raw = win32crypt.CryptUnprotectData(blob, self.ENTROPY, None, None, 1)
            except Exception as exc:
                raise _LicenseError("device_key_unwrap_failed") from exc
        else:
            # 旧版本可能把 DPAPI 密文误写到非 Windows 路径；不能把密文当私钥。
            if blob[:4] == b"\x01\x00\x00\x00":
                raise _LicenseError("device_key_unwrap_failed")
            raw = blob
        if len(raw) != 32:
            raise _LicenseError("device_key_invalid")
        return raw

    def sign(self, message):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return self._key.sign(message, ec.ECDSA(hashes.SHA256()))


def _license_beijing_date(ms):
    return (ms + _LICENSE_BJ_OFFSET_MS) // _LICENSE_DAY_MS


def _license_beijing_days_left(activated_ms, observed_ms):
    if activated_ms is None or observed_ms is None:
        return None
    days = _LICENSE_TEMPORARY_DAYS - (
        _license_beijing_date(observed_ms) - _license_beijing_date(activated_ms))
    return max(0, min(_LICENSE_TEMPORARY_DAYS, days))


class _OnlineLicenseGate:
    """在线授权门禁：只接受公网签发服务的签名结论，缓存短、断网宽限有界。"""

    def __init__(self, required, *, client_factory=None, config_error=None,
                 monotonic_ns=_license_time.monotonic_ns):
        self.required = bool(required)
        self._client_factory = client_factory
        self._client = None
        self._config_error = config_error if self.required else None
        self._mono = monotonic_ns
        self._lock = _license_threading.Lock()
        self._verdict = None
        self._verified_ns = 0
        self._last_state = "unlicensed"
        self._request_signer = None

    @classmethod
    def from_environment(cls):
        if _license_role() != "user":
            return cls(False)
        try:
            config = _license_load_trust_config(allow_override=False)
            root = _license_data_root() / "license"
            signer = _LicenseDeviceKey(root / "devices" / _license_machine_scope())
        except _LicenseError as exc:
            return cls(True, config_error=str(exc))
        except Exception:
            return cls(True, config_error="license_setup_failed")

        gate = cls(True)

        def make_client():
            override = _license_authority_override()
            if override is not None:
                host, port = override
            elif config.port is not None:
                host, port = config.host, config.port
            else:
                host, port = _LICENSE_DEFAULT_AUTHORITY
            client = _LicenseClient(
                audience=config.audience,
                pinned_issuer=config.issuer,
                signer=signer,
                authority=_LicenseHttpAuthority(port, host),
            )
            gate._request_signer = signer
            return client

        gate._client_factory = make_client
        return gate

    @staticmethod
    def _remaining_ms(verdict):
        return None if verdict.kind == "permanent" else verdict.expires_ms - verdict.observed_ms

    def _accept(self, verdict, now_ns):
        if verdict.allowed:
            self._verdict, self._verified_ns, self._last_state = verdict, now_ns, "active"
            return True, "active"
        self._verdict, self._last_state = None, _LICENSE_STATE_NAMES.get(verdict.status, verdict.status)
        return False, self._last_state

    def decision(self):
        """返回 (是否放行, 状态名)；缓存超过 RECHECK_MS 时向签发服务重新核验。"""
        if not self.required:
            return True, "not_required"
        if self._client_factory is None:
            return False, "unconfigured"
        with self._lock:
            now_ns = self._mono()
            cached, verified_ns = self._verdict, self._verified_ns
            age_ms = (now_ns - verified_ns) // 1_000_000
            if cached is not None:
                remaining = self._remaining_ms(cached)
                if remaining is not None and age_ms >= remaining:
                    self._verdict, self._last_state = None, "expired"
                    return False, "expired"
                if age_ms < _LICENSE_RECHECK_MS:
                    return True, "active"
            try:
                if self._client is None:
                    self._client = self._client_factory()
                verdict = self._client.check()
            except _LicenseError:
                if cached is not None and age_ms < _LICENSE_MAX_STALE_MS:
                    return True, "active"
                self._verdict, self._last_state = None, "authority_unreachable"
                return False, "authority_unreachable"
            return self._accept(verdict, now_ns)

    def status(self):
        """当前缓存的授权状态；只读，不触发网络核验。"""
        if not self.required:
            return {"required": False, "state": "not_required", "license": None}
        if self._client_factory is None:
            return {"required": True, "state": "unconfigured",
                    "error": self._config_error, "license": None}
        with self._lock:
            verdict = self._verdict
            if verdict is not None:
                remaining = self._remaining_ms(verdict)
                if (remaining is not None
                        and (self._mono() - self._verified_ns) // 1_000_000 >= remaining):
                    return {"required": True, "state": "expired", "license": self._public(verdict)}
                return {"required": True, "state": "active", "license": self._public(verdict)}
            return {"required": True, "state": self._last_state, "license": None}

    @staticmethod
    def _public(verdict):
        return {
            "kind": verdict.kind,
            "activated_ms": verdict.activated_ms,
            "expires_ms": verdict.expires_ms,
            "observed_ms": verdict.observed_ms,
            "days_left": None if verdict.kind == "permanent"
            else _license_beijing_days_left(verdict.activated_ms, verdict.observed_ms),
        }

    def activate(self, code):
        """在线核销授权码；成功则缓存本次签名结论。不回显授权码。"""
        if not self.required:
            return {"ok": False, "error": "license_not_required"}
        if self._client_factory is None:
            return {"ok": False, "error": "unconfigured"}
        with self._lock:
            try:
                if self._client is None:
                    self._client = self._client_factory()
                verdict = self._client.activate(code)
            except _LicenseError as exc:
                return {"ok": False, "error": str(exc)}
            if not verdict.allowed:
                return {"ok": False, "error": verdict.status}
            self._accept(verdict, self._mono())
        return {"ok": True, "error": None}

    def refresh(self):
        with self._lock:
            cached = self._verdict is not None
        if cached:
            self.decision()

    def request_code(self):
        """返回在线申请码 CPTF-DEV1-...；不包含硬件明文或设备私钥。"""
        if not self.required or self._client_factory is None:
            return None
        with self._lock:
            try:
                signer = self._request_signer
                if self._client is None:
                    self._client = self._client_factory()
                issuer = getattr(self._client, "_issuer_pin", None)
                audience = getattr(self._client, "_audience", None)
                if signer is None:
                    signer = getattr(self._client, "_signer", None)
                if signer is None:
                    return None
                return _license_make_request(issuer or b"", audience or "", signer)
            except Exception:
                return None

    def entry_page(self):
        return _LICENSE_GATE_PAGE if not self.decision()[0] else "index.html"


def _license_public(scope):
    path = scope["path"]
    return scope["type"] == "http" and (
        path in _LICENSE_PUBLIC_PATHS or path == "/"
        or (path.startswith("/static/")
            and path[len("/static/"):] in _LICENSE_PUBLIC_STATIC))


class _LicenseGateMiddleware:
    """纯 ASGI：HTTP 与 WebSocket 一起拦；未授权时只开放激活面。"""

    def __init__(self, app, gate):
        self.app = app
        self._gate = gate

    async def __call__(self, scope, receive, send):
        if (self._gate.required and scope["type"] in ("http", "websocket")
                and not _license_public(scope)):
            allowed, _ = await run_in_threadpool(self._gate.decision)
            if not allowed:
                if scope["type"] == "websocket":
                    await send({
                        "type": "websocket.close", "code": 1008,
                        "reason": "license required"})
                else:
                    await JSONResponse(
                        {"detail": "license_required", "license": self._gate.status()},
                        status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _license_require_same_origin(request: Request):
    """激活只接受本机同源请求；头部本身不是身份认证，授权靠签名回包。"""
    headers = request.headers
    server = request.scope.get("server")
    peer = request.client
    hosts = headers.getlist("host")
    origins = headers.getlist("origin")
    sites = headers.getlist("sec-fetch-site")
    if (peer is None or peer.host not in {"127.0.0.1", "::1", "localhost"} or not server
            or request.scope.get("scheme") not in {"http", "https"}
            or len(hosts) != 1 or sites not in ([], ["same-origin"])):
        raise HTTPException(403, "激活仅接受本机同源请求")
    match = _LICENSE_LOOPBACK_AUTHORITY.fullmatch(hosts[0].lower())
    if match is None:
        raise HTTPException(403, "激活仅接受本机监听地址")
    port = int(match[2]) if match[2] is not None else 80
    if not 0 < port <= 65535 or port != server[1]:
        raise HTTPException(403, "激活请求端口与本机监听端口不一致")
    expected = f"http://{match[1]}" + (f":{port}" if port != 80 else "")
    if origins and origins != [expected]:
        raise HTTPException(403, "拒绝跨来源激活请求")


def mount_license_gate(app: FastAPI, gate):
    app.add_middleware(_LicenseGateMiddleware, gate=gate)

    @app.get("/api/license/ready")
    def license_ready():
        """桌面启动器的就绪探针：不含版本、配置或授权数据，未激活也返回。"""
        return {"ready": True}

    @app.get("/api/license/status")
    async def license_status():
        await run_in_threadpool(gate.refresh)
        return gate.status()

    @app.get("/api/license/request")
    def license_request():
        code = gate.request_code()
        return {"available": bool(code), "request": code or ""}

    @app.post("/api/license/activate")
    async def license_activate(request: Request):
        _license_require_same_origin(request)
        lengths = request.headers.getlist("content-length")
        if len(lengths) > 1 or (
                lengths and (not lengths[0].isdigit()
                             or int(lengths[0]) > _LICENSE_MAX_CODE_BYTES)):
            raise HTTPException(413, "激活请求过大")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > _LICENSE_MAX_CODE_BYTES:
                raise HTTPException(413, "激活请求过大")
            body.extend(chunk)
        try:
            code = json.loads(body)["code"]
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            raise HTTPException(400, "激活请求格式错误") from exc
        if type(code) is not str:
            raise HTTPException(400, "授权码格式错误")
        return await run_in_threadpool(gate.activate, code)


# 兼容旧模块/测试中的 import license_gate：实现只保留在 allowlisted main.py。
_license_gate_module = _types.ModuleType("license_gate")
_license_gate_module.__dict__.update({
    "ROLE_ENV": _LICENSE_ROLE_ENV,
    "CONFIG_ENV": _LICENSE_CONFIG_ENV,
    "REQUIRED_MARKER": _LICENSE_REQUIRED_MARKER,
    "TRUST_FILE": _LICENSE_TRUST_FILE,
    "FROZEN_ISSUER": _LICENSE_FROZEN_ISSUER,
    "FROZEN_AUDIENCE": _LICENSE_FROZEN_AUDIENCE,
    "GATE_PAGE": _LICENSE_GATE_PAGE,
    "PUBLIC_PATHS": _LICENSE_PUBLIC_PATHS,
    "PUBLIC_STATIC": _LICENSE_PUBLIC_STATIC,
    "RECHECK_MS": _LICENSE_RECHECK_MS,
    "MAX_STALE_MS": _LICENSE_MAX_STALE_MS,
    "TEMPORARY_DAYS": _LICENSE_TEMPORARY_DAYS,
    "DAY_MS": _LICENSE_DAY_MS,
    "BJ_OFFSET_MS": _LICENSE_BJ_OFFSET_MS,
    "AUTHORITY_HEADER": _LICENSE_AUTHORITY_HEADER,
    "AUTHORITY_VERSION": _LICENSE_AUTHORITY_VERSION,
    "MAX_FRAME": _LICENSE_MAX_FRAME,
    "MAX_CODE_BYTES": _LICENSE_MAX_CODE_BYTES,
    "LOOPBACK_AUTHORITY": _LICENSE_LOOPBACK_AUTHORITY,
    "AUTHORITY_HOST": _LICENSE_AUTHORITY_HOST,
    "HEX": _LICENSE_HEX,
    "STATE_NAMES": _LICENSE_STATE_NAMES,
    "DEFAULT_AUTHORITY": _LICENSE_DEFAULT_AUTHORITY,
    "role": _license_role,
    "TrustConfig": _LicenseTrustConfig,
    "load_trust_config": _license_load_trust_config,
    "DeviceKey": _LicenseDeviceKey,
    "HttpAuthority": _LicenseHttpAuthority,
    "LicenseGate": _OnlineLicenseGate,
    "LicenseError": _LicenseError,
    "mount_license_gate": mount_license_gate,
    "beijing_days_left": _license_beijing_days_left,
    "Request": Request,
    "_require_same_origin": _license_require_same_origin,
})
# r20 没有 license_gate.py；仍直接注册，避免旧 PYZ/模块残留遮蔽内联在线门禁。
sys.modules["license_gate"] = _license_gate_module
_license_gate = _license_gate_module

license_guard = _OnlineLicenseGate.from_environment()
_license_gate.mount_license_gate(app, license_guard)
_DEFAULT_LICENSE_AUTHORITY = _LICENSE_DEFAULT_AUTHORITY


_OPERATOR_GUIDANCE_QUEUE = {}
_OPERATOR_GUIDANCE_LOCK = threading.Lock()
_COORDINATOR_MAX_QUEUE = 64
_COORDINATOR_RUN_STATES = {"queued": "pending", "running": "running", "waiting": "waiting",
                           "paused": "paused", "completed": "completed", "failed": "failed",
                           "cancelled": "cancelled"}


def _coordinator_run_state(status):
    value = str(getattr(status, "value", status) or "").strip().lower()
    return _COORDINATOR_RUN_STATES.get(value, "unknown")


def _coordinator_guidance(run_id, text, source="coordinator"):
    item = {"run_id": int(run_id), "text": str(text or "").strip()[:2000],
            "source": str(source or "coordinator")[:40], "consumed": False}
    if not item["text"]:
        return False
    with _OPERATOR_GUIDANCE_LOCK:
        queue = _OPERATOR_GUIDANCE_QUEUE.setdefault(int(run_id), [])
        if len(queue) >= _COORDINATOR_MAX_QUEUE:
            queue.pop(0)
        queue.append(item)
    return True


def _coordinator_take_guidance(run_id, limit=8):
    with _OPERATOR_GUIDANCE_LOCK:
        queue = _OPERATOR_GUIDANCE_QUEUE.get(int(run_id), [])
        ready = [item for item in queue if not item.get("consumed")][:max(1, min(int(limit or 8), 32))]
        for item in ready:
            item["consumed"] = True
        _OPERATOR_GUIDANCE_QUEUE[int(run_id)] = [item for item in queue if not item.get("consumed")]
    return ready


def _coordinator_dispatch(run_id, max_iters=6, max_rounds=8, max_tokens=4000):
    """Queue a run through the existing executor; never duplicate a live lane."""
    from models import Run as _Run
    session = SessionLocal()
    try:
        run = session.get(_Run, int(run_id))
        if run is None:
            return {"started": False, "reason": "run_not_found"}
        if run.status in {RunStatus.running, RunStatus.paused}:
            return {"started": False, "reason": "already_active", "status": run.status.value}
        if run.status in {RunStatus.completed, RunStatus.failed, RunStatus.stopped, RunStatus.imported}:
            run.status = RunStatus.running
            session.commit()
        started = executor.dispatch(int(run_id), max(1, min(int(max_iters or 6), 12)),
                                    max(1, min(int(max_rounds or 8), 64)),
                                    max(1200, min(int(max_tokens or 4000), 32000)))
        return {"started": bool(started), "reason": "" if started else "already_running"}
    finally:
        session.close()


def _sentinel_tick(run_id=None):
    """Consume pending watchdog tickets as bounded operator guidance."""
    try:
        import watchdog
        for ticket in watchdog.pending(limit=50):
            rid = ticket.get("run_id")
            if run_id is not None and rid != run_id:
                continue
            if not rid:
                continue
            signature = str(ticket.get("signature") or "")
            if ticket.get("kind") or signature:
                text = (f"[\u76d1\u89c6\u8005\u7ea0\u504f] {ticket.get('suggestion') or ''}"
                        f" \u8bc1\u636e\uff1a{str(ticket.get('evidence') or '')[:500]}"
                        f" \u9884\u671f\uff1a{ticket.get('expect') or ''}")
                _coordinator_guidance(rid, text, source="sentinel")
            watchdog.clear(run_id=rid, kind=ticket.get("kind"))
    except Exception:
        pass


def _resident_coordinator_loop():
    """Resident coordinator/sentinel: bounded queue + ticket bridge, no model calls."""
    import time as _time
    _time.sleep(3)
    while True:
        try:
            if not _read_deployment_maintenance():
                _sentinel_tick()
        except Exception:
            pass
        _time.sleep(5)


_threading.Thread(target=_resident_coordinator_loop, daemon=True,
                  name="cptf-resident-coordinator").start()


@app.get("/api/coordinator/status")
def coordinator_status():
    """Bounded snapshot for the resident coordinator/sentinel bridge."""
    with _OPERATOR_GUIDANCE_LOCK:
        queues = {str(rid): len([item for item in items if not item.get("consumed")])
                  for rid, items in _OPERATOR_GUIDANCE_QUEUE.items()}
    return {"roles": [
        {"name": "coordinator", "state": "resident", "model_calls": True},
        {"name": "sentinel", "state": "resident", "model_calls": False},
    ], "queued_guidance": queues, "max_queue": _COORDINATOR_MAX_QUEUE}


@app.post("/api/runs/{run_id}/coordinator/dispatch")
def coordinator_dispatch(run_id: int, body: dict | None = None):
    """Wake an existing run through the current executor without duplicating lanes."""
    payload = body if isinstance(body, dict) else {}
    result = _coordinator_dispatch(
        run_id,
        max_iters=payload.get("max_iters", 6),
        max_rounds=payload.get("max_rounds", 8),
        max_tokens=payload.get("max_tokens", 4000))
    if not result.get("started") and result.get("reason") == "run_not_found":
        raise HTTPException(404, "run not found")
    return result


# ---------- \u5e38\u9a7b\u534f\u8c03\u8005 / \u76d1\u89c6\u8005\u6865\u63a5\uff08\u968f main.py \u70ed\u66f4\u65b0\uff09----------

_LICENSE_ADMIN_DOMAIN = b"cptf-license-admin:v1\0"


def _license_admin_key_path():
    override = os.environ.get("CPTF_ISSUER_KEY_FILE")
    if override and os.path.isfile(override):
        return override
    if getattr(sys, "frozen", False):
        candidate = os.path.join(os.path.dirname(sys.executable), "LicenseAdmin", "issuer-key.dat")
        if os.path.isfile(candidate):
            return candidate
    return ""


def _license_admin_issuer_key():
    path = _license_admin_key_path()
    if not path:
        raise HTTPException(503, "超管签发密钥不可用")
    try:
        raw = open(path, "rb").read()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        if raw.startswith(b"-----BEGIN"):
            key = serialization.load_pem_private_key(raw, password=None)
        elif len(raw) == 64 and all(chr(b) in "0123456789abcdefABCDEF" for b in raw):
            key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
        elif len(raw) == 32:
            key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        else:
            raise ValueError
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError
        return key
    except Exception:
        raise HTTPException(503, "超管签发密钥不可用") from None


def _license_admin_authority():
    raw = str(os.environ.get("CPTF_LICENSE_AUTHORITY") or "").strip()
    if raw:
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}):([0-9]{1,5})", raw)
        if m and 1 <= int(m.group(2)) <= 65535:
            return m.group(1), int(m.group(2))
    return _DEFAULT_LICENSE_AUTHORITY


def _license_admin_call(action, request_text, *, kind="", renewal=False):
    import http.client
    import json as _json
    import secrets
    if action not in ("issue", "status", "void"):
        raise HTTPException(422, "签发动作无效")
    if not isinstance(request_text, str) or not 1 <= len(request_text) <= 2048:
        raise HTTPException(422, "设备请求码格式错误")
    key = _license_admin_issuer_key()
    ts = time.time_ns() // 1_000_000
    nonce = secrets.token_hex(16)
    fields = {"v": 1, "action": action, "request": request_text.strip(),
              "kind": kind if action == "issue" else "",
              "renewal": bool(renewal) if action == "issue" else False,
              "ts": ts, "nonce": nonce}
    def canonical(value):
        return _json.dumps(value, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True).encode("ascii")
    signature = key.sign(_LICENSE_ADMIN_DOMAIN + canonical(fields)).hex()
    payload = canonical({**fields, "signature": signature})
    host, port = _license_admin_authority()
    connection = http.client.HTTPConnection(host, port, timeout=8)
    try:
        connection.request("POST", "/admin/v1/" + action, payload, {
            "Content-Type": "application/json", "Connection": "close"})
        response = connection.getresponse()
        raw = response.read(16384)
        status = response.status
    except (OSError, http.client.HTTPException):
        raise HTTPException(502, "授权服务器不可达，请稍后重试") from None
    finally:
        connection.close()
    try:
        data = _json.loads(raw.decode("utf-8"))
    except Exception:
        data = {}
    if status == 200 and isinstance(data, dict) and data.get("ok") is True:
        return data
    error = str(data.get("error") or "") if isinstance(data, dict) else ""
    if status == 409:
        messages = {
            "device_has_license_or_pending_code": "该设备已有生效许可或待用码；续期请用续期按钮，丢失待用码可先作废",
            "no_temporary_license_to_renew": "该设备没有已激活的临时许可，不能签发续期码",
        }
        raise HTTPException(409, messages.get(error, "授权服务器拒绝了该操作：" + (error or "unknown")))
    if status == 400 and error == "device_request_invalid":
        raise HTTPException(422, "设备请求码无效，请核对 CPTF-DEV1- 请求码")
    if status == 403:
        raise HTTPException(502, "授权服务器拒绝超管签名，请检查超管签发密钥")
    raise HTTPException(502, "授权服务器请求失败" + (("：" + error) if error else ""))


if _license_gate.role() != "user":
    @app.get("/api/license/online/status")
    def license_online_status():
        host, port = _license_admin_authority()
        return {"available": bool(_license_admin_key_path()), "authority": f"{host}:{port}"}

    @app.post("/api/license/online/issue")
    def license_online_issue(body: dict, request: Request):
        _license_gate._require_same_origin(request)
        payload = body if isinstance(body, dict) else {}
        request_text = payload.get("request")
        kind = str(payload.get("kind") or "temporary")
        renewal = bool(payload.get("renewal", False))
        if not isinstance(request_text, str) or not 1 <= len(request_text) <= 2048:
            raise HTTPException(422, "设备请求码格式错误")
        if kind not in ("temporary", "permanent") or (renewal and kind != "temporary"):
            raise HTTPException(422, "授权类型错误")
        result = _license_admin_call("issue", request_text, kind=kind, renewal=renewal)
        return {"code": result.get("code", ""), "kind": result.get("kind", kind),
                "action": "issue"}

    @app.post("/api/license/online/status")
    def license_online_status_query(body: dict, request: Request):
        _license_gate._require_same_origin(request)
        payload = body if isinstance(body, dict) else {}
        request_text = payload.get("request")
        if not isinstance(request_text, str) or not 1 <= len(request_text) <= 2048:
            raise HTTPException(422, "设备请求码格式错误")
        return _license_admin_call("status", request_text)

    @app.post("/api/license/online/void")
    def license_online_void(body: dict, request: Request):
        _license_gate._require_same_origin(request)
        payload = body if isinstance(body, dict) else {}
        request_text = payload.get("request")
        if not isinstance(request_text, str) or not 1 <= len(request_text) <= 2048:
            raise HTTPException(422, "设备请求码格式错误")
        return _license_admin_call("void", request_text)

# 端口落盘（%APPDATA%/CPTF/port.txt）：平台每次启动端口随机，外部看门狗/脚本
# 靠猜端口会失联（2026-11-17：重启三次三个端口，定时任务全部打空）。
# 这里用首个请求的 scope 拿到真实端口写一次，冻结包也能立刻生效。
_PORT_RECORDED = {"done": False}


def _record_port(port: int) -> None:
    if _PORT_RECORDED["done"] or not port:
        return
    try:
        base = os.environ.get("CPTF_DATA_DIR") or os.path.join(
            os.environ.get("APPDATA") or os.path.expanduser("~"), "CPTF")
        os.makedirs(base, exist_ok=True)
        Path(base, "port.txt").write_text(str(port), encoding="utf-8")
        _PORT_RECORDED["done"] = True
    except OSError:
        pass


@app.middleware("http")
async def _port_beacon(request: Request, call_next):
    if not _PORT_RECORDED["done"]:
        try:
            _record_port(int((request.scope.get("server") or ("", 0))[1] or 0))
        except (TypeError, ValueError, IndexError):
            pass
    return await call_next(request)



def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _chat_rotation_persister(session):
    """Persist non-secret role/key cursors for interactive model calls."""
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
                    safe_commit(session)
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


def _chat_rotation_state(session):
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


def _chat_rotation_options(session, role: str, rotation_key: str) -> dict:
    state = _chat_rotation_state(session).get(f"{role}:{rotation_key}", {})
    return {
        "role": role,
        "rotation_key": rotation_key,
        "persist_rotation": _chat_rotation_persister(session),
        "rotation_state": state if isinstance(state, dict) else None,
    }


def _edition_name() -> str:
    """版本形态判定：online（正式服）/ offline（隔离离线包）。

    判定顺序（与 desktop.py 保持一致，但更严）：
      1. 环境变量 CPTF_EDITION 显式声明（安装器会设）
      2. 冻结态看可执行所在目录名是否含 offline
      3. 数据目录名含 offline 也算（换过 CPTF_DATA_DIR 的场景）
      4. 开发态（源码跑）默认 online，但可用 CPTF_EDITION 覆盖
    """
    env = os.environ.get("CPTF_EDITION", "").strip().lower()
    if env in ("offline", "online"):
        return env
    if getattr(sys, "frozen", False):
        if "offline" in Path(sys.executable).resolve().parent.name.lower():
            return "offline"
    try:
        if "offline" in Path(STORE_DATA_DIR).name.lower():
            return "offline"
    except Exception:
        pass
    return "online"


@app.on_event("startup")
def startup():
    init_db()
    import billing_worker
    billing_worker.start()
    threading.Thread(target=_local_node_heartbeat, daemon=True).start()
    # 企业机器人 Stream 配好后随应用自动恢复，不需要公网回调
    try:
        import takeover
        _session = SessionLocal()
        try:
            takeover.start_stream_if_configured(_session)
        finally:
            _session.close()
    except Exception:
        pass


@app.on_event("shutdown")
async def shutdown():
    # Uvicorn waits for the lifespan shutdown coroutine to return before it
    # closes the event loop. Keeping this async lets the blocking stream stop
    # joins run in a worker thread, so the desktop window exits promptly.
    import asyncio

    def _stop_background_workers():
        import billing_worker
        billing_worker.stop()
        try:
            import takeover
            takeover.stop_stream()
        except Exception:
            pass

    loop = asyncio.get_running_loop()
    try:
        await asyncio.wait_for(asyncio.to_thread(_stop_background_workers), timeout=2.0)
    except Exception:
        pass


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
    # 粘贴识别（codex TOML）时判定出的协议与窗口，必须能透传；
    # 缺这两个字段时 Pydantic 会静默丢弃，导致 responses 端被当成 openai 调用失败。
    api_style: str = ""
    max_context: int = 0
    # auto=按模型家族识别；on/off=中转站自定义模型名时人工覆盖
    reasoning_mode: str = "auto"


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
        "model": (row.model or "").strip() or (row.provider.model if row.provider else ""),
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
    provider, profile = ensure_provider(session, body.name, body.model, body.base_url,
                                        body.api_key, api_style=body.api_style or "",
                                        reasoning_mode=body.reasoning_mode or "auto")
    if body.max_context and body.max_context > 0:
        provider.max_context = body.max_context
    session.commit()
    return {"provider_id": provider.id, "profile_id": profile.id,
            "api_style": provider.api_style, "credential_stored": True,
            "reasoning_mode": provider.reasoning_mode or "auto",
            "max_context": provider.max_context or 0}


@app.get("/api/providers")
def list_providers(session: Session = Depends(db)):
    rows = session.query(Provider).order_by(Provider.id).all()
    return [{
        "id": row.id, "name": row.name, "model": row.model,
        "base_url": row.base_url, "api_style": row.api_style, "max_context": row.max_context,
        "reasoning_mode": row.reasoning_mode or "auto",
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
                "thinking_effort": effort, "supports_reasoning": False,
                "reasoning": reasoning_capability("", "auto"), "reasoning_mode": "auto",
                "balance": {"available": False}}
    is_local = any(tok in (provider.base_url or "").lower() for tok in ("127.0.0.1", "localhost", "0.0.0.0"))
    config_window = int(provider.max_context or 0)   # 用户/导入配置的实际使用窗口
    model_max = (32768 if is_local else infer_context_window(provider.model)) or 0
    reasoning = reasoning_capability(provider.model, provider.reasoning_mode or "auto")
    return {
        "provider_id": provider.id, "provider": provider.name, "model": provider.model,
        "has_key": bool(get_provider_key(provider)),
        "base_url": provider.base_url,
        # 本地部署：llama.cpp 的 -c 才是真实档位（max_context），未配置才按 32K 兜底
        "context_window": config_window or model_max or 32768,
        "context_window_source": "manual" if config_window else ("heuristic" if model_max else "unknown"),
        "model_max": model_max,
        "thinking_effort": effort,
        "supports_reasoning": bool(reasoning.get("supported")),
        "reasoning": reasoning,
        "reasoning_mode": provider.reasoning_mode or "auto",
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


@app.get("/api/model-scheduler")
def model_scheduler(session: Session = Depends(db)):
    """模型调度器视图：Auto + 全部 agent 档案，标注可用性/冷却/窗口。

    供前端所有「选模型」入口统一渲染（侧栏下拉、run 模型切换、工作流对话框、
    composer 模型 chip）。Auto=交给 store.pick_provider：默认档优先，
    额度冷却的自动跳过（与后端执行时同一套逻辑，所见即所跑）。
    """
    import quota  # 延迟导入，与 store 同款纪律

    ensure_dual_profiles(session)
    default_profile = session.query(AgentProfile).filter_by(is_default=True).one_or_none()
    items = []
    for profile in session.query(AgentProfile).order_by(AgentProfile.id).all():
        provider = profile.provider
        cooldown = quota.status(provider.id) if provider else None
        model = (getattr(profile, "model", "") or "").strip() or (provider.model if provider else "")
        reasoning_mode = (getattr(profile, "reasoning_mode", "") or "").strip()
        if reasoning_mode in {"", "auto"}:
            reasoning_mode = (getattr(provider, "reasoning_mode", "") or "auto") if provider else "auto"
        items.append({
            "profile_id": profile.id,
            "name": profile.name,
            "model": model,
            "provider": provider.name if provider else "",
            "reasoning_mode": reasoning_mode,
            "reasoning": reasoning_capability(model, reasoning_mode),
            "workflow": profile.workflow.value if profile.workflow else "",
            "is_default": bool(default_profile and profile.id == default_profile.id),
            "context_window": (int(provider.max_context or 0) or infer_context_window(model))
                              if provider else 0,
            "has_key": bool(provider and get_provider_key(provider)),
            "enabled": bool(provider.enabled) if provider else False,
            "cooldown": {
                "kind": cooldown.get("kind", ""),
                "reason": cooldown.get("reason", ""),
                "until_text": cooldown.get("until_text", ""),
            } if cooldown else None,
            "usable": bool(provider and get_provider_key(provider)
                           and provider.enabled and not cooldown),
        })
    return {
        "default_profile_id": default_profile.id if default_profile else None,
        "current_effort": thinking_effort(session),
        "items": items,
        "cooldown_count": sum(1 for it in items if it["cooldown"]),
    }


class ExpandModelsRequest(BaseModel):
    models: list[str] = []       # 缺省 = 现场拉网关 /models
    dry_run: bool = False        # 只预览不落库


@app.post("/api/providers/{provider_id}/expand-models")
def provider_expand_models(provider_id: int, body: ExpandModelsRequest | None = None,
                           session: Session = Depends(db)):
    """网关多模型展开：一把 sk 把网关上的每个模型各建一个 agent 档案，调度器里随心切。

    幂等（按「供应商 / 模型」查重）；dry_run=true 只返回将展开哪些，不入库。
    """
    payload = body or ExpandModelsRequest()
    try:
        result = expand_provider_models(session, provider_id,
                                        models=payload.models or None,
                                        dry_run=payload.dry_run)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return result


class FetchModelsRequest(BaseModel):
    provider_id: int = 0          # 给了就用已存供应商的 base_url + key
    base_url: str = ""            # 否则用表单临时值（保存前就能拉列表）
    api_key: str = ""             # 临时 key 不落盘、不回显


@app.post("/api/providers/fetch-models")
def fetch_models(body: FetchModelsRequest, session: Session = Depends(db)):
    """拉取网关可用模型列表，供「获取模型列表」按钮回填。

    优先 provider_id（已存 key 不出库）；否则用表单临时 base_url+api_key。
    """
    base_url, api_key = str(body.base_url or "").strip(), str(body.api_key or "").strip()
    reasoning_mode = "auto"
    if body.provider_id:
        provider = session.get(Provider, body.provider_id)
        if provider is None:
            raise HTTPException(404, "供应商不存在")
        base_url = provider.base_url or base_url
        reasoning_mode = provider.reasoning_mode or "auto"
        if not api_key:
            api_key = get_provider_key(provider)
    try:
        catalog = list_remote_model_catalog(base_url, api_key)
    except LLMError as exc:
        raise HTTPException(502, str(exc)) from exc
    by_id = {str(row.get("id")): row for row in catalog if row.get("id")}
    models = sorted(by_id)
    return {"models": models, "source": "provider" if body.provider_id else "form",
            "count": len(models), "reasoning_mode": reasoning_mode,
            "capabilities": {model: reasoning_capability(model, reasoning_mode, by_id.get(model))
                             for model in models}}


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


# ---------- cc-switch 本机配置扫描 ----------
# 只读扫描：沿用 /api/providers/import-cc-switch 的解析口径（import_providers，
# dry_run 不入库），但只回来源路径与条目摘要——api_key 一律不回显，只给 has_key。
_CC_SWITCH_DIR_NAMES = ("cc-switch", ".cc-switch", "ccswitch", ".ccswitch")
_CC_SWITCH_FILE_NAMES = ("config.json", "settings.json", "providers.json",
                         "profiles.json", "cc-switch.json", "cc_switch.json")
_CC_SWITCH_MAX_BYTES = 4 * 1024 * 1024


def _cc_switch_scan_roots():
    """cc-switch 常见落盘位置：%APPDATA%\\cc-switch\\、%USERPROFILE%\\.cc-switch\\ 等。"""
    roots, seen = [], set()
    for env_name in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(env_name)
        if not base:
            continue
        for name in _CC_SWITCH_DIR_NAMES:
            roots.append(Path(base) / name)
    home = Path.home()
    for name in _CC_SWITCH_DIR_NAMES:
        roots.append(home / name)
    roots.append(home / ".config" / "cc-switch")
    unique = []
    for root in roots:
        key = str(root).lower()
        if key not in seen:
            seen.add(key)
            unique.append(root)
    return unique


def _cc_switch_scan_files():
    """把候选位置展开成实际存在的配置文件（只扫一层，不递归用户主目录）。"""
    files, seen = [], set()

    def add(path):
        try:
            if not path.is_file():
                return
        except OSError:
            return
        key = str(path).lower()
        if key not in seen:
            seen.add(key)
            files.append(path)

    for root in _cc_switch_scan_roots():
        try:
            if root.is_file():
                add(root)
                continue
            if not root.is_dir():
                continue
            for name in _CC_SWITCH_FILE_NAMES:
                add(root / name)
            for pattern in ("*.json", "*.toml"):
                for item in sorted(root.glob(pattern)):
                    add(item)
        except OSError:
            continue
    home = Path.home()
    for name in (".cc-switch.json", "cc-switch.json"):
        add(home / name)
    return files


@app.get("/api/providers/cc-switch-scan")
def providers_cc_switch_scan(session: Session = Depends(db)):
    """扫描本机 cc-switch 配置，返回可导入的供应商摘要。

    契约：{"ok": true, "sources": [路径...], "providers": [{name, base_url, model, has_key}]}。
    扫不到就空数组，绝不 500；api_key 明文永不离开后端。
    """
    sources, providers, seen = [], [], set()
    try:
        files = _cc_switch_scan_files()
    except Exception:
        files = []
    for path in files:
        sources.append(str(path))
        try:
            if path.stat().st_size > _CC_SWITCH_MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            # dry_run：只识别不入库，和 /api/providers/parse 同一条解析链。
            result = import_providers(session, text, dry_run=True)
        except Exception:
            continue                      # 单个文件解析失败不影响整体扫描
        for item in result.get("created") or []:
            key = str(item.get("api_key") or "")
            entry = {"name": str(item.get("provider") or ""),
                     "base_url": str(item.get("base_url") or ""),
                     "model": str(item.get("model") or ""),
                     # 本地端点无 Key 时解析层会填 "local" 占位，不能算真有 Key
                     "has_key": bool(key) and key != "local"}
            marker = (entry["name"], entry["base_url"], entry["model"])
            if marker in seen:
                continue
            seen.add(marker)
            providers.append(entry)
    return {"ok": True, "sources": sources, "providers": providers}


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


@app.post("/api/providers/parse")
def providers_parse(body: ProviderImportRequest, session: Session = Depends(db)):
    """只解析、不入库：把粘贴的配置识别成结构化条目，供前端回填表单复核。

    为什么要这一步（用户 2026-11-16 反馈「粘贴后没自动填充」）：
      原流程是「识别即导入 + reload」，用户看不到识别成了什么，填错也不知道。
      改成两段式：先 parse 回填 → 人确认 → 再走 /import 入库。
    """
    payload = body.config if body.config is not None else body.text
    if payload is None or (isinstance(payload, str) and not payload.strip()):
        raise HTTPException(422, "缺少待识别的配置文本")
    try:
        result = import_providers(session, payload, dry_run=True)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(422, f"JSON 解析失败：{exc}") from exc
    items = result.get("created") or []
    if not items:
        raise HTTPException(422, "没解析出任何模型配置，请确认粘贴的是 codex TOML / cc-switch JSON / 中转站配置")
    return {"items": items, "count": len(items), "skipped": result.get("skipped") or []}


# ---------- 看板与执行 ----------
@app.get("/api/board")
def board(session: Session = Depends(db)):
    return board_payload(session)


@app.get("/api/usage/cache-status")
def model_cache_status(session: Session = Depends(db)):
    from usage_accounting import live_cache_status
    return live_cache_status(session, pick_provider(session))


@app.get("/api/usage/summary")
def model_usage_summary(project_id: Optional[int] = None, run_id: Optional[int] = None,
                        start_date: Optional[str] = None, end_date: Optional[str] = None,
                        model: Optional[str] = None, provider_id: Optional[int] = None,
                        feature: Optional[str] = None, lane_id: Optional[int] = None,
                        stage: Optional[str] = None, cost_status: Optional[str] = None,
                        usage_source: Optional[str] = None, request_id: Optional[str] = None,
                        page: int = 1, page_size: int = 50, dimension_limit: int = 100,
                        detail_limit: int = 1000,
                        session: Session = Depends(db)):
    import usage_accounting
    try:
        return usage_accounting.summary(
            session, project_id, run_id, start_date=start_date, end_date=end_date,
            filters={"model": model, "provider_id": provider_id, "feature": feature,
                     "lane_id": lane_id, "stage": stage, "cost_status": cost_status,
                     "usage_source": usage_source, "request_id": request_id},
            page=page, page_size=page_size, dimension_limit=dimension_limit, detail_limit=detail_limit)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@app.get("/api/billing/connections")
def billing_connections(session: Session = Depends(db)):
    import billing
    from store import get_setting
    return {"items": [billing.public_connection(c) for c in
                     get_setting(session, billing.CONFIG, {"items": []})["items"]]}


@app.post("/api/billing/import-curl")
def billing_import_curl(body: dict, session: Session = Depends(db)):
    import billing
    try:
        return billing.import_connection(session, body.get("curl"), body.get("provider_id"))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@app.post("/api/billing/{connection_id}/sync")
def billing_sync(connection_id: str, body: dict, session: Session = Depends(db)):
    import billing
    try:
        return billing.sync(session, connection_id, body.get("start_date"), body.get("end_date"),
                            cursor=body.get("cursor"))
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None


@app.delete("/api/billing/{connection_id}")
def billing_disconnect(connection_id: str, session: Session = Depends(db)):
    import billing
    from store import get_setting, set_setting, delete_secret
    configs = get_setting(session, billing.CONFIG, {"items": []})
    if not any(c.get("id") == connection_id for c in configs["items"]):
        raise HTTPException(404, "账单连接不存在")
    set_setting(session, billing.CONFIG, {"items": [c for c in configs["items"] if c["id"] != connection_id]})
    set_setting(session, billing.DATA + ":" + connection_id, {})
    delete_secret("billing:" + connection_id)
    session.commit()
    return {"disconnected": True}


@app.post("/api/billing/{connection_id}/auto-sync")
def billing_auto_sync(connection_id: str, body: dict, session: Session = Depends(db)):
    import billing
    import billing_worker
    try:
        result = billing.configure_auto_sync(session, connection_id, body.get("enabled"),
                                             body.get("interval", 900))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if result["auto_sync_enabled"]:
        billing_worker.start()
    return result


@app.get("/api/usage/pricing")
def model_usage_pricing(session: Session = Depends(db)):
    import usage_accounting
    from store import get_setting
    return get_setting(session, usage_accounting.SETTING, {"models": []})


@app.put("/api/usage/pricing")
def set_model_usage_pricing(body: dict, session: Session = Depends(db)):
    import usage_accounting
    from store import set_setting
    try:
        config = usage_accounting.validate_prices(body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    set_setting(session, usage_accounting.SETTING, config)
    session.commit()
    return {"saved": True, "models": len(config["models"]),
            "note": "价格用于后续调用估算，不修改历史账单，不自动设置模型价格。"}


@app.get("/api/projects")
def list_projects(session: Session = Depends(db)):
    """资产集群的项目来源。不依赖是否已经有 Web/客户端任务。"""
    rows = (session.query(Project)
            .filter(Project.archived.is_(False))
            .order_by(Project.id.desc()).all())
    return {"items": [{"id": row.id, "name": row.name, "src": row.src_platform or ""}
                      for row in rows]}


@app.get("/api/projects/{project_id}/ports/{host:path}")
def project_ports(project_id: int, host: str, session: Session = Depends(db)):
    """资产下已入库的高价值端口（nmap 结果），供看板展开。"""
    import port_intel
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    rows = port_intel.load_ports(project.workspace_path or "", host)
    return {"host": host, "items": rows, "count": len(rows)}


@app.get("/api/projects/{project_id}/asset-map")
def asset_map(project_id: int, session: Session = Depends(db)):
    """SRC/众测资产集群看板：读项目工作区 recon/src/assets.json，按功能级蓝海排序。

    只展示与排序，不创建任务。点前端的 Web/客户端按钮才走现有自动挖掘入口。
    """
    import json as _json
    from pathlib import Path

    import src_recon

    with session.no_autoflush:
        project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    folder = Path(project.workspace_path or "") / "recon" / "src"
    assets_path = folder / "assets.json"
    if not assets_path.is_file():
        return {"project_id": project_id, "project": project.name,
                "ready": False, "items": [], "total": 0,
                "counts": src_recon.projection_counts([], []),
                "note": "还没有资产地图。先在该项目工作区运行 src_recon_init / 收集。"}
    try:
        data = _json.loads(assets_path.read_text(encoding="utf-8-sig"))
    except ValueError as exc:
        raise HTTPException(422, f"assets.json 无法解析：{exc}") from exc
    items = data.get("assets") if isinstance(data, dict) else []
    rules = project.rules_snapshot or {}
    rows = items if isinstance(items, list) else []
    ranked = src_recon.service_projection(rows, rules=rules, folder=folder)
    sources = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        for source in (item.get("sources") or ["unknown"]):
            key = str(source)
            sources[key] = sources.get(key, 0) + 1
    try:
        import asset_engines
        engines = asset_engines.engine_status()
    except Exception:
        engines = {"engines": [], "ready": []}
    try:
        import js_recon
        js_index = js_recon.read_index(project.workspace_path or "")
    except Exception:
        js_index = {}
    try:
        import port_intel
        port_index = port_intel.read_index(project.workspace_path or "")
    except Exception:
        port_index = {}
    try:
        import cdn_intel
        cdn_index = cdn_intel.read_index(project.workspace_path or "")
    except Exception:
        cdn_index = {}
    cdn_rows = {str(item.get("host")): item for item in (cdn_index.get("items") or [])}
    js_hosts = (js_index.get("hosts") or {}) if isinstance(js_index, dict) else {}
    for row in [member for group in ranked for member in [group] + list(group.get("children") or [])]:
        row["interfaces"] = max(int(row.get("interfaces") or row.get("interface_count") or 0),
                                int((js_hosts.get(row["asset"]) or {}).get("interfaces") or 0))
        ports_info = port_index.get(row["asset"]) or {}
        row["ports"] = int(ports_info.get("count") or 0)
        row["ports_browser"] = int(ports_info.get("browser") or 0)
        cdn_info = cdn_rows.get(row["asset"]) or {}
        row["cdn"] = cdn_info.get("status") or ""
        row["cdn_vendor"] = cdn_info.get("vendor") or ""
        if row["ports"]:
            try:
                import port_intel as _pi
                port_rows = _pi.load_ports(project.workspace_path or "", row["asset"])
                row["ports_top"] = [f"{item.get('port')}/{item.get('service') or '?'} "
                                    f"{item.get('product') or ''}".strip()
                                    for item in port_rows[:3]]
            except Exception:
                row["ports_top"] = []
    return {"project_id": project_id, "project": project.name, "ready": True,
            "target": (data or {}).get("target") if isinstance(data, dict) else "",
            "total": len(rows),
            "reviewed": (data or {}).get("reviewed") if isinstance(data, dict) else {},
            "ports": {"hosts": len(port_index),
                      "total": sum(int((v or {}).get("count") or 0) for v in port_index.values())},
            "js": {"hosts": len(js_hosts),
                   "interfaces": sum(int((v or {}).get("interfaces") or 0) for v in js_hosts.values())},
            "sources": sources,
            "engines": engines,
            "counts": src_recon.projection_counts(rows, ranked),
            "items": ranked}


class AssetMapServiceReview(BaseModel):
    mode: Literal["cached", "probe"] = "cached"
    max_hosts: int = Field(default=128, ge=1, le=128, strict=True)
    batch_offset: int = Field(default=0, ge=0, strict=True)


@app.post("/api/projects/{project_id}/asset-map/review-services")
def review_asset_map_services(project_id: int, body: AssetMapServiceReview,
                              session: Session = Depends(db)):
    """显式本地复核或有限根 URL 探测；不登记 SQL 资产、不启动任务。"""
    import src_recon
    with session.no_autoflush:
        project = session.get(Project, project_id)
        if project is None:
            raise HTTPException(404, "项目不存在")
        try:
            return src_recon.review_services(project, mode=body.mode, max_hosts=body.max_hosts,
                                            batch_offset=body.batch_offset,
                                            explicit_user_request=body.mode == "probe")
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ModuleNotFoundError as exc:
            raise HTTPException(503, "服务探测模块尚不可用，未执行探测") from exc


class AssetMapStart(BaseModel):
    host: str
    workflow: str = "web"


class AutoAgentRequest(BaseModel):
    max_iters: int = 6
    max_rounds: int = 4
    auto_toolchain: bool = True
    # 2026-12-19：分场景 Burp 策略覆盖。auto 按资产类型/链判断；always 强制拉；off 强制不拉。
    burp_mode: Optional[str] = None


@app.post("/api/projects/{project_id}/asset-map/start")
def start_from_asset_map(project_id: int, body: AssetMapStart, session: Session = Depends(db)):
    """从资产集群启动一条自动渗透。只创建并启动这一条，不批量开跑。"""
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    workflow = body.workflow if body.workflow in {"web", "desktop"} else "web"
    host = (body.host or "").strip().lower()
    if not host:
        raise HTTPException(422, "缺少资产主机")
    import src_recon
    rules = project.rules_snapshot or {}
    from auth_context import authorization_expired, authorization_inactive
    if authorization_expired(rules) or authorization_inactive(rules):
        raise HTTPException(409, "项目授权已过期或未生效")
    records = [rules] + [rules.get(k) or {} for k in ("authorization", "scope", "src_rules")]
    if any(r.get("authorized") is False or r.get("legal_clearance") is False
           for r in records if isinstance(r, dict)):
        raise HTTPException(409, "项目授权已撤销")
    # 与只读探测同一套撤销口径：显式撤销标记或撤销状态一律拒绝开跑，
    # 不能只靠 authorized/legal_clearance 两个布尔。
    withdrawn = {"withdrawn", "revoked", "inactive", "expired", "cancelled", "denied", "撤销", "已撤销"}
    for record in records:
        if not isinstance(record, dict):
            continue
        if any(record.get(key) is True for key in (
                "authorization_revoked", "authorization_withdrawn", "revoked", "withdrawn",
                "authorization_inactive")):
            raise HTTPException(409, "项目授权已撤销")
        if any(str(record.get(key) or "").lower() in withdrawn
               for key in ("authorization_status", "status")):
            raise HTTPException(409, "项目授权已撤销")
    if not src_recon.host_in_rules(host, rules):
        raise HTTPException(409, f"{host} 不在该项目 SRC 资产范围内，不能启动")
    folder = Path(project.workspace_path or "") / "recon" / "src"
    import json as _json
    try:
        source_data = _json.loads((folder / "assets.json").read_text(encoding="utf-8-sig"))
        if not isinstance(source_data, dict) or not isinstance(source_data.get("assets"), list):
            raise ValueError("无效资产地图")
        source_items = source_data["assets"]
    except (ValueError, OSError):
        raise HTTPException(409, "资产地图不可读，不能启动") from None
    if not any(isinstance(item, dict) and src_recon._host(item) == host for item in source_items):
        raise HTTPException(409, "主机未收录，不能从地图启动")
    asset = next((item for item in project.assets
                  if (item.name or "").lower() == host and item.state == AssetState.in_scope), None)
    if asset is None:
        from store import import_assets
        import_assets(session, project, [{"name": host, "in_scope": True, "kind": "host", "source": "asset-map"}])
        session.commit()
        session.refresh(project)
        asset = next((item for item in project.assets if (item.name or "").lower() == host), None)
    if asset is None:
        raise HTTPException(409, "资产未能登记到授权清单")
    from authz import create_run_for_target
    run = create_run_for_target(session, project, asset, workflow, "资产集群")
    # auto_agent 定义在本函数之后，调用时按名字取，避免模块加载阶段找不到。
    return globals()["auto_agent"](run.id, AutoAgentRequest(), session)


@app.get("/api/runs/{run_id}")
def read_run(run_id: int, event_limit: int = 200, light: bool = False,
             session: Session = Depends(db)):
    # 只加载本接口真正读取的列；run_detail 本身也改为按 run_id 有界查询。
    # 旧实现会在这里对 run.events 触发全量惰性加载，是任务页刷新 20 秒的主因。
    run = (session.query(Run)
           .options(load_only(Run.id, Run.project_id, Run.asset_id, Run.workflow,
                              Run.status, Run.phase, Run.progress, Run.login_gate,
                              Run.authorized, Run.authorized_at, Run.source_ref,
                              Run.auto_approve, Run.event_seq, Run.budget_used,
                              Run.budget_limit, Run.frozen_profile, Run.resumed_from_id))
           .filter(Run.id == run_id).one_or_none())
    if run is None:
        raise HTTPException(404, "执行记录不存在")
    detail = run_detail(session, run, event_limit=event_limit)
    if light:
        detail["progress"] = _light_run_progress(detail.get("progress"))
        detail["light"] = True
        # Context accounting now uses bounded indexed queries, so the polling
        # path can keep the context ring accurate without scanning run history.
        provider = pick_run_provider(session, run)
        detail["context"] = context_meter.run_usage(session, run, provider)
        detail["context"]["light"] = True
    else:
        provider = pick_run_provider(session, run)
        # 与全局对话共用同一套口径：窗口不钳制；用量优先取最近一次真实调用的 usage，
        # 不再把 budget_used（累计消耗，计费口径）当成上下文占用（旧逻辑会虚高十几倍）。
        detail["context"] = context_meter.run_usage(session, run, provider)
    return detail


def _light_run_progress(progress):
    """轻量轮询只保留控制面字段，避免把大体积进度历史反复序列化到前端。"""
    if not isinstance(progress, dict):
        return {}
    keep = (
        "model_checkpoint", "auto_hold", "note", "login_flow_id",
        "login_turn_result", "visual_model_allowed", "visual_pointer_allowed",
        "chains", "efficiency", "auto_dispatch_count", "auto_dispatch_at",
        "agent_experience_note_seq",
    )
    return {key: progress[key] for key in keep if key in progress}


def _login_read_run(session, run_id):
    """Read-only grant/scope checks; never use tool/browser dispatch for status."""
    from auth_context import authorization_expired, authorization_inactive
    with session.no_autoflush:
        run = get_run(session, run_id)
        if run.trashed_at is not None:
            raise HTTPException(404, "执行记录不存在")
        project, asset = run.project, run.asset
        rules = project.rules_snapshot if project is not None else {}
        if (project is None or asset is None or run.authorized is not True
                or asset.state is not AssetState.in_scope
                or authorization_expired(rules) or authorization_inactive(rules)):
            raise HTTPException(409, "任务未获有效范围授权")
        return run


@app.get("/api/runs/{run_id}/login-status")
def read_login_status(run_id: int, session: Session = Depends(db)):
    with session.no_autoflush:
        return login_metrics.login_status(_login_read_run(session, run_id))


@app.get("/api/runs/{run_id}/login-metrics")
def read_login_metrics(run_id: int, session: Session = Depends(db)):
    return login_metrics.login_metrics(session, _login_read_run(session, run_id))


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


class PurgeBatchRequest(BaseModel):
    ids: list = Field(default_factory=list)


@app.post("/api/trash/purge-batch")
def purge_batch(body: PurgeBatchRequest, session: Session = Depends(db)):
    """批量彻底删除废纸篓记录：勾选后一次调用，避免删一个退一次。"""
    ids = body.ids or []
    if not isinstance(ids, list) or not ids:
        raise HTTPException(400, "ids 不能为空")
    ok, failed = [], []
    for raw in ids[:200]:
        try:
            rid = int(raw)
        except (TypeError, ValueError):
            failed.append({"id": raw, "reason": "无效 ID"})
            continue
        run = session.get(Run, rid)
        if run is None:
            failed.append({"id": rid, "reason": "记录不存在"})
            continue
        if run.trashed_at is None:
            failed.append({"id": rid, "reason": "不在废纸篓中"})
            continue
        try:
            purge_run(session, run)
            ok.append(rid)
        except Exception as exc:
            failed.append({"id": rid, "reason": str(exc)[:120]})
    session.commit()
    return {"purged": ok, "failed": failed}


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
    import engine
    run = get_run(session, run_id)
    try:
        if body.action == "pause":
            pause_run(session, run)
            result = {"status": run.status.value, "event_seq": run.event_seq}
        elif body.action == "resume":
            if engine._model_hold_active(run):
                raise ValueError("模型策略/权限/能力阻塞尚未解除，请先修正任务条件；不会自动换线或清除闸门")
            if (run.progress or {}).get("auto_hold") in {"agent_group_wait", "agent_group_complete"}:
                raise ValueError("该任务等待组执行恢复，请使用组并发启动入口")
            if (run.progress or {}).get("auto_hold"):
                _prog = dict(run.progress)
                if _prog.get("auto_hold") == executor.BUDGET_HOLD:
                    # 兼容旧版本的累计预算暂停标记。累计 token/时长不再是
                    # 任务停止条件，resume 只清理旧标记并从已落盘状态继续。
                    _prog.pop("cumulative_token_cap", None)
                    _prog.pop("cumulative_hours_cap", None)
                _prog.pop("auto_hold", None)
                run.progress = _prog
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
        pause_run(session, run)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    session.commit()
    return {"status": run.status.value, "event_seq": run.event_seq}


@app.post("/api/runs/{run_id}/resume")
def resume(run_id: int, session: Session = Depends(db)):
    import engine
    run = get_run(session, run_id)
    if engine._model_hold_active(run):
        raise HTTPException(409, "模型策略/权限/能力阻塞尚未解除")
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


class ReopenRequest(BaseModel):
    chain: str
    reason: str = ""


@app.post("/api/runs/{run_id}/coverage/reopen")
def reopen_coverage(run_id: int, body: ReopenRequest, session: Session = Depends(db)):
    """人工重开一条已 MISS 的链：换角度复测的入口。

    为什么需要（2026-11-17）：组并发里某条链被别的组记 MISS 后，新组一启动就
    命中终态判定、0 回合收兵，调度层看起来像「跑了但没结果」。现在把「重开」
    做成显式动作：链回到 VERIFYING + 落一条带理由的证据，组才会真正执行。
    """
    run = get_run(session, run_id)
    chain = (body.chain or "").strip()
    if chain not in chains(session):
        raise HTTPException(409, f"未知的覆盖链：{chain}")
    from datetime import datetime as _dt, timezone as _tz
    stamp = _dt.now(_tz.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    evidence = f"人工重开 {stamp}：{body.reason.strip() or '换角度复测'}"
    try:
        update_coverage(session, run, chain, "VERIFYING", evidence, manual=True)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    append_event(session, run, "reasoning", "manual", {
        "thought": f"人工重开覆盖链 {chain}：{body.reason.strip() or '换角度复测'}",
    }, allow_paused=True)
    session.commit()
    return {"event_seq": run.event_seq, "chain": chain, "state": "VERIFYING"}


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


RUN_CHAT_TOOLS = ("browser_status", "browser_open", "browser_eval", "browser_inject",
                   "browser_screenshot", "browser_type_credential", "js_extract",
                   "takeover_request", "takeover_status", "login_confirm",
                   "browser_clear_site_data", "browser_observe", "browser_click",
                   "browser_drag", "challenge_confirm")


def _run_chat_specs():
    import tools as _tools
    return [_tools.TOOLS[name]["spec"] for name in RUN_CHAT_TOOLS if name in _tools.TOOLS]


@app.post("/api/runs/{run_id}/browser-reset/authorize")
def authorize_browser_reset(run_id: int, body: dict, session: Session = Depends(db)):
    """一次性站点清理许可，独立于扫描 scope；不执行任何浏览器操作。"""
    import browser
    import tools
    from datetime import datetime, timedelta, timezone
    run = get_run(session, run_id)
    try:
        tools.assert_authorized(run)
    except tools.ToolError as exc:
        raise HTTPException(409, str(exc)) from exc
    domain = str(body.get("domain") or "").lower().strip()
    if (not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain)
            or domain.count(".") < 1):
        raise HTTPException(422, "清理域名无效")
    asset_host = (urlparse("//" + run.asset.name).hostname or "").lower()
    if not (asset_host == domain or asset_host.endswith("." + domain)):
        raise HTTPException(409, "只能授权清理当前任务所属站点")
    origins = body.get("origins")
    if not isinstance(origins, list) or not origins or len(origins) > 10:
        raise HTTPException(422, "需指定站点 origin")
    for origin in origins:
        p = urlparse(str(origin))
        if (p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password
                or p.path or p.query or p.fragment
                or not (p.hostname == domain or p.hostname.endswith("." + domain))):
            raise HTTPException(422, "origin 必须属于清理站点且不得包含路径")
    conversation = f"run:{run.id}"
    bound = browser.conversation_target(conversation)
    if not bound:
        raise HTTPException(409, "任务没有有效标签绑定")
    gate = dict(run.login_gate or {})
    gate["reset_permit"] = {"domain": domain, "origins": list(dict.fromkeys(origins)),
                            "conversation": conversation, "slot": bound["slot"],
                            "target_id": bound["target"], "used": False,
                            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()}
    run.login_gate = gate
    append_event(session, run, "browser_reset", "authorized",
                 {"domain": domain, "origins": origins, "slot": bound["slot"]},
                 allow_paused=True)
    session.commit()
    return {"ok": True, "permit": gate["reset_permit"],
            "note": "仅发放一次性清理许可，不扩大扫描范围，尚未清理；"
                    "用户必须明确同意清理当前站点，模型不能自行授权"}


class VisualPolicyRequest(BaseModel):
    enabled: bool
    allow_pointer: bool = False


class SessionAdoptionRequest(BaseModel):
    """User-only adoption request with an explicit local browser binding."""
    content: str
    conversation: str
    slot: str
    target_id: str
    url: str
    account_alias: str = ""
    retire_challenge_id: str = ""

    class Config:
        """Reject unrecognized fields instead of accepting spoofed authority."""
        extra = "forbid"


def _user_session_adoption(session, run, content, **binding):
    """Adopt a current session exclusively from actual user HTTP content.

    Args:
        session: Caller's database session.
        run: Authorized run receiving the user command.
        content: Original user HTTP body text.
        binding: Optional exact server-side binding correction fields.
    """
    import takeover
    import login_notify
    if takeover.parse_session_adoption(content) is None:
        return None
    try:
        result = takeover.adopt_user_session(
            session, run, content, conversation=binding.pop("conversation", f"run:{run.id}"),
            **binding)
        session.commit()
        return result
    except takeover.TakeoverError as exc:
        session.rollback()
        code = str(exc) if str(exc) in takeover.SESSION_REASONS else "evidence_invalid"
        raise HTTPException(409, {"reason_code": code,
                                 "message": login_notify.REASON_LABELS[code],
                                 "corrective_api": f"/api/runs/{run.id}/session-adoption"}) from None
    except Exception:
        session.rollback()
        raise HTTPException(409, {"reason_code": "evidence_invalid",
                                 "message": "会话采纳未完成，未签发票据"}) from None


@app.post("/api/runs/{run_id}/session-adoption")
def session_adoption(run_id: int, body: SessionAdoptionRequest, session: Session = Depends(db)):
    """Correct user adoption with exact binding and no browser/site actions.

    Args:
        run_id: Target run identifier.
        body: User command and explicit binding correction.
        session: Request-scoped database session.
    """
    import takeover
    if takeover.parse_session_adoption(body.content) is None:
        raise HTTPException(422, {"reason_code": "invalid_input"})
    result = _user_session_adoption(
        session, get_run(session, run_id), body.content,
        conversation=body.conversation, slot=body.slot, target_id=body.target_id,
        url=body.url, account_alias=body.account_alias,
        retire_challenge_id=body.retire_challenge_id)
    return result


@app.post("/api/runs/{run_id}/visual-policy")
def set_visual_policy(run_id: int, body: VisualPolicyRequest, session: Session = Depends(db)):
    """本机用户明确授权当前 run 的页面截图发送给配置的模型；模型不能自授权。"""
    import tools as _tools
    import visual_browser

    run = get_run(session, run_id)
    try:
        _tools.assert_authorized(run)
    except _tools.ToolError as exc:
        raise HTTPException(409, str(exc)) from exc
    with visual_browser.policy_guard(run.id):
        session.refresh(run, attribute_names=["progress"])
        allowed = body.enabled and body.allow_pointer
        run.progress = {**(run.progress or {}), "visual_model_allowed": body.enabled,
                        "visual_pointer_allowed": allowed}
        visual_browser.invalidate(run.id, pointer=True)
        append_event(session, run, "visual_policy", run.phase or "",
                     {"enabled": body.enabled, "allow_pointer": allowed,
                      "note": "本机用户授权发送当前页面图像" if body.enabled else "停止发送页面图像"},
                     allow_paused=True)
        session.commit()
    return {"run_id": run.id, "visual_model_allowed": body.enabled,
            "visual_pointer_allowed": allowed,
            "note": "仅本机用户通过此接口明确同意发送当前页面图像及指针操作；"
                    "工具参数和聊天文本不能授予许可，不得发送密码、验证码或 Cookie"}


def _retire_visual_messages(pending):
    """已发送的页面图像只用于一次模型请求，历史保留元数据而不累积像素。"""
    for message in pending:
        message["content"] = [
            part for part in message.get("content", [])
            if isinstance(part, dict) and part.get("type") == "text"]
        message["content"].append({
            "type": "text", "text": "历史截图，像素已移除；需要操作时重新 browser_observe。"})
    pending.clear()


def _visual_budget_available(messages, visual):
    """限制初始附件及临时观察图的合计编码大小，避免将大图堆进模型请求。"""
    total = 0
    for message in [*messages, visual]:
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if isinstance(part, dict) and part.get("type") == "image_url":
                url = (part.get("image_url") or {}).get("url") or ""
                if isinstance(url, str):
                    total += len(url)
    return total <= 12 * 1024 * 1024


_LOGIN_MODEL_OUTCOMES = {
    kind: "model_blocked" if kind in {"policy", "capability", "permission"} else "flow_failed"
    for kind in ("policy", "capability", "permission", "auth", "hard_quota",
                 "rate", "upstream", "timeout", "transport", "unknown")
}
_LOGIN_FAILURE_OUTCOMES = {"tool_failure", "model_blocked", "flow_failed", "not_authenticated"}
_LOGIN_TERMINAL_OUTCOMES = _LOGIN_FAILURE_OUTCOMES | {"authenticated", "expired", "skipped"}


def _begin_login_flow(session, run, content):
    """Assign correlation before gate/outbox writes; ordinary followups reuse it.

    The caller owns the transaction. Explicit retry intent is also preserved
    when the supervisor is entered directly, not just via the chat endpoint.
    """
    import takeover
    import uuid

    progress = dict(run.progress or {})
    flow_id = progress.get("login_flow_id")
    gate = dict(run.login_gate or {})
    current = takeover.gate_status(run)
    valid = (current.get("status") == "issued" and current.get("blocked") is False
             and current.get("auth_confirmed") is True)
    previous = progress.get("login_turn_result")
    previous = previous if isinstance(previous, dict) else {}
    terminal = (previous.get("flowid") == flow_id
                and previous.get("outcome") in _LOGIN_TERMINAL_OUTCOMES)
    terminal = terminal or gate.get("status") in {"expired", "failed", "skipped"}
    if gate.get("status") == "issued" and not valid:
        terminal = True
    intent = isinstance(content, str) and re.search(
        r"灰度|强制.{0,8}登录|重新登录|重试(?:.{0,12}(?:登录|凭据))?|"
        r"(?:更换|换用|新)(?:账号|凭据)|"
        r"\b(?:grayscale|force[- ]?login|retry|log\s*in\s*again|"
        r"new\s+credentials?|(?:switch|change|new)\s+account)\b",
        content, re.I)
    if not flow_id or (intent and terminal and not valid):
        flow_id = uuid.uuid4().hex
        progress["login_flow_id"] = flow_id
        progress.pop("login_turn_result", None)
        run.progress = progress
    return flow_id


def _login_origin(value):
    """Public HTTP(S) origin only: no userinfo, paths, queries or fragments."""
    import login_notify
    try:
        parsed = urlsplit(value if isinstance(value, str) else "")
        host = login_notify._hostname(value)
        if parsed.scheme not in {"http", "https"} or not host or host == "[redacted]":
            return ""
        port = parsed.port
        host = "[" + host + "]" if ":" in host else host
        return f"{parsed.scheme}://{host}" + (f":{port}" if port is not None else "")
    except (ValueError, TypeError):
        return ""


def _login_selector(value):
    """Keep ordinary/custom CSS, never credential literals in attribute values."""
    if not isinstance(value, str) or len(value) > 500:
        return ""
    if (re.search(r"[\x00-\x1f\x7f]|://|@|\d{4,}", value)
            or re.search(r"(?i)\[\s*(?:value|data-[\w-]*(?:token|secret|code|password))\s*=", value)
            or re.search(r"(?i)(?:password|passwd|cookie|secret|token|密码|验证码)\s*[:=]", value)
            or authz.redact_secrets(value) != value):
        return ""
    return value


def _login_tool_failure(result):
    """Only exact fixed reasons/messages may cross this supervisor boundary."""
    import login_notify
    import visual_browser

    for key in ("reason_code", "error_code"):
        code = result.get(key)
        if isinstance(code, str) and code in login_notify.REASONS - {"", "unknown"}:
            return code, login_notify.REASON_LABELS[code]
    error = result.get("error")
    import takeover
    if isinstance(error, str) and error in takeover.SESSION_REASONS:
        return error, login_notify.REASON_LABELS[error]
    reasons = {
        "Capture/input blocked by a visible populated sensitive field": "privacy",
        "Page privacy check is unavailable": "privacy",
        "Screenshot forwarding requires explicit visual=true opt-in": "permission",
        "Screenshot forwarding requires server-recorded user consent": "permission",
        "Pointer action requires explicit server-recorded visual pointer permission": "permission",
        "Visual observation unavailable; capture a new observation": "expired_observation",
        "Browser operation timed out": "timeout",
        "Capture expired before it could be registered": "expired_observation",
    }
    fixed = {
        "本轮调用数超限，请根据已回传结果分步调用",
        "Visual browser operation refused or failed; capture a new observation",
        "图像请求大小超限",
    } | set(visual_browser._SAFE_CAPTURE_ERRORS) | set(reasons)
    if isinstance(error, str) and error in fixed:
        return reasons.get(error, "fill_failed"), error
    return "fill_failed", "登录工具未完成；请检查页面和授权后重试。"


def _set_login_turn_result(run, outcome, kind="login", errorcode="", *, persist=True):
    """Safe per-turn state, also kept locally across rollback/refresh failures."""
    import login_notify
    context = getattr(run, "_login_turn_context", None)
    if context is None:
        return
    old = context["result"]
    # A later successful observation must not hide an earlier execution failure.
    if old["outcome"] in _LOGIN_FAILURE_OUTCOMES and outcome not in _LOGIN_FAILURE_OUTCOMES:
        return
    result = {
        "flowid": context["flowid"],
        "kind": kind if isinstance(kind, str) and kind in login_notify.KINDS else "login",
        "outcome": outcome if outcome in login_notify.OUTCOMES else "flow_failed",
        "errorcode": errorcode if isinstance(errorcode, str) and errorcode in (
            login_notify.REASONS | set(_LOGIN_MODEL_OUTCOMES)) else "fill_failed",
    }
    context["result"] = result
    if persist:
        run.progress = {**(run.progress or {}), "login_turn_result": result}


def _enqueue_login_turn_result(session, run, outcome, challenge_id="", kind="login", reason=""):
    """Best-effort transactional enqueue only, never delivery or raw diagnostics."""
    import takeover
    context = getattr(run, "_login_turn_context", None)
    key = (challenge_id, outcome)
    if context is not None and key in context["notices"]:
        return
    try:
        # Match the outbox identity before invoking the hook, including notices
        # already queued by takeover or the shared model-failure checkpoint.
        import hashlib
        import login_notify
        identity = f"{run.id}\0{challenge_id}\0{outcome}"
        flow_id = (run.progress or {}).get("login_flow_id")
        if (not challenge_id and isinstance(flow_id, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", flow_id)):
            identity += "\0flow:" + hashlib.sha256(flow_id.encode()).hexdigest()
        notice_id = login_notify.PREFIX + hashlib.sha256(identity.encode()).hexdigest()
        if session.get(Setting, notice_id) is not None:
            if context is not None:
                context["notices"].add(key)
            return
        # enqueue owns its savepoint/SQLite BEGIN; an outer first SAVEPOINT in
        # legacy SQLite mode would otherwise survive the caller's rollback.
        result = takeover.notify_flow_result(
            session, run, outcome, challenge_id=challenge_id, kind=kind, reason_code=reason)
        if (context is not None and isinstance(result, dict)
                and result.get("status") in {"pending", "sent", "failed", "sending", "superseded"}):
            context["notices"].add(key)
    except Exception:
        pass  # outbox failure never substitutes for a login/tool/model outcome


def _finish_login_turn(session, run, context):
    import takeover
    from datetime import datetime, timezone
    from models import TakeoverRequest

    if context.get("checkpoint_persisted") is False:
        return  # no fake persisted result after the verified checkpoint hook failed
    session.refresh(run, attribute_names=["login_gate", "progress"])
    gate = dict(run.login_gate or {})
    if not gate.get("required"):
        return
    current = takeover.gate_status(run)
    challenge_id = gate.get("challenge_id") or ""
    row = (session.query(TakeoverRequest).filter_by(
        run_id=run.id, challenge_id=challenge_id)
        .populate_existing().order_by(TakeoverRequest.id.desc()).first()
        if challenge_id else None)
    expires = row.expires_at if row else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    expired = expires is not None and expires <= datetime.now(timezone.utc)
    ticket_expires = takeover._parse_dt(gate.get("expires_at"))
    ticket_expired = (gate.get("status") == "issued" and ticket_expires is not None
                      and ticket_expires <= datetime.now(timezone.utc))
    turn = context["result"]
    kind, reason = turn["kind"], turn["errorcode"]
    if turn["outcome"] in _LOGIN_FAILURE_OUTCOMES:
        outcome = turn["outcome"]
        if outcome in {"model_blocked", "flow_failed"}:
            challenge_id = ""  # same flow identity as engine.record_model_failure
            reason = outcome
    elif (current.get("status") == "issued" and current.get("blocked") is False
          and current.get("auth_confirmed") is True):
        outcome, reason = "authenticated", ""
    elif (row is not None and row.status == "waiting" and not expired
          and gate.get("status") == "waiting" and gate.get("challenge_id") == row.challenge_id
          and gate.get("auth_confirmed") is not True):
        outcome, kind, reason = "waiting_human", row.kind, ""
    elif (row is not None and row.status == "done" and gate.get("status") == "verifying"):
        outcome, kind, reason = "verification_submitted", row.kind, ""
    elif ((gate.get("challenge_confirmation") or {}).get("challenge_id") == challenge_id
          and (gate.get("challenge_confirmation") or {}).get("passed") is False):
        outcome, reason = "not_authenticated", "not_authenticated"
    elif (expired or ticket_expired or (row is not None and row.status == "expired")
          or gate.get("status") == "expired"):
        outcome, reason = "expired", "timeout"
    else:
        outcome, reason = "flow_failed", "flow_failed"
    _set_login_turn_result(run, outcome, kind,
                           turn["errorcode"] if turn["outcome"] in _LOGIN_FAILURE_OUTCOMES else reason)
    _enqueue_login_turn_result(session, run, outcome, challenge_id, kind, reason)
    session.commit()


def _record_login_timing(session, run, stage, started, ok, kind="interactive", **metadata):
    """Best-effort timing on a clean transaction, never a business/model failure."""
    try:
        # Do not flush/commit or roll back pending gate/evidence/approval edits.
        if session.new or session.dirty or session.deleted:
            return False
        payload = login_metrics.record_timing(
            session, run, stage, started, ok, kind=kind, **metadata)
        if payload is None:
            return False
        session.commit()
        return True
    except Exception:
        try:
            session.rollback()
        except Exception:
            pass
        return False  # no diagnostics from timing exceptions may escape


def _run_chat_with_tools(session, run, provider, content, attachment_ids, *, flow_started=False):
    if login_metrics.is_status_only(content, attachment_ids):
        snapshot = read_login_status(run.id, session=session)
        return login_metrics.status_reply(snapshot), [], [], {"login_status": snapshot}
    # Login timing spans share perf_counter's high-resolution monotonic clock.
    turn_started = time.perf_counter()
    run_id = run.id
    with _login_turn_lock:
        if run_id in _login_turns:
            raise HTTPException(409, "当前任务已有登录工具回合正在执行")
        _login_turns.add(run_id)
    try:
        session.refresh(run, attribute_names=["progress", "login_gate"])
        # chat already assigned correlation before gate/outbox writes; rotating
        # it twice would detach those notices from the supervisor's turn.
        flow_id = _begin_login_flow(session, run, "" if flow_started else content)
        run._login_turn_context = {
            "flowid": flow_id, "result": {"flowid": flow_id, "kind": "login",
                                        "outcome": "started", "errorcode": ""},
            "notices": set(), "checkpoint_persisted": None}
        run.progress = {**(run.progress or {}),
                        "login_turn_result": dict(run._login_turn_context["result"])}
        session.commit()
        return _run_chat_with_tools_inner(session, run, provider, content, attachment_ids)
    except Exception:
        context = getattr(run, "_login_turn_context", None)
        if context is not None and context["result"]["outcome"] not in _LOGIN_FAILURE_OUTCOMES:
            _set_login_turn_result(run, "flow_failed", context["result"]["kind"],
                                   errorcode="flow_failed", persist=False)
        raise
    finally:
        import visual_browser
        try:
            visual_browser.invalidate(run_id, pointer=True)
            context = getattr(run, "_login_turn_context", None)
            if context is not None:
                _finish_login_turn(session, run, context)
                if context.get("checkpoint_persisted") is not False:
                    _record_login_timing(
                        session, run, "turn_total", turn_started,
                        context["result"]["outcome"] not in _LOGIN_FAILURE_OUTCOMES,
                        kind="complete_flow", reason_code=context["result"]["errorcode"])
        except Exception:
            try:
                session.rollback()
            except Exception:
                pass
        finally:
            run.__dict__.pop("_login_turn_context", None)
            with _login_turn_lock:
                _login_turns.discard(run_id)


def _run_chat_with_tools_inner(session, run, provider, content, attachment_ids):
    """运行页 Agent 对话：允许直接调用浏览器工具，结果落 run 事件。"""
    import json as _json
    import engine
    import tools as _tools
    import chat_actions
    import visual_browser
    import login_notify

    messages = chat_messages(run, content, attachment_ids, session)
    messages.insert(1, {"role": "system", "content":
                        "本轮你还可以直接调用浏览器工具（browser_open / browser_screenshot / "
                        "browser_type_credential / browser_eval / js_extract / browser_observe / "
                        "browser_click / browser_drag）和登录接管工具"
                        "（takeover_request / takeover_status / challenge_confirm / login_confirm）。要执行就调用，不要只回复“需要平台接口”。"
                        "用户已经给出明确动作时直接执行，不要要求二次确认；只有页面状态/selector 未知才先探查。"
                        "遇到短信/2FA 验证码时：先用 browser_eval 确认验证码输入框与提交按钮的 CSS selector，"
                        "再调用 takeover_request（focus_selector=输入框, submit_selector=提交按钮, notify=true）。"
                        "notify=true 就是发钉钉/飞书通知，验证码由钉钉 Stream 回填，不需要你在对话里搬运；"
                        "状态只有 waiting/done/skipped，不要重复建 challenge，超时后用 takeover_status 查询。"
                        "视觉功能经用户授权后，browser_observe(visual=true)将当前视口像素送入下一次模型请求；"
                        "普通browser_screenshot只留证，不代表你看到图片。"
                        "browser_observe应单独调用或放在该批最后；接收图像后再调用点击/拖拽。"
                        "browser_click/browser_drag必须引用最新observation_id，坐标按整张视口图归一化到[0,1)，"
                        "每次动作后重新观察；页面/滚动/缩放改变或超过90秒则拒绝旧图。"
                        "用户授权尝试可见挑战时，只做普通页面交互、有限尝试；不提取隐藏答案、不改写验证状态。"
                        "看不清、模型不支持图像或尝试失败就交给人工，不盲猜、不反复刷新挑战。"
                        "视觉挑战若需试验，先创建真实接管记录(wait_seconds=0)，再观察和普通交互，"
                        "操作后必须再 browser_observe，使用本次挑战创建后的观察截图引用"
                        "调用 challenge_confirm(passed=实际结果)确认挑战结果；"
                        "普通browser_screenshot可留档，但没有可信捕获时刻时不能用于挑战确认。"
                        "挑战通过不等于登录成功。所有结果由平台发送钉钉。"
                        "默认复用当前会话，不为了演示清Cookie或注销；灰度强制登录需用户明确授权。"
                        "昵称/账号映射不是验证码，绝不创建other等待身份核验；用identity_check指引会话确认。"
                        "当前会话采用只有用户HTTP路由授权，模型工具参数origin=user不能授权。"})
    specs = _run_chat_specs()
    conversation = f"run:{run.id}"
    steps, notes, browser_state = [], [], {}
    visual_pending = []
    visual_ids = []
    # 经验仅作为方法下发：动作必须由模型发出工具调用，不再由平台预先代开页面。
    import browser
    import vault
    handles = [{"alias": r.alias, "family": r.family, "slot": r.slot}
               for r in vault.visible_credentials(session, run.project_id)]
    bound = browser.conversation_target(conversation)
    if isinstance(bound, dict):
        bound = {"slot": bound.get("slot") if bound.get("slot") in {"A", "B"} else "",
                 "target": login_notify._label(bound.get("target"), 128),
                 "title": login_notify._label(bound.get("title")),
                 "url": _login_origin(bound.get("url"))}
    from models import TakeoverRequest
    pending_row = (session.query(TakeoverRequest).filter_by(run_id=run.id)
                   .order_by(TakeoverRequest.id.desc()).first())
    pending = ({"id": pending_row.id, "status": pending_row.status,
                "kind": pending_row.kind,
                "challenge_id": pending_row.challenge_id,
                "slot": pending_row.slot, "conversation": pending_row.conversation,
                "focus_selector": _login_selector(pending_row.focus_selector),
                "submit_selector": _login_selector(pending_row.submit_selector)}
               if pending_row else {})
    practice = (
        "【已实测的登录方法，不是当前页面事实】\n"
        "1. 用 browser_open(url,slot) 打开当前任务页面；如果已经有绑定，先 browser_eval 读取可见DOM。"
        "所有操作使用同一conversation/slot；alias=baidu.A是凭据别名，不是域名。\n"
        "2. 百度主页登录入口曾为 #s-top-loginbtn；密码表单曾为 input[name=userName]、input[type=password]。"
        "TANGRAM__PSP_数字__ 前缀会变化，必须读当前页面再选选择器，不读value/Cookie。\n"
        "3. 调用 browser_type_credential(alias=baidu.A,username_selector=实际选择器,password_selector=实际选择器,slot=A)。"
        "检查协议勾选项（之前为 input[name=isAgree]），确认后点击当前登录按钮。\n"
        "4. 二次验证曾出现 #goToVerify，点击后会自动发短信。曾有 #passAuthVcode 输入框和 #passAuthSubmitCode div按钮。"
        "当前DOM为准；已发送则不重复发，不猜验证码、不绕过安全检查。\n"
        "5. takeover_request(kind=sms,focus_selector=实际输入框,submit_selector=实际提交按钮,"
        "notify=true,wait_seconds=180,ttl_seconds=600)。用户群内@探途只发6位码，Stream填码并点按钮。"
        "只建一次；waiting时停在当前页，后续查同一takeover_status，不重新导航。\n"
        "6. done只表示已回填/提交，不等于登录成功；再browser_eval确认可见用户标识、登录按钮消失、"
        "验证码弹窗关闭且无错误，然后browser_screenshot(label=login-confirm,phase=single)留证。"
        "用返回的evidence_ref调用login_confirm(authenticated=真实结果,account_alias=预期账号,"
        "observations=当前账号和界面依据,evidence_refs=[截图引用],challenge_id=当前挑战)。"
        "密码直接登录没有challenge_id也可以确认。只有login_confirm成功才能发票据；"
        "验证码拒绝/过期必须确认失败并报告，不无限重试。\n"
        "如已有登录态，先确认账号，不能把浏览器槽位A当成凭据A。"
        "不要为账号昵称映射创建takeover_request；用户可以发送复用当前登录会话，"
        "或通过session-adoption API明确采纳。采纳不是凭据验证，之后只用新browser_observe留证再确认。"
        "原生函数调用才是执行；不要只描述下一步或声称没有工具。工具schema参数是expression而不是script。\n"
        "如用户要求清理登录缓存，先调用browser_clear_site_data(domain=许可域名,"
        "origins=许可origin列表,confirm=true,slot=当前槽位)。只清站点Cookie及站点缓存，"
        "不清全局HTTP缓存；一次性reset_permit由平台授予，不得重复清理。"
        "成功后browser_open重新加载同一页面并确认未登录，再自行填写凭据重试。\n"
        "【本机当前可见凭据句柄】" + _json.dumps(handles, ensure_ascii=False)
        + "\n【当前标签绑定】" + _json.dumps(bound, ensure_ascii=False)
        + "\n【任务登录闸门】" + _json.dumps({
            k: v for k, v in (run.login_gate or {}).items()
            if k in {"required", "status", "slot", "conversation", "challenge_id",
                     "auth_confirmed", "expected_account_alias", "account_alias"}},
            ensure_ascii=False)
        + "\n【最近接管请求真实状态】" + _json.dumps(pending, ensure_ascii=False))
    practice += ("\n【本任务视觉图像授权】"
                 + _json.dumps({"enabled": (run.progress or {}).get("visual_model_allowed") is True},
                               ensure_ascii=False)
                 + "；点击/拖拽还需要本机用户visual_pointer_allowed授权，模型不能自行授予。"
                 + "本机用户通过 POST /api/runs/{run_id}/visual-policy 明确同意；"
                 + "清理站点需 POST /api/runs/{run_id}/browser-reset/authorize 的一次性许可。"
                 + "未授权时不得调用visual=true，也不得要求把密码/短信码/Cookie截图传给模型。")
    practice += ("\n【服务器会话确认参数】" + _json.dumps({
        "account_alias": (run.login_gate or {}).get("expected_account_alias", ""),
        "challenge_id": (run.login_gate or {}).get("challenge_id", ""),
        "conversation": conversation,
        "identity_source": (run.login_gate or {}).get("identity_source", ""),
        "evidence_tool": "browser_observe",
    }, ensure_ascii=False) +
        "；只有用户采纳事件后90秒内新捕获的证据可确认采纳会话。不能模型续期过期票据。")
    messages.insert(2, {"role": "system", "content": practice})
    required_retry = False
    deadline = time.monotonic() + 900
    for _ in range(24):
        if time.monotonic() > deadline:
            break
        started = time.monotonic()
        model_started = None
        model_ended = None
        try:
            from contextlib import nullcontext
            kwargs = {"tool_choice": "required"} if required_retry else {}
            with visual_browser.policy_guard(run.id) if visual_pending else nullcontext():
                if visual_pending:
                    # 结束旧读事务，重读用户许可；已发出的请求无法撤回。
                    session.rollback()
                    session.refresh(run, attribute_names=["progress"])
                    if (run.progress or {}).get("visual_model_allowed") is not True:
                        _retire_visual_messages(visual_pending)
                        visual_ids.clear()
                        visual_browser.invalidate(run.id, pointer=True)
                        _set_login_turn_result(run, "tool_failure", errorcode="permission")
                        messages.append({"role": "user", "content": "用户已撤回图像授权，本次未发送图像。"})
                    else:
                        try:
                            for observation_id in visual_ids:
                                visual_browser.validate_prepared(run.id, observation_id)
                        except visual_browser.VisualBrowserError:
                            _retire_visual_messages(visual_pending)
                            visual_ids.clear()
                            visual_browser.invalidate(run.id, pointer=True)
                            _set_login_turn_result(run, "tool_failure", errorcode="expired_observation")
                            messages.append({"role": "user", "content": "观察已失效，本次未发送图像，请重新观察。"})
                model_tokens = chat_tokens(session)
                model_effort = reasoning_effort(session)
                model_started = time.perf_counter()
                try:
                    failover = engine._call_model_with_failover(
                        session, provider, messages,
                        lambda _candidate, candidate_key: llm_chat_tools(
                            _candidate, candidate_key, messages, specs,
                            timeout=180, max_tokens=model_tokens,
                            reasoning_effort=model_effort, **kwargs),
                        retry_same=True,
                        backoff=lambda attempt: time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
                        allow_profile_rotation=True,
                        **_chat_rotation_options(session, "identity", f"login:{run.id}"),
                    )
                    response = failover["value"]
                    provider = failover["provider"]
                finally:
                    model_ended = time.perf_counter()
                for observation_id in visual_ids:
                    try:
                        visual_browser.mark_delivered(run.id, observation_id)
                    except visual_browser.VisualBrowserError:
                        visual_browser.invalidate(run.id, pointer=True)
        except LLMError as exc:
            visual_browser.invalidate(run.id, pointer=True)
            import quota
            kind = getattr(exc, "kind", "unknown")
            kind = kind if isinstance(kind, str) and kind in _LOGIN_MODEL_OUTCOMES else "unknown"
            hint = quota.safe_hint(kind)
            context = getattr(run, "_login_turn_context", None)
            challenge_kind = context["result"]["kind"] if context is not None else "login"
            _set_login_turn_result(run, _LOGIN_MODEL_OUTCOMES[kind], challenge_kind,
                                   errorcode=kind, persist=False)
            try:
                persisted = engine.record_model_failure(session, run, exc, stage="login") is True
            except Exception:
                persisted = False
                try:
                    session.rollback()
                except Exception:
                    pass
            context = getattr(run, "_login_turn_context", None)
            if context is not None:
                context["checkpoint_persisted"] = persisted
            if persisted and model_started is not None:
                _record_login_timing(
                    session, run, "model_request", model_started, False,
                    reason_code=kind, failure_kind=kind, ended=model_ended)
            note = "" if persisted else " 诊断状态未能确认保存；尚未验证登录，不得启动自动挖掘。"
            if not persisted:
                browser_state.update(login_verified=False, diagnostic_persisted=False)
            return hint + note, [f"模型调用失败（{kind}）：{hint}" + note], steps, browser_state
        finally:
            _retire_visual_messages(visual_pending)
            visual_ids.clear()
        # Outside the LLM exception handler, and AFTER delivery acknowledgement.
        # A timing exception can never masquerade as a provider/model failure.
        _record_login_timing(
            session, run, "model_request", model_started, True, ended=model_ended)
        usage = response.get("usage") or {}
        try:
            import usage_accounting
            safe_usage = {key: value for key, value in usage.items()
                          if key in {"prompt_tokens", "completion_tokens", "total_tokens",
                                     "cache_read_tokens", "cache_write_tokens", "cache_write_tokens_5m",
                                     "cache_write_tokens_1h", "input_tokens_total", "cache_metrics_reported"}}
            accounting = usage_accounting.metadata(
                session, provider, usage, stage="worker", feature="登录与浏览器对话",
                source="run_chat")
            append_event(session, run, "llm", "worker", {
                **safe_usage, **accounting, "model": provider.model,
                "upstream_request_id": response.get("upstream_request_id"),
                "duration_ms": int((model_ended - model_started) * 1000)}, allow_paused=True)
            session.commit()
        except Exception:
            pass  # Accounting failure must never become a model/tool failure.
        calls = response.get("tool_calls") or []
        text = response.get("content") or ""
        if not calls:
            calls, text = chat_actions.parse_text_calls(text)
            if not calls:
                if not notes and not required_retry and ("登录" in content or "login" in content.lower()):
                    required_retry = True
                    messages.append({"role": "assistant", "content": text or "尚未执行"})
                    messages.append({"role": "user", "content":
                                     "本轮是执行请求。没有真实工具调用不能记为完成。"
                                     "请使用已下发的原生工具，先查当前页面，不要重复给计划。"})
                    continue
                steps.append({"stage": "worker", "lane": "", "startedAt": "",
                              "ms": int((time.monotonic() - started) * 1000),
                              "prompt": int(usage.get("prompt_tokens") or 0),
                              "out": int(usage.get("completion_tokens") or 0),
                              "tps": 0, "done": True, "tools": [], "thoughts": []})
                return sanitize_reply(text), notes, steps, browser_state
        messages.append({"role": "assistant", "content": text or None,
                         "tool_calls": engine._openai_tool_calls(calls)})
        required_retry = False
        rows = []
        visual_result = None
        for index, call in enumerate(calls):
            name = str(call.get("name") or "")
            public_name = name if name in RUN_CHAT_TOOLS else "unsupported_tool"
            args = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
            args["conversation"] = conversation
            if name != "browser_observe":
                visual_result = None
                visual_browser.invalidate(
                    run.id, pointer=name in {
                        "browser_open", "browser_eval", "browser_inject",
                        "browser_type_credential", "browser_clear_site_data", "takeover_request"})
            tool_started = None
            tool_ended = None
            tool_ms = None
            operation_id = None
            if index >= 8:
                result = {"ok": False, "error": "本轮调用数超限，请根据已回传结果分步调用"}
            elif name not in RUN_CHAT_TOOLS:
                result = {"ok": False, "error": f"运行页不支持 {name}"}
            else:
                if name in {"browser_click", "browser_drag"}:
                    import uuid
                    operation_id = uuid.uuid4().hex
                    run._login_pointer_timing_id = operation_id
                tool_started = time.perf_counter()
                try:
                    session.refresh(run, attribute_names=["authorized", "asset_id", "project_id"])
                    session.refresh(run.asset, attribute_names=["state"])
                    session.refresh(run.project, attribute_names=["rules_snapshot"])
                    _tools.assert_authorized(run)
                    result = _tools.TOOLS[name]["handler"](session, run, args)
                except Exception as exc:
                    # Do not stringify provider/CDP exceptions (may echo credentials).
                    error = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
                    result = {"ok": False, "error": error}
                    code = getattr(exc, "reason_code", None)
                    if isinstance(code, str) and code in login_notify.REASONS:
                        result["reason_code"] = code
                finally:
                    tool_ended = time.perf_counter()
                    tool_ms = (tool_ended - tool_started) * 1000
                    run.__dict__.pop("_login_pointer_timing_id", None)
            ok = bool(result.get("ok", True)) and not bool(result.get("exception"))
            timing_reason = ""
            if not ok:
                reason, message = _login_tool_failure(result)
                timing_reason = reason
                result = {"ok": False, "error": message, "reason_code": reason}
                _set_login_turn_result(run, "tool_failure", errorcode=reason)
                gate = run.login_gate or {}
                _enqueue_login_turn_result(session, run, "tool_failure",
                                           gate.get("challenge_id") or "", reason=reason)
            elif name == "challenge_confirm" and result.get("passed") is False:
                timing_reason = "not_authenticated"
                _set_login_turn_result(run, "not_authenticated",
                                       result.get("kind", "login"), "not_authenticated")
            elif name == "login_confirm" and result.get("auth_confirmed") is False:
                timing_reason = "not_authenticated"
                _set_login_turn_result(run, "not_authenticated", errorcode="not_authenticated")
            if tool_started is not None:
                stage = {
                    "browser_observe": "observe", "browser_eval": "observe",
                    "js_extract": "observe", "browser_type_credential": "credentials",
                    "browser_screenshot": "capture", "browser_click": "gesture",
                    "browser_drag": "gesture", "challenge_confirm": "challenge_confirm",
                    "login_confirm": "login_confirm", "takeover_status": "takeover_status",
                    "takeover_request": "takeover_request",
                }.get(name, "tool_execution")
                timing_kind = "interactive"
                if name == "takeover_request":
                    wait = args.get("wait_seconds")
                    notify = result.get("notify")
                    try:
                        requested_wait = int(wait or 0) if wait is not None else 0
                    except (ValueError, TypeError, OverflowError):
                        requested_wait = 0
                    will_wait = requested_wait > 0 or (
                        wait is None and isinstance(notify, dict) and notify.get("ok") is True)
                    if will_wait:
                        # Actual full handler elapsed includes human waiting and
                        # notification work; requested seconds are NOT subtracted.
                        stage, timing_kind = "takeover_request_wait", "human_wait"
                    elif args.get("notify", True) is not False:
                        timing_kind = "notification_external"
            if name == "browser_open" and ok:
                # Process/endpoint snapshots are not needed by the login model.
                target = result.get("target")
                result = {k: v for k, v in result.items()
                          if k in {"ok", "slot", "reused", "started", "running"}
                          and (type(v) is bool or (k == "slot" and v in {"A", "B"}))}
                result["target"] = login_notify._label(target, 128)
            current_bound = browser.conversation_target(conversation) if ok and name.startswith("browser_") else None
            actual_slot = args.get("slot") or (current_bound or {}).get("slot")
            actual_slot = actual_slot if isinstance(actual_slot, str) and actual_slot in {"A", "B"} else None
            if name.startswith("browser_") and ok:
                browser_state.update({"running": True,
                                      "slot": str(actual_slot or "A").upper()})
            # Credential-operation labels are the actual successful handle, used
            # by login_confirm's latest-operation/account matching contract.
            label = (str(result.get("alias") or args.get("alias") or "").strip()
                     if name == "browser_type_credential" and ok
                     else login_notify._hostname(args.get("url")) if args.get("url")
                     else login_notify._label(args.get("alias") or args.get("slot")))
            append_event(session, run, "agent_tool", public_name,
                         {"origin": "model", "ok": ok, "label": label,
                          "slot": actual_slot, "conversation": conversation},
                         allow_paused=True)
            if name == "browser_type_credential" and ok and args.get("alias"):
                session.refresh(run, attribute_names=["login_gate"])
                gate = dict(run.login_gate or {})
                if gate.get("required"):
                    gate.update(expected_account_alias=label,
                                conversation=conversation,
                                slot=str(actual_slot or "A").upper())
                    run.login_gate = gate
            session.commit()
            if tool_started is not None:
                _record_login_timing(
                    session, run, stage, tool_started,
                    ok and not (name == "challenge_confirm" and result.get("passed") is False)
                    and not (name == "login_confirm" and result.get("auth_confirmed") is False),
                    kind=timing_kind, reason_code=timing_reason, ended=tool_ended,
                    operation_id=operation_id)
            rows.append({"name": public_name, "args": login_notify._hostname(args.get("url")) if args.get("url")
                         else login_notify._label(args.get("slot")),
                         "ok": ok, "ms": tool_ms, "result": _json.dumps(result, ensure_ascii=False)[:200]})
            notes.append(f"{public_name} {'ok' if ok else result.get('error')}")
            messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                             "content": _json.dumps(result, ensure_ascii=False)[:4000]})
            if name == "browser_observe" and ok:
                visual_result = result
            elif name == "browser_observe":
                visual_result = None
        # 所有工具 ID 的结果先回传，再添加图像，保持 Anthropic/OpenAI 工具消息顺序。
        if visual_result is not None:
            try:
                visual = visual_browser.image_message(
                    visual_result, run.id, conversation, run.project.workspace_path)
                if not _visual_budget_available(messages, visual):
                    raise visual_browser.VisualBrowserError("图像请求大小超限")
                messages.append(visual)
                visual_pending.append(visual)
                visual_ids.append(visual_result["observation"]["id"])
                append_event(session, run, "visual_observation", "image_queued",
                             {"observation_id": visual_result["observation"]["id"],
                              "slot": visual_result["observation"]["slot"],
                              "target_id": visual_result["observation"]["target_id"],
                              "conversation": conversation}, allow_paused=True)
                session.commit()
            except visual_browser.VisualBrowserError as exc:
                visual_browser.invalidate(run.id, pointer=True)
                reason, message = _login_tool_failure({
                    "error": exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""})
                _set_login_turn_result(run, "tool_failure", errorcode=reason)
                _enqueue_login_turn_result(session, run, "tool_failure",
                                           (run.login_gate or {}).get("challenge_id") or "", reason=reason)
                session.commit()
                messages.append({"role": "user", "content":
                                 f"本次图像未发送：{message}。不要依据未看到的图片点击/拖拽。"})
        steps.append({"stage": "worker", "lane": "", "startedAt": "",
                      "ms": int((time.monotonic() - started) * 1000),
                      "prompt": int(usage.get("prompt_tokens") or 0),
                      "out": int(usage.get("completion_tokens") or 0),
                      "tps": 0, "done": True, "tools": rows, "thoughts": []})
    _retire_visual_messages(visual_pending)
    visual_browser.invalidate(run.id, pointer=True)
    return "", notes + ["工具回合已用完"], steps, browser_state


# SSE 流式对话的全局兜底文案：非 LLMError 的异常（上游断流、DB/序列化故障等）
# 也必须收口成一条 error 事件，不能让流静默断开，更不能把堆栈/原始异常回显给前端。
_SSE_STREAM_FALLBACK = "模型对话中断（上游连接或内部错误），请重试；反复出现请查看日志。"


@app.post("/api/runs/{run_id}/chat")
def chat(run_id: int, body: GuidanceRequest, session: Session = Depends(db)):
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务不能调用模型")
    content = authz.redact_secrets(body.content.strip())
    if not content:
        raise HTTPException(422, "消息不能为空")
    if login_metrics.is_status_only(content, body.attachment_ids):
        snapshot = read_login_status(run_id, session=session)
        return {"reply": login_metrics.status_reply(snapshot), "steps": [],
                "login_status": snapshot, "browser": {}}
    # Reject unavailable execution before committing USER authority or pausing
    # the run. A genuinely valid existing ticket remains a metadata-only reuse.
    import takeover as _session_takeover
    provider = None
    if _session_takeover.parse_session_adoption(body.content) is not None:
        provider = pick_run_provider(session, run)
        current_ticket = _session_takeover.gate_status(run)
        if (current_ticket.get("status") == "issued" and current_ticket.get("blocked") is True
                and current_ticket.get("reason_code") in {
                    "session_binding_mismatch", "scope_mismatch"}):
            raise HTTPException(409, {
                "reason_code": current_ticket["reason_code"],
                "message": current_ticket["reason"],
                "corrective_api": f"/api/runs/{run.id}/session-adoption"})
        if provider is None and not (
                current_ticket.get("status") == "issued" and current_ticket.get("blocked") is False):
            raise HTTPException(409, "没有可用的模型供应商，请先添加模型")
    adopted = _user_session_adoption(session, run, body.content)
    if adopted is not None and adopted.get("status") == "issued" and adopted.get("blocked") is False:
        return {"reply": "复用已确认且仍有效的登录票据，保持原有效期；未启动扫描。",
                "steps": [], "browser": {}, "session_adoption": adopted}
    provider = provider or pick_run_provider(session, run)
    if provider is None:
        raise HTTPException(409, "没有可用的模型供应商，请先添加模型")
    # 用户明确“先登录再自动”时，平台直接立闸门并暂停 auto；不等模型自觉。
    flow_started = False
    try:
        import takeover as _takeover
        _begin_login_flow(session, run, content)
        if adopted is None:
            _takeover.maybe_require_login_gate(session, run, content)
        session.commit()
        flow_started = True
    except Exception:
        session.rollback()
        if adopted is not None:
            raise HTTPException(409, {"reason_code": "evidence_invalid",
                                     "message": "会话确认流程未完成"}) from None
    if (any(word in content.lower() for word in ("浏览器", "browser", "打开页面", "截图", "登录", "验证码", "login"))
            or bool((run.login_gate or {}).get("required"))):
        reply, notes, steps, browser_state = _run_chat_with_tools(
            session, run, provider, content, body.attachment_ids, flow_started=flow_started)
        if not reply:
            reply = "已按工具结果处理。" + (" " + "；".join(notes[:6]) if notes else "")
        if browser_state.get("diagnostic_persisted") is False:
            # Do not replace a safe model diagnostic with another history write
            # failure or imply that an unverified checkpoint was saved.
            return {"reply": reply, "steps": steps, "browser": browser_state,
                    "provider": provider.name, "model": provider.model}
        record_chat(session, run, content, reply, provider, provider.model)
        session.commit()
        return {"reply": reply, "steps": steps, "browser": browser_state,
                "provider": provider.name, "model": provider.model}
    from usage_accounting import chat_observer
    _ctx, _meta = build_context(session, content, (run.project.workspace_path,),
                                full_access_enabled(session), as_data=True)
    _chat_msgs = ordinary_chat_messages(chat_messages(run, content, body.attachment_ids, session), _ctx)
    _run_id = run.id
    if body.stream:
        import json as _json
        from datetime import datetime as _dt, timezone as _tz
        from fastapi.responses import StreamingResponse

        # 先把消息与参数固化：流式生成在线程池里跑，request session 可能已关闭，
        # 在生成器里再访问 run 的懒加载关系会 DetachedInstanceError。
        _max_tokens = chat_tokens(session)
        _effort = reasoning_effort(session)

        def _stream_with_failover(active_provider):
            def invoke(candidate, candidate_key):
                pieces = list(llm_chat_stream(
                    candidate, candidate_key, _chat_msgs,
                    max_tokens=_max_tokens, reasoning_effort=_effort,
                    usage_callback=chat_observer(
                        candidate, source="run_plain", feature="项目对话",
                        run_id=_run_id, stream=True)))
                return {"provider": candidate, "pieces": pieces}

            return engine._call_model_with_failover(
                session, active_provider, _chat_msgs, invoke,
                retry_same=True,
                backoff=lambda attempt: time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
                allow_profile_rotation=True,
                **_chat_rotation_options(session, "coordinator", f"run:{run.id}"),
            )

        def _gen():
            full = []
            yield "data: " + _json.dumps({"type": "start"}) + "\n\n"
            try:
                stream_result = _stream_with_failover(provider)
                active_provider = stream_result["provider"]
                for piece in stream_result["value"]["pieces"]:
                    if piece["type"] == "delta":
                        full.append(piece["text"])
                        yield "data: " + _json.dumps({"type": "delta", "text": piece["text"]}) + "\n\n"
                    elif piece["type"] == "done":
                        reply = sanitize_reply(piece["reply"])
                        usage = piece.get("usage") or {}
                        prog = dict(run.progress or {})
                        prog["chat_tokens"] = int(prog.get("chat_tokens") or 0) + int(usage.get("completion_tokens") or 0)
                        run.progress = prog
                        record_chat(session, run, content, reply, active_provider, active_provider.model)
                        session.commit()
                        yield "data: " + _json.dumps({"type": "done", "reply": reply,
                                                      "at": _dt.now(_tz.utc).astimezone().isoformat(),
                                                      "usage": usage}) + "\n\n"
            except LLMError as exc:
                yield "data: " + _json.dumps({"type": "error", "detail": str(exc)}) + "\n\n"
            except Exception:
                yield "data: " + _json.dumps({"type": "error",
                                              "detail": _SSE_STREAM_FALLBACK}) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    try:
        failover = engine._call_model_with_failover(
            session, provider, _chat_msgs,
            lambda candidate, candidate_key: llm_chat(
                candidate, candidate_key, _chat_msgs,
                max_tokens=chat_tokens(session), reasoning_effort=reasoning_effort(session),
                usage_callback=chat_observer(candidate, source="run_plain", feature="项目对话",
                                             run_id=_run_id)),
            retry_same=True,
            backoff=lambda attempt: time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
            allow_profile_rotation=True,
            **_chat_rotation_options(session, "coordinator", f"run:{run.id}"),
        )
        reply = failover["value"]
        provider = failover["provider"]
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
    adopted = _user_session_adoption(session, run, body.content)
    if adopted is not None:
        return {"reply": "当前会话采纳已处理；仍需新页面证据确认认证。", "session_adoption": adopted}
    # web/client 纠偏分流（2026-11-16 实踩：把 Web 登录纠偏发给 desktop 线，
    # 结果 client agent 跑去 cdp_evaluate 读页面，烧 token 还重复 Web 的面）。
    # 这里只拦「明显跨面」的词；同链共用词（越权/逻辑/Burp）不拦。
    try:
        wf = str(getattr(run.workflow, "value", run.workflow) or "").lower()
        web_only = ("chrome mcp", "edge mcp", "cdp_", "y.qq.com", "浏览器登录", "扫码登录")
        desktop_only = ("host_acl_probe", "com_dispatch32", "com_invoke", "pe_scan", "qqmusicsvr")
        low = content.lower()
        if wf == "desktop" and any(x in low for x in web_only) and "禁止" not in low and "不要" not in low:
            raise HTTPException(
                409, "这条纠偏含 Web 专属动作（Chrome/Edge/CDP/y.qq.com），但 run 是 desktop。"
                     "请改发到对应 web run，或明确写「禁止/不要」作为反向约束。")
        if wf == "web" and any(x in low for x in desktop_only) and "禁止" not in low and "不要" not in low:
            raise HTTPException(
                409, "这条纠偏含客户端专属工具（host_acl_probe/com_*/pe_scan），但 run 是 web。"
                     "请改发到 desktop run，或明确写「禁止/不要」作为反向约束。")
    except HTTPException:
        raise
    except Exception:
        pass
    try:
        reply = add_guidance(session, run, content)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    try:
        import takeover as _takeover
        _takeover.maybe_require_login_gate(session, run, content)
    except Exception:
        pass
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
# burp_policy.py 不在 r20 immutable noncore_allowlist；纯策略实现随 main.py 热更新。
_BURP_HTTP_CHAINS = frozenset({
    "entry_recon", "sql", "ssrf", "xxe", "command_execution", "deserialization_jndi",
    "ssti", "upload_parser", "second_stage_execution", "path_traversal",
    "file_disclosure", "file_write", "file_parse", "session_token", "csrf",
    "xss_client", "cors_clickjacking", "open_redirect", "api_protocol",
    "nosql_orm_injection", "race_condition", "authz_bypass", "logic_flaw",
    "auth_weak_credential", "client_frontend_backend", "client_business_logic",
    "client_protocol", "mobile_package", "mini_program",
})
_BURP_LOCAL_ONLY_CHAINS = frozenset({
    "client_lpe", "client_component_arch", "client_data_boundary", "auth_hash_crack",
})
_BURP_ALWAYS_PROXY_ASSET_KINDS = frozenset({
    "web", "website", "miniprogram", "mini_program", "mini-program",
    "app", "android", "ios", "mobile", "application",
})
_BURP_ALWAYS_PROXY_WORKFLOWS = frozenset({"web"})


def _burp_policy_resolve(*, run=None, project=None, asset=None, chains=None, mode="auto"):
    """决定本次链是否应拉起 Burp；纯函数，不触碰数据库或进程。"""
    normalized = str(mode or "auto").strip().lower() or "auto"
    if normalized in {"off", "never", "disabled", "0"}:
        return {"needed": False, "reason": "项目/运行显式关闭 Burp（mode=off）", "mode": normalized, "chain_hits": ()}
    if normalized in {"always", "on", "force", "1"}:
        return {"needed": True, "reason": "项目/运行显式要求 Burp（mode=always）", "mode": normalized, "chain_hits": ()}

    kinds = set()
    for obj in (asset, project, run):
        if obj is None:
            continue
        for attr in ("kind", "asset_kind", "type", "asset_type", "platform", "category"):
            value = str(getattr(obj, attr, "") or "").strip().lower()
            if value:
                kinds.add(value)
        workflow = str(getattr(obj, "workflow", "") or "").strip().lower()
        if workflow in {"desktop", "web"}:
            kinds.add(workflow)
    hit_kinds = sorted(kinds & _BURP_ALWAYS_PROXY_ASSET_KINDS)
    if hit_kinds:
        return {"needed": True, "reason": "资产类型默认走 Burp：" + "/".join(hit_kinds),
                "mode": normalized, "chain_hits": ()}
    workflow = str(getattr(run, "workflow", "") or "").strip().lower()
    if workflow in _BURP_ALWAYS_PROXY_WORKFLOWS:
        return {"needed": True, "reason": "Web 工作流默认走 Burp",
                "mode": normalized, "chain_hits": ()}

    chain_list = []
    if chains is not None:
        chain_values = list(chains)
    else:
        progress = getattr(run, "progress", None) or {}
        chain_values = list(progress.get("chains") or []) if isinstance(progress, dict) else []
        if not chain_values:
            try:
                chain_values = [item.chain for item in (run.coverage_items or [])]
            except Exception:
                chain_values = []
    for value in chain_values:
        if isinstance(value, str):
            name = value.strip().lower()
            if name and name not in chain_list:
                chain_list.append(name)
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                name = str(item or "").strip().lower()
                if name and name not in chain_list:
                    chain_list.append(name)
    hits = [name for name in chain_list if name in _BURP_HTTP_CHAINS]
    if hits:
        return {"needed": True, "reason": "链命中 HTTP/代理面：" + ", ".join(hits[:6]),
                "mode": normalized, "chain_hits": tuple(hits)}
    if chain_list and all(name in _BURP_LOCAL_ONLY_CHAINS for name in chain_list):
        return {"needed": False, "reason": "仅本地链，不经过 HTTP 代理：" + ", ".join(chain_list[:6]),
                "mode": normalized, "chain_hits": ()}
    return {"needed": False, "reason": "未命中需代理的链或资产类型",
            "mode": normalized, "chain_hits": ()}


def _resolve_burp_launch(session, run, body, groups=None):
    """2026-12-19：按资产类型/链决定本次是否拉起 Burp，并把决策写进事件流。

    返回 (toolchain_info, intent)。body.burp_mode 可显式覆盖（auto/always/off）；
    未传时读项目设置 burp_mode（默认 auto）。任何异常都不阻断启动挖掘。
    """
    mode = getattr(body, "burp_mode", None)
    if mode is None:
        try:
            prefs = ui_prefs(session)
            mode = prefs.get("burp_mode") or "auto"
        except Exception:
            mode = "auto"
    chain_names = []
    for group in groups or []:
        chain_names.extend(getattr(group, "chains", None) or [])
    if not chain_names:
        try:
            chain_names = [item.chain for item in (run.coverage_items or [])]
        except Exception:
            chain_names = []
    intent = _burp_policy_resolve(run=run, asset=getattr(run, "asset", None),
                                  project=getattr(run, "project", None),
                                  chains=chain_names, mode=mode)
    enabled = bool(body.auto_toolchain) and bool(intent["needed"])
    if enabled:
        info = toolchain.ensure_toolchain(session, run, True, burp_bootstrap=True)
    else:
        reason = intent["reason"] if body.auto_toolchain else "auto_toolchain 已关闭"
        info = {"skipped": True, "reason": reason, "burp_policy": intent["reason"]}
    try:
        append_event(session, run, "toolchain", "burp_policy", {
            "needed": bool(intent["needed"]), "mode": intent["mode"],
            "reason": intent["reason"], "launched": enabled,
            "chains": list(intent.get("chain_hits") or [])[:8],
        }, allow_paused=True)
    except Exception:
        pass
    return info, intent


@app.post("/api/runs/{run_id}/auto")
def auto_agent(run_id: int, body: AutoAgentRequest, session: Session = Depends(db)):
    import engine
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务或资产不在范围，不能启动自动挖掘")
    if run.status not in {RunStatus.imported, RunStatus.paused, RunStatus.running,
                          RunStatus.failed, RunStatus.stopped}:
        raise HTTPException(409, f"当前状态 {run.status.value} 不能启动自动挖掘"
                                 "（已完成无需再跑）")
    import takeover as _takeover
    _gate_reason = _takeover.gate_block_reason(run)
    if _gate_reason:
        raise HTTPException(409, f"登录闸门未放行：{_gate_reason}")
    if engine._model_hold_active(run):
        raise HTTPException(409, "模型策略/权限/能力阻塞尚未解除，不允许清除闸门续跑")
    if (run.progress or {}).get("auto_hold"):
        _prog = dict(run.progress)
        _prog.pop("auto_hold", None)
        run.progress = _prog
    if run.status in {RunStatus.failed, RunStatus.stopped, RunStatus.imported, RunStatus.paused}:
        run.status = RunStatus.running
        session.commit()
    max_iters = max(1, min(body.max_iters, 12))
    # 2026-12-18 13:10 修复：取消 max_rounds 64 硬闸，自动挖掘一直跑到覆盖矩阵全部 HIT/MISS/无入口。
    max_rounds = 100000
    max_tokens = max(effort_tokens(session), 1200)
    toolchain_info, _burp_intent = _resolve_burp_launch(session, run, body)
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
    provider = pick_run_provider(session, run)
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
             "mode": "recon", "stop_condition": "coverage_terminal", "budget": 20000,
             "desc": "跨链广度打点：上下文自动交接，直到所有覆盖链形成可信终态"}
_CHAIN_META = {
    "sql": {"desc": "SQL 注入：注入点识别 → 布尔/时间盲注验证 → 数据外带"},
    "ssrf": {"desc": "SSRF → 内网探测 → OOB 验证"},
    "xxe": {"desc": "XXE：外部实体注入与文件读取"},
    "command_execution": {"desc": "命令执行（RCE）：注入点 → 执行验证"},
    "deserialization_jndi": {"desc": "反序列化 / JNDI 注入利用链"},
    "ssti": {"desc": "模板注入（SSTI）→ RCE"},
    "upload_parser": {"desc": "上传解析漏洞：马/解析差异"},
    "path_traversal": {"desc": "路径穿越 / LFI / RFI / Zip Slip：编码与规范化差异 → 任意文件读取"},
    "file_disclosure": {"desc": "任意文件读取 / 源码与备份泄露（.git/.env/.svn）/ 目录列举"},
    "file_write": {"desc": "任意文件写 / 解压释放 / 日志与配置投毒 → 覆盖启动项或配置"},
    "file_parse": {"desc": "文件解析器与客户端文件协议：图片/文档/压缩包/配置解析"},
    "session_token": {"desc": "会话固定 / JWT / OAuth / SSO / MFA 绕过 / 密码重置 / 账户接管"},
    "csrf": {"desc": "跨站请求伪造：SameSite/令牌缺失/敏感操作无二次校验"},
    "xss_client": {"desc": "存储/反射/DOM XSS 与客户端跨站组合链"},
    "cors_clickjacking": {"desc": "CORS 错误配置 / clickjacking / postMessage 域校验缺失"},
    "open_redirect": {"desc": "开放重定向 → OAuth code / token 窃取"},
    "api_protocol": {"desc": "GraphQL / WebSocket / HTTP smuggling / 缓存投毒 / Host 头"},
    "nosql_orm_injection": {"desc": "NoSQL / LDAP / XPath / ORM 注入"},
    "race_condition": {"desc": "竞争条件 / TOCTOU / 并发兑换、配额与状态机绕过"},
    "mobile_package": {"desc": "Android/iOS 包：导出组件 / Deep Link / 证书 / 硬编码密钥"},
    "mini_program": {"desc": "小程序：解包 / 域白名单 / web-view / 云函数越权"},
    "second_stage_execution": {"desc": "第二阶段执行（二次投递）"},
    "越权": {"desc": "垂直/水平越权与账号接管，A/B 账号对照"},
    "race_condition": {"desc": "竞争条件：并发窗口利用"},
}
_DEFAULT_FP_BUDGET = {"__recon__": 20000}


@app.get("/api/function-points")
def function_points(session: Session = Depends(db)):
    """功能点目录：随链动态增删；跨链侦察是常驻功能点。
    budget 字段仅为旧客户端兼容保留，不作为执行停止条件。"""
    points = [_RECON_FP.copy()]
    for chain in chains(session):
        meta = _CHAIN_META.get(chain, {})
        points.append({"key": chain, "label": f"{chain}（验证）",
                       "mode": "both", "stop_condition": "coverage_terminal",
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
    stop_condition: str = "coverage_terminal"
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
        group = AgentGroup(run_id=run_id, name=spec.name, chains=chain_list,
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
    import engine
    run = get_run(session, run_id)
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise HTTPException(409, "未授权任务或资产不在范围，不能启动组并发")
    import takeover as _takeover
    gate_reason = _takeover.gate_block_reason(run)
    if gate_reason:
        raise HTTPException(409, f"登录闸门未放行：{gate_reason}")
    if engine._model_hold_active(run):
        raise HTTPException(409, "模型策略/权限/能力阻塞尚未解除，不允许启动组并发")
    if run.status not in {RunStatus.imported, RunStatus.paused, RunStatus.failed,
                          RunStatus.stopped, RunStatus.blocked}:
        raise HTTPException(409, f"当前状态 {run.status.value} 不能启动组并发")
    if (run.progress or {}).get("auto_hold") in {"agent_group_wait", "agent_group_complete", "manual_pause"}:
        progress = dict(run.progress)
        progress.pop("auto_hold", None)
        run.progress = progress
    # 与单 agent 工作流一致：接口返回前就置 running，前端立刻进入「过程流」刷新态。
    run.status = RunStatus.running
    session.commit()
    groups = session.query(AgentGroup).filter(AgentGroup.run_id == run_id)\
        .order_by(AgentGroup.id).all()
    if not groups:
        raise HTTPException(409, "还没有编制：先 POST /api/runs/{id}/groups 定义各组")
    try:
        limit = int(body.get("limit") or len(groups))
    except (TypeError, ValueError):
        raise HTTPException(422, "limit 无效") from None
    # 2026-12-18 13:10 修复：并发不设上限（取消 64 截断）；未指定 limit 时拉起全部组。
    limit = max(1, min(limit, len(groups)))
    for group in groups:
        # done / stopped / blocked / skipped 都必须能再拉；否则组收兵后主循环会回到单 agent 空转。
        if group.status in {"stopped", "done", "blocked", "skipped", "paused"}:
            group.status = "pending"
    session.commit()
    selected = groups[:limit]
    deferred = [g.id for g in groups[limit:]]
    # 2026-12-18 13:25 修复：单条意图至少允许 8 轮工具调用（原 3 轮常在做完探测后来不及 set_coverage 收口）。
    max_iters = max(8, min(int(body.get("max_iters") or 8), 12))
    # 2026-12-18 13:10 修复：取消 max_rounds=8 硬闸，组 lane 一直跑到本组链全部 HIT/MISS/无入口。
    max_rounds = 100000
    max_tokens = max(effort_tokens(session), 1200)
    # 2026-12-19：组并发同样走分场景 Burp 策略；组携带的链用于判断是否走代理。
    class _GroupsLaunchBody:
        auto_toolchain = bool(body.get("auto_toolchain", True))
        burp_mode = body.get("burp_mode")

    toolchain_info, _burp_intent = _resolve_burp_launch(
        session, run, _GroupsLaunchBody(), groups=groups)
    result = executor.dispatch_groups(run_id, [g.id for g in selected],
                                      max_iters=max_iters, max_rounds=max_rounds,
                                      max_tokens=max_tokens)
    if not result["started"]:
        raise HTTPException(409, "组并发已在运行中")
    provider = pick_run_provider(session, run)
    append_event(session, run, "auto_start", run.phase,
                 {"provider": provider.name if provider else "",
                  "model": provider.model if provider else "",
                  "mode": "agent_group", "lanes": len(result["started"])}, allow_paused=True)
    session.commit()
    return {"run_id": run_id, "lanes": result["started"], "rejected": result["rejected"],
            "deferred": deferred,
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
def events_stream(run_id: int, last_seq: int = 0):
    """事件流 SSE：新事件发生即推送（含 lane 标），比轮询实时。心跳保活。"""
    from fastapi.responses import StreamingResponse
    import asyncio, json as _json
    from models import RunEvent
    from store import SessionLocal as _SessionLocal, public_event_payload

    async def _gen():
        last = last_seq
        idle = 0
        yield "data: " + _json.dumps({"type": "open", "last_seq": last}) + "\n\n"
        while True:
            # A dedicated short-lived session keeps this long-lived generator
            # from pinning a request session/connection for up to 30 minutes.
            # Index-backed incremental reads replace the old full run.events
            # sort on every one-second poll.
            with _SessionLocal() as poll_session:
                run = poll_session.get(Run, run_id)
                if run is None:
                    yield "data: " + _json.dumps({"type": "error", "detail": "执行记录不存在"}) + "\n\n"
                    return
                events = (poll_session.query(RunEvent)
                          .filter(RunEvent.run_id == run_id, RunEvent.seq > last)
                          .order_by(RunEvent.seq.asc())
                          .limit(500).all())
                status_value = run.status.value
                event_seq = run.event_seq
            for item in events:
                payload = public_event_payload(item.payload)
                yield "data: " + _json.dumps({
                    "seq": item.seq, "kind": item.kind, "step": item.step,
                    "payload": payload, "at": item.created_at.isoformat()}) + "\n\n"
                last = max(last, item.seq)
            if status_value in {"paused", "blocked", "failed", "stopped"} and not events:
                yield "data: " + _json.dumps({"type": "status", "status": status_value,
                                              "seq": event_seq}) + "\n\n"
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


@app.post("/api/projects/{project_id}/trash-runs")
def project_trash_runs(project_id: int, session: Session = Depends(db)):
    """Move every idle run of a project to trash without relying on /api/board.

    Board/archived views intentionally hide archived projects, so the old UI
    filtered an empty list and "deleted" an archived project without moving any
    run. Active lanes are skipped, never silently stopped.
    """
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    from datetime import datetime as _dtm, timezone as _tz
    runs = session.query(Run).filter(Run.project_id == project_id,
                                     Run.trashed_at.is_(None)).order_by(Run.id).all()
    moved, skipped = [], []
    for run in runs:
        if (executor.lanes_alive(run.id)
                or (run.id in executor._running and executor._running[run.id].is_alive())):
            skipped.append(run.id)
            continue
        run.trashed_at = _dtm.now(_tz.utc)
        append_event(session, run, "trash", run.phase,
                     {"note": "项目删除：执行记录移入废纸篓，7 天内可恢复"}, allow_paused=True)
        moved.append(run.id)
    session.commit()
    return {"project_id": project_id, "moved": moved, "skipped": skipped,
            "moved_count": len(moved), "skipped_count": len(skipped)}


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


@app.post("/api/chat/sessions/{session_id}/clear")
def chat_session_clear_route(session_id: int, body: dict = Body(...),
                             session: Session = Depends(db)):
    """首页对话清屏：只清该会话的消息，会话本身（标题/归档/列表位置）保留。

    强制要求 JSON body：没有 body 的「简单请求」可被跨站直接触发（无 CORS 预检），
    要求 JSON 后跨站调用会先被预检拦下。
    """
    cleared = chat_session_clear(session, session_id)
    if cleared is None:
        raise HTTPException(404, "会话不存在")
    return {"ok": True, "cleared": cleared}


@app.post("/api/global/compact")
def global_compact(session: Session = Depends(db)):
    """全局对话压缩为新对话：历史摘要成会话纪要 → 存 Setting → 清空历史。用户手动触发。"""
    from store import get_setting, set_setting

    provider = pick_provider(session)
    if provider is None:
        raise HTTPException(409, "未配置模型供应商")
    session_id = int(get_setting(session, "compact_session_id", 1) or 1)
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
        from usage_accounting import chat_observer
        brief = llm_chat(provider, get_provider_key(provider),
                         [{"role": "user", "content": prompt}],
                         timeout=90, max_tokens=500, usage_callback=chat_observer(
                             provider, source="home_compact", feature="主页对话压缩", home_session_id=session_id))
    except LLMError as exc:
        raise HTTPException(502, f"摘要失败: {exc}") from exc
    set_setting(session, "global_summary", brief)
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
        # 网关展开早期只建了 desktop 档；点 GLM 却绑到 web run 时，映射到同模型的对侧 twin。
        twin_name = ((profile.name or "").replace(" · Web", "")
                     + (" · Web" if run.workflow == WorkflowKind.web else ""))
        twin = session.query(AgentProfile).filter_by(name=twin_name).one_or_none()
        if twin is None:
            ensure_dual_profiles(session)
            twin = session.query(AgentProfile).filter_by(name=twin_name).one_or_none()
        if twin is None:
            raise HTTPException(409, "配置档工作流与当前执行不一致")
        profile = twin
    if not profile.provider or not profile.provider.enabled:
        raise HTTPException(409, "该配置档的供应商未启用")
    run.profile_id = profile.id
    run.frozen_profile = profile_snapshot(profile)
    model = (profile.model or "").strip() or profile.provider.model
    append_event(session, run, "model_switched", run.phase, {
        "profile_id": profile.id, "provider": profile.provider.name,
        "model": model,
        "note": "运行页切换模型（当前执行记录直接生效）"}, allow_paused=True)
    session.commit()
    return {"run_id": run_id, "profile_id": profile.id,
            "provider": profile.provider.name, "model": model}


@app.put("/api/runs/{run_id}/findings/{finding_id}/rating")
def save_finding_rating(run_id: int, finding_id: int, body: dict, request: Request,
                        session: Session = Depends(db)):
    """Save local review metadata; this route does not verify, resume or notify."""
    from models import Finding
    from store import save_finding_rating as _save_finding_rating
    from store import FindingRatingConflict, FindingRatingUnavailable

    if (request.client is None or request.client.host not in {"127.0.0.1", "::1"}
            or request.url.hostname not in {"127.0.0.1", "localhost", "::1"}
            or request.headers.get("x-cptf-ledger") != "review"
            or request.headers.get("sec-fetch-site") not in {None, "same-origin"}):
        raise HTTPException(403, "评级仅接受本机同源审核操作")
    origin = request.headers.get("origin")
    if origin is not None:
        try:
            parsed = urlsplit(origin)
            same_origin = (parsed.scheme == request.url.scheme and parsed.hostname == request.url.hostname
                           and parsed.port == request.url.port and not parsed.username and not parsed.password
                           and not parsed.path and not parsed.query and not parsed.fragment)
        except ValueError:
            same_origin = False
        if not same_origin:
            raise HTTPException(403, "拒绝跨来源评级")
    run = get_run(session, run_id)
    finding = session.get(Finding, finding_id)
    if finding is None or finding.run_id != run.id:
        raise HTTPException(404, "当前执行中没有这条发现")
    try:
        result = _save_finding_rating(session, run, finding, body)
    except FindingRatingConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except FindingRatingUnavailable as exc:
        raise HTTPException(503, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return result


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
    return {"run_id": import_desktop_state(session, source),
            "authorization_inherited": False, "local_confirmation_required": True}


@app.post("/api/import/web-run")
def import_web(path: str, session: Session = Depends(db)):
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise HTTPException(400, "run.json 不存在")
    try:
        return {"run_id": import_web_run(session, source),
                "authorization_inherited": False, "local_confirmation_required": True}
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
    name = (body.name or "").strip() or host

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
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        # 其他完整性错误不能当作重名，也不能继续使用失败的事务。
        if isinstance(exc.orig, sqlite3.IntegrityError) and str(exc.orig) == "UNIQUE constraint failed: projects.name":
            raise HTTPException(409, "项目名称已被占用（包括已归档项目）。请打开已有项目，或更换名称后重试。") from exc
        raise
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
    media = "image/png" if row.filename.lower().endswith(".png") else \
        "image/jpeg" if row.filename.lower().endswith((".jpg", ".jpeg")) else \
        "image/gif" if row.filename.lower().endswith(".gif") else \
        "image/webp" if row.filename.lower().endswith(".webp") else None
    return FileResponse(row.path, filename=row.filename, media_type=media,
                        content_disposition_type="inline")


@app.get("/api/chat/shots/{name}")
def chat_shot(name: str):
    from fastapi.responses import FileResponse
    safe = Path(name).name
    target = DATA_DIR / "chat-shots" / safe
    if not target.is_file():
        raise HTTPException(404, "截图不存在")
    return FileResponse(str(target), media_type="image/png")


@app.get("/api/chat/history")
def chat_history(session_id: int = 1, session: Session = Depends(db)):
    return {"messages": global_history(session, session_id=session_id),
            "session_id": session_id}


def _chat_has_recon_proof(session, body) -> bool:
    """账号/规则截图，或带 SRC/规则/授权语义的链接，才算被动收集开工证明。"""
    ids = [int(item) for item in (body.attachment_ids or []) if str(item).isdigit()]
    if ids and session.query(Attachment).filter(Attachment.id.in_(ids)).count():
        return True
    low = body.content.lower()
    if "http://" not in low and "https://" not in low:
        return False
    return any(word in low for word in
               ("src", "众测", "规则", "scope", "授权", "收录"))


def _apply_workflow_action(session, reply: str, content: str = "", has_proof: bool = False,
                           allow_workflow: bool = True) -> str:
    """点名资产才允许开工。未指定资产的信息收集即使模型套了模板，也不查授权清单。"""
    action, cleaned = authz.extract_workflow_action(reply)
    if not action:
        return reply
    if not allow_workflow:
        return (cleaned + chr(10) + chr(10)
                + "当前请求没有点名可测试资产，未创建任务。").strip()
    try:
        note = authz.handle_workflow_action(session, action)
    except Exception as exc:
        note = f"创建任务失败：{exc}"
    return (cleaned + chr(10) + chr(10) + note).strip()


_CHAT_TOOL_ROUNDS = 6


def _chat_wrap_messages(messages, content: str) -> list:
    """Build a text-only closing turn after the tool budget is exhausted.

    Tool protocol history is intentionally not forwarded: some gateways reject
    tool messages without a tools payload. Only actual call/result text survives,
    and the model is told not to turn an exhausted loop into a success claim.
    """
    lines = []
    for item in messages or []:
        if item.get("role") == "assistant" and item.get("tool_calls"):
            for call in item.get("tool_calls") or []:
                fn = call.get("function") or {}
                lines.append(f"调用 {fn.get('name') or ''}: {str(fn.get('arguments') or '')[:600]}")
        elif item.get("role") == "tool":
            lines.append(f"结果: {str(item.get('content') or '')[:1800]}")
    transcript = authz.redact_secrets("\n".join(lines) or "（没有执行任何工具）")
    system = ("你是 探途 首页执行者。工具回合已经结束，不能调用工具。"
              "只能总结给出的真实工具结果；不得声称未执行的动作已完成，"
              "不得把计划、缓存复核或回合耗尽当成收集成功。")
    user = (f"用户请求：{content[:4000]}\n\n真实工具记录：\n{transcript}\n\n"
            "请用中文给出最终说明：完成了什么、失败或阻塞什么、还有哪些未完成。")
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def _run_chat_tools(session, provider, messages, content: str, conversation: str = ""):
    """首页工具环：模型调用，平台执行，并把每一步耗时/结果留给前端展示。"""
    import json as _json
    import time as _time
    import chat_actions
    import engine
    import src_recon
    try:
        from usage_accounting import chat_observer
    except Exception:
        def chat_observer(line, **_kwargs):
            return line

    home_id = int(conversation[5:]) if conversation.startswith("home:") and conversation[5:].isdigit() else 1

    def observe(line, feature="主页工具对话"):
        try:
            return chat_observer(line, source="home_tools", feature=feature,
                                 home_session_id=home_id)
        except Exception:
            return line

    # 每轮重新组装工具：Agent 刚通过 mcp_manage 注册的 MCP 工具，下一轮即可调用。
    notes, steps = [], []
    project_id = None
    browser_state = {}
    total_started = _time.monotonic()
    _TOTAL_CHAT_SECONDS = 300

    def _remaining_seconds():
        return _TOTAL_CHAT_SECONDS - (_time.monotonic() - total_started)

    for _ in range(_CHAT_TOOL_ROUNDS):
        if _remaining_seconds() <= 0:
            notes.append("主页工具总时限已到（300秒），返回部分结果")
            break
        # 每轮重新组装：mcp_manage 新注册/探测的 MCP 工具下一轮立即可用。
        try:
            mcp_specs, _mcp_map = chat_actions.mcp_chat_specs(session)
        except Exception:
            mcp_specs, _mcp_map = [], {}
        specs = src_recon.chat_tool_specs() + chat_actions.specs() + mcp_specs
        started = _time.time()
        started_at = __import__("datetime").datetime.now().astimezone().isoformat()
        try:
            timeout_value = min(90, max(5, _remaining_seconds()))
            failover_fn = getattr(engine, "_call_model_with_failover", None)
            if callable(failover_fn):
                failover = failover_fn(
                    session, provider, messages,
                    lambda candidate, candidate_key: llm_chat_tools(
                        candidate, candidate_key, messages, specs,
                        timeout=timeout_value, max_tokens=chat_tokens(session),
                        reasoning_effort=reasoning_effort(session),
                        usage_callback=observe(candidate, "主页工具对话")),
                    retry_same=True,
                    backoff=lambda attempt: _time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
                    allow_profile_rotation=True,
                    key_resolver=lambda _candidate: "",
                    **_chat_rotation_options(session, "coordinator", f"home:{home_id}"),
                )
                response = failover["value"]
                switched = failover["switched_from"]
                provider = failover["provider"]
            else:
                response = llm_chat_tools(
                    provider, get_provider_key(provider), messages, specs,
                    timeout=timeout_value, max_tokens=chat_tokens(session),
                    reasoning_effort=reasoning_effort(session),
                    usage_callback=observe(provider, "主页工具对话"))
                switched = ""
        except LLMError as exc:
            kind = getattr(exc, "kind", "unknown")
            if not isinstance(kind, str):
                kind = "unknown"
            try:
                import quota
                hint = quota.safe_hint(kind)
            except Exception:
                hint = str(exc)
            return "", [f"模型调用失败（{kind}）：{hint}"], project_id, steps, browser_state
        if switched:
            ms = int((_time.time() - started) * 1000)
            steps.append({"stage": "worker", "lane": "", "startedAt": started_at, "ms": ms,
                          "prompt": 0, "out": 0, "tps": 0, "done": True, "tools": [],
                          "thoughts": [f"原模型调用失败，已轮换到 {provider.name}（{provider.model}）"]})
        usage = response.get("usage") or {}
        prompt_tok = int(usage.get("prompt_tokens") or 0)
        out_tok = int(usage.get("completion_tokens") or 0)
        ms = int((_time.time() - started) * 1000)
        calls = response.get("tool_calls") or []
        if not calls:
            text = sanitize_reply(response.get("content") or "")
            calls, text = chat_actions.parse_text_calls(text)
            if not calls:
                steps.append({
                    "stage": "worker", "lane": "", "startedAt": started_at, "ms": ms,
                    "prompt": prompt_tok, "out": out_tok,
                    "tps": round(out_tok / (ms / 1000), 1) if ms and out_tok else 0,
                    "done": True, "tools": [],
                    "thoughts": ["本轮已生成回复，未再调用工具。"],
                })
                return text, notes, project_id, steps, browser_state
        else:
            text = response.get("content") or ""

        openai_calls = getattr(engine, "_openai_tool_calls", None)
        if not callable(openai_calls):
            openai_calls = lambda items: [
                {"id": item.get("id") or "", "type": "function",
                 "function": {"name": item.get("name") or "",
                              "arguments": _json.dumps(item.get("arguments") or {}, ensure_ascii=False)}}
                for item in items]
        messages.append({"role": "assistant", "content": text or None,
                         "tool_calls": openai_calls(calls)})
        tool_rows = []
        for index, call in enumerate(calls):
            if index >= 3:
                # Complete the tool protocol for calls we did not execute. Leaving
                # assistant tool_calls unanswered can make the next model turn fail.
                messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                                 "content": _json.dumps({
                                     "ok": False, "executed": False,
                                     "error": "tool_call_budget_exceeded"}, ensure_ascii=False)})
                notes.append(f"{call.get('name') or 'tool'}:未执行（单轮最多3个工具调用）")
                continue
            name = str(call.get("name") or "")
            args = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
            if conversation:
                args.setdefault("conversation", conversation)
            tool_started = _time.time()
            try:
                if name == "src_recon":
                    result = src_recon.execute_chat_tool(session, name, args, passive_only=True)
                else:
                    result = chat_actions.execute(session, name, args)
            except Exception as exc:
                result = {"ok": False, "error": str(exc)[:500]}
            tool_ms = int((_time.time() - tool_started) * 1000)
            if isinstance(result, dict) and result.get("project_id"):
                project_id = result["project_id"]
            if name.startswith("browser_"):
                slot = str(result.get("slot") or args.get("slot") or "A").upper()
                browser_state.update({"running": True, "slot": slot})
                if result.get("url"):
                    browser_state["shot"] = result["url"]
            ok = bool(result.get("ok", True))
            label = args.get("op") or args.get("url") or args.get("alias") or args.get("slot") or ""
            notes.append(f"{name}:{label} {'ok' if ok else result.get('error')}")
            tool_rows.append({"name": name, "args": str(label)[:120], "ok": ok,
                              "ms": tool_ms,
                              "result": _json.dumps(result, ensure_ascii=False)[:240]})
            op = str(args.get("op") or "")
            if name == "src_recon" and op in ("read_source", "read_public"):
                tool_content_limit = 24000
            elif name == "src_recon" and op in ("web_search", "engine_search"):
                tool_content_limit = 12000
            elif name.startswith("mcp__"):
                tool_content_limit = 12000
            else:
                tool_content_limit = 4000
            messages.append({"role": "tool", "tool_call_id": call.get("id") or "",
                             "content": _json.dumps(result, ensure_ascii=False)[:tool_content_limit]})
        steps.append({
            "stage": "worker", "lane": "", "startedAt": started_at, "ms": ms,
            "prompt": prompt_tok, "out": out_tok,
            "tps": round(out_tok / (ms / 1000), 1) if ms and out_tok else 0,
            "done": True, "tools": tool_rows,
            "thoughts": [],
        })
        if _time.monotonic() - total_started > _TOTAL_CHAT_SECONDS:
            notes.append("主页工具总时限已到（300秒），返回部分结果")
            break
    if _time.monotonic() - total_started > _TOTAL_CHAT_SECONDS:
        return "", notes, project_id, steps, browser_state
    notes.append("工具回合已用完，未拿到最终说明")
    # Final text-only closing turn. It cannot execute tools, and an empty result
    # stays explicit as "incomplete" rather than being rendered as success.
    final = ""
    try:
        final = sanitize_reply(llm_chat(
            provider, get_provider_key(provider) if getattr(provider, "name", "") else "",
            _chat_wrap_messages(messages, content), timeout=120,
            max_tokens=chat_tokens(session), reasoning_effort=reasoning_effort(session),
            usage_callback=observe(provider, "主页工具总结")) or "")
    except Exception:
        final = ""
    if final:
        steps.append({
            "stage": "worker", "lane": "",
            "startedAt": __import__("datetime").datetime.now().astimezone().isoformat(),
            "ms": 0, "prompt": 0, "out": 0, "tps": 0, "done": True, "tools": [],
            "thoughts": ["工具回合已用完，追加无工具总结。"],
        })
    return final, notes, project_id, steps, browser_state


def _recon_debug(message: str) -> None:
    """Local-only stage timing for homepage passive collection diagnosis."""
    try:
        from pathlib import Path
        path = Path(STORE_DATA_DIR) / "recon-debug.log"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"{__import__('time').time():.3f} {message}\n")
    except Exception:
        pass


@app.post("/api/chat")
def global_chat(body: GlobalChatRequest, session: Session = Depends(db)):
    content = authz.redact_secrets(body.content.strip())
    has_proof = _chat_has_recon_proof(session, body)
    if not content and not has_proof:
        raise HTTPException(422, "消息不能为空")
    provider = pick_provider(session, body.profile_id)
    if provider is None:
        raise HTTPException(409, "还没有可用的模型供应商，请先在左侧添加模型")
    session_id = int(body.session_id or 1)
    from datetime import datetime as _sent_dt, timezone as _sent_tz
    sent_at = _sent_dt.now(_sent_tz.utc)
    # 工具编排只决定「是否给模型工具」，不代替模型选择任务。
    # 浏览器导航、资产收集、登录、截图都由模型根据上下文自行调用；
    # 平台不再按关键词自动建项目或自动启动被动收集。
    _action_intent = any(word in content for word in (
        "浏览器", "打开", "跳转", "访问", "登录", "凭证", "截图", "收集", "测绘",
        "资产", "src", "侦察", "扫描", "探测", "browser", "mcp", "skill",
        "工具", "注册", "探活"))
    if _action_intent:
        _ctx, _meta = build_context(session, content, (), full_access_enabled(session))
        messages = global_messages(session, content, body.attachment_ids,
                                   session_id=session_id) + _ctx
        messages.append({"role": "user", "content":
                         "请先判断用户真实意图，再自行选择工具："
                         "只是打开/跳转/访问/截图/登录网页时，用 browser_open 等浏览器工具，"
                         "不要创建项目、不要写 assets.json、不要调用 src_recon.collect；"
                         "只有用户明确要求信息收集、资产测绘、收录规则或 SRC 收集时，才使用收集工具。"
                         "打开页面不等于测试授权，主动测试仍按项目 scope 校验。"})
        reply, notes, project_id, steps, browser_state = _run_chat_tools(
            session, provider, messages, content, conversation=f"home:{session_id}")
        if not reply:
            if notes and str(notes[0]).startswith("模型调用失败"):
                reply = str(notes[0])
            else:
                reply = ("工具回合已用完，未拿到完整的最终说明；以下仅为实际执行记录，"
                         "不代表任务完成。")
                reply += ((" " + "；".join(notes[:6])) if notes else "")
        named = (any(k in content for k in ("测试", "渗透", "开工", "启动", "工作流",
                                            "跑一遍", "漏洞验证", "自动测试"))
                 and bool(authz.recon_scope_hint(content).get("named_host")))
        reply = _apply_workflow_action(session, reply, content, has_proof, allow_workflow=named)
        record_global_chat(session, content, reply, session_id=session_id,
                           sent_at=sent_at, attachment_ids=body.attachment_ids, steps=steps)
        session.commit()
        return {"reply": reply, "provider": provider.name, "model": provider.model,
                "model_switched": False, "refused": is_refusal(reply),
                "context": _meta, "tool_notes": notes, "project_id": project_id,
                "steps": steps, "browser": browser_state}

    from usage_accounting import chat_observer
    _ctx, _meta = build_context(session, content, (), full_access_enabled(session), as_data=True)
    plain_messages = ordinary_chat_messages(
        global_messages(session, content, body.attachment_ids, session_id=session_id), _ctx)

    def observe(line, stream=False):
        return chat_observer(line, source="home_plain", feature="主页对话",
                             home_session_id=session_id, stream=stream)

    # 工作流路由请求不走流式：模型会输出 start_workflow JSON 块，流式会先闪一下
    _route_intent = any(k in content for k in (
        "工作流", "workflow", "开工", "启动自动", "跑一遍"))
    if body.stream and not _route_intent:
        import json as _json
        from datetime import datetime as _dt, timezone as _tz
        from fastapi.responses import StreamingResponse

        def _stream_with_failover(active_provider):
            def invoke(candidate, candidate_key):
                pieces = list(llm_chat_stream(
                    candidate, candidate_key, plain_messages, timeout=180,
                    max_tokens=chat_tokens(session), reasoning_effort=reasoning_effort(session),
                    usage_callback=observe(candidate, stream=True)))
                return {"provider": candidate, "pieces": pieces}

            return engine._call_model_with_failover(
                session, active_provider, plain_messages, invoke,
                retry_same=True,
                backoff=lambda attempt: time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
                allow_profile_rotation=True,
                **_chat_rotation_options(session, "coordinator", f"home:{session_id}"),
            )

        def _gen():
            full = []
            yield "data: " + _json.dumps({"type": "start"}) + "\n\n"
            try:
                stream_result = _stream_with_failover(provider)
                active_provider = stream_result["provider"]
                for piece in stream_result["value"]["pieces"]:
                    if piece["type"] == "delta":
                        full.append(piece["text"])
                        yield "data: " + _json.dumps({"type": "delta", "text": piece["text"]}) + "\n\n"
                    elif piece["type"] == "done":
                        reply = sanitize_reply(piece["reply"])
                        if is_refusal(reply):
                            yield "data: " + _json.dumps({
                                "type": "model_refusal", "provider": active_provider.name,
                                "model": active_provider.model}) + "\n\n"
                            try:
                                retry = llm_chat(active_provider, get_provider_key(active_provider),
                                                 structured_messages(plain_messages),
                                                 timeout=180, max_tokens=chat_tokens(session),
                                                 reasoning_effort=reasoning_effort(session),
                                                 usage_callback=observe(active_provider))
                                retry = sanitize_reply(retry)
                                if not is_refusal(retry):
                                    reply = retry
                            except Exception:
                                pass
                            if is_refusal(reply):
                                pool = strong_pool(session.query(Provider).all(), active_provider, get_provider_key)
                                for candidate in pool:
                                    try:
                                        alt = llm_chat(candidate, get_provider_key(candidate),
                                                       structured_messages(plain_messages),
                                                       timeout=180, max_tokens=chat_tokens(session),
                                                       reasoning_effort=reasoning_effort(session),
                                                       usage_callback=observe(candidate))
                                        alt = sanitize_reply(alt)
                                        if not is_refusal(alt):
                                            reply = alt
                                            yield "data: " + _json.dumps({
                                                "type": "model_switched", "provider": candidate.name,
                                                "model": candidate.model}) + "\n\n"
                                            break
                                    except Exception:
                                        continue
                        reply = _apply_workflow_action(session, reply, content, has_proof)
                        record_global_chat(session, content, reply, session_id=session_id,
                                           sent_at=sent_at, attachment_ids=body.attachment_ids)
                        session.commit()
                        yield "data: " + _json.dumps({"type": "done", "reply": reply,
                                                      "at": _dt.now(_tz.utc).astimezone().isoformat(),
                                                      "usage": piece.get("usage"), "refused": is_refusal(reply)}) + "\n\n"
            except LLMError as exc:
                yield "data: " + _json.dumps({"type": "error", "detail": str(exc)}) + "\n\n"
            except Exception:
                yield "data: " + _json.dumps({"type": "error",
                                              "detail": _SSE_STREAM_FALLBACK}) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    try:
        failover = engine._call_model_with_failover(
            session, provider, plain_messages,
            lambda candidate, candidate_key: llm_chat(
                candidate, candidate_key, plain_messages, timeout=180,
                max_tokens=chat_tokens(session), reasoning_effort=reasoning_effort(session),
                usage_callback=observe(candidate)),
            retry_same=True,
            backoff=lambda attempt: time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0)),
            allow_profile_rotation=True,
            **_chat_rotation_options(session, "coordinator", f"home:{session_id}"),
        )
        reply = failover["value"]
        provider = failover["provider"]
    except LLMError as exc:
        raise HTTPException(502, str(exc)) from exc
    reply = sanitize_reply(reply)
    used = provider
    if is_refusal(reply):
        # 同模型：结构化任务重试（模型无关协议）
        try:
            retry = llm_chat(provider, get_provider_key(provider),
                             structured_messages(plain_messages),
                             timeout=180, max_tokens=chat_tokens(session),
                             reasoning_effort=reasoning_effort(session), usage_callback=observe(provider))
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
                                   structured_messages(plain_messages),
                                   timeout=180, max_tokens=chat_tokens(session),
                                   reasoning_effort=reasoning_effort(session), usage_callback=observe(candidate))
                    alt = sanitize_reply(alt)
                    if not is_refusal(alt):
                        reply, used = alt, candidate
                        break
                except Exception:
                    continue
    reply = _apply_workflow_action(session, reply, content, has_proof)
    record_global_chat(session, content, reply, session_id=session_id,
                       sent_at=sent_at, attachment_ids=body.attachment_ids)
    session.commit()
    return {"reply": reply, "provider": used.name, "model": used.model,
            "model_switched": used.id != provider.id,
            "refused": is_refusal(reply), "context": _meta}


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


@app.get("/api/watchdog/tickets")
def watchdog_tickets(limit: int = 50):
    """看门狗工单（下调上）：只有票存在时监视者才需要被唤醒。删票=已消费。"""
    import watchdog
    return {"items": watchdog.pending(limit=max(1, min(int(limit), 200)))}


@app.delete("/api/watchdog/tickets")
def watchdog_clear(run_id: int | None = None, kind: str | None = None):
    import watchdog
    return {"cleared": watchdog.clear(run_id=run_id, kind=kind)}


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


def _instances_root() -> Path:
    explicit = os.environ.get("CPTF_INSTANCE_ROOT", "").strip()
    if explicit:
        return Path(explicit).resolve().parent
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "CPTF-instances"


def _instance_edition_dir() -> str:
    return "CPTF-offline" if _edition_name() == "offline" else "CPTF"


def _default_instance_data_dir() -> Path:
    root_env = os.environ.get("CPTF_INSTANCE_ROOT", "").strip()
    if root_env:
        # <base>/CPTF-instances/<name> -> <base>
        base = Path(root_env).resolve().parent.parent
    else:
        base = Path(os.environ.get("APPDATA")
                    or str(Path.home() / "AppData" / "Roaming"))
    return base / _instance_edition_dir()


def _instance_data_dir(root: Path, name: str) -> Path:
    base = Path(root) / name
    for candidate in (base / "CPTF", base / "CPTF-offline", base / "探途"):
        if candidate.is_dir():
            return candidate
    return base / _instance_edition_dir()


def _instance_port(folder: Path) -> int:
    for path in (Path(folder) / "port.txt", Path(folder).parent / "port.txt"):
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            continue
    return 0


def _instance_alive(port: int) -> bool:
    if not port:
        return False
    import socket
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.4):
            return True
    except OSError:
        return False


def _copy_signed_updates(source: Path, target: Path) -> dict:
    """Give a new instance the current signed snapshot without sharing its data.

    Only the pointer and the exact patch directory it names are copied; the
    child still verifies signature/seq at boot against the EXE baseline.
    """
    import json
    import shutil
    pointer = Path(source) / "native-current.json"
    if not pointer.is_file():
        return {"copied": False, "reason": "no_signed_update"}
    try:
        doc = json.loads(pointer.read_text(encoding="utf-8"))
        name = str(doc.get("directory") or "")
        if not re.fullmatch(r"patch-[A-Za-z0-9.-]+-\d+-[0-9a-f]{32}", name):
            raise ValueError("pointer_invalid")
        source_patch = Path(source) / name
        if not source_patch.is_dir():
            raise ValueError("patch_missing")
        target = Path(target)
        target.mkdir(parents=True, exist_ok=True)
        destination = target / name
        if not destination.is_dir():
            shutil.copytree(source_patch, destination)
        shutil.copy2(pointer, target / "native-current.json")
        return {"copied": True, "directory": name, "seq": doc.get("seq")}
    except (OSError, ValueError):
        raise HTTPException(409, "当前签名更新复制失败，已拒绝启动新实例") from None


@app.get("/api/instances")
def instance_list():
    """List isolated instances; each has its own DB/secrets/workspaces/port."""
    root = _instances_root()
    current = CPTF_INSTANCE or "default"
    default_data = _default_instance_data_dir()
    items = [{"name": "default", "current": current == "default",
              "port": _instance_port(default_data),
              "data_dir": str(default_data), "running": True}]
    try:
        children = sorted((p for p in root.iterdir() if p.is_dir()),
                          key=lambda p: p.name.lower()) if root.is_dir() else []
    except OSError:
        children = []
    for child in children:
        if not _INSTANCE_RE.fullmatch(child.name):
            continue
        data = _instance_data_dir(root, child.name)
        port = _instance_port(data)
        items.append({"name": child.name, "current": child.name == current,
                      "port": port, "data_dir": str(data),
                      "running": _instance_alive(port)})
    return {"current": current, "root": str(root), "items": items}


class InstanceLaunchRequest(BaseModel):
    name: str


@app.post("/api/instances/launch")
def instance_launch(body: InstanceLaunchRequest):
    """Start a second isolated window (oneapi vs ntrapi, no shared DB/port)."""
    import subprocess

    name = str(body.name or "").strip()
    if not _INSTANCE_RE.fullmatch(name) or name in {".", ".."}:
        raise HTTPException(422, "实例名只能是 1-32 位字母/数字/._-，且以字母或数字开头")
    if name == (CPTF_INSTANCE or "default"):
        raise HTTPException(409, "这就是当前实例")
    root = _instances_root()
    instance_root = root / name
    data = _instance_data_dir(root, name)
    port = _instance_port(data)
    if _instance_alive(port):
        raise HTTPException(409, f"实例 {name} 已在运行（端口 {port}）")
    try:
        data.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HTTPException(409, f"实例目录不可写：{exc}") from None
    updates = _copy_signed_updates(_hotupdate.updates_root(), _hotupdate.updates_root(data))
    frozen = bool(getattr(sys, "frozen", False))
    if frozen:
        command = [sys.executable]
    else:
        desktop = Path(__file__).with_name("desktop.py")
        if not desktop.is_file():
            raise HTTPException(409, "源码模式缺少 desktop.py，无法启动独立窗口")
        command = [sys.executable, str(desktop)]
    env = os.environ.copy()
    env["APPDATA"] = str(instance_root)
    env["CPTF_INSTANCE"] = name
    env["CPTF_INSTANCE_ROOT"] = str(instance_root)
    env["CPTF_DATA_DIR"] = str(data)
    env["CPTF_AGGREGATOR_DB"] = str(data / "aggregator.db")
    env["CPTF_AGGREGATOR_SECRETS"] = str(data / "secrets.json")
    kwargs = {"env": env, "cwd": str(Path(__file__).resolve().parent), "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = (subprocess.DETACHED_PROCESS
                                   | subprocess.CREATE_NEW_PROCESS_GROUP)
    else:
        kwargs["start_new_session"] = True
    try:
        process = winproc.popen(command, **kwargs)
    except OSError as exc:
        raise HTTPException(409, f"启动失败：{exc}") from None
    return {"ok": True, "name": name, "pid": process.pid,
            "data_dir": str(data), "port_file": str(data / "port.txt"),
            "updates": updates,
            "note": "新实例独立数据库/密钥/工作区/浏览器配置，端口稍后写入该实例 port.txt。"}


@app.get("/api/settings")
def settings(session: Session = Depends(db)):
    prefs = ui_prefs(session)
    hot_version = _running_hot_version()
    effective_version = running_version()
    return {"report_root": str(report_root(session)), "thinking_effort": thinking_effort(session),
            "full_access": full_access_enabled(session), "version": VERSION_TAG,
            "base_version": BASE_VERSION,
            "hot_version": hot_version, "effective_version": effective_version,
            # 版本形态：online（正式服）/ offline（隔离离线包）。
            # 用户要求：两者必须一眼分得清，所以接口里显式给 edition，
            # 前端标题栏 + 侧栏品牌一起标，避免开错窗口操作错库。
            "edition": _edition_name(),
            "instance": CPTF_INSTANCE or "default",
            "data_dir": str(STORE_DATA_DIR),
            "chat_tokens": chat_tokens(session),
            "effort_tokens": effort_tokens(session),
            "theme": prefs["theme"], "font_scale": prefs["font_scale"],
            "autostart": windows_autostart_enabled() if os.name == "nt" else prefs["autostart"],
            "minimize_to_tray": prefs["minimize_to_tray"],
            "report_email": prefs.get("report_email") or "",
            # 2026-12-19：Burp 拉起策略（auto/always/off），供设置页读写与展示。
            "burp_mode": prefs.get("burp_mode") or "auto"}


class UiPrefsRequest(BaseModel):
    theme: Optional[str] = None
    font_scale: Optional[int] = None
    autostart: Optional[bool] = None
    minimize_to_tray: Optional[bool] = None
    report_email: Optional[str] = None
    burp_mode: Optional[str] = None


@app.put("/api/settings/ui")
def update_ui_prefs(body: UiPrefsRequest, session: Session = Depends(db)):
    warning = None
    autostart = body.autostart
    if body.autostart is not None:
        try:
            autostart = set_windows_autostart(bool(body.autostart))
        except (OSError, ValueError) as exc:
            # 注册表/开机项失败不能拖垮整个设置保存；如实回报并保留实际状态。
            autostart = windows_autostart_enabled() if os.name == "nt" else False
            warning = f"开机自启动设置失败：{exc}"
    try:
        prefs = set_ui_prefs(session, theme=body.theme, font_scale=body.font_scale,
                             autostart=autostart, minimize_to_tray=body.minimize_to_tray,
                             report_email=body.report_email, burp_mode=body.burp_mode)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(500, f"偏好保存失败：{exc}") from exc
    if warning:
        prefs["autostart_warning"] = warning
    try:
        session.commit()
    except Exception as exc:
        session.rollback()
        raise HTTPException(500, f"偏好保存失败：{exc}") from exc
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
class ReconCollectRequest(BaseModel):
    target: str
    program: str = ""
    engines: str = ""
    include_ct: bool = False


@app.post("/api/projects/{project_id}/recon/collect")
def run_project_recon_collect(project_id: int, body: ReconCollectRequest,
                              session: Session = Depends(db)):
    """Direct passive collection entry; no model/tool loop and no scope grant."""
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    target = str(body.target or "").strip().lower()
    if not target:
        raise HTTPException(422, "target 不能为空")
    result = src_recon.collect_assets(
        project, target=target, program=str(body.program or "").strip().lower(),
        engines=str(body.engines or ""), include_ct=bool(body.include_ct))
    session.commit()
    return result


class ReconCollectJobRequest(BaseModel):
    target: str
    program: str = ""
    engines: str = ""
    include_ct: bool = True
    max_pages: int = Field(default=1, ge=1, le=3)
    max_terms: int = Field(default=2, ge=1, le=6)
    budget_seconds: float = Field(default=240, ge=15, le=600)


@app.post("/api/projects/{project_id}/recon/collect/jobs")
def start_project_recon_collect_job(project_id: int, body: ReconCollectJobRequest,
                                    session: Session = Depends(db)):
    """Queue passive collection; returns immediately with a persisted job id."""
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    target = str(body.target or "").strip().lower()
    if not target:
        raise HTTPException(422, "target 不能为空")
    job = src_recon.start_collect_job(
        project, target=target, program=str(body.program or "").strip().lower(),
        engines=str(body.engines or ""), include_ct=bool(body.include_ct),
        max_pages=int(body.max_pages), max_terms=int(body.max_terms),
        budget_seconds=float(body.budget_seconds))
    if not job.get("ok"):
        raise HTTPException(422, job.get("reason") or "collect_job_failed")
    session.commit()
    return job


@app.get("/api/projects/{project_id}/recon/collect/jobs")
def list_project_recon_collect_jobs(project_id: int, limit: int = 10,
                                    session: Session = Depends(db)):
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    return src_recon.list_collect_jobs(project, limit=limit)


@app.get("/api/projects/{project_id}/recon/collect/jobs/{job_id}")
def read_project_recon_collect_job(project_id: int, job_id: str,
                                   session: Session = Depends(db)):
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    try:
        job = src_recon.collect_job(project, job_id)
    except ValueError:
        raise HTTPException(422, "job_id 无效") from None
    if job.get("status") == "not_found":
        raise HTTPException(404, "任务不存在")
    return job


class AssetImportRequest(BaseModel):
    assets: list = Field(default_factory=list)
    default_in_scope: bool = False


class AssetReviewRequest(BaseModel):
    assets: list = Field(default_factory=list)
    status: Literal["pending", "tested", "confirmed", "false_positive"] = "pending"


class AssetDeleteRequest(BaseModel):
    assets: list = Field(default_factory=list)


@app.post("/api/projects/{project_id}/assets/review-status")
def review_project_assets(project_id: int, body: AssetReviewRequest,
                          session: Session = Depends(db)):
    """Local annotation only: scope/runnable/authorization are never changed."""
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    result = src_recon.set_asset_review_status(project, body.assets, body.status)
    if not result.get("ok"):
        raise HTTPException(422, result.get("reason") or "review_status_failed")
    return result


@app.post("/api/projects/{project_id}/assets/delete")
def delete_project_assets(project_id: int, body: AssetDeleteRequest,
                          session: Session = Depends(db)):
    """Remove selected candidate rows from the inventory; no scope change."""
    import src_recon
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    if not body.assets:
        raise HTTPException(422, "assets 不能为空")
    result = src_recon.delete_assets(project, body.assets)
    if not result.get("ok"):
        raise HTTPException(422, result.get("reason") or "asset_delete_failed")
    return result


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
    enabled: Optional[StrictBool] = None
    min_severity: str = "high"
    mail_transport: Optional[dict] = None


class NotifyTestRequest(BaseModel):
    channel_id: str = "email"
    title: str = "测试推送（探途）"
    severity: str = "high"


@app.get("/api/notify")
def notify_list(session: Session = Depends(db)):
    return {"channels": notify.channels(session)}


@app.put("/api/notify")
def notify_configure(body: NotifyChannelRequest, session: Session = Depends(db)):
    try:
        result = notify.configure(session, body.model_dump(exclude_none=True, exclude_unset=True))
    except notify.NotifyError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return result


@app.post("/api/notify/test")
def notify_test(body: NotifyTestRequest, session: Session = Depends(db)):
    try:
        result = notify.test_delivery(session, body.channel_id)
    except notify.NotifyError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"results": [result]}


@app.get("/api/notify/readiness")
def notify_readiness(session: Session = Depends(db)):
    """Read configuration availability only; never sends a test message."""
    return notify.delivery_readiness(session)


@app.get("/api/system/sandbox")
def sandbox_readiness():
    """Read-only structural prerequisites, never enable Windows or launch a VM."""
    import sandbox_backend
    state = sandbox_backend.availability()
    return {name: state.get(name) for name in (
        "available", "executed", "vm_verified", "feature_enabled", "runtime_validated",
        "ready_evidence_checked", "backend", "status", "reason")}


@app.get("/api/system/toolchain")
def toolchain_readiness():
    """Read existing loopback listeners only; does not install or launch tools."""
    return {"ports": toolchain.toolchain_status(), "started": False}


@app.get("/api/notify/inbox")
def notify_inbox():
    return {"items": notify.drain_inbox()}


class InboxSentRequest(BaseModel):
    path: str
    receipt: Optional[dict] = None


@app.post("/api/notify/inbox/sent")
def notify_inbox_sent(body: InboxSentRequest):
    if not notify.mark_inbox_sent(body.path, body.receipt):
        raise HTTPException(409, "缺少有效投递回执或文件不属于本机邮件队列，未标记已发送")
    return {"ok": True, "status": "sent"}


@app.put("/api/projects/{project_id}/workspace")
def update_workspace(project_id: int, body: WorkspaceRequest, session: Session = Depends(db)):
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    try:
        path = set_workspace(session, project, body.path)
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(500, f"工作区保存失败：{exc}") from exc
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


class CredentialProbeConfig(BaseModel):
    enabled: bool = False
    tools: list = Field(default_factory=list)
    wordlists: list = Field(default_factory=list)
    rps: float = 5.0
    max_attempts: int = 1000
    reserve: int = 1


@app.get("/api/projects/{project_id}/credential-probe")
def get_project_credential_probe(project_id: int, session: Session = Depends(db)):
    """项目级登录口验证配置（工具/字典/并发率/上限/每账号保留次数），可人工修改。"""
    # r19 已把模块改名为 auth_probe；这里若还 import credential_probe，接口恒 500，
    # 配置永远写不进去，登录口弱口令验证整条链路无法启用。
    import auth_probe as credential_probe

    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    return {
        "config": credential_probe.project_config(project.rules_snapshot or {}),
        "defaults": {"rps": credential_probe.DEFAULT_RPS,
                     "max_attempts": credential_probe.DEFAULT_MAX_ATTEMPTS,
                     "reserve": credential_probe.RESERVE_ATTEMPTS},
        "available_tools": list(credential_probe.CREDENTIAL_TOOLS),
    }


@app.put("/api/projects/{project_id}/credential-probe")
def update_project_credential_probe(project_id: int, body: CredentialProbeConfig,
                                    session: Session = Depends(db)):
    import auth_probe as credential_probe

    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "项目不存在")
    rules = dict(project.rules_snapshot or {})
    rules["credential_probe"] = {
        "enabled": bool(body.enabled),
        "tools": [str(item) for item in body.tools if str(item) in credential_probe.CREDENTIAL_TOOLS],
        "wordlists": [str(item).strip() for item in body.wordlists if str(item).strip()],
        "rps": max(0.01, float(body.rps)),
        "max_attempts": max(1, int(body.max_attempts)),
        "reserve": max(0, int(body.reserve)),
    }
    project.rules_snapshot = rules
    session.commit()
    return {"config": credential_probe.project_config(rules)}


@app.put("/api/settings/report-root")
def update_report_root(body: ReportRootRequest, session: Session = Depends(db)):
    try:
        path = set_report_root(session, body.path)
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(500, f"报告目录保存失败：{exc}") from exc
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


class ChainsEnsureRequest(BaseModel):
    commit: bool = True


@app.post("/api/chains/ensure")
def chains_ensure(body: ChainsEnsureRequest = ChainsEnsureRequest(),
                  session: Session = Depends(db)):
    """补齐新增链的覆盖行并合并 settings.chains（大迭代新增链的运行时开关）。"""
    effective = ensure_chains(session)
    if body.commit:
        session.commit()
    return {"chains": effective, "count": len(effective), "committed": bool(body.commit)}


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
    同名覆盖。导入后立刻做一次真握手探活，status/detail/enabled 按探活结果写回；
    探活失败只标不可用并带原因，不让导入接口 500。"""
    created, updated, skipped, imported = 0, 0, [], []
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
        imported.append(row)
    session.commit()
    # 导入即探活：放到后台线程，导入接口立刻返回（stdio 探活最长 40s/个，串行会阻塞几分钟）。
    # 探活必须走 store.refresh_mcp —— 它保留完整 tool schema；只存 name/description 会让
    # agent 调用时报「MCP 缺少完整 input schema」。
    ids = [row.id for row in imported]
    if ids:
        threading.Thread(target=_probe_imported_mcp, args=(ids,), daemon=True).start()
    return {"created": created, "updated": updated, "skipped": skipped, "probing": ids}


def _probe_imported_mcp(server_ids):
    """后台探活导入的 MCP：保留完整 schema，连上就自动启用，失败只标不可用。"""
    import store as _store
    session = _store.SessionLocal()
    try:
        for server_id in server_ids:
            row = session.get(McpServer, server_id)
            if row is None:
                continue
            try:
                row.enabled = True
                refresh_mcp(row)
                if row.status != "connected":
                    row.enabled = False
            except Exception as exc:
                row.enabled = False
                row.status = "error"
                row.detail = f"探活失败：{type(exc).__name__}"
            session.commit()
    except Exception:
        session.rollback()
    finally:
        session.close()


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
frontend = (Path(sys._MEIPASS) / "frontend" if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[1] / "frontend")


def _frontend_file(rel: str):
    """逐文件查验 signed boot/baseline；保护态不吞异常或另走环境 fallback。"""
    import hotupdate
    if hotupdate.is_protected_runtime():
        return hotupdate.resolve_frontend_file(rel, frontend)
    try:
        return hotupdate.resolve_frontend_file(rel, frontend)
    except Exception:
        # 仅开发/非保护旧包保留容错，仍不得通过路径穿越读任意文件。
        parts = rel.replace("\\", "/").split("/")
        if any(p in {"", ".", ".."} or ":" in p for p in parts):
            return None
    cand = Path(os.environ.get("CPTF_FRONTEND_DIR") or frontend) / rel
    return cand if cand.is_file() else None


@app.get("/")
def home():
    # 窗口标题必须带版本形态：offline 与 online 可能同时开着，
    # 任务栏里靠标题区分，避免在离线包上操作正式服的库。
    # 用户版未激活时这里给激活页，工作台 HTML 不发给未授权客户端。
    page = license_guard.entry_page()
    index = _frontend_file(page)
    if index is None:
        raise HTTPException(404, page)
    return FileResponse(index, headers={
        "X-CPTF-Edition": _edition_name(),
        # 生效版本：签名热更新应用后必须显示补丁版本，不能仍报基线 VERSION_TAG。
        "X-CPTF-Version": running_version(),
        "Cache-Control": "no-store",
    })


# ---- 1.x 新子系统（文件预览 / Diff review / 终端 / 凭据 / 商城 / CLI / 分层日志）
# 单独成模块挂载：main.py 已经 2100 行，再堆 700 行会难维护。
import api_v1
# 自定义 skill 落盘装载（DATA_DIR/skills/*.json → SKILLS 注册表，幂等）
import skills as _skills_mod
_skills_mod.load_custom_skills()
app.include_router(api_v1.router)


# ---------- 超管批量凭证签发（合并进 main.py，随签名热更新生效）----------
def _license_batch_signer_path():
    from license_gate import role
    if role() == "user":
        return None
    override = os.environ.get("CPTF_BATCH_SIGNER")
    if override and Path(override).is_file():
        return Path(override)
    if getattr(sys, "frozen", False):
        candidate = Path(sys.executable).resolve().parent / "LicenseAdmin" / "cptf_batch_sign.py"
        if candidate.is_file():
            return candidate
    return None


def _license_batch_load_signer():
    path = _license_batch_signer_path()
    if path is None:
        raise HTTPException(404, "当前版本不包含凭证生成器")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_cptf_batch_signer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _license_batch_issuer_key_path():
    from license_gate import role
    if role() == "user":
        return None
    override = os.environ.get("CPTF_ISSUER_KEY_FILE")
    if override and Path(override).is_file():
        return Path(override)
    if getattr(sys, "frozen", False):
        candidate = Path(sys.executable).resolve().parent / "LicenseAdmin" / "issuer-key.dat"
        if candidate.is_file():
            return candidate
    return None


def _license_batch_bound_signer_available():
    if _license_batch_issuer_key_path() is None:
        return False
    try:
        import licensing_admin.bound_codes  # noqa: F401
        return True
    except Exception:
        return False


@app.get("/api/license/batch/status")
def license_batch_status():
    return {"available": _license_batch_signer_path() is not None,
            "bound_available": _license_batch_bound_signer_available()}


@app.post("/api/license/bound/sign")
def license_batch_bound_sign(body: dict, request: Request):
    from license_gate import _require_same_origin
    _require_same_origin(request)
    key_path = _license_batch_issuer_key_path()
    if key_path is None or not _license_batch_bound_signer_available():
        raise HTTPException(404, "当前版本不包含设备绑定签发模块")
    payload = body if isinstance(body, dict) else {}
    req_text = payload.get("request")
    kind = str(payload.get("kind") or "temporary")
    if type(req_text) is not str or len(req_text) > 128 or kind not in ("temporary", "permanent"):
        raise HTTPException(422, "设备请求码或授权类型错误")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from licensing_admin import AUDIENCE
        from licensing_admin.bound_codes import issue_bound_code
        from licensing_admin.state import _load_key_source
        key = Ed25519PrivateKey.from_private_bytes(_load_key_source(str(key_path)))
        code = issue_bound_code(key, req_text, audience=AUDIENCE, kind=kind)
    except Exception as exc:
        message = str(exc)
        if message in {"device_request_invalid"}:
            raise HTTPException(422, "设备请求码无效，请核对 REQ2- 请求码") from None
        if message in {"issuer_key_missing", "issuer_key_invalid"}:
            raise HTTPException(503, "超管签发密钥不可用") from None
        raise HTTPException(500, "设备绑定授权码生成失败") from None
    return {"code": code, "kind": kind, "audience": AUDIENCE}


@app.post("/api/license/batch/generate")
def license_batch_generate(body: dict, request: Request):
    from license_gate import _require_same_origin
    _require_same_origin(request)
    module = _license_batch_load_signer()
    kind = str((body or {}).get("kind") or "permanent")
    count = (body or {}).get("count", 10)
    if kind not in ("permanent", "temporary") or type(count) is not int or not 1 <= count <= 50:
        raise HTTPException(422, "凭证参数错误")
    try:
        codes = module.generate_batch(count=count, kind=kind)
    except Exception:
        raise HTTPException(500, "凭证生成失败") from None
    return {"codes": codes, "kind": kind, "count": len(codes)}


@app.get("/static/{path:path}")
def static_overlay(path: str):
    """静态资源走热更新覆盖：updates/versions/*/frontend/assets 优先于包内。"""
    rel = "assets/" + path.replace("\\", "/")
    found = _frontend_file(rel)
    if found is None:
        raise HTTPException(404, path)
    mime = "text/css" if path.endswith(".css") else None
    return FileResponse(found, media_type=mime,
                        headers={"Cache-Control": "no-store"})


# ---------- 热更新（不重新打包，直接换代码）----------
# 用户 2026-11-16 拍的方案：改一个 py 就要重打 109M 安装包太蠢，
# 给接口让你直接推 zip，装完重启即可。
_HOT_UPDATE_DIR = _hotupdate.updates_root() / "inbox"


@app.get("/api/system/protection")
def system_protection():
    """只读运行证明：供 frozen smoke 消费，不返回密钥、环境或宿主绝对路径。"""
    import hashlib
    import importlib.machinery
    import hotupdate
    import native_updates as native
    import protected_release as protection

    proof = {"schema_version": 1, "version": running_version(),
             "frozen": bool(getattr(sys, "frozen", False)),
             "protected": hotupdate.is_protected_runtime(),
             "ready": False, "native_count": 0, "modules": [],
             "baseline_trust": None, "running_seq": None, "latest_seq": None,
             "pending_restart": False}
    if not proof["protected"]:
        proof["mode"] = "unprotected"
        return proof
    proof["mode"] = "full-protected"
    if not hotupdate._SIGNED_BOOT_DONE:
        raise native.NativeUpdateError("Protection proof requires verified signed boot")
    # latest pointer 可前进，但只验证/报告此进程启动快照的实际模块来源。
    running, latest = hotupdate._signed_resources()
    trust = native.load_release_trust()
    baseline_root, baseline = native._baseline_profile()
    root, document = native._selected_core(running, baseline_root, baseline)
    source = "signedboot/native/core" if running and running.native_core else "_MEIPASS"
    for name in protection.CORE_MODULES:
        filename = document["modules"][name]
        expected = native._path(root / filename)
        loaded = sys.modules.get(name)
        spec = getattr(loaded, "__spec__", None)
        exact = False
        if loaded is not None:
            if (spec is None or not isinstance(spec.loader, importlib.machinery.ExtensionFileLoader)
                    or not spec.origin or native._path(spec.origin) != expected
                    or not getattr(loaded, "__file__", None)
                    or native._path(loaded.__file__) != expected):
                raise native.NativeUpdateError("Loaded native proof mismatch: " + name)
            exact = True
        with expected.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        record = document["files"][filename]
        if digest != record["sha256"] or expected.stat().st_size != record["size"]:
            raise native.NativeUpdateError("Native proof hash mismatch: " + name)
        proof["modules"].append({
            "name": name, "loaded": loaded is not None, "exact_loaded": exact,
            # 只有实际已加载模块才有 loaded_path；不是 find_spec 的推测。
            "loaded_path": source + "/" + filename if exact else None,
            "sha256": digest, "expected_sha256": record["sha256"], "hash_verified": True})
    proof["native_count"] = sum(row["exact_loaded"] for row in proof["modules"])
    proof["ready"] = proof["native_count"] == len(protection.CORE_MODULES)
    proof["baseline_trust"] = {
        "verified": True, "baseline_id": trust.baseline_id,
        "baseline_root_sha256": trust.baseline_root_digest,
        "trust_root_sha256": trust.digest, "min_seq": trust.min_seq}
    proof["running_seq"] = running.manifest["seq"] if running else trust.min_seq
    proof["latest_seq"] = latest.manifest["seq"] if latest else trust.min_seq
    proof["pending_restart"] = bool(latest) and (
        latest.directory != getattr(running, "directory", None))
    return proof


@app.get("/api/update/status")
def update_status():
    """当前版本 + 热更新状态；历史快照只在显式查看时全量验签。"""
    import hotupdate
    return {"version": running_version(), "edition": _edition_name(),
            "maintenance": _read_deployment_maintenance(),
            "hot": hotupdate.current(), "applied_at_boot": _HOT,
            "versions": [],
            "inbox": str(_HOT_UPDATE_DIR)}


@app.get("/api/update/versions")
def update_versions():
    """显式查看历史快照时，才对保留的全部签名快照做完整内容校验。"""
    import hotupdate
    return {"versions": hotupdate.list_versions()}


_HOT_UPDATE_MAX_BYTES = 200 * 1024 * 1024
_HOT_UPDATE_INTENT = "local-maintenance"


def _require_local_update(request: Request):
    """Reject browser cross-origin mutations. The intent header is not authentication."""
    headers = request.headers
    peer = request.client
    hosts = headers.getlist("host")
    origins = headers.getlist("origin")
    sites = headers.getlist("sec-fetch-site")
    scheme = request.scope.get("scheme")
    server = request.scope.get("server")
    if (peer is None or peer.host not in {"127.0.0.1", "::1"}
            or scheme not in {"http", "https"} or not server
            or headers.getlist("x-cptf-update") != [_HOT_UPDATE_INTENT]
            or sites not in ([], ["same-origin"]) or len(hosts) != 1):
        raise HTTPException(403, "更新操作仅接受本机同源请求")
    authority = hosts[0].lower()
    match = re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?", authority)
    if match is None:
        raise HTTPException(403, "更新操作仅接受本机监听地址")
    default_port = 443 if scheme == "https" else 80
    port = int(match[2]) if match[2] is not None else default_port
    if not 0 < port <= 65535 or port != server[1]:
        raise HTTPException(403, "更新操作端口与本机监听端口不一致")
    expected_origin = f"{scheme}://{match[1]}" + (f":{port}" if port != default_port else "")
    if origins and origins != [expected_origin]:
        raise HTTPException(403, "拒绝跨来源更新操作")


async def _read_local_update_form(request: Request, scratch: Path):
    """Bound multipart before and during spooling; don't buffer the archive in memory."""
    from python_multipart.exceptions import MultipartParseError
    from starlette.formparsers import MultiPartException, MultiPartParser
    from starlette.requests import ClientDisconnect
    from tempfile import SpooledTemporaryFile

    headers = request.headers
    content_types = headers.getlist("content-type")
    if (len(content_types) != 1 or len(content_types[0]) > 512
            or content_types[0].split(";", 1)[0].strip().lower() != "multipart/form-data"):
        raise HTTPException(415, "只接受 multipart/form-data 更新请求")
    lengths = headers.getlist("content-length")
    if headers.getlist("transfer-encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
        raise HTTPException(411, "更新请求需要明确且唯一的 Content-Length")
    declared = int(lengths[0])
    if declared > _HOT_UPDATE_MAX_BYTES + 16 * 1024:
        raise HTTPException(413, "热更新包超过 200MB")
    if declared == 0:
        raise HTTPException(400, "更新请求为空")

    class FormTooLarge(MultiPartException):
        pass

    class UpdateFormParser(MultiPartParser):
        complete = False

        def on_part_begin(self):
            self.part_bytes = self.header_bytes = 0
            super().on_part_begin()

        def _count_header(self, size):
            self.header_bytes += size
            if self.header_bytes > 4096:
                raise FormTooLarge("更新分段头超出限制")

        def on_header_field(self, data, start, end):
            self._count_header(end - start)
            super().on_header_field(data, start, end)

        def on_header_value(self, data, start, end):
            self._count_header(end - start)
            super().on_header_value(data, start, end)

        def on_header_end(self):
            self._count_header(3)
            super().on_header_end()

        def on_headers_finished(self):
            super().on_headers_finished()
            upload = self._current_part.file
            if upload is not None:
                # Starlette creates an empty in-memory spool here; replace it
                # before any file data can spill into the system temp directory.
                private_spool = SpooledTemporaryFile(max_size=1024 * 1024, dir=scratch)
                upload.file.close()
                upload.file = private_spool
                self._files_to_close_on_error[-1] = private_spool

        def on_part_data(self, data, start, end):
            # File chunks from one parser.write() are flushed after its callbacks.
            self.part_bytes += end - start
            is_file = self._current_part.file is not None
            if self.part_bytes > (_HOT_UPDATE_MAX_BYTES if is_file else 4096):
                raise FormTooLarge("热更新包超过 200MB" if is_file else "更新元数据超出限制")
            super().on_part_data(data, start, end)

        def on_end(self):
            self.complete = True
            super().on_end()

    async def limited_stream():
        received = 0
        try:
            async for chunk in request.stream():
                received += len(chunk)
                if received > declared:
                    raise FormTooLarge("更新请求体超出声明长度")
                yield chunk
        except ClientDisconnect as exc:
            raise MultiPartException("更新上传连接已断开") from exc
        if received != declared:
            raise MultiPartException("更新请求体不完整")

    parser = UpdateFormParser(headers, limited_stream(), max_files=1, max_fields=2)
    success = False
    try:
        form = await parser.parse()
        if not parser.complete:
            raise MultiPartException("更新上传未完成")
        success = True
        return form
    except FormTooLarge as exc:
        raise HTTPException(413, exc.message) from exc
    except (MultiPartException, MultipartParseError) as exc:
        raise HTTPException(400, "更新上传无效或未完成") from exc
    except OSError as exc:
        raise HTTPException(503, "无法暂存更新上传") from exc
    finally:
        if not success:
            # Starlette closes these on MultiPartException, not all errors.
            for spool in parser._files_to_close_on_error:
                if not spool.closed:
                    spool.close()


def _local_update_scratch():
    from tempfile import TemporaryDirectory
    import hotupdate
    import protected_release

    root = hotupdate.updates_root()
    hotupdate.ensure_signed_update_parent(root)
    root.mkdir(exist_ok=True)
    protected_release.checked_path(root, directory=True)
    # The Agent's file policy already excludes the update tree. Don't stage
    # executable archives in a general-purpose workspace or shared file picker.
    return TemporaryDirectory(prefix=".local-import-", dir=root)


def _stage_local_update(upload, version, scratch):
    """Use only a server-created temporary name and the existing verifier."""
    import hotupdate

    archive = scratch / "update.zip"
    size = 0
    with archive.open("xb") as output:
        while chunk := upload.read(512 * 1024):
            size += len(chunk)
            if size > _HOT_UPDATE_MAX_BYTES:
                raise HTTPException(413, "热更新包超过 200MB")
            output.write(chunk)
    if not size:
        raise HTTPException(400, "热更新包为空")
    # The HTTP path must never select the legacy unsigned overlay branch.
    return hotupdate._apply_signed_update(archive, version)


@app.post("/api/update/apply")
async def update_apply(request: Request):
    """Local upload only; protected revisions take effect on the next launch."""
    _require_local_update(request)
    import hotupdate
    from starlette.concurrency import run_in_threadpool
    from starlette.datastructures import UploadFile as FormUpload

    if not hotupdate.is_protected_runtime():
        raise HTTPException(409, "当前版本不支持签名更新，请使用完整安装包")
    try:
        with _local_update_scratch() as directory:
            scratch = Path(directory)
            form = await _read_local_update_form(request, scratch)
            try:
                names = [name for name, _ in form.multi_items()]
                if len(names) != len(set(names)) or set(names) not in ({"file", "version"}, {"file", "version", "note"}):
                    raise HTTPException(400, "更新请求只接受一份 ZIP、版本和可选说明")
                upload, version, note = form.get("file"), form.get("version"), form.get("note", "")
                if not isinstance(upload, FormUpload) or not isinstance(version, str) or not isinstance(note, str):
                    raise HTTPException(400, "更新字段类型不正确")
                if len(version) > 64 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", version):
                    raise HTTPException(400, "更新需要明确的有效版本号")
                if len(note) > 512:
                    raise HTTPException(413, "更新说明过长")
                if not upload.size:
                    raise HTTPException(400, "热更新包为空")
                if upload.size > _HOT_UPDATE_MAX_BYTES:
                    raise HTTPException(413, "热更新包超过 200MB")
                result = await run_in_threadpool(_stage_local_update, upload.file, version, scratch)
            finally:
                await form.close()
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(503, "无法写入本机更新暂存目录") from exc

    try:
        import syslog as _syslog
        _syslog.log("info", "install", f"本机更新 {version} 已处理；待重启={bool(result.get('pending_restart') or result.get('need_restart'))}",
                    detail={"version": version,
                            "pending_restart": bool(result.get('pending_restart') or result.get('need_restart'))})
    except Exception:
        pass
    return result


@app.post("/api/update/rollback")
def update_rollback(request: Request):
    """Protected installations reject unsigned rollback; do not change the pointer."""
    _require_local_update(request)
    import hotupdate
    try:
        r = hotupdate.rollback()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    try:
        import syslog as _syslog
        _syslog.log("info", "install", "本机提交撤销旧更新")
    except Exception:
        pass
    return r


_UPDATE_RESTART_LOCK = threading.Lock()


@app.post("/api/update/restart")
def update_restart(request: Request):
    """Schedule one local restart; a scheduled restart is not a new boot."""
    _require_local_update(request)
    if not _UPDATE_RESTART_LOCK.acquire(blocking=False):
        raise HTTPException(409, "已有重启请求，未重复发起")

    def restart_once():
        try:
            _relaunch_self()
        finally:
            _UPDATE_RESTART_LOCK.release()

    try:
        threading.Thread(target=restart_once, daemon=True).start()
    except (OSError, RuntimeError) as exc:
        _UPDATE_RESTART_LOCK.release()
        raise HTTPException(503, "无法发起重启；当前实例仍保留") from exc
    return {"ok": True, "message": "已请求重启；重启后请核对运行版本"}


def _relaunch_self():
    time.sleep(0.8)
    try:
        if getattr(sys, "frozen", False):
            winproc.popen([sys.executable], close_fds=True)
        else:
            desktop = Path(__file__).resolve().parent / "desktop.py"
            winproc.popen([sys.executable, str(desktop)], close_fds=True)
    except OSError:
        try:
            import syslog as _syslog
            _syslog.log("error", "install", "启动新进程失败；当前实例未退出")
        except Exception:
            pass
        return
    os._exit(0)


# ---------- 安装包下载（前端「关于」里点一下就能装）----------
# 场景：用户要自己装、自己换版本，不想再走命令行。
# 安装包放在 frontend/download/ 下随程序一起分发，路由只读不改。
_DOWNLOAD_DIR = frontend / "download"


@app.get("/api/download/list")
def download_list():
    """列出可下载的安装包（前端渲染成按钮）。"""
    if not _DOWNLOAD_DIR.is_dir():
        return {"items": [], "dir": str(_DOWNLOAD_DIR)}
    items = []
    for p in sorted(_DOWNLOAD_DIR.glob("*.exe"), key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        items.append({"name": p.name, "size": st.st_size,
                      "size_h": _human_size(st.st_size),
                      "mtime": int(st.st_mtime)})
    return {"items": items, "dir": str(_DOWNLOAD_DIR)}


@app.get("/api/download/{filename}")
def download_file(filename: str):
    """下载安装包。只允许 download 目录下的 .exe，防目录穿越。"""
    safe = Path(filename).name
    if not safe.lower().endswith(".exe"):
        raise HTTPException(400, "只提供 .exe 安装包下载")
    target = _DOWNLOAD_DIR / safe
    if not target.is_file():
        raise HTTPException(404, f"安装包不存在：{safe}")
    return FileResponse(target, filename=safe,
                        media_type="application/vnd.microsoft.portable-executable")


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}GB"
