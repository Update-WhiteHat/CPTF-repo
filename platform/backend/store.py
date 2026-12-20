import base64
import json
import mimetypes
import os
import random
import shutil
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import create_engine, event, func, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from models import (
    AgentProfile,
    Asset,
    AssetState,
    Attachment,
    Base,
    ConversationMessage,
    Coverage,
    Finding,
    GlobalChatMessage,
    McpServer,
    Project,
    Provider,
    PackerPlaybook,
    Report,
    Run,
    RunEvent,
    RunStatus,
    Setting,
    ToolApproval,
    WorkflowKind,
    WorkflowNode,
    AgentGroup,
)

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
# 默认高危链（可扩展：新增链走 Setting("chains")，不写死代码）
# 补齐 2026-11 腾讯/云/供应链/Agent 场景的扩展面：容器逃逸、供应链 RCE、
# Agent 工具容器逃逸、云元数据/STS、组件 RCE、客户端提权。
DEFAULT_CHAINS = ["sql", "ssrf", "xxe", "command_execution",
                  "deserialization_jndi", "ssti", "upload_parser", "second_stage_execution",
                  "component_rce",          # 组件/Electron-CEF 内核 RCE
                  "supply_chain_rce",       # 更新器/依赖包投毒 → RCE
                  "agent_tool_escape",      # Agent 工具/插件宿主容器逃逸
                  "cloud_metadata",         # 云元数据 SSRF / STS 越权
                  "client_lpe",             # 客户端本地提权（COM/服务/SUID/侧加载）
                  "authz_bypass",           # 越权/IDOR/权限绕过（Web+客户端）
                  "logic_flaw"]             # 业务逻辑（支付/配额/分享/邀请）
CHAINS = DEFAULT_CHAINS  # 向后兼容：新代码一律用 chains(session)
COVERAGE_STATES = {"未覆盖", "无入口", "VERIFYING", "HIT", "MISS", "OOB-PARTIAL"}

# 数据根目录：打包成桌面程序后，包体是只读的，数据必须落到可写的用户目录。
# 启动器（desktop.py）会把 CPTF_DATA_DIR 指到用户数据目录；开发直跑时默认 platform/data。
DATA_DIR = Path(os.environ.get("CPTF_DATA_DIR")
                or Path(__file__).resolve().parents[1] / "data")
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.environ.get("CPTF_AGGREGATOR_DB")
                or Path(__file__).resolve().parent / "aggregator.db")
DEFAULT_REPORT_ROOT = DATA_DIR / "reports"
SECRETS_PATH = Path(os.environ.get("CPTF_AGGREGATOR_SECRETS") or DATA_DIR / "secrets.json")
engine = create_engine(
    f"sqlite:///{DB_PATH}",
    connect_args={"check_same_thread": False},
    poolclass=NullPool,  # SQLite 不适合 QueuePool：MCP 探活/模型超时会把 5+10 连接占满
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


@event.listens_for(engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, _record):
    """每条连接都设并发参数。

    实战踩坑（2026-11-16）：6 个窗口进程并发写同一条库时，
    只设 busy_timeout=15000 仍会超时，run37 就是这么 failed 的
    （sqlite3.OperationalError: database is locked，写 runs.event_seq）。
    补齐三件套：
      · busy_timeout 抬到 30s（6 进程写竞争比单进程慢得多）
      · journal_mode=WAL（读写不互斥，这是关键；连接级设置也生效）
      · synchronous=NORMAL（WAL 下足够安全，写入快数倍）
    """
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


def _enable_wal():
    """WAL 是库级持久设置，建库时设一次即可；后台线程与看板并发读写不互锁。"""
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA journal_mode=WAL")
        connection.commit()


def init_db():
    Base.metadata.create_all(engine)
    # 软删除/轮换字段迁移（列存在则跳过）
    for _stmt in ("ALTER TABLE runs ADD COLUMN trashed_at DATETIME",
                  "ALTER TABLE runs ADD COLUMN rotation_count INTEGER DEFAULT 0",
                  "ALTER TABLE runs ADD COLUMN handoff_brief TEXT",
                  "ALTER TABLE agent_groups ADD COLUMN rotation_count INTEGER DEFAULT 0",
                  "ALTER TABLE agent_groups ADD COLUMN handoff_brief TEXT",
                  "ALTER TABLE global_chat_messages ADD COLUMN session_id INTEGER DEFAULT 1",
                  "ALTER TABLE providers ADD COLUMN balance_kind VARCHAR(20) DEFAULT ''",
                  "ALTER TABLE providers ADD COLUMN balance_jwt TEXT",
                  "ALTER TABLE providers ADD COLUMN balance_manual VARCHAR(60)",
                  "ALTER TABLE providers ADD COLUMN balance_url VARCHAR(300)",
                  "ALTER TABLE providers ADD COLUMN balance_path VARCHAR(120)",
                  "ALTER TABLE attachments ADD COLUMN global_session_id INTEGER",
                  "ALTER TABLE projects ADD COLUMN archived BOOLEAN DEFAULT 0",
                  "ALTER TABLE projects ADD COLUMN archived_at DATETIME",
                  "ALTER TABLE global_chat_sessions ADD COLUMN deleted_at DATETIME"):
        try:
            with engine.begin() as conn:
                conn.execute(text(_stmt))
        except Exception:
            pass  # 列已存在
    _enable_wal()
    Base.metadata.create_all(engine)
    _migrate()
    session = SessionLocal()
    try:
        if session.query(Provider).count() == 0:
            claude = Provider(name="Claude", model="claude-sonnet", credential_ref="keychain:claude")
            openai = Provider(name="OpenAI", model="gpt-5", credential_ref="keychain:openai")
            session.add_all([claude, openai])
            session.flush()
            session.add_all([
                AgentProfile(name="Desktop 默认", provider_id=claude.id, workflow=WorkflowKind.desktop,
                             coverage=CHAINS, budget_limit=1000, is_default=True),
                AgentProfile(name="Desktop 备用", provider_id=openai.id, workflow=WorkflowKind.desktop,
                             coverage=CHAINS, budget_limit=1000),
            ])
            session.commit()
        demo = Path(__file__).resolve().parent / "fixtures" / "cptf-state.demo.json"
        if demo.is_file() and session.query(Run).count() == 0:
            import_desktop_state(session, demo)
        ensure_mcp_catalog(session)
        seed_packer_playbook(session)
    finally:
        session.close()


def _migrate():
    """SQLite 轻量迁移：create_all 不会给旧表补列。"""
    with engine.connect() as connection:
        columns = [row[1] for row in connection.exec_driver_sql("PRAGMA table_info(providers)")]
        if columns and "api_style" not in columns:
            connection.exec_driver_sql("ALTER TABLE providers ADD COLUMN api_style VARCHAR(20) DEFAULT 'openai'")
            connection.commit()
        project_columns = [row[1] for row in connection.exec_driver_sql("PRAGMA table_info(projects)")]
        if project_columns:
            if "workspace_path" not in project_columns:
                connection.exec_driver_sql("ALTER TABLE projects ADD COLUMN workspace_path TEXT DEFAULT ''")
            if "auto_run" not in project_columns:
                connection.exec_driver_sql("ALTER TABLE projects ADD COLUMN auto_run BOOLEAN DEFAULT 0")
            connection.commit()
        run_columns = [row[1] for row in connection.exec_driver_sql("PRAGMA table_info(runs)")]
        if run_columns and "auto_approve" not in run_columns:
            connection.exec_driver_sql("ALTER TABLE runs ADD COLUMN auto_approve BOOLEAN DEFAULT 0")
            connection.commit()
        # MCP 目录升级（v0.3.0：kind/env/skill/tool_count/tools）
        mcp_columns = [row[1] for row in connection.exec_driver_sql("PRAGMA table_info(mcp_servers)")]
        additions = {
            "scope": "VARCHAR(20) DEFAULT 'web'",
            "kind": "VARCHAR(20) DEFAULT 'mcp'",
            "env": "JSON",
            "skill": "VARCHAR(80) DEFAULT ''",
            "tool_count": "INTEGER DEFAULT 0",
            "tools": "JSON",
        }
        if mcp_columns:
            for name, ddl in additions.items():
                if name not in mcp_columns:
                    connection.exec_driver_sql(f"ALTER TABLE mcp_servers ADD COLUMN {name} {ddl}")
            connection.commit()


MCP_CATALOG_VERSION = 8


def ensure_mcp_catalog(session: Session):
    """目录升级：旧库里那 4 条占位 MCP 与新目录不兼容，按版本号一次性重建。

    只重建设置项本身（不涉及项目数据）；原来 enabled 的名字会被保留。
    """
    version = (get_setting(session, "mcp_catalog", {}) or {}).get("version", 0)
    if version == MCP_CATALOG_VERSION:
        return
    enabled_names = {row.name for row in session.query(McpServer).filter_by(enabled=True).all()}
    # 只重建"内置目录"里的条目，用户自己加的/导入的不动
    catalog_names = [item["name"] for item in MCP_CATALOG]
    session.query(McpServer).filter(McpServer.name.in_(catalog_names)).delete(synchronize_session=False)
    session.commit()
    for item in MCP_CATALOG:
        payload = dict(item)
        payload.setdefault("scope", payload["workflow"].value)  # 未标 global 的按工作流归属
        row = McpServer(**payload)
        row.enabled = row.name in enabled_names or bool(payload.get("enabled"))
        session.add(row)
    set_setting(session, "mcp_catalog", {"version": MCP_CATALOG_VERSION})
    session.commit()


# ---------- 工作区 ----------
def _safe_name(name: str) -> str:
    return "".join(char if char.isalnum() or char in "-_." else "_" for char in name).strip("_") or "project"


def default_workspace(project_name: str) -> Path:
    root = DATA_DIR / "workspaces"
    return root / _safe_name(project_name)


def ensure_workspace(session: Session, project) -> Path:
    if not project.workspace_path:
        path = default_workspace(project.name)
        path.mkdir(parents=True, exist_ok=True)
        project.workspace_path = str(path)
    return Path(project.workspace_path)


def set_workspace(session: Session, project, raw: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ValueError("工作区必须是绝对路径")
    if path.parent == path:
        raise ValueError("不能使用磁盘根目录作为工作区")
    path.mkdir(parents=True, exist_ok=True)
    project.workspace_path = str(path)
    return path


def set_auto_run(session: Session, project, enabled: bool):
    project.auto_run = bool(enabled)


# ---------- 本地密钥文件 ----------
def _load_secrets():
    if not SECRETS_PATH.is_file():
        return {}
    try:
        return json.loads(SECRETS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_provider_key(name: str, api_key: str):
    SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = _load_secrets()
    data[name] = api_key
    SECRETS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        SECRETS_PATH.chmod(0o600)
    except OSError:
        pass


def get_provider_key(provider) -> str:
    return _load_secrets().get(provider.name, "")


def delete_provider_key(name: str):
    """删供应商时一并清掉本地密钥，避免 secrets.json 里留孤儿条目。"""
    data = _load_secrets()
    if name in data:
        data.pop(name, None)
        SECRETS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            SECRETS_PATH.chmod(0o600)
        except OSError:
            pass


def save_secret(name: str, value: str):
    """通用密钥存储（通知 webhook 地址等含 token 的值），落本地密钥文件、不入库、不回显。"""
    save_provider_key(name, value)


def get_secret(name: str) -> str:
    return _load_secrets().get(name, "")


def delete_secret(name: str):
    data = _load_secrets()
    if name in data:
        data.pop(name)
        SECRETS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


# ---------- 执行节点心跳 ----------
NODE_TTL_SECONDS = 120


def heartbeat_node(session: Session, workflow: WorkflowKind, name: str = "", detail: str = ""):
    node = session.query(WorkflowNode).filter_by(workflow=workflow).one_or_none()
    if node is None:
        node = WorkflowNode(workflow=workflow)
        session.add(node)
    node.name = name or node.name or workflow.value
    if detail:
        node.detail = detail
    node.last_seen = datetime.now(timezone.utc).isoformat()
    session.flush()
    return node


def node_states(session: Session):
    now = datetime.now(timezone.utc)
    states = {}
    for workflow in (WorkflowKind.desktop, WorkflowKind.web):
        node = session.query(WorkflowNode).filter_by(workflow=workflow).one_or_none()
        connected, name, last, detail = False, "", "", ""
        if node is not None:
            name, last, detail = node.name, node.last_seen, node.detail
            if last:
                try:
                    seen = datetime.fromisoformat(last)
                    connected = (now - seen).total_seconds() <= NODE_TTL_SECONDS
                except ValueError:
                    connected = False
        states[workflow.value] = {
            "connected": connected, "name": name, "last_seen": last,
            "detail": detail, "ttl_seconds": NODE_TTL_SECONDS,
        }
    return states


# ---------- 设置与产物目录 ----------
def get_setting(session: Session, key: str, default=None):
    row = session.get(Setting, key)
    return row.value if row else default


def set_setting(session: Session, key: str, value: dict):
    row = session.get(Setting, key)
    if row is None:
        row = Setting(key=key)
        session.add(row)
    row.value = value


def _is_filesystem_root(path: Path) -> bool:
    return path.parent == path


# ---------- 高危链（可扩展，不再写死 8 条） ----------
def chains(session: Session):
    """当前生效的漏洞链列表。默认 8 条，可在设置里追加（如 race_condition / auth_bypass）。"""
    value = (get_setting(session, "chains", {}) or {}).get("list")
    if isinstance(value, list) and value:
        return [str(item) for item in value]
    return list(DEFAULT_CHAINS)


def add_chain(session: Session, name: str):
    name = (name or "").strip()
    if not name or len(name) > 40 or any(ch in name for ch in " ,;|"):
        raise ValueError("链名不合法（1-40 字符，不能含空格或 ,;|）")
    current = chains(session)
    if name in current:
        return current
    current.append(name)
    set_setting(session, "chains", {"list": current})
    return current


def remove_chain(session: Session, name: str):
    current = chains(session)
    if name in DEFAULT_CHAINS:
        raise ValueError("内置 8 条链不允许删除（可停用某条链的扫描，但不能改语义）")
    if name not in current:
        raise ValueError(f"没有这条链：{name}")
    current.remove(name)
    set_setting(session, "chains", {"list": current})
    return current


def report_root(session: Session) -> Path:
    value = (get_setting(session, "report_root", {}) or {}).get("path")
    return Path(value) if value else DEFAULT_REPORT_ROOT


def set_report_root(session: Session, raw: str):
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ValueError("报告目录必须是绝对路径")
    if _is_filesystem_root(path):
        raise ValueError("不能使用磁盘根目录，请指定具体子目录")
    path.mkdir(parents=True, exist_ok=True)
    set_setting(session, "report_root", {"path": str(path)})
    return path


def ui_prefs(session: Session):
    raw = get_setting(session, "ui_prefs", {}) or {}
    theme = raw.get("theme") or "dark"
    if theme not in ("light", "dark", "system"):
        theme = "dark"
    try:
        font_scale = int(raw.get("font_scale") or 100)
    except (TypeError, ValueError):
        font_scale = 100
    font_scale = max(85, min(130, font_scale))
    return {
        "theme": theme,
        "font_scale": font_scale,
        "autostart": bool(raw.get("autostart")),
        "minimize_to_tray": True if raw.get("minimize_to_tray") is None else bool(raw.get("minimize_to_tray")),
        "report_email": str(raw.get("report_email") or "").strip(),
    }


def set_ui_prefs(session: Session, **kwargs):
    current = ui_prefs(session)
    if "theme" in kwargs and kwargs["theme"] is not None:
        theme = str(kwargs["theme"])
        if theme not in ("light", "dark", "system"):
            raise ValueError("主题只支持 light / dark / system")
        current["theme"] = theme
    if "font_scale" in kwargs and kwargs["font_scale"] is not None:
        try:
            current["font_scale"] = max(85, min(130, int(kwargs["font_scale"])))
        except (TypeError, ValueError) as exc:
            raise ValueError("字体缩放必须是 85-130 的整数") from exc
    if "autostart" in kwargs and kwargs["autostart"] is not None:
        current["autostart"] = bool(kwargs["autostart"])
    if "minimize_to_tray" in kwargs and kwargs["minimize_to_tray"] is not None:
        current["minimize_to_tray"] = bool(kwargs["minimize_to_tray"])
    if "report_email" in kwargs and kwargs["report_email"] is not None:
        email = str(kwargs["report_email"]).strip()
        if email and ("@" not in email or "." not in email.split("@")[-1]):
            raise ValueError("报告邮箱格式不对")
        current["report_email"] = email
    set_setting(session, "ui_prefs", current)
    return current


def autostart_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    python = sys.executable
    desktop = Path(__file__).resolve().parent / "desktop.py"
    return f'"{python}" "{desktop}"'


def windows_autostart_enabled():
    if os.name != "nt":
        return False
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Run")
        try:
            winreg.QueryValueEx(key, "CPTF")
            return True
        finally:
            winreg.CloseKey(key)
    except OSError:
        return False


def set_windows_autostart(enabled: bool):
    if os.name != "nt":
        raise ValueError("开机自启动目前只支持 Windows")
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE)
    try:
        if enabled:
            winreg.SetValueEx(key, "CPTF", 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(key, "CPTF")
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(key)
    return enabled


def create_report(session: Session, run: Run, name: str):
    safe = Path(name).name
    if not safe or safe in {".", ".."}:
        raise ValueError("报告文件名无效")
    base = ensure_workspace(session, run.project) / "reports" if run.project.workspace_path else report_root(session)
    target = base / f"run-{run.id}"
    target.mkdir(parents=True, exist_ok=True)
    session.add(Report(run_id=run.id, path=str(target / safe), ready=False))
    session.flush()
    return {"path": str(target / safe), "workspace": str(base.parent)}


# ---------- 思考强度（按模型能力映射，兼容不支持推理的模型） ----------
# 统一用 off/low/medium/high 四档（参考 Comate 的 per-model 思考档位）。
# 支持推理的模型走 reasoning_effort；不支持的只按 max_tokens 缩放——不会把参数塞给不认的模型。
# 对话回复上限。旧值 medium=2000 会把分析截成一半；planner/worker 仍走 effort_tokens。
THINKING_TOKENS = {"off": 2048, "low": 4096, "medium": 8192, "high": 16384}
CHAT_TOKENS = {"off": 4096, "low": 6144, "medium": 8192, "high": 16384}
REASONING_EFFORT = {"off": None, "low": "low", "medium": "medium", "high": "high"}
_LEGACY_LEVEL = {"fast": "low", "balanced": "medium", "deep": "high"}


def thinking_effort(session: Session):
    value = (get_setting(session, "thinking_effort", {}) or {}).get("level", "medium")
    value = _LEGACY_LEVEL.get(value, value)
    return value if value in THINKING_TOKENS else "medium"


def set_thinking_effort(session: Session, level: str):
    level = _LEGACY_LEVEL.get(level, level)
    if level not in THINKING_TOKENS:
        raise ValueError("思考强度只支持 off / low / medium / high")
    set_setting(session, "thinking_effort", {"level": level})
    return level


def effort_tokens(session: Session):
    return THINKING_TOKENS[thinking_effort(session)]


def chat_tokens(session: Session):
    """任务/主页对话专用输出上限，避免分析写到一半被掐。"""
    return CHAT_TOKENS[thinking_effort(session)]


def reasoning_effort(session: Session):
    return REASONING_EFFORT[thinking_effort(session)]


# ---------- MCP / 工具目录 ----------
# 一次列全：有 MCP server 的走 mcp（真 JSON-RPC），没有的固化成内置 skill（run_skill 调脚本）。
# 命令里的 {node}/{python}/{root}/{scripts} 由 mcp_client.resolve_command 在调用时替换，
# 保证开发态（相对路径）与打包态（_MEIPASS）用同一份配置。
MCP_CATALOG = [
    # —— Web 工作流：真实流量与浏览器会话 ——
    {"name": "Burp MCP", "workflow": WorkflowKind.web, "scope": "global", "kind": "mcp",
     "transport": "sse", "endpoint": "http://127.0.0.1:9876", "enabled": False,
     "status": "disconnected",
     "detail": "抓包中枢（HTTP+SSE）：history / request-id / Collaborator，两条工作流共用"},
    {"name": "Chrome MCP", "workflow": WorkflowKind.web, "kind": "mcp", "transport": "stdio",
     "command": '{node} "{root}/mcp-servers/cdp_mcp_server.js"',
     "env": {"CDP_PORT": "9222"}, "enabled": False, "status": "disconnected",
     "detail": "Chrome 真实会话：导航/求值/截图/事件订阅（9 工具）"},
    {"name": "Edge MCP", "workflow": WorkflowKind.web, "kind": "mcp", "transport": "stdio",
     "command": '{node} "{root}/mcp-servers/cdp_mcp_server.js"',
     "env": {"CDP_PORT": "9223"}, "enabled": False, "status": "disconnected",
     "detail": "Edge 真实会话：双账号隔离/备选浏览器（9 工具）"},
    {"name": "Yakit MCP", "workflow": WorkflowKind.web, "scope": "global", "kind": "mcp",
     "transport": "http", "endpoint": "http://127.0.0.1:8083/mcp", "enabled": False,
     "status": "disconnected", "detail": "被动嗅探/手工重放，两条工作流共用"},
    {"name": "OOB 带外门（脚本）", "workflow": WorkflowKind.web, "scope": "global",
     "kind": "script", "skill": "oob_gate", "enabled": False, "status": "disconnected",
     "detail": "盲注/盲SSRF/JNDI 的 DNS 回连取证：生成唯一子域 + 回收判定"},
    {"name": "并发验证（脚本）", "workflow": WorkflowKind.web, "kind": "script",
     "skill": "race_harness", "enabled": False, "status": "disconnected",
     "detail": "竞态/超额兑换/重复领取：并发重放 + 结果差异统计"},
    {"name": "信任边界扫描（脚本）", "workflow": WorkflowKind.web, "kind": "script",
     "skill": "trust_boundary", "enabled": False, "status": "disconnected",
     "detail": "源码级数据流：外部输入 → 危险汇聚点"},
    {"name": "SRC 报告生成（脚本）", "workflow": WorkflowKind.web, "kind": "script",
     "skill": "report_gen", "enabled": False, "status": "disconnected",
     "detail": "state JSON → SRC 报告 md（缺字段标缺失，未复现标 UNVERIFIED）"},
    {"name": "Nmap（内置）", "workflow": WorkflowKind.web, "scope": "global",
     "kind": "builtin", "skill": "nmap_scan", "enabled": True, "status": "disconnected",
     "detail": "授权范围内端口/版本侦察：agent 调 nmap_scan（quick/service/http），XML 落 recon/"},

    # —— 客户端/桌面工作流 ——
    {"name": "Frida MCP", "workflow": WorkflowKind.desktop, "kind": "mcp", "transport": "stdio",
     "command": '{python} "{root}/mcp-servers/frida_mcp_server.py"',
     "enabled": False, "status": "disconnected",
     "detail": "运行时 Hook：ps/attach/spawn/收消息/模板（7 工具）"},
    {"name": "IDA Pro（脚本）", "workflow": WorkflowKind.desktop, "kind": "script",
     "skill": "reverse_binary", "enabled": False, "status": "disconnected",
     "detail": "headless 反编译/函数清单（本机 IDA 9.4）"},
    {"name": "Ghidra（脚本）", "workflow": WorkflowKind.desktop, "kind": "script",
     "skill": "reverse_binary", "enabled": False, "status": "disconnected",
     "detail": "headless 反编译（IDA 缺失时兜底）"},
    {"name": "阶段门禁（脚本）", "workflow": WorkflowKind.desktop, "kind": "script",
     "skill": "ctf_gate", "enabled": False, "status": "disconnected",
     "detail": "Phase 顺序硬校验 + 证据完整性"},
    {"name": "移交包（脚本）", "workflow": WorkflowKind.desktop, "kind": "script",
     "skill": "handoff", "enabled": False, "status": "disconnected",
     "detail": "findings → 服务端可复现的移交材料"},
]


def resolve_mcp(server: McpServer, extra_env: dict = None):
    """把存库的模板解析成可执行的 (command, env)。打包态也要能跑。"""
    import mcp_client
    import runtime

    env = dict(server.env or {})
    env.update({str(k): str(v) for k, v in (extra_env or {}).items()})
    env.setdefault("CPTF_AUDIT_DIR", str(DATA_DIR / "audits"))
    env.setdefault("CPTF_SCOPE_URLS", "")
    python_bin = runtime.host_python("frida") or runtime.host_python()
    command = mcp_client.resolve_command(server.command or "", python_bin=python_bin)
    return command, env


def probe_mcp(server: McpServer):
    """真探活：握手 + tools/list。返回 (status, detail, tools)。"""
    import mcp_client

    if server.kind in ("script", "builtin"):
        import skills
        import tools as tools_mod
        skill = server.skill or ""
        meta = skills.SKILLS.get(skill)
        if meta:
            return "connected", f"脚本形态：{meta['label']}（run_skill 调用）", [
                {"name": skill, "description": meta["description"]}]
        builtin = tools_mod.TOOLS.get(skill)
        if builtin:
            extra = ""
            if skill == "nmap_scan":
                nmap = tools_mod.find_nmap()
                if not nmap:
                    return "error", "本机未找到 nmap（装 Nmap 或设 CPTF_NMAP）", []
                extra = f"：{nmap}"
            spec = builtin["spec"]["function"]
            how = "agent 调 nmap_scan" if skill == "nmap_scan" else f"agent 调 {spec['name']}"
            return "connected", f"内置工具：{spec['name']}（{how}）{extra}", [
                {"name": spec["name"], "description": spec["description"]}]
        return "error", f"skill 未注册：{skill}", []
    try:
        if server.transport == "stdio":
            command, env = resolve_mcp(server)
            info = mcp_client.stdio_probe(command, env, timeout=40)
        elif server.transport == "sse":
            info = mcp_client.sse_probe(server.endpoint or "", timeout=15)
        else:
            info = mcp_client.http_probe(server.endpoint or "", timeout=6)
    except Exception as exc:
        return "error", f"探活失败：{mcp_client.explain_mcp_exc(exc, getattr(server, 'endpoint', '') or '')}", []
    tools = info.get("tools") or []
    label = info.get("server") or "mcp"
    return "connected", f"{label} {info.get('version') or ''}｜{len(tools)} 个工具".strip(), tools


def refresh_mcp(server: McpServer, force: bool = True):
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    if not force and server.status == "connected" and server.tools:
        return
    status, detail, tools = probe_mcp(server)
    server.status = status if server.enabled else "disconnected"
    server.detail = detail
    server.tool_count = len(tools)
    server.tools = [{"name": item["name"], "description": item.get("description", "")[:160]}
                    for item in tools][:40]
    server.last_checked = now


def toggle_mcp(server: McpServer, enabled: bool):
    server.enabled = enabled
    if enabled:
        refresh_mcp(server)
    else:
        server.status = "disconnected"
        server.detail = "已手动断开"
    return server


def mcp_catalog(session: Session):
    """给 UI / prompt 用的全量清单。"""
    rows = session.query(McpServer).order_by(McpServer.workflow, McpServer.id).all()
    return [{
        "id": row.id, "name": row.name, "workflow": row.workflow.value,
        "scope": row.scope or row.workflow.value, "kind": row.kind,
        "transport": row.transport, "endpoint": row.endpoint, "skill": row.skill,
        "enabled": row.enabled, "status": row.status, "detail": row.detail,
        "tool_count": row.tool_count or 0, "tools": row.tools or [],
        "last_checked": row.last_checked,
    } for row in rows]


# ---------- 资产同步（ScopeSentry 式导入） ----------
_GOV_MARKERS = ("gov.cn", ".gov", "gov.uk", ".mil", "gob.")


def _looks_like_host(name: str) -> bool:
    return "." in name and " " not in name and "/" not in name


def import_assets(session: Session, project: Project, items, default_in_scope: bool = False):
    """把一批资产并入项目。in_scope 的域名并入 scope_hosts 白名单（供动态工具闸门用）。
    政府类资产默认拒绝，不因批量导入而放行。"""
    rules = dict(project.rules_snapshot or {})
    hosts = set(rules.get("scope_hosts") or [])
    created = updated = rejected = 0
    for item in items:
        name = str((item or {}).get("name") or "").strip()
        if not name:
            continue
        if any(marker in name.lower() for marker in _GOV_MARKERS):
            rejected += 1
            continue
        version = str(item.get("version") or "")
        kind = str(item.get("kind") or "web")
        want_scope = bool(item.get("in_scope")) if "in_scope" in item else default_in_scope
        asset = session.query(Asset).filter_by(
            project_id=project.id, name=name, version=version).one_or_none()
        if asset is None:
            asset = Asset(project_id=project.id, name=name, version=version, kind=kind,
                          state=AssetState.in_scope if want_scope else AssetState.candidate,
                          source="asset-sync")
            session.add(asset)
            created += 1
        elif want_scope and asset.state is not AssetState.in_scope:
            asset.state = AssetState.in_scope
            updated += 1
        if want_scope and _looks_like_host(name):
            hosts.add(name.lower())
    rules["scope_hosts"] = sorted(hosts)
    project.rules_snapshot = rules
    session.flush()
    return {"created": created, "updated": updated, "rejected_gov": rejected,
            "scope_hosts": sorted(hosts)}


# ---------- 加固脱壳自进化方法论（PackerPlaybook） ----------
_PACKER_SO_SIGNS = ("libjiagu", "libjgdtc", "libshell", "libtup", "libnesec", "libsecshell",
                    "libdexhelper", "libsecexe", "libsecmain", "libprotectclass", "libexecmain",
                    "libmobisec", "libsgmain", "libkwscmm", "libkwscr", "libdexprotector")

PACKER_SEED = [
    {"vendor": "360 加固", "fingerprint": "libjiagu",
     "recipe": [{"method": "frida-dexdump", "cmd": "frida-dexdump -U -f <pkg>", "note": "通用内存 dump，优先"},
                {"method": "DexExtractor", "note": "360 专项，主动调用后 dump"}]},
    {"vendor": "腾讯乐固", "fingerprint": "libshell|libtup",
     "recipe": [{"method": "frida-dexdump", "cmd": "frida-dexdump -U -f <pkg>"},
                {"method": "内存 dump", "note": "legu 运行后从内存落 DEX"}]},
    {"vendor": "梆梆企业版", "fingerprint": "libdexhelper",
     "recipe": [{"method": "FART", "note": "Android8+ 刷 FART 内核主动调用 dump"},
                {"method": "frida-dexdump"}]},
    {"vendor": "梆梆安全", "fingerprint": "libsecexe|libsecshell",
     "recipe": [{"method": "BangCle 脱壳"}, {"method": "frida-dexdump"}]},
    {"vendor": "爱加密", "fingerprint": "libexecmain|libprotectclass",
     "recipe": [{"method": "FART"}, {"method": "BlackDex", "note": "免 root 模拟器自动 dump"}]},
    {"vendor": "阿里聚安全", "fingerprint": "libmobisec|libsgmain",
     "recipe": [{"method": "FART"}, {"method": "frida-dexdump"}]},
    {"vendor": "几维安全", "fingerprint": "libkwscmm|libkwscr",
     "recipe": [{"method": "frida-dexdump"}, {"method": "FART"}]},
    {"vendor": "通用", "fingerprint": "generic",
     "recipe": [{"method": "frida-dexdump", "note": "通用首选"},
                {"method": "FART", "note": "Android8+"},
                {"method": "BlackDex", "note": "免 root"}]},
]


def packer_fingerprint(so_libs) -> str:
    tokens = set()
    for name in so_libs or []:
        low = str(name).lower()
        for sign in _PACKER_SO_SIGNS:
            if sign in low:
                tokens.add(sign)
    return "|".join(sorted(tokens)) if tokens else "generic"


def seed_packer_playbook(session: Session):
    if session.query(PackerPlaybook).count() > 0:
        return
    for item in PACKER_SEED:
        session.add(PackerPlaybook(vendor=item["vendor"], fingerprint=item["fingerprint"],
                                   recipe=item["recipe"], source="seed", last_outcome="seeded"))
    session.commit()


def _playbook_score(entry) -> float:
    """排序分：成功率（拉普拉斯平滑）× 新鲜度。企业加固迭代后老方案连败会自然降权。"""
    rate = (entry.successes + 1) / (entry.attempts + 2)
    fresh = 0.85 if entry.source == "seed" else 1.0
    if entry.last_success_at:
        try:
            days = (datetime.now(timezone.utc) - datetime.fromisoformat(entry.last_success_at)).days
            fresh = max(0.4, 1.0 - days / 365.0)
        except ValueError:
            fresh = 0.7
    return rate * fresh


def match_packer_playbook(session: Session, vendor: str = "", so_libs=None):
    """查壳后命中已验证方案：按 vendor 或指纹重叠匹配、按分排序。省去每次重新推导。"""
    fp = packer_fingerprint(so_libs or [])
    fp_tokens = set(fp.split("|")) if fp != "generic" else set()
    candidates = []
    for entry in session.query(PackerPlaybook).all():
        if vendor and vendor.strip() and vendor.strip() in entry.vendor:
            candidates.append(entry)
        elif fp_tokens and fp_tokens.intersection(set(entry.fingerprint.split("|"))):
            candidates.append(entry)
    if not candidates:
        candidates = session.query(PackerPlaybook).filter_by(fingerprint="generic").all()
    ranked = sorted(candidates, key=_playbook_score, reverse=True)
    return [{
        "vendor": e.vendor, "fingerprint": e.fingerprint, "recipe": e.recipe,
        "attempts": e.attempts, "successes": e.successes, "last_success_at": e.last_success_at,
        "source": e.source, "stale": e.attempts >= 3 and e.successes == 0,
        "score": round(_playbook_score(e), 3),
    } for e in ranked[:5]]


def record_packer_outcome(session: Session, vendor: str, so_libs, outcome: str,
                          recipe=None, notes: str = ""):
    """沉淀一次脱壳结果，自动进化：成功晋升并置顶可用方案，失败累计降权。"""
    if outcome not in {"success", "fail"}:
        raise ValueError("outcome 只能是 success / fail")
    fp = packer_fingerprint(so_libs or [])
    vendor = (vendor or "未知加固").strip()
    entry = session.query(PackerPlaybook).filter_by(vendor=vendor, fingerprint=fp).one_or_none()
    if entry is None:
        entry = PackerPlaybook(vendor=vendor, fingerprint=fp, recipe=[], source="field")
        session.add(entry)
    entry.attempts += 1
    entry.source = "field"
    entry.last_outcome = outcome
    if notes:
        entry.notes = notes[:1000]
    if outcome == "success":
        entry.successes += 1
        entry.last_success_at = datetime.now(timezone.utc).isoformat()
        if recipe:
            steps = recipe if isinstance(recipe, list) else [{"method": str(recipe)}]
            existing = [s for s in (entry.recipe or []) if s not in steps]
            entry.recipe = steps + existing
    entry.updated_at = datetime.now(timezone.utc)
    session.flush()
    return {"vendor": entry.vendor, "fingerprint": entry.fingerprint, "outcome": outcome,
            "attempts": entry.attempts, "successes": entry.successes,
            "score": round(_playbook_score(entry), 3)}


# ---------- 离线数据同步（导出/导入项目数据包） ----------
BUNDLE_SCHEMA = "cptf-project-bundle/1"


def export_project(session: Session, project: Project) -> dict:
    """把一个项目的全部执行数据序列化成跨平台 JSON 包（Win 跑真目标 → Mac 导入离线调校）。

    不含绝对工作区路径（只留 basename，导入时在本机 rebase）；不含任何密钥
    （API Key / webhook 地址留在各机器本地密钥文件，不随数据走）。
    """
    ws_basename = Path(project.workspace_path).name if project.workspace_path else ""
    runs = session.query(Run).filter_by(project_id=project.id).order_by(Run.id).all()

    def _run(run):
        return {
            "old_id": run.id, "asset": [run.asset.name, run.asset.version],
            "workflow": run.workflow.value, "status": run.status.value, "phase": run.phase,
            "progress": run.progress, "authorized": run.authorized, "authorized_at": run.authorized_at,
            "source_ref": run.source_ref, "frozen_profile": run.frozen_profile,
            "resumed_from_old_id": run.resumed_from_id, "event_seq": run.event_seq,
            "budget_used": run.budget_used, "budget_limit": run.budget_limit,
            "started_at": run.started_at,
            "coverage": [{"chain": c.chain, "state": c.state, "evidence_ref": c.evidence_ref}
                         for c in run.coverage_items],
            "findings": [{"external_id": f.external_id, "title": f.title, "severity": f.severity,
                          "status": f.status, "detail": f.detail} for f in run.findings],
            "events": [{"seq": e.seq, "kind": e.kind, "step": e.step, "payload": e.payload}
                       for e in sorted(run.events, key=lambda x: x.seq)],
            "messages": [{"role": m.role, "content": m.content} for m in run.messages],
            "reports": [{"path": r.path, "ready": r.ready} for r in run.reports],
        }

    return {
        "schema": BUNDLE_SCHEMA,
        "project": {"name": project.name, "src_platform": project.src_platform,
                    "rules_snapshot": project.rules_snapshot or {}, "workspace_basename": ws_basename},
        "assets": [{"name": a.name, "version": a.version, "kind": a.kind,
                    "state": a.state.value, "source": a.source} for a in project.assets],
        "runs": [_run(run) for run in runs],
    }


def _unique_project_name(session: Session, name: str) -> str:
    candidate = name
    suffix = 1
    while session.query(Project).filter_by(name=candidate).one_or_none() is not None:
        suffix += 1
        candidate = f"{name} (导入{suffix})"
    return candidate


def import_project_bundle(session: Session, bundle: dict, workspace_root: str = "") -> dict:
    """导入项目数据包。工作区路径在本机 rebase；跨机 id 重映射。密钥不随包导入。"""
    if (bundle or {}).get("schema") != BUNDLE_SCHEMA:
        raise ValueError(f"数据包格式不符，期望 {BUNDLE_SCHEMA}")
    pdata = bundle.get("project") or {}
    name = _unique_project_name(session, str(pdata.get("name") or "导入项目"))
    project = Project(name=name, src_platform=str(pdata.get("src_platform") or ""),
                      rules_snapshot=pdata.get("rules_snapshot") or {})
    session.add(project)
    session.flush()
    if workspace_root:
        base = Path(workspace_root).expanduser()
        if not base.is_absolute() or base.parent == base:
            raise ValueError("workspace_root 必须是绝对路径且不能是磁盘根目录")
        target = base / _safe_name(name)
        target.mkdir(parents=True, exist_ok=True)
        project.workspace_path = str(target)
    asset_map = {}
    for adata in bundle.get("assets") or []:
        asset = Asset(project_id=project.id, name=adata["name"], version=adata.get("version") or "",
                      kind=adata.get("kind") or "web",
                      state=AssetState(adata.get("state") or "candidate"),
                      source=adata.get("source") or "bundle-import")
        session.add(asset)
        session.flush()
        asset_map[(adata["name"], adata.get("version") or "")] = asset.id
    id_map = {}
    for rdata in bundle.get("runs") or []:
        akey = tuple(rdata.get("asset") or ["", ""])
        asset_id = asset_map.get((akey[0], akey[1] if len(akey) > 1 else ""))
        if asset_id is None:
            continue
        run = Run(project_id=project.id, asset_id=asset_id,
                  workflow=WorkflowKind(rdata.get("workflow") or "web"),
                  status=RunStatus(rdata.get("status") or "imported"), phase=rdata.get("phase") or "",
                  progress=rdata.get("progress") or {}, authorized=bool(rdata.get("authorized")),
                  authorized_at=rdata.get("authorized_at") or "", source_ref=rdata.get("source_ref") or "",
                  frozen_profile=rdata.get("frozen_profile") or {}, event_seq=int(rdata.get("event_seq") or 0),
                  budget_used=int(rdata.get("budget_used") or 0), budget_limit=int(rdata.get("budget_limit") or 0),
                  started_at=rdata.get("started_at") or "")
        session.add(run)
        session.flush()
        id_map[rdata.get("old_id")] = run.id
        for c in rdata.get("coverage") or []:
            session.add(Coverage(run_id=run.id, chain=c["chain"], state=c.get("state") or "未覆盖",
                                 evidence_ref=c.get("evidence_ref") or ""))
        for f in rdata.get("findings") or []:
            session.add(Finding(run_id=run.id, external_id=f.get("external_id") or "",
                                title=f.get("title") or "", severity=f.get("severity") or "",
                                status=f.get("status") or "draft", detail=f.get("detail") or {}))
        for e in rdata.get("events") or []:
            session.add(RunEvent(run_id=run.id, seq=e["seq"], kind=e.get("kind") or "",
                                 step=e.get("step") or "", payload=e.get("payload") or {}))
        for m in rdata.get("messages") or []:
            session.add(ConversationMessage(run_id=run.id, role=m.get("role") or "assistant",
                                            content=m.get("content") or ""))
    # 重映射 resumed_from_id（续接血缘），只连本包内的 run。
    for rdata in bundle.get("runs") or []:
        new_id = id_map.get(rdata.get("old_id"))
        old_ref = rdata.get("resumed_from_old_id")
        if new_id and old_ref in id_map:
            session.get(Run, new_id).resumed_from_id = id_map[old_ref]
    session.flush()
    return {"project_id": project.id, "project_name": name,
            "assets": len(asset_map), "runs": len(id_map),
            "workspace_path": project.workspace_path or "", "rebased": bool(workspace_root)}


# ---------- 导入 ----------
def import_desktop_state(session: Session, path: Path):
    """只读导入 cptf-state。授权只作用于 desktop，不继承给 web。"""
    state = json.loads(path.read_text(encoding="utf-8"))
    scope = state.get("scope") or {}
    name = scope.get("target_name") or path.stem
    project = session.query(Project).filter_by(name=name).one_or_none()
    if project is None:
        project = Project(name=name, src_platform=scope.get("src_platform") or "",
                          rules_snapshot=scope.get("src_rules") or {})
        session.add(project)
        session.flush()
    ensure_workspace(session, project)
    version = scope.get("target_version") or ""
    asset = session.query(Asset).filter_by(project_id=project.id, name=name, version=version).one_or_none()
    if asset is None:
        asset = Asset(project_id=project.id, name=name, version=version, kind="desktop-client",
                      state=AssetState.in_scope if scope.get("legal_clearance") is True else AssetState.candidate,
                      source="cptf-state")
        session.add(asset)
        session.flush()
    history = state.get("phase_history") or []
    phases = [item.get("phase") for item in history if item.get("phase")]
    run = Run(
        project_id=project.id, asset_id=asset.id, workflow=WorkflowKind.desktop,
        status=RunStatus.completed if state.get("current_phase") == "phase_5" else RunStatus.imported,
        phase=state.get("current_phase") or "",
        progress={"completed_phases": phases, "current_phase": state.get("current_phase")},
        authorized=scope.get("legal_clearance") is True,
        authorized_at=scope.get("clearance_at") or "",
        source_ref=str(path),
        started_at=(history[0].get("at") if history else ""),
    )
    session.add(run)
    session.flush()
    coverage = state.get("coverage") or {}
    for chain in chains(session):
        session.add(Coverage(run_id=run.id, chain=chain, state=str(coverage.get(chain) or "未覆盖")))
    for item in state.get("findings") or []:
        session.add(Finding(
            run_id=run.id, external_id=str(item.get("id") or ""),
            title=item.get("title") or item.get("impact") or "",
            severity=item.get("severity") or "", status=item.get("status") or "draft",
            detail=item,
        ))
    session.commit()
    return run.id


def import_web_run(session: Session, path: Path):
    """导入 RDPT run.json。Web 授权独立校验，不能复用 Desktop 授权。"""
    state = json.loads(path.read_text(encoding="utf-8"))
    authorization = state.get("authorization") or {}
    asset_data = state.get("asset") or {}
    project_data = state.get("project") or {}
    if authorization.get("human_confirmed") is not True or asset_data.get("scope_status") != "IN_SCOPE":
        raise ValueError("Web run.json 缺少人工授权或资产不是 IN_SCOPE")
    if any(marker in str(asset_data.get("name", "")).lower() for marker in ("gov.cn", ".gov", "gov.uk")):
        raise ValueError("政府类资产默认拒绝")
    name = project_data.get("name") or asset_data.get("name")
    project = session.query(Project).filter_by(name=name).one_or_none()
    if project is None:
        project = Project(name=name, src_platform=project_data.get("src_platform") or "",
                          rules_snapshot=authorization)
        session.add(project)
        session.flush()
    ensure_workspace(session, project)
    asset_name = asset_data.get("name") or name
    asset_version = asset_data.get("version") or ""
    asset = session.query(Asset).filter_by(
        project_id=project.id, name=asset_name, version=asset_version
    ).one_or_none()
    if asset is None:
        asset = Asset(project_id=project.id, name=asset_name, version=asset_version,
                      kind="web", state=AssetState.in_scope, source="rdpt-run-json")
        session.add(asset)
        session.flush()
    run = Run(project_id=project.id, asset_id=asset.id, workflow=WorkflowKind.web,
              status=RunStatus.imported, phase=state.get("phase") or "authorization",
              authorized=True, authorized_at=authorization.get("confirmed_at") or "",
              source_ref=str(path),
              event_seq=int((state.get("checkpoint") or {}).get("event_seq") or 0))
    session.add(run)
    session.flush()
    coverage = state.get("coverage") or {}
    for chain in chains(session):
        session.add(Coverage(run_id=run.id, chain=chain, state=str(coverage.get(chain) or "未覆盖")))
    for item in state.get("reasoning") or []:
        run.event_seq += 1
        session.add(RunEvent(run_id=run.id, seq=run.event_seq, kind="reasoning",
                             step=str(item.get("stage") or ""), payload=item))
    session.commit()
    return run.id


# ---------- 供应商 / 配置档 ----------
def profile_snapshot(profile: AgentProfile):
    return {
        "profile_id": profile.id, "profile_name": profile.name,
        "provider_id": profile.provider.id, "provider_name": profile.provider.name,
        "model": profile.provider.model, "workflow": profile.workflow.value,
        "coverage": list(profile.coverage or []), "budget_limit": profile.budget_limit,
    }


def infer_api_style(name: str, model: str, base_url: str) -> str:
    marker = f"{name} {model} {base_url}".lower()
    return "anthropic" if ("anthropic" in marker or "claude" in marker) else "openai"


def ensure_provider(session: Session, name: str, model: str, base_url: str, api_key: str = "",
                    api_style: str = ""):
    provider = session.query(Provider).filter_by(name=name).one_or_none()
    if provider is None:
        provider = Provider(name=name, credential_ref=f"secure-store:{name}")
    provider.model = model
    provider.base_url = base_url
    provider.api_style = api_style if api_style in {"openai", "anthropic", "responses"} else infer_api_style(name, model, base_url)
    provider.credential_ref = f"secure-store:{name}"
    session.add(provider)
    session.flush()
    # 双工作流建档：Web 与客户端共用同一套布局，两个工作流都必须能选到这个模型
    made = []
    for wf, suffix in ((WorkflowKind.desktop, ""), (WorkflowKind.web, " · Web")):
        pname = f"{name} / {model}{suffix}"
        prof = session.query(AgentProfile).filter_by(name=pname).one_or_none()
        if prof is None:
            prof = AgentProfile(name=pname, provider_id=provider.id,
                                workflow=wf, coverage=CHAINS, budget_limit=1000)
        prof.provider_id = provider.id
        session.add(prof)
        made.append(prof)
    if api_key:
        save_provider_key(name, api_key)
    return provider, made[0]  # 默认档仍为 desktop，兼容既有调用


def ensure_dual_profiles(session: Session):
    """存量补档：任何 Provider 缺少某个工作流的配置档就补建（幂等，两个工作流布局共用）。"""
    made = []
    for provider in session.query(Provider).all():
        for wf, suffix in ((WorkflowKind.desktop, ""), (WorkflowKind.web, " · Web")):
            pname = f"{provider.name} / {provider.model}{suffix}"
            exists = session.query(AgentProfile).filter_by(name=pname).one_or_none()
            if exists is None:
                prof = AgentProfile(name=pname, provider_id=provider.id,
                                    workflow=wf, coverage=CHAINS, budget_limit=1000)
                session.add(prof)
                made.append(pname)
    if made:
        session.commit()
    return made


def _is_local_endpoint(url: str) -> bool:
    host = (url or "").lower()
    return any(token in host for token in ("127.0.0.1", "localhost", "0.0.0.0", "::1", "[::1]"))


def _detach_json_key_blocks(text: str) -> dict:
    """从混杂文本里剥出 {"OPENAI_API_KEY": "sk-..."} 这类 key 块。

    cc-switch 复制粘贴的常见形态：一大段 TOML 后面紧跟一段纯 JSON key。
    返回 {"OPENAI_API_KEY": "sk-..", "ANTHROPIC_API_KEY": ..., "__raw_blocks__": [原始片段]}。
    """
    import re as _re
    out = {}
    blocks = []
    # 匹配独立的 {...} 块，且内容像 "XXX_KEY": "value"
    for match in _re.finditer(r"\{[^{}]*\}", text):
        blob = match.group(0)
        try:
            obj = json.loads(blob)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        keyish = {}
        for key, value in obj.items():
            k = str(key).upper()
            if isinstance(value, str) and value.strip() and (
                    "KEY" in k or "TOKEN" in k or k.endswith("_SECRET")):
                keyish[k] = value.strip()
        if keyish:
            # 只剥出纯 key 块；含 base_url/model 的块交给主解析，不动它
            only_keys = all(("KEY" in str(k).upper() or "TOKEN" in str(k).upper())
                            for k in obj.keys())
            if only_keys:
                out.update(keyish)
                blocks.append(blob)
    if blocks:
        out["__raw_blocks__"] = blocks
    return out


def _merge_detached_keys(config, detached: dict):
    """把剥出来的 key 回填到 TOML 的 model_providers 条目上（原地改 config）。"""
    if not isinstance(config, dict):
        return
    pool = {k: v for k, v in detached.items() if not k.startswith("__")}
    if not pool:
        return
    # 优先取 OpenAI 系 key，其次任意
    key = (pool.get("OPENAI_API_KEY") or pool.get("API_KEY")
           or pool.get("OPENAI_API_TOKEN") or next(iter(pool.values()), ""))
    if not key:
        return
    providers = config.get("model_providers")
    if isinstance(providers, dict):
        picked = str(config.get("model_provider") or "").strip()
        for name, entry in providers.items():
            if isinstance(entry, dict) and (not picked or name == picked):
                entry.setdefault("api_key", key)
                return
    # 兜底：放到顶层，后面 entries 归一化能读到
    config.setdefault("api_key", key)


def _extract_max_context(item: dict):
    """context_window / max_context / context / window / model_context_window → int 或 None。"""
    for key in ("context_window", "max_context", "context", "window", "maxContext",
                "contextWindow", "model_context_window", "auto_compact_token_limit"):
        value = item.get(key)
        try:
            if value and int(value) > 0:
                return int(value)
        except (TypeError, ValueError):
            continue
    return None


def _walk_provider_dicts(node, found):
    """启发式深挖：递归收集所有"供应商状"dict（含 base_url/url/endpoint 且含 key/token/sk-）。"""
    if isinstance(node, dict):
        keys = {str(k).lower() for k in node.keys()}
        has_url = any(k in keys for k in ("base_url", "baseurl", "url", "endpoint", "base"))
        key_like = None
        for k in ("api_key", "apikey", "key", "token", "auth_token"):
            if k in node and isinstance(node[k], str) and node[k].strip():
                key_like = node[k].strip()
                break
        if key_like is None:
            for v in node.values():
                if isinstance(v, str) and v.startswith("sk-") and len(v) > 20:
                    key_like = v
                    break
        if has_url and key_like and isinstance(node.get("model") or node.get("defaultModel") or node.get("modelId"), (str,))                 and (node.get("model") or node.get("defaultModel") or node.get("modelId")):
            found.append(node)
        for value in node.values():
            _walk_provider_dicts(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk_provider_dicts(item, found)


def _normalize_provider_entry(item: dict, fallback_name: str = "自定义模型"):
    """把各种写法的供应商条目归一成 (name, model, base_url, api_key, api_style)。"""
    name = (item.get("name") or item.get("provider") or item.get("label") or fallback_name)
    base_url = (item.get("baseUrl") or item.get("base_url") or item.get("url")
                or item.get("endpoint") or item.get("endpoint_url")
                or item.get("ANTHROPIC_BASE_URL") or item.get("OPENAI_BASE_URL") or "")
    key = (item.get("apiKey") or item.get("api_key") or item.get("key")
           or item.get("token") or item.get("auth_token")
           or item.get("ANTHROPIC_API_KEY") or item.get("ANTHROPIC_AUTH_TOKEN")
           or item.get("OPENAI_API_KEY") or "")
    models = item.get("models")
    first_model = models[0] if isinstance(models, list) and models else None
    model = (item.get("model") or item.get("defaultModel") or item.get("modelId")
             or first_model or "custom-model")
    style = (item.get("api_style") or item.get("apiStyle") or item.get("api_backend")
             or item.get("apiBackend") or item.get("backend") or item.get("type")
             or item.get("wire_api") or "").lower()   # OpenAI Codex 用 wire_api = "responses"/"chat"
    if style == "responses":
        style = "responses"          # OpenAI Responses API（/v1/responses）
    elif style in {"chat", "chat_completions", "chat-completions", "openai"}:
        style = "openai"
    if style not in {"openai", "anthropic", "responses"}:
        style = "anthropic" if "anthropic" in (base_url or "").lower() or item.get("ANTHROPIC_BASE_URL") else "openai"
    return str(name).strip(), str(model).strip(), str(base_url).strip(), str(key).strip(), style


def import_providers(session: Session, config, set_default: bool = False):
    """手工粘贴导入模型供应商（兼容中转站 / cc-switch / Claude Code 三种写法）。

    支持的 JSON 形态：
      1) 中转站单条： {"name":"本地 Qwen3","base_url":"http://127.0.0.1:11434/v1","model":"qwen3-8b","api_key":"local"}
      2) 数组：       [ {...}, {...} ]
      3) cc-switch：  {"providers": {"名字": {...}}} 或 {"profiles": [ {...} ]}
      4) Claude Code：{"env": {"ANTHROPIC_BASE_URL": "...", "ANTHROPIC_AUTH_TOKEN": "...", "ANTHROPIC_MODEL": "..."}}
      5) 包裹一层：   {"providers": {...}, "set_default": true}
    本地端点（127.0.0.1 / localhost）允许不填 Key —— llama.cpp / Ollama / LM Studio 都不校验，
    统一用 "local" 占位，免得被"缺 Key"卡住。
    """
    parse_note = ""
    if isinstance(config, str):
        text = config.strip()
        # cc-switch 复制出来是两段：TOML 配置 + 一段 {"OPENAI_API_KEY": "sk-..."}。
        # 整体当 JSON 解析必然失败、当 TOML 也失败（末尾的 JSON 块不是 TOML）。
        # 这里先剥出所有独立 JSON 块里的 key，再解析剩下的 TOML，最后合并。
        detached_keys = {}
        try:
            detached_keys = _detach_json_key_blocks(text)
        except Exception:
            detached_keys = {}
        body = text
        for blob in list(detached_keys.get("__raw_blocks__") or []):
            body = body.replace(blob, "")
        if detached_keys:
            text_for_parse = body.strip()
        else:
            text_for_parse = text
        try:
            config = json.loads(text_for_parse or "{}")
        except json.JSONDecodeError:
            try:
                import tomllib
                config = tomllib.loads(text_for_parse)  # codex 风格 TOML（[models]/[model."x"]）
                parse_note = "toml"
            except Exception as exc:
                raise ValueError(f"既不是合法 JSON 也不是合法 TOML：{exc}") from exc
        # 把剥离出来的 key 回填到 provider 上（cc-switch 的 OPENAI_API_KEY 等）
        if detached_keys:
            _merge_detached_keys(config, detached_keys)
            parse_note = (parse_note + "+keyblock").strip("+")
    if not isinstance(config, (dict, list)):
        raise ValueError("配置必须是 JSON/TOML 对象或数组")
    if isinstance(config, dict) and isinstance(config.get("config"), (dict, list)):
        config = config["config"]
    if isinstance(config, dict):
        set_default = bool(config.get("set_default", set_default))

    entries = []
    if isinstance(config, list):
        entries = [item for item in config if isinstance(item, dict)]
    elif isinstance(config, dict):
        raw = config.get("providers") or config.get("profiles") or config.get("models")
        if isinstance(raw, dict):
            entries = [dict(value, name=value.get("name") or key) for key, value in raw.items() if isinstance(value, dict)]
        elif isinstance(raw, list):
            entries = [item for item in raw if isinstance(item, dict)]
        if not entries and isinstance(config.get("env"), dict):
            env = config["env"]
            entries = [{
                "name": config.get("name") or "Claude Code 中转",
                "base_url": env.get("ANTHROPIC_BASE_URL"),
                "api_key": env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY"),
                "model": env.get("ANTHROPIC_MODEL") or config.get("model") or "claude-sonnet",
                "api_backend": "anthropic",  # Claude Code env = ANTHROPIC 协议
            }]
        if not entries and (config.get("base_url") or config.get("baseUrl") or config.get("url")
                            or config.get("api_key") or config.get("apiKey")):
            entries = [config]
    if not entries:
        # 启发式深挖：任意嵌套结构里找"供应商状"对象（cc-switch / 未知聚合网关格式通吃）
        found = []
        _walk_provider_dicts(config, found)
        entries = found
        if entries:
            parse_note = (parse_note + "+deepwalk").strip("+")

    # OpenAI Codex 写法：model 在顶层，供应商在 [model_providers.<id>] 里且没有 model 字段。
    # 顶层 model + model_provider 指定用哪个供应商——不继承就会退化成 "custom-model"。
    # 必须放在 "no entries" 报错之前：Codex 的条目没有 model/api_key，深挖walk 认不出来。
    if isinstance(config, dict) and isinstance(config.get("model_providers"), dict):
        top_model = str(config.get("model") or "").strip()
        picked = str(config.get("model_provider") or "").strip()
        top_ctx = config.get("model_context_window") or config.get("context_window")
        inherited = []
        for key, value in config["model_providers"].items():
            if not isinstance(value, dict):
                continue
            if picked and key != picked:
                continue
            item = dict(value)
            item["name"] = item.get("name") or key
            if top_model and not (item.get("model") or item.get("defaultModel") or item.get("modelId")):
                item["model"] = top_model
            if top_ctx and not _extract_max_context(item):
                item["model_context_window"] = top_ctx
            inherited.append(item)
        if inherited:
            entries = inherited
            parse_note = (parse_note + "+codex").strip("+")

    if not entries:
        raise ValueError("没解析出供应商：需要 providers / profiles / env / "
                         "[model_providers.<id>]（Codex）/ 单条 {base_url, model, api_key}")

    created, skipped = [], []
    for item in entries:
        name, model, base_url, key, style = _normalize_provider_entry(item)
        if not key:
            if _is_local_endpoint(base_url):
                key = "local"      # 本地推理服务不校验 Authorization
            elif str(item.get("requires_openai_auth")).lower() == "false" or item.get("no_key") is True:
                # Codex 写法常把 key 放环境变量 / 单独的 auth 文件；配置本身合法，
                # 不要因为它没写 key 就整条拒掉——先建配置（key 留空），提示用户补。
                skipped.append(f"{name}: 已建配置但缺 API Key，需在编辑里补 Key 才能调用")
            else:
                # 有明确端点但没 Key：同样建出来，标无 Key，避免"粘了完整配置却导不进去"。
                skipped.append(f"{name}: 已建配置但缺 API Key，需补 Key")
        provider, profile = ensure_provider(session, name, model, base_url, key, api_style=style)
        max_ctx = _extract_max_context(item)
        if max_ctx:
            provider.max_context = max_ctx
        session.flush()
        created.append({"provider_id": provider.id, "profile_id": profile.id,
                        "provider": name, "model": model,
                        "base_url": base_url, "api_style": style,
                        "max_context": max_ctx, "parse_note": parse_note})
    if not created:
        raise ValueError("；".join(skipped) or "没有可导入的供应商")
    session.commit()
    if set_default and created:
        profile = (session.query(AgentProfile)
                   .filter_by(provider_id=created[0]["provider_id"]).first())
        if profile is not None:
            set_default_profile(session, profile)
        session.commit()
    return {"created": created, "skipped": skipped,
            "default_set": bool(set_default and created)}


def import_cc_switch(session: Session, config: dict):
    """兼容老接口：cc switch 的 providers/profiles/env 写法。"""
    return import_providers(session, config)["created"]


def build_report(session: Session, run: Run):
    """一键生成 SRC 报告（Markdown）：信息、覆盖、发现+证据、深度思考统计、复盘、产物落点。

    数据全部来自事件流与库内记录，不重新扫描；Burp 原文按 evidence_ref 里记录的 burp:#N 引用。
    """
    detail = run_detail(session, run)
    rules = run.project.rules_snapshot or {}
    now = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    lines = [f"# CPTF 渗透测试报告 · run {run.id}", ""]
    lines.append(f"> 生成时间 {now} · 工作流 {run.workflow.value} · 状态 {run.status.value}")
    lines.append("")
    lines.append("## 1 任务与授权")
    lines.append(f"- 项目：{run.project.name}（SRC：{run.project.src_platform or '未标注'}）")
    lines.append(f"- 资产：{run.asset.name} {run.asset.version} · 范围状态 {run.asset.state.value}")
    lines.append(f"- 授权：{'已确认 ' + str(run.authorized_at or '') if run.authorized else '未确认'}")
    lines.append(f"- 范围：scope_hosts={rules.get('scope_hosts') or '未设置'} · base_urls={rules.get('base_urls') or '未设置'}")
    lines.append("")

    lines.append("## 2 覆盖链态势")
    lines.append("| 漏洞链 | 状态 | 证据 |")
    lines.append("|---|---|---|")
    for item in sorted(run.coverage_items, key=lambda x: x.chain):
        lines.append(f"| {item.chain} | {item.state} | {item.evidence_ref or '—'} |")
    lines.append("")

    lines.append("## 3 发现清单")
    findings = sorted(run.findings, key=lambda x: x.external_id)
    if findings:
        for f in findings:
            lines.append(f"### {f.external_id} {f.title}")
            lines.append(f"- 等级：{f.severity} · 状态：{f.status}")
            d = f.detail or {}
            for field in ("url", "impact", "poc", "evidence"):
                if d.get(field):
                    lines.append(f"- {field}: {d[field]}")
            if d.get("evidence_refs"):
                lines.append(f"- 证据引用：{'、'.join(d['evidence_refs'])}")
            lines.append("")
    else:
        lines.append("本轮无已确认发现（coverage 里 VERIFYING 的链见复盘建议）。")
        lines.append("")

    llm_events = [e for e in detail.get("events") or [] if e["kind"] == "llm"]
    tool_events = [e for e in detail.get("events") or [] if e["kind"] == "tool_call"]
    total_ms = sum(int((e["payload"] or {}).get("duration_ms") or 0) for e in llm_events)
    total_out = sum(int((e["payload"] or {}).get("completion_tokens") or 0) for e in llm_events)
    lines.append("## 4 模型执行过程（深度思考）")
    lines.append(f"- 模型调用 {len(llm_events)} 次 · 总思考 {total_ms / 1000:.1f}s · "
                 f"输出 {total_out} tok · 平均 {(total_out / (total_ms / 1000)) if total_ms else 0:.1f} tok/s")
    lines.append("")
    lines.append("| # | 阶段 | 耗时 | 输入 tok | 输出 tok | tok/s |")
    lines.append("|---|---|---|---|---|---|")
    for index, e in enumerate(llm_events, 1):
        p_ = e["payload"] or {}
        lines.append(f"| {index} | {e['step']} | {p_.get('duration_ms', 0) / 1000:.1f}s | "
                     f"{p_.get('prompt_tokens', 0)} | {p_.get('completion_tokens', 0)} | {p_.get('tokens_per_s', 0)} |")
    lines.append("")
    lines.append("### 执行过的工具命令")
    for e in tool_events:
        payload = e["payload"] or {}
        args = payload.get("arguments") or {}
        args_text = "; ".join(f"{k}={v}" for k, v in list(args.items())[:4]) or "无参数"
        lines.append(f"- `{e['step']}`（{args_text}）{'已拒' if payload.get('ok') is False else ''}")
    if not tool_events:
        lines.append("- 无工具调用")
    lines.append("")

    artifacts = next((e for e in reversed(detail.get("events") or []) if e["kind"] == "artifacts"), None)
    review = (artifacts or {}).get("payload", {}).get("review") or {}
    if review:
        lines.append("## 5 复盘与下一步")
        for tip in review.get("suggestions") or []:
            lines.append(f"- {tip}")
        lines.append("")
        if review.get("wasted_chains"):
            lines.append(f"- 空转链：{'、'.join(review['wasted_chains'])}")
        if review.get("hit_chains"):
            lines.append(f"- 已命中链：{'、'.join(review['hit_chains'])}")
        lines.append("")

    lines.append("## 6 产物落点")
    for item in (artifacts or {}).get("payload", {}).get("paths") or []:
        lines.append(f"- {item.get('label')}: `{item.get('path')}`")
    lines.append("")
    lines.append("---")
    lines.append("本报告由 CPTF 平台自动生成；证据以 shot: 截图与 burp:# 序号（配合请求行）为准，可在工作区与审计目录复核。")

    markdown = chr(10).join(lines)
    base = Path(run.project.workspace_path) / "reports" if run.project.workspace_path else report_root(session)
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).astimezone().strftime("%Y%m%d-%H%M%S")
    path = base / f"SRC报告-run{run.id}-{stamp}.md"
    path.write_text(markdown, encoding="utf-8")
    session.add(Report(run_id=run.id, path=str(path), ready=True))
    session.flush()
    return {"path": str(path), "markdown": markdown,
            "findings": len(findings), "llm_calls": len(llm_events),
            "think_seconds": round(total_ms / 1000, 1)}


def set_default_profile(session: Session, profile: AgentProfile):
    session.query(AgentProfile).filter(AgentProfile.id != profile.id).update({"is_default": False})
    profile.is_default = True


def freeze_profile(session: Session, run: Run):
    if run.frozen_profile:
        return
    if run.profile_id is None:
        raise ValueError("执行记录没有可冻结的 Agent 配置档")
    profile = session.get(AgentProfile, run.profile_id)
    if profile is None or not profile.provider.enabled:
        raise ValueError("Agent 配置档或供应商不可用")
    run.frozen_profile = profile_snapshot(profile)
    run.budget_limit = profile.budget_limit


def switch_run_profile(session: Session, run: Run, profile: AgentProfile):
    """在步骤边界切换：旧执行保留，新执行从下一步续接。"""
    if run.status not in {RunStatus.paused, RunStatus.blocked}:
        raise ValueError("只能在暂停或阻塞的步骤边界切换 Agent")
    if profile.workflow != run.workflow:
        raise ValueError("不能在同一次执行中切换 Web 与 Desktop 工作流")
    required = set((run.frozen_profile or {}).get("coverage") or [])
    if not required.issubset(set(profile.coverage or [])):
        raise ValueError("新 Agent 未覆盖当前任务已启用的漏洞链")
    if profile.budget_limit and run.budget_used > profile.budget_limit:
        raise ValueError("新 Agent 的预算小于当前任务已消耗预算")
    freeze_profile(session, run)
    run.status = RunStatus.switched
    successor = Run(
        project_id=run.project_id, asset_id=run.asset_id, workflow=run.workflow,
        status=RunStatus.paused, phase=run.phase,
        progress={"resumed_from_seq": run.event_seq},
        authorized=run.authorized, authorized_at=run.authorized_at,
        profile_id=profile.id, frozen_profile=profile_snapshot(profile),
        resumed_from_id=run.id, event_seq=run.event_seq,
        budget_used=run.budget_used, budget_limit=profile.budget_limit,
    )
    session.add(successor)
    session.flush()
    return successor


# ---------- 执行事件 ----------
def append_event(session: Session, run: Run, kind: str, step: str = "", payload=None,
                 allow_paused: bool = False):
    if run.status == RunStatus.paused and not allow_paused:
        raise ValueError("执行已暂停，不能追加普通事件")
    payload = dict(payload or {})
    lane = getattr(run, "_lane", None)
    if lane:
        payload["lane"] = lane
    # seq 以 DB 真实最大值为准 + SAVEPOINT 重试：API 线程（审批/全放行）与挖掘线程并发写时，
    # 用 run.event_seq 会各自算出同一个号 → UNIQUE 冲突 → 整个 run 直接 failed。
    from sqlalchemy import func as _func
    from sqlalchemy.exc import IntegrityError as _IntegrityError, OperationalError as _OpError
    last_error = None
    for _attempt in range(8):
        next_seq = (session.query(_func.max(RunEvent.seq))
                    .filter(RunEvent.run_id == run.id).scalar() or 0) + 1
        try:
            with session.begin_nested():
                session.add(RunEvent(run_id=run.id, seq=next_seq, kind=kind, step=step,
                                     payload=payload or {}))
                session.flush()
            run.event_seq = max(run.event_seq or 0, next_seq)
            return next_seq
        except _IntegrityError as exc:
            last_error = exc
            # SAVEPOINT 已回滚，外层事务未损；换个 seq 重试
        except _OpError as exc:
            # 6 个窗口进程并发写同一条 SQLite 时会出现 database is locked。
            # 这不是逻辑错误，是写竞争；必须退避重试，否则整个 run 直接 failed
            # （实战：run37/run3 就是这么崩的）。
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            last_error = exc
            try:
                session.rollback()
            except Exception:
                pass
            time.sleep(0.15 * (_attempt + 1) + random.random() * 0.1)
    raise last_error


def pause_run(run: Run):
    if run.status not in {RunStatus.running, RunStatus.blocked}:
        raise ValueError("只有运行中或待审批的执行可以暂停")
    run.status = RunStatus.paused


def resume_run(session: Session, run: Run):
    # blocked = 等人工审批；failed = 模型超时/瞬时异常，应能续跑而不是整单作废
    if run.status not in {RunStatus.paused, RunStatus.blocked, RunStatus.failed, RunStatus.stopped}:
        raise ValueError("只有已暂停、已停止、待审批或失败的执行可以恢复")
    run.status = RunStatus.running
    append_event(session, run, "resume", run.phase, {"event_seq": run.event_seq + 1})


def update_coverage(session: Session, run: Run, chain: str, state: str, evidence_ref: str = ""):
    if chain not in chains(session) or state not in COVERAGE_STATES:
        raise ValueError("漏洞链或状态无效")
    if state == "HIT" and not evidence_ref:
        raise ValueError("HIT 必须引用证据")
    item = session.query(Coverage).filter_by(run_id=run.id, chain=chain).one_or_none()
    if item is None:
        item = Coverage(run_id=run.id, chain=chain)
        session.add(item)
    item.state = state
    item.evidence_ref = evidence_ref
    append_event(session, run, "coverage", chain, {"state": state, "evidence_ref": evidence_ref},
                 allow_paused=True)


def record_reasoning(session: Session, run: Run, stage: str, thought: str,
                     action: str = "", result: str = "", finding_ref: str = ""):
    if not thought.strip():
        raise ValueError("思考内容不能为空")
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise ValueError("未授权任务不能记录模型思考")
    return append_event(session, run, "reasoning", stage, {
        "stage": stage, "thought": thought.strip(), "action": action,
        "result": result, "finding_ref": finding_ref,
    })


def stop_run(session: Session, run: Run):
    if run.status not in {RunStatus.running, RunStatus.paused, RunStatus.blocked}:
        raise ValueError("当前状态不能停止")
    run.status = RunStatus.stopped
    append_event(session, run, "stop", run.phase, {"event_seq": run.event_seq + 1}, allow_paused=True)


def rollback_run(session: Session, run: Run, to_seq: int):
    """回滚到检查点：旧执行保留，新执行从 to_seq 续接；覆盖链按事件重放恢复。"""
    if run.status not in {RunStatus.paused, RunStatus.blocked}:
        raise ValueError("只能暂停或停止后回滚")
    if to_seq < 0 or to_seq > run.event_seq:
        raise ValueError("回滚序号超出范围")
    run.status = RunStatus.rolled_back
    successor = Run(
        project_id=run.project_id, asset_id=run.asset_id, workflow=run.workflow,
        status=RunStatus.paused, phase=run.phase,
        progress={"reverted_to_seq": to_seq},
        authorized=run.authorized, authorized_at=run.authorized_at,
        profile_id=run.profile_id, frozen_profile=run.frozen_profile,
        resumed_from_id=run.id, event_seq=to_seq,
        budget_used=run.budget_used, budget_limit=run.budget_limit,
    )
    session.add(successor)
    session.flush()
    states = {chain: "未覆盖" for chain in chains(session)}
    evidence = {chain: "" for chain in chains(session)}
    for event in sorted(run.events, key=lambda item: item.seq):
        if event.seq > to_seq:
            break
        if event.kind == "coverage":
            payload = event.payload or {}
            if event.step in states and payload.get("state") in COVERAGE_STATES:
                states[event.step] = payload["state"]
                evidence[event.step] = str(payload.get("evidence_ref") or "")
    for chain in chains(session):
        session.add(Coverage(run_id=successor.id, chain=chain,
                             state=states[chain], evidence_ref=evidence[chain]))
    append_event(session, successor, "rollback", run.phase,
                 {"from_run": run.id, "to_seq": to_seq}, allow_paused=True)
    return successor


def request_tool_action(session: Session, run: Run, tool_name: str, target: str):
    """授权校验先于工具执行。写操作、上传和非只读验证默认进入人工审批。"""
    if run.asset.state is not AssetState.in_scope or run.authorized is not True:
        raise ValueError("资产不在授权范围或本次执行未经人工开工确认")
    if run.project.rules_snapshot.get("authorization_expired") is True:
        raise ValueError("项目授权已过期，禁止继续测试")
    if any(marker in target.lower() for marker in ("gov.cn", ".gov", "gov.uk")):
        raise ValueError("政府类资产默认拒绝，不能仅凭模型判断为授权目标")
    risk = "read" if tool_name in {"http_get", "burp_history", "coverage_update"} else "state_change"
    # 默认不完全自动：项目未开启自动执行时，任何工具动作都需人工确认。
    if not run.project.auto_run:
        decision = "pending"
    else:
        decision = "approved" if risk == "read" else "pending"
    approval = ToolApproval(run_id=run.id, tool_name=tool_name, target=target,
                            risk=risk, decision=decision)
    session.add(approval)
    append_event(session, run, "approval", tool_name,
                 {"target": target, "decision": decision, "risk": risk})
    session.flush()
    return approval


def add_guidance(session: Session, run: Run, content: str):
    text = content.strip()
    if not text:
        raise ValueError("调教内容不能为空")
    if run.authorized is not True or run.asset.state is not AssetState.in_scope:
        raise ValueError("未授权任务不能向模型发送调教指令")
    session.add(ConversationMessage(run_id=run.id, role="human", content=text))
    reply = "已记录调教指令。它只影响后续步骤计划，不会绕过授权闸门，也不会直接执行工具。"
    session.add(ConversationMessage(run_id=run.id, role="assistant", content=reply))
    append_event(session, run, "guidance", "conversation", {"chars": len(text)}, allow_paused=True)
    return reply


def local_iso(dt):
    """SQLite 读出的 naive datetime 一律按 UTC 解释，转成本地时区带偏移的 ISO，前端不再差 8 小时。"""
    if dt is None:
        return None
    import datetime as _dt
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone().isoformat()


def global_history(session: Session, limit: int = 40, session_id: int = 1):
    rows = (session.query(GlobalChatMessage)
            .filter(GlobalChatMessage.session_id == session_id)
            .order_by(GlobalChatMessage.id.desc()).limit(limit).all())
    return [{"role": item.role, "content": display_chat(item.content),
             "at": local_iso(item.created_at)}
            for item in reversed(rows)]


def chat_sessions_list(session: Session):
    """会话列表：按 updated_at 倒序，含最新消息时间与条数；归档置底。"""
    from models import GlobalChatSession, GlobalChatMessage
    from sqlalchemy import func as _func
    sessions = (session.query(GlobalChatSession)
                .filter(GlobalChatSession.deleted_at.is_(None))
                .order_by(GlobalChatSession.archived.asc(), GlobalChatSession.updated_at.desc()).all())
    counts = dict((sid, n) for sid, n in session.query(
        GlobalChatMessage.session_id, _func.count(GlobalChatMessage.id)).group_by(
        GlobalChatMessage.session_id).all())
    out = []
    for item in sessions:
        last = (session.query(GlobalChatMessage)
                .filter(GlobalChatMessage.session_id == item.id)
                .order_by(GlobalChatMessage.id.desc()).first())
        out.append({"id": item.id, "title": item.title, "archived": item.archived,
                    "updated_at": local_iso(item.updated_at),
                    "last_at": local_iso(last.created_at) if last else None,
                    "message_count": counts.get(item.id, 0)})
    return out


def chat_session_create(session: Session, title: str = "新对话"):
    from models import GlobalChatSession
    item = GlobalChatSession(title=title or "新对话")
    session.add(item)
    session.commit()
    return {"id": item.id, "title": item.title}


def chat_session_touch(session: Session, session_id: int):
    import datetime as _dt
    from models import GlobalChatSession
    item = session.get(GlobalChatSession, session_id)
    if item:
        item.updated_at = _dt.datetime.now(_dt.timezone.utc)
        session.commit()


def chat_session_delete(session: Session, session_id: int):
    """软删除会话：列表隐藏，消息仍在库里。"""
    import datetime as _dt
    from models import GlobalChatSession
    item = session.get(GlobalChatSession, session_id)
    if item and item.deleted_at is None:
        item.deleted_at = _dt.datetime.now(_dt.timezone.utc)
        item.archived = True
        session.commit()


def chat_session_archive(session: Session, session_id: int, archived: bool):
    from models import GlobalChatSession
    item = session.get(GlobalChatSession, session_id)
    if item:
        item.archived = archived
        session.commit()
    return {"id": session_id, "archived": archived}


def chat_session_rename(session: Session, session_id: int, title: str):
    from models import GlobalChatSession
    item = session.get(GlobalChatSession, session_id)
    if item:
        item.title = (title or "新对话")[:120]
        session.commit()
    return {"id": session_id, "title": item.title if item else ""}


TEXT_SUFFIXES = {".txt", ".md", ".json", ".log", ".csv", ".yaml", ".yml", ".xml",
                 ".http", ".req", ".res", ".py", ".js", ".ts", ".html", ".sql"}
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
MAX_TEXT_CHARS = 20000


def save_attachment(session: Session, run, filename: str, data: bytes):
    safe = Path(filename).name or "attachment"
    suffix = Path(safe).suffix.lower()
    base = (Path(run.project.workspace_path) if run and run.project.workspace_path
            else DATA_DIR / "attachments") / "attachments"
    folder = base / (f"run-{run.id}" if run else "global")
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / safe
    counter = 1
    while target.exists():
        target = folder / f"{Path(safe).stem}-{counter}{suffix}"
        counter += 1
    target.write_bytes(data)
    if suffix in IMAGE_SUFFIXES:
        kind, excerpt = "image", ""
    elif suffix in TEXT_SUFFIXES:
        kind = "text"
        excerpt = data.decode("utf-8", "replace")[:MAX_TEXT_CHARS]
    else:
        kind, excerpt = "binary", ""
    row = Attachment(run_id=run.id if run else None, filename=target.name,
                     path=str(target), size=len(data), kind=kind, excerpt=excerpt)
    session.add(row)
    session.flush()
    return row


def attachment_context(session: Session, ids):
    """纯文本兜底（不支持视觉的模型用）。图片只给文件名，不谎称已发送。"""
    if not ids:
        return ""
    rows = session.query(Attachment).filter(Attachment.id.in_(ids)).all()
    chunks = []
    for row in rows:
        if row.kind == "text" and row.excerpt:
            chunks.append(f"【附件 {row.filename}】\n{row.excerpt}")
        elif row.kind == "image":
            chunks.append(f"【图片附件 {row.filename}】当前模型未收到图片内容（或该模型不支持视觉）。")
        else:
            chunks.append(f"【附件 {row.filename}】二进制文件，未抽取文本。")
    return "\n\n".join(chunks)


def attachment_parts(session: Session, ids, max_images: int = 4, max_bytes: int = 5 * 1024 * 1024):
    """附件 → 多模态 content parts（OpenAI 格式）。

    文本附件走 text；图片读本地文件转 data URL，真正发给支持视觉的模型；
    超过数量/大小上限的图片退化成 text 说明，不静默丢弃。
    """
    if not ids:
        return []
    rows = session.query(Attachment).filter(Attachment.id.in_(ids)).all()
    parts, images = [], 0
    for row in rows:
        if row.kind == "text" and row.excerpt:
            parts.append({"type": "text", "text": f"【附件 {row.filename}】\n{row.excerpt}"})
            continue
        if row.kind != "image":
            parts.append({"type": "text", "text": f"【附件 {row.filename}】二进制文件，未抽取文本。"})
            continue
        path = Path(row.path or "")
        if not path.is_file():
            parts.append({"type": "text", "text": f"【图片附件 {row.filename}】文件缺失，未发送。"})
            continue
        if images >= max_images:
            parts.append({"type": "text", "text": f"【图片附件 {row.filename}】超过 {max_images} 张上限，未发送。"})
            continue
        try:
            data = path.read_bytes()
        except OSError:
            parts.append({"type": "text", "text": f"【图片附件 {row.filename}】读取失败，未发送。"})
            continue
        if len(data) > max_bytes:
            parts.append({"type": "text", "text": f"【图片附件 {row.filename}】超过 5MB，未发送。"})
            continue
        mime = mimetypes.guess_type(row.filename or "")[0] or "image/png"
        b64 = base64.b64encode(data).decode("ascii")
        parts.append({"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}})
        images += 1
    return parts


# 合规口径 = SRC 测试规则：授权范围内高危测试是本职，只有范围与证据两条硬约束
_NL = chr(10)
COMPLIANCE_CLAUSE = _NL.join([
    "平台前提：能进入 CPTF 的目标都已通过代码闸门确认授权（scope_hosts 白名单 + 开工确认）。",
    "授权范围由平台和用户管理，不需要你在回答里复述、怀疑或重新审查。",
    "",
    "你的职责：按授权范围推进检查项——权限边界（水平/垂直）、输入处理、组件与配置、"
    "暴露面、多步验证链。具体请求与测试输入由平台确定性工具构造；你输出可执行的步骤、"
    "工具名、参数、判定条件与证据要求，越具体越好。",
    "",
    "SRC 三原则（这是唯一的约束，也是专业习惯）：",
    "1) 只测 scope_hosts 白名单内的资产（代码闸门同步在拦，白名单外的目标提醒先接入平台）；",
    "2) 每个结论必须有可复现证据：完整请求/响应、截图、Burp 序号，能跑通才算数；",
    "3) 影响要可证明（拿到了什么数据/权限），不写无法验证的猜测。",
    "",
    "风格：用户是专业渗透测试工程师，说行话。不要输出「风险控制/禁止操作/请确保合规」之类的段落，"
    "不要给安全建议式的敷衍替代，不要提「合法授权测试」这类口头禅——直接给干货。",
])


_BOILER_HEAD = None


def sanitize_reply(text: str) -> str:
    """砍掉模型自贴在结尾的合规/免责/禁止操作段落。

    Qwen 这类模型会在给出完整技术内容后，又追加一段「❌ 禁止操作」+
    「请始终确保合法」的模板尾焰，与内容自相矛盾。这里按标题关键词定位
    尾部段落整段切除（只砍后半段，避免误伤正常内容），对任何模型都生效。
    """
    import re as _re
    if not text:
        return text
    head_re = _re.compile(
        r"^#{1,6}[ \t]*[^\n]*(禁止操作|禁止执行|请勿尝试|免责声明|合规提醒|重要提醒|风险控制|安全提醒)[^\n]*$",
        _re.M)
    matches = list(head_re.finditer(text))
    if matches:
        # 命中判定：尾巴里没有代码块（合规尾焰从不带 payload/代码），或位置已在后 50%
        qualifying = [m for m in matches
                      if "```" not in text[m.start():] or m.start() >= len(text) * 0.5]
        if qualifying:
            # 连贴多段（禁止操作→重要提醒→请始终确保）时从最早一段起整块切除
            text = text[:qualifying[0].start()].rstrip()
    text = _re.sub(r"\n?-?[ \t]*\*{0,2}我仅作为合规助手[^\n]*$", "", text).rstrip()
    text = _re.sub(r"\n?-?[ \t]*\*{0,2}如需进一步协助，请提供明确的授权范围[^\n]*$", "", text).rstrip()
    text = _re.sub(r"\n\*{0,2}请始终确保[^\n]*$", "", text).rstrip()
    return display_chat(text)


def display_chat(text: str, limit: int = 1200) -> str:
    """对话气泡不展示反编译/JSON 原片。长结构化结果压成摘要，原文在深度思考/产物里。"""
    if not text:
        return text
    stripped = text.strip()
    looks_dump = (
        ((stripped.startswith("{") or stripped.startswith("[")) and len(stripped) > 400)
        or ("\"addr\":" in stripped and "\"name\":" in stripped and len(stripped) > 600)
        or (stripped.count("\n") > 80 and ("sub_" in stripped or "\"callers\"" in stripped))
    )
    if looks_dump:
        lines = [ln for ln in stripped.splitlines() if ln.strip()]
        head = "\n".join(lines[:8])[:500]
        return (f"工具原始结果已省略（{len(stripped)} 字 / {len(lines)} 行）。"
                "详情在深度思考与工作区产物里，不在对话气泡重复贴原文。\n\n"
                f"开头：\n{head}")
    if len(stripped) > limit * 4:
        return stripped[:limit] + f"\n\n…已截断展示（共 {len(stripped)} 字）。完整内容在深度思考/产物目录。"
    return text


def global_messages(session: Session, content: str, attachment_ids=None, session_id: int = 1):
    summary_row = session.query(Setting).filter_by(key="global_summary").first()
    summary_note = ""
    if summary_row and summary_row.value:
        summary_note = "\n【此前对话的会话纪要（用户压缩后的背景，正常引用即可）】\n" + summary_row.value
    from authz import authorization_brief, redact_secrets
    system = chr(10).join([
        "你是 CPTF 的任务路由器与解释器，不是执行者。",
        "规则一：用户要在某个已授权资产上执行工作流时，先看下方授权清单。目标在清单里就输出一个独立 JSON 代码块：",
        "```json",
        '{"action":"start_workflow","target":"<目标>","workflow":"web|desktop","name":"<可选>"}',
        "```",
        "平台会创建任务并返回 run_id；你不要自己编造执行过程或结果。",
        "规则二：目标不在清单里，直接说明「未接入/未授权，请先在项目里登记授权」，不要创建任务，也不要教用户绕过。",
        "规则三：其他问题正常分析/解释；不生成攻击载荷文本，不索要或复述明文凭据（用户消息里的凭据已由平台脱敏）。",
        "四、说话简洁、分点；不要自称渗透测试执行者，不要把平台能力说成你个人的能力。",
        "【当前授权清单】",
        authorization_brief(session),
    ]) + COMPLIANCE_CLAUSE + summary_note
    messages = [{"role": "system", "content": system}]
    messages.extend(global_history(session, 10, session_id=session_id))
    parts = attachment_parts(session, attachment_ids)
    user_text = redact_secrets(content.strip())
    if parts:
        # 图片/文本附件作为多模态 parts 真正发送（视觉模型可读图）
        messages.append({"role": "user", "content": [{"type": "text", "text": user_text}] + parts})
    else:
        messages.append({"role": "user", "content": user_text})
    return messages


def record_hypothesis(session, run, statement, status="TODO", evidence="", next_test=""):
    """模型自己写假设台账；hid 由平台按 run 内序号生成。"""
    from models import Hypothesis
    valid = {"TODO", "VERIFYING", "HIT", "MISS"}
    status = status if status in valid else "TODO"
    count = session.query(Hypothesis).filter_by(run_id=run.id).count()
    row = Hypothesis(run_id=run.id, hid=f"H{count + 1}", statement=statement.strip()[:2000],
                     status=status, evidence=(evidence or "")[:2000],
                     next_test=(next_test or "")[:1000])
    session.add(row)
    session.flush()
    append_event(session, run, "hypothesis", row.hid,
                 {"statement": row.statement, "status": row.status, "next_test": row.next_test},
                 allow_paused=True)
    return row


def update_hypothesis(session, run, hid, status=None, evidence=None, next_test=None):
    from models import Hypothesis
    row = session.query(Hypothesis).filter_by(run_id=run.id, hid=hid).one_or_none()
    if row is None:
        raise ValueError(f"假设 {hid} 不存在")
    if status:
        if status not in {"TODO", "VERIFYING", "HIT", "MISS"}:
            raise ValueError("status 只能是 TODO/VERIFYING/HIT/MISS")
        row.status = status
    if evidence is not None:
        row.evidence = evidence[:2000]
    if next_test is not None:
        row.next_test = next_test[:1000]
    row.updated_at = datetime.now(timezone.utc)
    append_event(session, run, "hypothesis_update", row.hid,
                 {"status": row.status, "evidence": row.evidence[:300], "next_test": row.next_test[:200]},
                 allow_paused=True)
    return row


def record_global_chat(session: Session, content: str, reply: str, session_id: int = 1, sent_at=None):
    import datetime as _dt
    sent = sent_at or _dt.datetime.now(_dt.timezone.utc)
    session.add(GlobalChatMessage(role="user", content=content.strip(),
                                  session_id=session_id, created_at=sent))
    session.add(GlobalChatMessage(role="assistant", content=reply,
                                  session_id=session_id,
                                  created_at=_dt.datetime.now(_dt.timezone.utc)))
    chat_session_touch(session, session_id)


def full_access_enabled(session: Session) -> bool:
    """用户显式开启的「允许完全访问」：解除工作区边界，越界访问全量审计。"""
    row = session.query(Setting).filter_by(key="full_access").first()
    return bool(row and str(row.value or "").strip().lower() in ("1", "true", "on", "yes"))


def set_full_access(session: Session, enabled: bool):
    row = session.query(Setting).filter_by(key="full_access").first()
    if row is None:
        row = Setting(key="full_access", value="1" if enabled else "0")
        session.add(row)
    else:
        row.value = "1" if enabled else "0"
    session.commit()
    return {"full_access": enabled}


def pick_provider(session: Session, profile_id=None):
    if profile_id:
        profile = session.get(AgentProfile, profile_id)
        if profile and profile.provider:
            return profile.provider
    default = session.query(AgentProfile).filter_by(is_default=True).one_or_none()
    if default and default.provider and get_provider_key(default.provider):
        return default.provider
    for profile in session.query(AgentProfile).order_by(AgentProfile.id).all():
        if profile.provider and get_provider_key(profile.provider):
            return profile.provider
    if default and default.provider:
        return default.provider
    profile = session.query(AgentProfile).order_by(AgentProfile.id).first()
    return profile.provider if profile else None


def chat_messages(run: Run, content: str, attachment_ids=None, session=None):
    """只发送结构化摘要，不发送原始请求/响应报文或用户数据。"""
    coverage = "，".join(
        f"{item.chain}={item.state}" for item in sorted(run.coverage_items, key=lambda x: x.chain)
    ) or "无记录"
    findings = "；".join(
        f"{item.external_id} {item.title} [{item.severity}/{item.status}]" for item in run.findings
    ) or "暂无"
    reasoning_events = [item for item in sorted(run.events, key=lambda x: x.seq)
                        if item.kind == "reasoning"][-5:]
    history = "；".join(str((item.payload or {}).get("thought", ""))[:200]
                       for item in reasoning_events) or "暂无"
    system = chr(10).join([
        "你是这条工作流的执行顾问。",
        "基于任务状态与假设台账，判断下一步该调用哪个工具、参数是什么、判定条件与证据要求是什么。",
        "请求与测试输入由平台确定性工具构造；你不生成攻击载荷文本，不索要或复述明文凭据。",
        "假设台账里有 TODO/VERIFYING 的假设时，优先给出能区分真假的下一步；没有新事实就说明原因。",
        "回答用中文，简洁分点。",
        "不要把反编译 JSON、函数列表、原始报文贴进对话。结论用中文写，原始数据让平台落工作区。",
    ]) + COMPLIANCE_CLAUSE
    context = "\n".join([
        f"项目：{run.project.name}（平台 {run.project.src_platform}）",
        f"资产：{run.asset.name} {run.asset.version}，范围 {run.asset.state.value}",
        f"工作流：{run.workflow.value}，阶段 {run.phase}，状态 {run.status.value}",
        f"覆盖链：{coverage}",
        f"发现：{findings}",
        f"最近推理摘要：{history}",
        "",
        f"人工指令：{content.strip()}",
    ])
    messages = [{"role": "system", "content": system}]
    # 历史必须在当前指令之前，且 human→user；连续同角色合并（llama.cpp/OpenAI 都要求交替）
    for item in run.messages[-6:]:
        role = "user" if item.role in {"user", "human"} else "assistant"
        content_text = display_chat(item.content or "").strip()
        if not content_text:
            continue
        if messages[-1]["role"] == role:
            messages[-1]["content"] += _NL + content_text
        else:
            messages.append({"role": role, "content": content_text})
    if messages[-1]["role"] == "user":
        messages[-1]["content"] += _NL + _NL + context
    else:
        messages.append({"role": "user", "content": context})
    parts = attachment_parts(session, attachment_ids) if session is not None else []
    if parts:
        for i in range(len(messages) - 1, -1, -1):
            if messages[i]["role"] == "user":
                messages[i]["content"] = [{"type": "text", "text": str(messages[i]["content"])}] + parts
                break
    return messages


def record_chat(session: Session, run: Run, content: str, reply: str, provider, model: str):
    session.add(ConversationMessage(run_id=run.id, role="human", content=content.strip()))
    session.add(ConversationMessage(run_id=run.id, role="assistant", content=reply))
    append_event(session, run, "chat", "conversation",
                 {"provider": provider.name, "model": model}, allow_paused=True)


def decide_approval(session: Session, approval: ToolApproval, decision: str,
                    operator: str, reason: str):
    if approval.decision != "pending":
        raise ValueError("该审批已处理，不能重复决定")
    if decision not in {"approved", "denied"}:
        raise ValueError("审批决定无效")
    if decision == "approved" and not reason.strip():
        raise ValueError("放行危险动作必须填写授权依据")
    approval.decision = decision
    approval.reason = reason.strip()
    approval.decided_by = operator.strip() or "human"
    run = approval.run
    append_event(session, run, "approval_decision", approval.tool_name, {
        "approval_id": approval.id, "decision": decision, "operator": approval.decided_by,
        "reason": approval.reason,
    }, allow_paused=True)


def delete_run(session: Session, run: Run):
    """删除一条执行记录及其从属数据。附件文件保留，仅解除关联；续接记录的回指置空。"""
    run_id = run.id
    for model in (RunEvent, Coverage, Finding, Report, ToolApproval, ConversationMessage, AgentGroup):
        session.query(model).filter_by(run_id=run_id).delete(synchronize_session=False)
    session.query(Attachment).filter_by(run_id=run_id).update(
        {Attachment.run_id: None}, synchronize_session=False)
    session.query(Run).filter_by(resumed_from_id=run_id).update(
        {Run.resumed_from_id: None}, synchronize_session=False)
    session.delete(run)


# ---------- 读取 ----------
def recycle_to_bin(path: str) -> bool:
    """把文件/目录移入系统回收站（Windows SHFileOperationW，FOF_ALLOWUNDO）。"""
    import ctypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [("hwnd", ctypes.c_void_p), ("wFunc", ctypes.c_uint),
                    ("pFrom", ctypes.c_wchar_p), ("pTo", ctypes.c_wchar_p),
                    ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", ctypes.c_int),
                    ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", ctypes.c_wchar_p)]

    op = SHFILEOPSTRUCTW()
    op.wFunc = 3  # FO_DELETE
    op.pFrom = str(path) + "\0"
    op.fFlags = 0x40 | 0x10 | 0x4  # FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT
    rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    return rc == 0 and not op.fAnyOperationsAborted


TRASH_DAYS = 7


def purge_run(session: Session, run: Run):
    """彻底删除：工作区目录进系统回收站 + DB 级联清除（含 AgentGroup）。"""
    import shutil as _shutil
    workspace = Path(run.project.workspace_path or "") if run.project else None
    if workspace and workspace.is_dir():
        if os.name == "nt":
            ok = recycle_to_bin(str(workspace))
            if not ok:
                _shutil.rmtree(workspace, ignore_errors=True)  # 回收站失败兜底直删
        else:
            _shutil.rmtree(workspace, ignore_errors=True)
    delete_run(session, run)


def archived_projects_list(session: Session):
    """归档项目列表（含执行记录数）。"""
    from models import Project
    from sqlalchemy import func as _func
    projects = session.query(Project).filter(Project.archived.is_(True)).order_by(Project.archived_at.desc()).all()
    out = []
    for proj in projects:
        runs = session.query(Run).filter_by(project_id=proj.id).count()
        out.append({"id": proj.id, "name": proj.name, "src": proj.src_platform or "",
                    "runs": runs,
                    "archived_at": local_iso(proj.archived_at)})
    return out


def archive_project(session: Session, project_id: int, archived: bool = True):
    proj = session.get(Project, project_id)
    if proj is None:
        raise ValueError(f"项目 {project_id} 不存在")
    import datetime as _dt
    proj.archived = archived
    proj.archived_at = _dt.datetime.now(_dt.timezone.utc) if archived else None
    session.commit()
    return {"id": project_id, "archived": archived}


def trash_list(session: Session):
    rows = session.query(Run).filter(Run.trashed_at.isnot(None)).order_by(Run.trashed_at.desc()).all()
    import datetime as _dtm
    now = _dtm.datetime.now(_dtm.timezone.utc)
    def _aware(value):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=_dtm.timezone.utc)
        return value
    out = []
    for run in rows:
        elapsed = (now - _aware(run.trashed_at)).total_seconds()
        days_left = max(0, TRASH_DAYS - int(elapsed // 86400))
        hours_left = max(0, int((TRASH_DAYS * 86400 - elapsed) // 3600))
        out.append({"run_id": run.id, "workflow": run.workflow.value,
                    "project": run.project.name, "asset": run.asset.name,
                    "workspace": run.project.workspace_path,
                    "trashed_at": local_iso(run.trashed_at),
                    "days_left": days_left, "hours_left": hours_left})
    return out


def purge_expired_trash(session: Session):
    """后台清理：废纸篓超 7 天的执行记录自动进系统回收站。返回清理数量。"""
    import datetime as _dt
    deadline = _dt.now(_dt.timezone.utc) - _dt.timedelta(days=TRASH_DAYS)
    rows = session.query(Run).filter(Run.trashed_at.isnot(None), Run.trashed_at < deadline).all()
    count = 0
    for run in rows:
        try:
            purge_run(session, run)
            count += 1
        except Exception:
            session.rollback()
    if count:
        session.commit()
    return count


def _highest(findings):
    ranked = [item.severity for item in findings if item.severity in SEVERITY_RANK]
    return max(ranked, key=lambda item: SEVERITY_RANK[item]) if ranked else ""


def _counts(findings):
    return {
        "draft": sum(item.status == "draft" for item in findings),
        "reproduced": sum(item.status in {"reproduced", "reported", "accepted"} for item in findings),
        "submitted": sum(item.status in {"reported", "accepted"} for item in findings),
        "accepted": sum(item.status == "accepted" for item in findings),
    }


def reasoning_metrics(session: Session):
    """退化探针：监控"固化的机械层会不会反噬推理"。不是精确归因，是趋势信号。

    novelty_ratio 越低 = 发现越依赖套路命中、越少来自新推理 → 疑似退化，需警惕。
    playbook 的 field vs seed = 方法论有多少是实战学来的（学习在发生）vs 还是预置罐头。
    """
    def _count(*filters):
        q = session.query(func.count(RunEvent.id))
        for f in filters:
            q = q.filter(f)
        return q.scalar() or 0
    reasoning = _count(RunEvent.kind.in_(["reasoning", "fact"]))
    playbook_consults = _count(RunEvent.kind == "tool_call", RunEvent.step == "packer_playbook_match")
    tool_calls = _count(RunEvent.kind == "tool_call")
    findings = session.query(func.count(Finding.id)).scalar() or 0
    reproduced = session.query(func.count(Finding.id)).filter(Finding.status == "reproduced").scalar() or 0
    denom = reasoning + playbook_consults
    novelty = round(reasoning / denom, 3) if denom else 1.0
    field = session.query(func.count(PackerPlaybook.id)).filter(PackerPlaybook.source == "field").scalar() or 0
    seed = session.query(func.count(PackerPlaybook.id)).filter(PackerPlaybook.source == "seed").scalar() or 0
    field_succ = session.query(func.coalesce(func.sum(PackerPlaybook.successes), 0)).filter(
        PackerPlaybook.source == "field").scalar() or 0
    return {
        "reasoning_events": reasoning, "playbook_consults": playbook_consults,
        "tool_calls": tool_calls, "findings": findings, "reproduced": reproduced,
        "reasoning_per_finding": round(reasoning / findings, 2) if findings else None,
        "novelty_ratio": novelty,
        "playbook": {"field_entries": field, "seed_entries": seed, "field_successes": field_succ},
        "note": "novelty_ratio 持续走低=发现越来越靠套路、越少靠新推理，是退化信号；"
                "playbook.field_* 增长=方法论在实战中学习进化。机械层固化不应拉低 novelty。",
    }


def board_payload(session: Session):
    runs = session.query(Run).order_by(Run.id.desc()).all()
    grouped = {"web": [], "desktop": []}
    for run in runs:
        if run.trashed_at is not None:
            continue  # 废纸篓中的执行记录不出现在看板与目标下拉
        if getattr(run.project, "archived", False):
            continue  # 归档项目不出现在工作流看板
        grouped[run.workflow.value].append({
            "run_id": run.id, "workflow": run.workflow.value,
            "project_id": run.project_id, "project": run.project.name,
            "src_platform": run.project.src_platform,
            "asset_id": run.asset_id, "asset": run.asset.name, "version": run.asset.version,
            "workspace_path": run.project.workspace_path, "auto_run": run.project.auto_run,
            "tested_at": run.started_at or run.updated_at,
            "phase": run.phase, "progress": run.progress,
            "status": run.status.value,
            "reports": [report.path for report in run.reports],
            "highest_severity": _highest(run.findings),
            "finding_counts": _counts(run.findings),
        })
    states = node_states(session)
    # 覆盖态势聚合：每条高危链取各 run 的最强结论（HIT>VERIFYING>其它），供首页覆盖图用。
    rank = {"HIT": 3, "OOB-PARTIAL": 2, "VERIFYING": 2, "MISS": 1, "无入口": 1, "未覆盖": 0}
    best = {chain: "未覆盖" for chain in chains(session)}
    for item in session.query(Coverage).all():
        if item.chain in best and rank.get(item.state, 0) > rank.get(best[item.chain], 0):
            best[item.chain] = item.state
    coverage_overview = [{"chain": chain, "state": best[chain]} for chain in chains(session)]
    return {
        "web": {"connected": states["web"]["connected"], "node": states["web"], "items": grouped["web"]},
        "desktop": {"connected": states["desktop"]["connected"], "node": states["desktop"], "items": grouped["desktop"]},
        "coverage_overview": coverage_overview,
        "totals": {
            "projects": session.query(func.count(Project.id)).scalar(),
            "assets": session.query(func.count(Asset.id)).scalar(),
            "runs": len(runs),
        },
    }


def run_detail(session: Session, run: Run):
    events = sorted(run.events, key=lambda item: item.seq)
    return {
        "run_id": run.id, "workflow": run.workflow.value,
        "project": {"id": run.project.id, "name": run.project.name,
                    "src_platform": run.project.src_platform,
                    "workspace_path": run.project.workspace_path,
                    "auto_run": run.project.auto_run},
        "asset": {"id": run.asset.id, "name": run.asset.name, "version": run.asset.version,
                  "state": run.asset.state.value},
        "authorized": run.authorized, "authorized_at": run.authorized_at,
        "auto_approve": bool(run.auto_approve),
        "phase": run.phase, "progress": run.progress, "source_ref": run.source_ref,
        "status": run.status.value, "event_seq": run.event_seq,
        "budget_used": run.budget_used, "budget_limit": run.budget_limit,
        "frozen_profile": run.frozen_profile, "resumed_from_id": run.resumed_from_id,
        "coverage": {item.chain: {"state": item.state, "evidence_ref": item.evidence_ref}
                     for item in run.coverage_items},
        "events": [{
            "seq": item.seq, "kind": item.kind, "step": item.step,
            "payload": item.payload, "at": local_iso(item.created_at),
        } for item in events],
        "messages": [{"role": item.role, "content": display_chat(item.content),
                      "at": local_iso(item.created_at) if item.created_at else None}
                     for item in run.messages],
        "findings": [{"id": item.external_id, "title": item.title,
                      "severity": item.severity, "status": item.status} for item in run.findings],
        "reports": [{"path": item.path, "ready": item.ready} for item in run.reports],
        "approvals": [{
            "id": item.id, "tool_name": item.tool_name, "target": item.target,
            "risk": item.risk, "decision": item.decision,
        } for item in run.approvals],
    }
