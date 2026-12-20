import enum
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class WorkflowKind(str, enum.Enum):
    web = "web"
    desktop = "desktop"


class AssetState(str, enum.Enum):
    candidate = "candidate"
    attributed = "attributed"
    in_scope = "in_scope"


class RunStatus(str, enum.Enum):
    imported = "imported"
    running = "running"
    paused = "paused"
    blocked = "blocked"
    stopped = "stopped"
    switched = "switched"
    rolled_back = "rolled_back"
    completed = "completed"
    failed = "failed"


class WorkflowNode(Base):
    """执行节点心跳。连接态只看最近心跳，与是否已有执行记录无关。"""

    __tablename__ = "workflow_nodes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow: Mapped[WorkflowKind] = mapped_column(Enum(WorkflowKind), unique=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    last_seen: Mapped[str] = mapped_column(String(40), default="")


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)


class McpServer(Base):
    """工作流侧工具入口。只保存启动参数，不保存凭据明文。

    kind 区分三种接入形态：
      mcp    —— 真 MCP server（JSON-RPC：initialize/tools/list/tools/call）
      script —— 本机没有 MCP 封装，固化为内置 skill（run_skill 调脚本）
      builtin—— 平台进程内工具（不需要外部进程）
    """

    __tablename__ = "mcp_servers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    workflow: Mapped[WorkflowKind] = mapped_column(Enum(WorkflowKind))
    # 归属：global=两条工作流共用（抓包/代理类），web / desktop=只归一侧
    scope: Mapped[str] = mapped_column(String(20), default="web")
    kind: Mapped[str] = mapped_column(String(20), default="mcp")
    transport: Mapped[str] = mapped_column(String(20), default="stdio")
    command: Mapped[str] = mapped_column(Text, default="")
    endpoint: Mapped[str] = mapped_column(Text, default="")
    env: Mapped[dict] = mapped_column(JSON, default=dict)
    skill: Mapped[str] = mapped_column(String(80), default="")
    tool_count: Mapped[int] = mapped_column(Integer, default=0)
    tools: Mapped[list] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(20), default="disconnected")
    last_checked: Mapped[str] = mapped_column(String(40), default="")
    detail: Mapped[str] = mapped_column(Text, default="")


class Provider(Base):
    """模型供应商配置。只保存 Key 引用，不保存可在前端展示的密钥明文。"""

    __tablename__ = "providers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    model: Mapped[str] = mapped_column(String(120))
    base_url: Mapped[str] = mapped_column(Text, default="")
    credential_ref: Mapped[str] = mapped_column(String(200))
    api_style: Mapped[str] = mapped_column(String(20), default="openai")  # openai | responses | anthropic
    balance_kind: Mapped[str] = mapped_column(String(20), default="")  # dashboard | profile | manual | ""
    balance_jwt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    balance_manual: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    balance_url: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    balance_path: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    max_context: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class AgentProfile(Base):
    """可快速切换的任务配置档，不等于正在执行任务的冻结配置。"""

    __tablename__ = "agent_profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("providers.id"))
    workflow: Mapped[WorkflowKind] = mapped_column(Enum(WorkflowKind))
    coverage: Mapped[list] = mapped_column(JSON, default=list)
    budget_limit: Mapped[int] = mapped_column(Integer, default=0)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    provider: Mapped[Provider] = relationship()


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    src_platform: Mapped[str] = mapped_column(String(120), default="")
    archived: Mapped[bool] = mapped_column(Boolean, default=False)
    archived_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    workspace_path: Mapped[str] = mapped_column(Text, default="")
    auto_run: Mapped[bool] = mapped_column(Boolean, default=False)
    rules_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    assets: Mapped[list["Asset"]] = relationship(back_populates="project")
    runs: Mapped[list["Run"]] = relationship(back_populates="project")


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "name", "version"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(80), default="")
    kind: Mapped[str] = mapped_column(String(40), default="client")
    state: Mapped[AssetState] = mapped_column(Enum(AssetState), default=AssetState.candidate)
    source: Mapped[str] = mapped_column(String(80), default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    project: Mapped[Project] = relationship(back_populates="assets")
    runs: Mapped[list["Run"]] = relationship(back_populates="asset")


class Run(Base):
    """一次工作流执行。Web 与 Desktop 的开工授权互不继承。"""

    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    workflow: Mapped[WorkflowKind] = mapped_column(Enum(WorkflowKind))
    status: Mapped[RunStatus] = mapped_column(Enum(RunStatus), default=RunStatus.imported)
    phase: Mapped[str] = mapped_column(String(40), default="")
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    authorized_at: Mapped[str] = mapped_column(String(40), default="")
    source_ref: Mapped[str] = mapped_column(Text, default="")
    profile_id: Mapped[Optional[int]] = mapped_column(ForeignKey("agent_profiles.id"), nullable=True)
    frozen_profile: Mapped[dict] = mapped_column(JSON, default=dict)
    # run 级全放行：开启后需审批的危险动作自动批准（代码闸门仍然生效），用于无人值守
    auto_approve: Mapped[bool] = mapped_column(Boolean, default=False)
    resumed_from_id: Mapped[Optional[int]] = mapped_column(ForeignKey("runs.id"), nullable=True)
    trashed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=None)
    rotation_count: Mapped[int] = mapped_column(Integer, default=0)
    handoff_brief: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    event_seq: Mapped[int] = mapped_column(Integer, default=0)
    budget_used: Mapped[int] = mapped_column(Integer, default=0)
    budget_limit: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[str] = mapped_column(String(40), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    project: Mapped[Project] = relationship(back_populates="runs")
    asset: Mapped[Asset] = relationship(back_populates="runs")
    findings: Mapped[list["Finding"]] = relationship(back_populates="run")
    reports: Mapped[list["Report"]] = relationship(back_populates="run")
    coverage_items: Mapped[list["Coverage"]] = relationship(back_populates="run")
    events: Mapped[list["RunEvent"]] = relationship(back_populates="run")
    approvals: Mapped[list["ToolApproval"]] = relationship(back_populates="run")
    messages: Mapped[list["ConversationMessage"]] = relationship(back_populates="run")
    hypotheses: Mapped[list["Hypothesis"]] = relationship(back_populates="run")


class ToolApproval(Base):
    """危险工具动作的人工审批。未批准前执行节点不得继续。"""

    __tablename__ = "tool_approvals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    tool_name: Mapped[str] = mapped_column(String(120))
    target: Mapped[str] = mapped_column(Text)
    risk: Mapped[str] = mapped_column(String(40))
    decision: Mapped[str] = mapped_column(String(20), default="pending")
    reason: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[str] = mapped_column(String(120), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    run: Mapped[Run] = relationship(back_populates="approvals")


class Attachment(Base):
    """对话附件。文本类抽取内容供模型分析，图片仅记录元数据。"""

    __tablename__ = "attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("runs.id"), nullable=True)
    global_session_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    filename: Mapped[str] = mapped_column(String(255))
    path: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(Integer, default=0)
    kind: Mapped[str] = mapped_column(String(30), default="text")
    excerpt: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GlobalChatSession(Base):
    """主页对话会话：可新开/归档/软删除。软删除只藏列表，消息仍在库里。"""

    __tablename__ = "global_chat_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(120), default="新对话")
    archived: Mapped[bool] = mapped_column(Boolean, default=False)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GlobalChatMessage(Base):
    """主页全局对话，挂在会话下。"""

    __tablename__ = "global_chat_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[int] = mapped_column(Integer, default=1)
    role: Mapped[str] = mapped_column(String(20))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ConversationMessage(Base):
    __tablename__ = "conversation_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    role: Mapped[str] = mapped_column(String(20))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    run: Mapped[Run] = relationship(back_populates="messages")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    external_id: Mapped[str] = mapped_column(String(40))
    title: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="")
    status: Mapped[str] = mapped_column(String(30), default="draft")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    run: Mapped[Run] = relationship(back_populates="findings")


class Coverage(Base):
    __tablename__ = "coverage"
    __table_args__ = (UniqueConstraint("run_id", "chain"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    chain: Mapped[str] = mapped_column(String(60))
    state: Mapped[str] = mapped_column(String(30), default="未覆盖")
    evidence_ref: Mapped[str] = mapped_column(Text, default="")
    run: Mapped[Run] = relationship(back_populates="coverage_items")


class Hypothesis(Base):
    """假设台账：模型自己写的待验证假设（TODO→VERIFYING→HIT/MISS）。"""

    __tablename__ = "hypotheses"
    __table_args__ = (UniqueConstraint("run_id", "hid"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    hid: Mapped[str] = mapped_column(String(20))
    statement: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="TODO")
    evidence: Mapped[str] = mapped_column(Text, default="")
    next_test: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    run: Mapped[Run] = relationship(back_populates="hypotheses")


class RunEvent(Base):
    __tablename__ = "run_events"
    __table_args__ = (UniqueConstraint("run_id", "seq"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    seq: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(40))
    step: Mapped[str] = mapped_column(String(80), default="")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    run: Mapped[Run] = relationship(back_populates="events")


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    path: Mapped[str] = mapped_column(Text)
    ready: Mapped[bool] = mapped_column(Boolean, default=False)
    run: Mapped[Run] = relationship(back_populates="reports")


class AgentGroup(Base):
    """Agent 组（lane）：一条 run 下的并行分工编制。

    每行 = 一个组：chains 过滤意图、mode 过滤阶段、stop_condition 决定何时收兵、
    budget 组级 token 预算（独立于 run 总预算，单组爆了不影响别组）。
    """
    __tablename__ = "agent_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    name: Mapped[str] = mapped_column(String(60))
    chains: Mapped[list] = mapped_column(JSON, default=list)
    mode: Mapped[str] = mapped_column(String(20), default="both")
    stop_condition: Mapped[str] = mapped_column(String(30), default="budget_or_done")
    budget: Mapped[int] = mapped_column(Integer, default=20000)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0)
    rotation_count: Mapped[int] = mapped_column(Integer, default=0)
    handoff_brief: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PackerPlaybook(Base):
    """APK 加固脱壳的自进化方法论：按加固指纹沉淀"已验证方案"，成功/失败自动调权。

    跨项目全局知识——agent 查壳后先命中这里拿方案，省去每次重新推导（省 token）；
    成功/失败回写后重新排序，企业加固迭代导致老方案失效时，新成功方案自动上位。
    """

    __tablename__ = "packer_playbook"
    __table_args__ = (UniqueConstraint("vendor", "fingerprint"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vendor: Mapped[str] = mapped_column(String(120))
    fingerprint: Mapped[str] = mapped_column(String(300))
    recipe: Mapped[list] = mapped_column(JSON, default=list)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    successes: Mapped[int] = mapped_column(Integer, default=0)
    last_success_at: Mapped[str] = mapped_column(String(40), default="")
    last_outcome: Mapped[str] = mapped_column(String(20), default="seeded")
    source: Mapped[str] = mapped_column(String(20), default="seed")
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)



class PatchProposal(Base):
    """一次「文件改动提案」：像传统 agent 那样把加减小白板摊开给人 review。

    设计意图（用户要求 2）：
      · agent 想改文件 → 不直接落地，先算 unified diff 存这里，状态 pending
      · 前端渲染逐行红绿，人点「采纳」才真正写盘；「拒绝」留痕不写
      · 自动采纳策略按 run 级开关（auto_approve 或项目级 patch_auto_apply）
      · 采纳后保留 diff 文本，可一键回滚到写入前内容（base_content 存档）

    status: pending / applied / rejected / failed / reverted
    """

    __tablename__ = "patch_proposals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)
    run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("runs.id"), nullable=True)
    source: Mapped[str] = mapped_column(String(40), default="tool")   # tool / cli / manual / agent
    actor: Mapped[str] = mapped_column(String(120), default="agent")
    rel_path: Mapped[str] = mapped_column(Text)
    op: Mapped[str] = mapped_column(String(20), default="modify")     # create / modify / delete
    language: Mapped[str] = mapped_column(String(30), default="")
    diff: Mapped[str] = mapped_column(Text, default="")
    base_content: Mapped[str] = mapped_column(Text, default="")
    new_content: Mapped[str] = mapped_column(Text, default="")
    added: Mapped[int] = mapped_column(Integer, default=0)
    removed: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Credential(Base):
    """同厂资产账密：前端输入、后端加密保存、按项目授权、agent 只拿句柄不拿明文。

    用户要求 4 的核心：
      · 密钥归属清晰 —— project_id 为 None 是「全局凭据」，否则只对该项目可见
      · 明文永不入库、不进模型上下文、不回显前端（只回显尾 4 位）
      · agent 调用时由平台在请求构造阶段注入，模型看到的是 {{cred:alias}}
      · 人机识别（验证码/滑块）走 takeover 通道，不硬绕
    """

    __tablename__ = "credentials"
    __table_args__ = (UniqueConstraint("alias", "project_id", name="uq_cred_alias_project"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alias: Mapped[str] = mapped_column(String(120))
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(40), default="password")  # password / cookie / token / apikey / basic
    username: Mapped[str] = mapped_column(String(200), default="")
    secret_blob: Mapped[str] = mapped_column(Text, default="")          # DPAPI 密文（base64）
    scheme: Mapped[str] = mapped_column(String(20), default="dpapi")    # dpapi / xor-fallback
    hint: Mapped[str] = mapped_column(String(60), default="")           # 尾 4 位，仅供人辨认
    scope_hosts: Mapped[list] = mapped_column(JSON, default=list)       # 允许注入的目标主机
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, default=0)


class TerminalSession(Base):
    """内嵌终端的会话记录（PTY 句柄在内存，这里只存可追溯的元信息）。"""

    __tablename__ = "terminal_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sid: Mapped[str] = mapped_column(String(64), unique=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    kind: Mapped[str] = mapped_column(String(30), default="shell")   # shell / claude / codex / custom
    command: Mapped[str] = mapped_column(Text, default="")
    cwd: Mapped[str] = mapped_column(Text, default="")
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)
    run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("runs.id"), nullable=True)
    cols: Mapped[int] = mapped_column(Integer, default=120)
    rows: Mapped[int] = mapped_column(Integer, default=30)
    status: Mapped[str] = mapped_column(String(20), default="running")  # running / exited
    exit_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class TakeoverRequest(Base):
    """人机识别接管：agent 撞到验证码/滑块/短信时挂起，等人来点。

    为什么不做自动打码：授权渗透里「绕过验证码」本身可能是越界行为，
    而 SRC 认可的是「能证明该交互存在绕过面」。平台的做法是接管 + 记录，
    人机交互证词（截图 + 时间戳）作为证据链一环，不伪造自动通过。
    """

    __tablename__ = "takeover_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("runs.id"), nullable=True)
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)
    url: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(40), default="captcha")  # captcha / slider / sms / mfa / other
    detail: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="waiting")  # waiting / done / skipped
    result_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
