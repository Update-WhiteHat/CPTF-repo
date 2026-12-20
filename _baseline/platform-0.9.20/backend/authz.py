"""授权清单、目标解析、凭据脱敏与对话→工作流路由（0.6.0）。

原则：
- 模型只能看到"平台背书过的授权记录"，看不到明文凭据；
- 对话只做路由：目标已在 in_scope 项目里才允许建 run，否则拒绝并提示先登记；
- 所有判断基于数据库记录，不依赖模型"相信用户"。
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from models import Asset, AssetState, Project, Run, RunStatus, WorkflowKind

_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(BDUSS|STOKEN|PHPSESSID|BAIDUID|HMACCOUNT|ppfuid|Authorization|Cookie)"
               r"(\s*[:=]\s*)([^\s;,\"']+)"),
]
_BEARER = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{12,}")


def redact_secrets(text: str) -> str:
    """把凭据值替换为 [[REDACTED]]；保留字段名，便于模型理解结构。"""
    out = str(text or "")
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[[REDACTED]]", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)}[[REDACTED]]", out)
    return out


def _in_scope_assets(project: Project):
    return [a for a in project.assets if a.state == AssetState.in_scope]


def authorization_brief(session, limit: int = 20) -> str:
    """给模型看的授权清单：项目/资产/来源/scope，只列 in_scope。"""
    lines = []
    for project in session.query(Project).order_by(Project.id).all():
        assets = _in_scope_assets(project)
        if not assets:
            continue
        rules = project.rules_snapshot or {}
        hosts = [str(h) for h in (rules.get("scope_hosts") or [])]
        source = (rules.get("bounty_scope") or rules.get("authorization_source")
                  or rules.get("created_from") or project.src_platform or "未记录")
        try:
            import overseas_rules as _ov
            _regime = "海外SRC" if _ov.is_overseas(rules=rules) else "国内SRC"
        except Exception:
            _regime = "国内SRC（规则未加载）"
        lines.append(
            f"- 项目「{project.name}」（{project.src_platform} / {_regime}）：资产 "
            f"{'、'.join(a.name for a in assets)}；scope={hosts or ['本地/客户端']}；授权来源={source}"
        )
        if len(lines) >= limit:
            break
    return "\n".join(lines) or "（当前没有已接入的 in_scope 资产；任何目标都必须先在项目里登记授权）"


def resolve_targets(session, target: str):
    """目标 → [(project, asset, host)]。只匹配 in_scope 资产；可能命中多个（如 127.0.0.1）。"""
    raw = str(target or "").strip()
    if not raw:
        return []
    host = ""
    if "://" in raw:
        host = (urlparse(raw).hostname or "").lower()
    else:
        host = raw.split("/")[0].split(":")[0].lower()
    low = raw.lower()
    found, seen = [], set()
    for project in session.query(Project).order_by(Project.id).all():
        assets = _in_scope_assets(project)
        if not assets:
            continue
        rules = project.rules_snapshot or {}
        hosts = [str(h).lower() for h in (rules.get("scope_hosts") or [])]
        for asset in assets:
            name = (asset.name or "").lower()
            hit = False
            if host and (host == name or host in hosts
                         or any(host.endswith("." + h) for h in hosts if h not in {"local", "localhost"})):
                hit = True
            if not hit and low and (low in name or low in (project.name or "").lower()):
                hit = True
            if hit and (project.id, asset.id) not in seen:
                seen.add((project.id, asset.id))
                found.append((project, asset, host or raw))
    return found


def resolve_target(session, target: str):
    """兼容旧调用：命中多个时取第一个。"""
    rows = resolve_targets(session, target)
    if rows:
        return rows[0]
    raw = str(target or "").strip()
    host = (urlparse(raw).hostname or "").lower() if "://" in raw else raw.split("/")[0].split(":")[0].lower()
    return None, None, host


def create_run_for_target(session, project: Project, asset: Asset, workflow: str, name: str = ""):
    kind = WorkflowKind.desktop if str(workflow).lower() == "desktop" else WorkflowKind.web
    now = datetime.now(timezone.utc).isoformat()
    run = Run(project_id=project.id, asset_id=asset.id, workflow=kind,
              status=RunStatus.imported, phase="phase_0", authorized=True,
              authorized_at=now, source_ref="chat-router",
              progress={"note": f"对话路由创建{('：' + name) if name else ''}，等待人工启动"})
    session.add(run)
    session.commit()
    return run


def handle_workflow_action(session, action: dict) -> str:
    """执行模型提出的 start_workflow；目标不在授权清单就拒绝。"""
    target = str(action.get("target") or "").strip()
    workflow = str(action.get("workflow") or "web").lower()
    if workflow not in {"web", "desktop"}:
        workflow = "web"
    if not target:
        return "目标为空，未创建任务。"
    candidates = resolve_targets(session, target)
    if not candidates:
        return (f"目标 `{target}` 不在已接入的授权清单里，未创建任务。"
                "请先在项目里登记该资产（scope + 授权来源），平台才会允许执行。")
    if len(candidates) > 1:
        names = "；".join(f"「{p.name}」/`{a.name}`" for p, a, _ in candidates[:6])
        return (f"目标 `{target}` 命中多个已授权项目：{names}。"
                "为避免建错任务，请指定项目名或资产名后重试。")
    project, asset, host = candidates[0]
    run = create_run_for_target(session, project, asset, workflow, str(action.get("name") or ""))
    label = "客户端" if workflow == "desktop" else "Web"
    return (f"已创建{label}任务 **#{run.id}**（项目「{project.name}」/ 资产 `{asset.name}`）。"
            f"去执行记录页启动自动挖掘；启动前可先看授权清单与 scope。")


_ACTION_BLOCK = re.compile(r"```(?:json)?\s*(\{.*?\"action\"\s*:\s*\"start_workflow\".*?\})\s*```", re.S)


def extract_workflow_action(reply: str):
    """从回复里解析 start_workflow JSON 块；返回 (action|None, 去掉块的文本)。"""
    text = str(reply or "")
    match = _ACTION_BLOCK.search(text)
    if not match:
        return None, text
    import json
    try:
        action = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None, text
    if not isinstance(action, dict) or action.get("action") != "start_workflow":
        return None, text
    cleaned = (text[:match.start()] + text[match.end():]).strip()
    return action, cleaned
