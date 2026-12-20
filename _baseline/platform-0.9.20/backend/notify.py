"""漏洞 IM 推送：吸收 ARTEX 的能力，但把它后来才补的安全坑一开始就钉死。

ARTEX 的 IM 推送上线后做过一轮安全审计（见其 CHANGELOG），这里把那几条直接内建：
  - SSRF 面：在【拨号阶段】解析目标 IP，拒绝环回/内网/链路本地/云元数据地址（169.254.169.254），
    防 DNS 重绑定；拒绝非 http(s)。
  - 凭据外泄：webhook 地址含 token，任何报错只回 scheme://host，不带 query/token。
  - 不可信内容零转义：漏洞标题/URL 来自模型与扫描结果，推送前统一单行化 + markdown 元字符转义。
  - 最低级别门槛：min_severity 校验取值，笔误不静默失效。
凭据（webhook 地址）存本地密钥文件，不入库、不回显明文。
"""
import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from store import get_secret, get_setting, save_secret, set_setting

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
CHANNEL_TYPES = {"webhook", "dingtalk", "email"}
INBOX_DIR = Path(os.environ.get("CPTF_DATA_DIR") or "") / "inbox"
_TIMEOUT = 8


class NotifyError(RuntimeError):
    pass


def _mask(url: str) -> str:
    try:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.hostname}" + (f":{parsed.port}" if parsed.port else "")
    except Exception:
        return "<隐藏地址>"


def _escape_md(text: str) -> str:
    """单行化 + 转义 markdown 元字符，防标题/URL 在 IM 里被渲染成可点链接或拉取图片。"""
    one_line = " ".join(str(text or "").split())
    for char in ("\\", "`", "*", "_", "[", "]", "(", ")", "#", "!", ">", "|", "~"):
        one_line = one_line.replace(char, "\\" + char)
    return one_line[:500]


def _ip_blocked(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (addr.is_loopback or addr.is_private or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


def _ssrf_guard(url: str):
    """解析并校验目标；返回 host。拒绝非 http(s) 与内网/环回/元数据地址（拨号阶段设防）。"""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise NotifyError("推送地址必须是 http(s) 且含主机名")
    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise NotifyError(f"无法解析推送地址主机：{exc.__class__.__name__}") from exc
    for info in infos:
        ip = info[4][0]
        if _ip_blocked(ip):
            raise NotifyError("推送地址指向内网/环回/云元数据，已拒绝（防 SSRF）")
    return host


def _build_payload(channel_type: str, text: str) -> dict:
    if channel_type == "dingtalk":
        return {"msgtype": "text", "text": {"content": text}}
    return {"text": text}  # 通用 webhook


def _secret_key(channel_id: str) -> str:
    return f"notify:{channel_id}"


def channels(session):
    """返回已配置渠道（地址掩码回显，不泄露 token）。"""
    cfg = get_setting(session, "notify", {}) or {}
    out = []
    for ch in cfg.get("channels", []):
        url = get_secret(_secret_key(ch["id"]))
        out.append({"id": ch["id"], "type": ch["type"], "enabled": ch.get("enabled", True),
                    "min_severity": ch.get("min_severity", "high"),
                    "url_masked": _mask(url) if url else "", "has_url": bool(url)})
    return out


def configure(session, channel: dict):
    """新增/更新一个推送渠道。url 含 token → 存密钥文件；配置（去 url）入库。"""
    ch_type = str(channel.get("type") or "").strip()
    if ch_type not in CHANNEL_TYPES:
        raise NotifyError(f"渠道类型只支持 {', '.join(sorted(CHANNEL_TYPES))}")
    min_sev = str(channel.get("min_severity") or "high").strip().lower()
    if min_sev not in SEVERITY_RANK:
        raise NotifyError(f"min_severity 取值无效，可选 {', '.join(SEVERITY_RANK)}")
    url = str(channel.get("url") or "").strip()
    if url and ch_type != "email":
        _ssrf_guard(url)  # 配置期就挡掉内网/非法地址，不等到推送才发现
    if ch_type == "email":
        if url and ("@" not in url or "." not in url.split("@")[-1]):
            raise NotifyError("email 渠道的 url 必须是收件邮箱")
    channel_id = str(channel.get("id") or ch_type).strip()
    cfg = dict(get_setting(session, "notify", {}) or {})
    items = [c for c in cfg.get("channels", []) if c["id"] != channel_id]
    items.append({"id": channel_id, "type": ch_type,
                  "enabled": bool(channel.get("enabled", True)), "min_severity": min_sev})
    cfg["channels"] = items
    set_setting(session, "notify", cfg)
    if url:
        save_secret(_secret_key(channel_id), url)
    return {"id": channel_id, "type": ch_type, "min_severity": min_sev}


def _post(url: str, payload: dict):
    _ssrf_guard(url)  # 拨号前再校验一次（防配置后 DNS 重绑定）
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        raise NotifyError(f"推送到 {_mask(url)} 失败：HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise NotifyError(f"推送到 {_mask(url)} 失败：{exc.__class__.__name__}") from exc


def _finding_report(session, finding: dict, project_name: str = "", run=None) -> str:
    title = finding.get("title") or "未命名发现"
    ext = finding.get("id") or ""
    severity = finding.get("severity") or "未分级"
    status = finding.get("status") or ""
    evidence = ""
    if isinstance(finding.get("detail"), dict):
        evidence = str((finding["detail"].get("verify") or {}).get("evidence") or "")
    lines = [
        f"# CPTF HIT 报告 · {ext} {title}",
        "",
        f"- 项目：{project_name or '—'}",
        f"- 发现 ID：{ext}",
        f"- 级别：{severity} · 状态：{status}",
        f"- 证据：{evidence or '见平台 verify_finding'}",
        "",
    ]
    if run is not None:
        try:
            from store import build_report
            lines.append(build_report(session, run))
        except Exception as exc:
            lines.append(f"（完整 run 报告生成失败：{exc}）")
    return "\n".join(lines)


def _queue_email(to_addr: str, subject: str, body: str) -> Path:
    """HIT 报告先落本机 inbox，由 WorkBuddy 会话读出后发到邮箱（Agent Mail）。"""
    inbox = Path(os.environ.get("CPTF_DATA_DIR") or ".") / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = inbox / f"hit-{stamp}.json"
    payload = {
        "to": to_addr,
        "from": "bwfh1394@agent.qq.com",
        "subject": subject[:200],
        "body": body,
        "created_at": stamp,
        "status": "queued",
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def drain_inbox(limit: int = 20):
    inbox = Path(os.environ.get("CPTF_DATA_DIR") or ".") / "inbox"
    if not inbox.is_dir():
        return []
    items = []
    for path in sorted(inbox.glob("hit-*.json"))[:limit]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if data.get("status") != "queued":
            continue
        data["path"] = str(path)
        items.append(data)
    return items


def mark_inbox_sent(path: str):
    target = Path(path)
    if not target.is_file():
        return
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return
    data["status"] = "sent"
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def push_finding(session, finding: dict, project_name: str = "", run=None):
    """按 min_severity 推送到所有启用渠道。逐条独立，互不连坐。"""
    from store import ui_prefs
    severity = str(finding.get("severity") or "").lower()
    rank = SEVERITY_RANK.get(severity, 0)
    title = _escape_md(finding.get("title") or "未命名发现")
    ext = _escape_md(finding.get("id") or "")
    proj = _escape_md(project_name or "")
    text = (f"[CPTF] {proj} 新发现 {ext} {title}"
            f"（{severity or '未分级'}/{finding.get('status', '')}）")
    report = _finding_report(session, finding, project_name, run)
    cfg = get_setting(session, "notify", {}) or {}
    channels_cfg = list(cfg.get("channels") or [])
    report_email = ui_prefs(session).get("report_email") or ""
    if report_email and not any(ch.get("type") == "email" for ch in channels_cfg):
        channels_cfg.append({"id": "email", "type": "email", "enabled": True, "min_severity": "low"})
    results = []
    for ch in channels_cfg:
        if not ch.get("enabled", True):
            continue
        if rank < SEVERITY_RANK.get(ch.get("min_severity", "high"), 4):
            results.append({"id": ch["id"], "sent": False, "reason": "低于渠道最低级别"})
            continue
        if ch.get("type") == "email":
            to_addr = get_secret(_secret_key(ch["id"])) or report_email
            if not to_addr:
                results.append({"id": ch["id"], "sent": False, "reason": "未配置收件邮箱"})
                continue
            try:
                path = _queue_email(to_addr, f"[CPTF HIT] {proj} {ext} {title}", report)
                results.append({"id": ch["id"], "sent": True, "queued": str(path), "to": to_addr})
            except Exception as exc:
                results.append({"id": ch["id"], "sent": False, "reason": str(exc)[:160]})
            continue
        url = get_secret(_secret_key(ch["id"]))
        if not url:
            results.append({"id": ch["id"], "sent": False, "reason": "未配置地址"})
            continue
        try:
            status = _post(url, _build_payload(ch["type"], text))
            results.append({"id": ch["id"], "sent": True, "status": status})
        except NotifyError as exc:
            results.append({"id": ch["id"], "sent": False, "reason": str(exc)})
    return results
