"""凭据保险库：同厂资产账密，前端输入 → 后端加密 → agent 拿句柄。

用户要求 4 的完整实现。四条硬约束：

1. **明文不落库**：DPAPI（Windows 用户态）加密后 base64 存，密钥绑定当前 Windows 账户。
   换机器/换账户无法解密——这是特性不是缺陷（凭据不出机器）。
2. **归属清晰**：每条凭据绑定 project_id（None = 全局）。agent 只能解自己项目可见的，
   scope_hosts 非空时还要匹配目标主机，双闸门。
3. **不进模型上下文**：模型在参数里写 `{{cred:别名}}`，平台在**工具执行前**替换成明文，
   落库的事件与日志里再脱敏回占位符。模型自始至终看不到密码。
4. **人机识别不硬绕**：撞到验证码/滑块只建 takeover 请求，等人处理，
   结果作为证据链的一环记录（这是合规姿态，也是 SRC 认可的姿态）。

Linux/macOS 降级：DPAPI 不可用时用本机文件 + 0600 权限 + 弱混淆，并在 API 里
显式标注 `protected: false`，不假装安全。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import secrets
from datetime import datetime, timezone
from pathlib import Path

PLACEHOLDER_RE = r"\{\{\s*cred:\s*([^}]+?)\s*\}\}"

# 常用人机识别特征（用于自动判定该建 takeover 而不是继续重试）
HUMAN_CHECK_HINTS = {
    "captcha": ["captcha", "验证码", "geetest", "recaptcha", "hcaptcha", "turing",
                "verify-code", "verifycode", "authcode", "vericode"],
    "slider": ["slider", "滑块", "nc_1_n1z", "puzzle", "drag-verify", "slide-verify"],
    "sms": ["sms", "短信验证", "sendcode", "send-code", "mobile-code", "otp"],
    "mfa": ["mfa", "2fa", "totp", "authenticator", "两步验证", "二次验证"],
}


# ---------- DPAPI ----------

class _Blob:
    pass


def _dpapi_available() -> bool:
    return platform.system() == "Windows"


def _win_protect(data: bytes) -> bytes:
    import ctypes
    import ctypes.wintypes as wt

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def to_blob(payload: bytes):
        buf = ctypes.create_string_buffer(payload, len(payload))
        return DATA_BLOB(len(payload), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    src, _keep = to_blob(data)
    out = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise OSError("CryptProtectData 失败")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def _win_unprotect(data: bytes) -> bytes:
    import ctypes
    import ctypes.wintypes as wt

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def to_blob(payload: bytes):
        buf = ctypes.create_string_buffer(payload, len(payload))
        return DATA_BLOB(len(payload), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    src, _keep = to_blob(data)
    out = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise OSError("CryptUnprotectData 失败（可能换了 Windows 账户）")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def _xor_fallback(data: bytes) -> bytes:
    """非 Windows 的兜底：机器指纹派生密钥做流式异或。不抗本地取证，仅防明文外露。
    真要在 mac/Linux 上做强的，请接 Keychain / Secret Service——这里不假装做到了。"""
    seed = (os.environ.get("CPTF_VAULT_SEED", "") or "cptf-local-vault").encode()
    machine = (platform.node() or "host").encode()
    stream = hashlib.sha256(seed + machine).digest()
    out = bytearray()
    for i, byte in enumerate(data):
        if i and i % 32 == 0:
            stream = hashlib.sha256(stream).digest()
        out.append(byte ^ stream[i % 32])
    return bytes(out)


def protect(plain: str) -> dict:
    raw = str(plain).encode("utf-8")
    if _dpapi_available():
        return {"blob": base64.b64encode(_win_protect(raw)).decode("ascii"), "scheme": "dpapi"}
    return {"blob": base64.b64encode(_xor_fallback(raw)).decode("ascii"), "scheme": "xor-fallback"}


def unprotect(blob: str, scheme: str = "") -> str:
    if not blob:
        return ""
    data = base64.b64decode(blob.encode("ascii"))
    if scheme == "dpapi" or (_dpapi_available() and scheme != "xor-fallback"):
        try:
            return _win_unprotect(data).decode("utf-8", "replace")
        except OSError:
            if scheme == "dpapi":
                raise
    return _xor_fallback(data).decode("utf-8", "replace")


def masking(secret: str, keep: int = 4) -> str:
    """只给尾 4 位做人工辨认，前端永不回传全量。"""
    s = str(secret or "")
    if len(s) <= keep:
        return "*" * len(s)
    return "*" * (len(s) - keep) + s[-keep:]


# ---------- 凭据解析（供工具与终端注入） ----------

def visible_credentials(session, project_id: int | None, host: str = "") -> list:
    """项目可见凭据：全局 + 本项目。host 给定时再按 scope_hosts 过滤。"""
    from models import Credential

    rows = session.query(Credential).filter(
        (Credential.project_id == project_id) | (Credential.project_id.is_(None))
    ).all()
    if not host:
        return rows
    target = (host or "").strip().lower()
    kept = []
    for row in rows:
        scopes = [str(x).lower() for x in (row.scope_hosts or [])]
        if not scopes:
            kept.append(row)      # 未限定主机 = 项目内通用
            continue
        if any(target == s or target.endswith("." + s) or s in target for s in scopes):
            kept.append(row)
    return kept


def find_by_alias(session, project_id: int | None, alias: str, host: str = ""):
    alias_norm = str(alias or "").strip().lower()
    for row in visible_credentials(session, project_id, host):
        if row.alias.strip().lower() == alias_norm:
            return row
    return None


def resolve_placeholders(session, project_id: int | None, text: str, host: str = "",
                         allow_ids: list[int] | None = None) -> tuple[str, list[str]]:
    """把 `{{cred:别名}}` 替换成明文。返回 (替换后文本, 用到的别名列表)。

    allow_ids 非空时只允许这些 id（供 run 级白名单收紧）。
    找不到凭据时保留占位符原样——宁可失败可见，也不静默替换成空串。
    """
    import re

    used: list[str] = []
    if not text or "{{" not in str(text):
        return text, used

    def repl(match):
        alias = match.group(1).strip()
        row = find_by_alias(session, project_id, alias, host)
        if row is None:
            return match.group(0)
        if allow_ids is not None and row.id not in allow_ids:
            return match.group(0)
        try:
            plain = unprotect(row.secret_blob, _scheme_guess(row))
        except OSError:
            return match.group(0)
        row.use_count = (row.use_count or 0) + 1
        row.last_used_at = datetime.now(timezone.utc)
        if alias not in used:
            used.append(alias)
        return plain

    out = re.sub(PLACEHOLDER_RE, repl, str(text))
    return out, used


def _scheme_guess(row) -> str:
    # 早期写入没有 scheme 字段时按平台推断：Windows DPAPI，其余 xor。
    return getattr(row, "scheme", "") or ("dpapi" if _dpapi_available() else "xor-fallback")


def scrub(text: str, secrets_list: list[str]) -> str:
    """把已知明文洗回占位符，避免流进事件/日志/模型上下文。"""
    out = str(text or "")
    for value in secrets_list:
        if value and len(value) >= 4:
            out = out.replace(value, "[[REDACTED]]")
    return out


def redact_known(session, project_id: int | None, text: str) -> str:
    """对文本里出现的所有已知明文做兜底脱敏（用于 agent 回传内容的清洗）。"""
    if not text:
        return text
    collected = []
    try:
        for row in visible_credentials(session, project_id):
            try:
                collected.append(unprotect(row.secret_blob, _scheme_guess(row)))
            except OSError:
                continue
    except Exception:
        return text
    return scrub(text, collected)


# ---------- 人机识别判定 ----------

def detect_human_check(text: str, url: str = "") -> str | None:
    """返回 captcha / slider / sms / mfa / None。用于「该接管了」的即时判断。"""
    blob = f"{url or ''} {text or ''}".lower()
    for kind, hints in HUMAN_CHECK_HINTS.items():
        if any(h in blob for h in hints):
            return kind
    return None


def takeover_payload(row) -> dict:
    return {
        "id": row.id,
        "run_id": row.run_id,
        "url": row.url,
        "kind": row.kind,
        "detail": row.detail,
        "status": row.status,
        "result_note": row.result_note,
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "resolved_at": row.resolved_at.isoformat() if row.resolved_at else "",
    }


# ---------- 导入/导出（不含明文） ----------

def export_index(session, project_id: int | None) -> dict:
    rows = visible_credentials(session, project_id)
    return {
        "scheme": "dpapi" if _dpapi_available() else "xor-fallback",
        "protected": _dpapi_available(),
        "items": [{
            "id": r.id, "alias": r.alias, "project_id": r.project_id, "kind": r.kind,
            "username": r.username, "hint": r.hint, "scope_hosts": r.scope_hosts or [],
            "note": r.note, "use_count": r.use_count,
            "last_used_at": r.last_used_at.isoformat() if r.last_used_at else "",
        } for r in rows],
    }
