"""Diff 引擎：把「agent 想改什么」变成「人看得懂的加减」。

纯标准库 difflib，不引依赖。三件事：
  1. 生成 unified diff（前端按行染色：+ 绿 − 红）
  2. 结构化成 hunks（带行号+类型），前端可折叠、可并排
  3. 变更统计（added/removed）+ 语言推断

为什么不用 git diff：工作区不一定是 git 仓库，且这里要的是「提案级」而不是「提交级」，
粒度是单文件单次改动，带 base 内容存档以支持一键回滚。
"""
from __future__ import annotations

import difflib
import re
from pathlib import Path

LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".vue": "vue",
    ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".c": "c",
    ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".cs": "csharp",
    ".php": "php", ".rb": "ruby", ".sh": "bash", ".ps1": "powershell", ".bat": "batch",
    ".cmd": "batch", ".sql": "sql", ".html": "html", ".htm": "html", ".xml": "xml",
    ".css": "css", ".scss": "scss", ".json": "json", ".yaml": "yaml", ".yml": "yaml",
    ".toml": "toml", ".md": "markdown", ".txt": "text", ".ini": "ini", ".conf": "ini",
    ".lua": "lua", ".dart": "dart", ".swift": "swift",
}


def language_of(rel: str) -> str:
    return LANG_BY_EXT.get(Path(str(rel)).suffix.lower(), "text")


def _split(text: str) -> list[str]:
    """按行切但不丢末尾换行语义（difflib 对无尾换行敏感）。"""
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return [ln + "\n" for ln in lines]


def unified(old: str, new: str, rel: str = "file", context: int = 3) -> str:
    """标准 unified diff 文本（可喂给 patch 工具、可贴进报告）。"""
    a = _split(old)
    b = _split(new)
    body = difflib.unified_diff(a, b, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=context)
    return "".join(body)


def stats(old: str, new: str) -> dict:
    a = _split(old)
    b = _split(new)
    added = removed = 0
    sm = difflib.SequenceMatcher(None, a, b)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return {"added": added, "removed": removed, "changed": added + removed}


def hunks(old: str, new: str, rel: str = "file", context: int = 3) -> list[dict]:
    """结构化 hunks：每行带 类型/旧行号/新行号/内容，前端据此并排或内联渲染。"""
    a = _split(old)
    b = _split(new)
    sm = difflib.SequenceMatcher(None, a, b)
    out: list[dict] = []
    for group in sm.get_grouped_opcodes(context):
        lines = []
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                for offset in range(i2 - i1):
                    lines.append({"t": " ", "ln": i1 + offset + 1, "rn": j1 + offset + 1,
                                  "text": a[i1 + offset].rstrip("\n")})
            elif tag == "delete":
                for offset in range(i2 - i1):
                    lines.append({"t": "-", "ln": i1 + offset + 1, "rn": None,
                                  "text": a[i1 + offset].rstrip("\n")})
            elif tag == "insert":
                for offset in range(j2 - j1):
                    lines.append({"t": "+", "ln": None, "rn": j1 + offset + 1,
                                  "text": b[j1 + offset].rstrip("\n")})
            else:  # replace
                for offset in range(i2 - i1):
                    lines.append({"t": "-", "ln": i1 + offset + 1, "rn": None,
                                  "text": a[i1 + offset].rstrip("\n")})
                for offset in range(j2 - j1):
                    lines.append({"t": "+", "ln": None, "rn": j1 + offset + 1,
                                  "text": b[j1 + offset].rstrip("\n")})
        if not lines:
            continue
        out.append({
            "header": (f"@@ -{group[0][1] + 1},{group[-1][2] - group[0][1]} "
                       f"+{group[0][3] + 1},{group[-1][4] - group[0][3]} @@"),
            "old_start": group[0][1] + 1,
            "new_start": group[0][3] + 1,
            "lines": lines,
        })
    return out


def build(rel: str, old: str, new: str, context: int = 3) -> dict:
    """一次性产出前端 review 需要的全部字段。"""
    old_exists = bool(old)
    new_empty = not new
    if not old_exists and not new_empty:
        op = "create"
    elif new_empty:
        op = "delete"
    else:
        op = "modify"
    s = stats(old, new)
    return {
        "rel_path": rel,
        "op": op,
        "language": language_of(rel),
        "diff": unified(old, new, rel, context),
        "hunks": hunks(old, new, rel, context),
        "added": s["added"],
        "removed": s["removed"],
        "changed": s["changed"],
        "old_lines": len(_split(old)),
        "new_lines": len(_split(new)),
    }


def apply_to_file(path: Path, new_content: str) -> int:
    """落地写入：统一 UTF-8 + LF，父目录自动建。返回字节数。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(new_content, encoding="utf-8", newline="\n")
    return len(new_content.encode("utf-8", "replace"))


# ---------- 危险改动识别 ----------
# 不是拦，是提醒：落盘前让 review 面板能一眼看到「这次改动做了什么要紧事」。

_RISKY_PATTERNS = [
    (r"\bsubprocess\.(run|Popen|call|check_output)\b", "调用外部进程"),
    (r"\bos\.system\b|\bos\.popen\b", "shell 执行"),
    (r"\beval\s*\(|\bexec\s*\(", "动态代码执行"),
    (r"\brm\s+-rf\b|shutil\.rmtree|Remove-Item\s+-Recurse", "递归删除"),
    (r"\brequire\s*\(\s*['\"]child_process", "Node 子进程"),
    (r"base64\.b64decode|fromCharCode|\\x[0-9a-f]{2}", "编码混淆痕迹"),
    (r"(password|passwd|secret|token|api[_-]?key)\s*=\s*['\"][^'\"]{8,}", "硬编码凭据"),
    (r"chmod\s+777|icacls.*Everyone|grant\s+all", "权限放开"),
    (r"\bSELECT\b.+\bFROM\b", "SQL 语句"),
    (r"invoke-webrequest|curl\s+-|wget\s+", "外部下载"),
]


def risk_flags(text: str) -> list[str]:
    flags = []
    for pattern, label in _RISKY_PATTERNS:
        if re.search(pattern, text or "", re.IGNORECASE):
            if label not in flags:
                flags.append(label)
    return flags
