"""工作区文件服务：把「agent 产出的东西」变成「人看得见的东西」。

为什么要有这一层：
  平台里 agent 会写脚本、写 md 报告、改配置、生成 Office 产物。这些文件以前只能
  在磁盘上翻，等于黑盒。这里给前端提供统一的「浏览 → 预览 → 下载」通道，
  并为 diff review 提供基线读取能力。

预览分级（kind 字段决定前端怎么渲染）：
  text        纯代码/文本，带行号高亮
  markdown    md 渲染后的 HTML（服务端渲染，全量转义）
  image       图片，走 /api/workspace/raw 直出
  office-doc  Word 抽取的 HTML（段落/标题/表格）
  office-sheet Excel 抽取的多 sheet 表格
  office-slide PPT 抽取的分页文本
  csv         表格化
  pdf         仅元信息 + 原文件链接（不内嵌解析，避免引入重依赖）
  binary      十六进制头部
  too-large   超限，只给大小与下载

安全边界：所有路径都必须落在项目工作区（或显式授权的浏览根）内，
越界一律拒绝——这是「文件浏览」而不是「磁盘管理器」。
"""
from __future__ import annotations

import base64
import csv
import io
import json
import mimetypes
import os
import re
import time
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

# ---------- 常量 ----------

TEXT_LIMIT = 2 * 1024 * 1024          # 2MB 以内按文本读
PREVIEW_LIMIT = 400 * 1024            # 预览只回传 400KB（超出截断并标注）
MAX_ENTRIES = 600                     # 单层目录最多列 600 条，防大目录卡死
MAX_DEPTH = 1                         # 树接口只回单层，按需展开

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea",
             ".pytest_cache", ".mypy_cache", "dist", "build", ".next", "target"}

TEXT_EXT = {
    ".txt", ".md", ".markdown", ".rst", ".log", ".ini", ".cfg", ".conf", ".toml",
    ".yaml", ".yml", ".json", ".jsonl", ".xml", ".html", ".htm", ".css", ".scss",
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
    ".py", ".pyw", ".rb", ".php", ".pl", ".lua", ".go", ".rs", ".java", ".kt",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".m", ".mm", ".swift", ".dart",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
    ".sql", ".graphql", ".proto", ".dockerfile", ".gitignore", ".env", ".pem", ".crt",
}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}

LANG_MAP = {
    ".py": "python", ".pyw": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript",
    ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".c": "c",
    ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".cs": "csharp",
    ".php": "php", ".rb": "ruby", ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".ps1": "powershell", ".bat": "batch", ".cmd": "batch", ".sql": "sql",
    ".html": "html", ".htm": "html", ".xml": "xml", ".css": "css", ".scss": "scss",
    ".json": "json", ".yaml": "yaml", ".yml": "yaml", ".toml": "toml",
    ".md": "markdown", ".lua": "lua", ".dart": "dart", ".swift": "swift",
    ".vue": "vue", ".log": "text", ".txt": "text", ".ini": "ini", ".conf": "ini",
}

# ---------- 路径守卫 ----------


def resolve_root(root: str | Path) -> Path:
    p = Path(root).expanduser()
    try:
        p = p.resolve(strict=False)
    except OSError:
        p = p.absolute()
    return p


def safe_join(root: Path, rel: str) -> Path:
    """把相对路径拼到根上，任何越界（.. 或绝对路径）都拒绝。"""
    raw = str(rel or "").replace("\\", "/").strip()
    if raw.startswith("/"):
        raw = raw.lstrip("/")
    target = (root / raw).resolve() if raw else root
    if target != root and root not in target.parents:
        raise ValueError("路径越出工作区，已拒绝")
    return target


def safe_name(name: str) -> str:
    return re.sub(r"[^0-9A-Za-z\u4e00-\u9fff._\- ]+", "_", str(name or "file"))[:120]


# ---------- 目录树 ----------


def list_dir(root: Path, rel: str = "", show_hidden: bool = False) -> dict:
    base = safe_join(root, rel)
    if not base.exists():
        raise FileNotFoundError(f"目录不存在：{rel or '/'}")
    if base.is_file():
        raise NotADirectoryError(f"不是目录：{rel}")
    entries, truncated = [], False
    try:
        children = sorted(base.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    except OSError as exc:
        raise PermissionError(f"无法读取目录：{exc}") from exc
    for child in children:
        if len(entries) >= MAX_ENTRIES:
            truncated = True
            break
        name = child.name
        if not show_hidden and name.startswith("."):
            continue
        if child.is_dir() and name in SKIP_DIRS:
            continue
        try:
            stat = child.stat()
        except OSError:
            continue
        is_dir = child.is_dir()
        entries.append({
            "name": name,
            "path": str((Path(rel) / name).as_posix() if rel else name),
            "dir": is_dir,
            "size": 0 if is_dir else stat.st_size,
            "mtime": int(stat.st_mtime),
            "ext": "" if is_dir else child.suffix.lower(),
        })
    return {
        "root": str(base),
        "rel": str(rel or ""),
        "parent": str(Path(rel).parent.as_posix()) if rel and str(rel) not in (".", "/")
        else "",
        "entries": entries,
        "truncated": truncated,
    }


def walk_files(root: Path, rel: str = "", limit: int = 3000) -> list[dict]:
    """扁平化列出所有文件（供「最近修改」「搜索」用）。"""
    out: list[dict] = []
    base = safe_join(root, rel)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.startswith("."):
                continue
            full = Path(dirpath) / fn
            try:
                stat = full.stat()
            except OSError:
                continue
            out.append({
                "name": fn,
                "path": str(full.relative_to(root).as_posix()),
                "dir": False,
                "size": stat.st_size,
                "mtime": int(stat.st_mtime),
                "ext": full.suffix.lower(),
            })
            if len(out) >= limit:
                return out
    return out


def search_files(root: Path, keyword: str, limit: int = 200) -> list[dict]:
    kw = (keyword or "").strip().lower()
    if not kw:
        return []
    hits = []
    for item in walk_files(root):
        if kw in item["name"].lower() or kw in item["path"].lower():
            hits.append(item)
            if len(hits) >= limit:
                break
    return hits


# ---------- Markdown 渲染 ----------
# 不引第三方依赖：离线包里多一个 pip 包就多一份体积和权限面。
# 渲染策略：先整体 HTML 转义，再按行状态机解析 → 天然没有 XSS 注入面。

_MD_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}


def _esc(text: str) -> str:
    out = str(text or "")
    for k, v in _MD_ESCAPE.items():
        out = out.replace(k, v)
    return out


def _inline(text: str) -> str:
    """行内语法：代码 → 粗体 → 斜体 → 删除线 → 链接。已经在 _esc 之后。"""
    s = str(text or "")
    placeholders: list[str] = []

    def stash(html: str) -> str:
        placeholders.append(html)
        return f"\x00{len(placeholders) - 1}\x00"

    # 行内代码优先（避免里面的 * _ 被当强调）
    s = re.sub(r"`([^`]+)`", lambda m: stash(f"<code>{m.group(1)}</code>"), s)
    # 图片 ![alt](src) —— 只允许站内相对路径与 http(s)
    def img(m):
        alt, src = m.group(1), m.group(2)
        if re.match(r"^(https?:|/api/|/static/|\.{0,2}/)", src):
            return stash(f'<img class="md-img" src="{src}" alt="{alt}" loading="lazy">')
        return stash(alt)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", img, s)

    def link(m):
        label, href = m.group(1), m.group(2)
        if re.match(r"^(https?://|#|/)", href):
            return stash(f'<a href="{href}" target="_blank" rel="noopener noreferrer">{label}</a>')
        return stash(label)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, s)

    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", s)
    s = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", s)
    for idx, html in enumerate(placeholders):
        s = s.replace(f"\x00{idx}\x00", html)
    return s


def markdown_to_html(text: str) -> str:
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    in_code = False
    code_lang = ""
    code_buf: list[str] = []
    list_stack: list[str] = []      # "ul" / "ol"
    in_table = False
    table_rows: list[list[str]] = []
    in_quote = False
    para: list[str] = []

    def flush_para():
        nonlocal para
        if para:
            out.append(f"<p>{_inline(_esc(' '.join(para)))}</p>")
            para = []

    def close_lists():
        nonlocal list_stack
        while list_stack:
            out.append(f"</{list_stack.pop()}>")

    def flush_table():
        nonlocal table_rows, in_table
        if not table_rows:
            in_table = False
            return
        rows = table_rows
        head, body = rows[0], rows[1:]
        # 第二行是 |---| 分隔符，跳过
        if body and all(re.fullmatch(r":?-{1,}:?", c.strip() or "-") for c in body[0]):
            body = body[1:]
        cells = "".join(f"<th>{_inline(_esc(c))}</th>" for c in head)
        html = [f"<table><thead><tr>{cells}</tr></thead><tbody>"]
        for row in body:
            tds = "".join(f"<td>{_inline(_esc(c))}</td>" for c in row)
            html.append(f"<tr>{tds}</tr>")
        html.append("</tbody></table>")
        out.append("".join(html))
        table_rows = []
        in_table = False

    def close_quote():
        nonlocal in_quote
        if in_quote:
            out.append("</blockquote>")
            in_quote = False

    for raw in lines:
        line = raw.rstrip()

        # 围栏代码块
        fence = re.match(r"^\s*```(\S*)\s*$", line)
        if fence:
            if in_code:
                lang = code_lang
                out.append(f'<pre class="md-code" data-lang="{_esc(lang)}"><code>'
                           f"{_esc(chr(10).join(code_buf))}</code></pre>")
                code_buf, code_lang, in_code = [], "", False
            else:
                flush_para(); close_lists(); flush_table(); close_quote()
                in_code, code_lang = True, fence.group(1)
            continue
        if in_code:
            code_buf.append(raw)
            continue

        # 空行：结束段落/表格/引用
        if not line.strip():
            flush_para(); flush_table(); close_quote()
            continue

        # 表格
        if line.lstrip().startswith("|") and line.count("|") >= 2:
            flush_para(); close_lists(); close_quote()
            in_table = True
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            table_rows.append(cells)
            continue
        if in_table:
            flush_table()

        # 标题
        h = re.match(r"^(#{1,6})\s+(.*)$", line)
        if h:
            flush_para(); close_lists(); close_quote()
            level = len(h.group(1))
            out.append(f"<h{level}>{_inline(_esc(h.group(2).strip()))}</h{level}>")
            continue

        # 水平线
        if re.match(r"^\s*([-*_])\s*(\1\s*){2,}$", line):
            flush_para(); close_lists(); close_quote()
            out.append("<hr>")
            continue

        # 引用
        q = re.match(r"^>\s?(.*)$", line)
        if q:
            flush_para(); close_lists()
            if not in_quote:
                out.append("<blockquote>")
                in_quote = True
            out.append(f"<p>{_inline(_esc(q.group(1)))}</p>")
            continue
        close_quote()

        # 任务列表 / 无序列表
        task = re.match(r"^\s*[-*+]\s+\[([ xX])\]\s*(.*)$", line)
        if task:
            flush_para()
            if not list_stack or list_stack[-1] != "ul":
                close_lists(); out.append('<ul class="md-tasks">'); list_stack.append("ul")
            checked = "checked" if task.group(1).lower() == "x" else ""
            out.append(f'<li><input type="checkbox" disabled {checked}> '
                       f"{_inline(_esc(task.group(2)))}</li>")
            continue
        ul = re.match(r"^\s*[-*+]\s+(.*)$", line)
        if ul:
            flush_para()
            if not list_stack or list_stack[-1] != "ul":
                close_lists(); out.append("<ul>"); list_stack.append("ul")
            out.append(f"<li>{_inline(_esc(ul.group(1)))}</li>")
            continue
        ol = re.match(r"^\s*\d+[.)]\s+(.*)$", line)
        if ol:
            flush_para()
            if not list_stack or list_stack[-1] != "ol":
                close_lists(); out.append("<ol>"); list_stack.append("ol")
            out.append(f"<li>{_inline(_esc(ol.group(1)))}</li>")
            continue
        close_lists()

        para.append(line.strip())

    if in_code and code_buf:
        out.append(f'<pre class="md-code" data-lang="{_esc(code_lang)}"><code>'
                   f"{_esc(chr(10).join(code_buf))}</code></pre>")
    flush_para(); flush_table(); close_quote(); close_lists()
    return "\n".join(out)


# ---------- Office 抽取 ----------

W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
A_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
S_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
R_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
PR_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"

DOCX_HEADING = {"heading1": 1, "heading2": 2, "heading3": 3, "heading4": 4,
                "heading5": 5, "heading6": 6, "title": 1, "subtitle": 2}


def _docx_html(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        target = "word/document.xml" if "word/document.xml" in names else next(
            (n for n in names if n.endswith("document.xml")), "")
        if not target:
            return {"html": "<p>未能定位 document.xml</p>", "blocks": 0}
        root = ET.fromstring(zf.read(target))
    body = root.find(f"{W_NS}body")
    if body is None:
        return {"html": "<p>文档结构异常（无 body）</p>", "blocks": 0}
    html: list[str] = []
    blocks = 0

    def para_html(p) -> str:
        style = ""
        ppr = p.find(f"{W_NS}pPr")
        if ppr is not None:
            st = ppr.find(f"{W_NS}pStyle")
            if st is not None:
                style = (st.get(f"{W_NS}val") or "").lower()
        chunks = []
        for node in p.iter():
            if node.tag == f"{W_NS}t":
                chunks.append(node.text or "")
            elif node.tag == f"{W_NS}tab":
                chunks.append("\t")
            elif node.tag == f"{W_NS}br":
                chunks.append("\n")
        text = "".join(chunks)
        if not text.strip():
            return ""
        safe = _esc(text)
        level = DOCX_HEADING.get(style)
        if level:
            return f"<h{level}>{safe}</h{level}>"
        if "list" in style:
            return f"<li>{safe}</li>"
        return f"<p>{safe}</p>"

    def table_html(tbl) -> str:
        rows = []
        for tr in tbl.findall(f"{W_NS}tr"):
            cells = []
            for tc in tr.findall(f"{W_NS}tc"):
                texts = []
                for p in tc.findall(f"{W_NS}p"):
                    chunk = "".join(t.text or "" for t in p.iter(f"{W_NS}t"))
                    if chunk.strip():
                        texts.append(chunk)
                cells.append(f"<td>{_esc(' '.join(texts))}</td>")
            if cells:
                rows.append("<tr>" + "".join(cells) + "</tr>")
        if not rows:
            return ""
        head, body = rows[0], rows[1:]
        head = head.replace("<td>", "<th>").replace("</td>", "</th>")
        return (f"<table><thead>{head}</thead>"
                f"<tbody>{''.join(body)}</tbody></table>")

    for child in body:
        if child.tag == f"{W_NS}p":
            piece = para_html(child)
            if piece:
                html.append(piece); blocks += 1
        elif child.tag == f"{W_NS}tbl":
            piece = table_html(child)
            if piece:
                html.append(piece); blocks += 1
    return {"html": "\n".join(html) or "<p class='muted'>（空文档）</p>", "blocks": blocks}


def _xlsx_sheets(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = set(zf.namelist())
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sroot.findall(f"{S_NS}si"):
                shared.append("".join(t.text or "" for t in si.iter(f"{S_NS}t")))
        # sheet 名 + rels 映射
        sheet_meta: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names:
            wb = ET.fromstring(zf.read("xl/workbook.xml"))
            rel_map = {}
            if "xl/_rels/workbook.xml.rels" in names:
                rr = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
                for rel in rr:
                    rel_map[rel.get("Id")] = rel.get("Target", "")
            for sh in wb.iter(f"{S_NS}sheet"):
                rid = sh.get(f"{R_NS}id")
                tgt = rel_map.get(rid, "")
                if tgt and not tgt.startswith("/"):
                    tgt = "xl/" + tgt.lstrip("./")
                sheet_meta.append((sh.get("name") or "Sheet", tgt.lstrip("/")))
        if not sheet_meta:
            sheet_meta = [(f"Sheet{i+1}", n) for i, n in
                          enumerate(sorted(n for n in names if n.startswith("xl/worksheets/sheet")))]

        def col_index(ref: str) -> int:
            m = re.match(r"([A-Z]+)", ref or "")
            if not m:
                return 0
            idx = 0
            for ch in m.group(1):
                idx = idx * 26 + (ord(ch) - 64)
            return max(0, idx - 1)

        sheets = []
        for name, target in sheet_meta:
            if target not in names:
                continue
            try:
                sroot = ET.fromstring(zf.read(target))
            except ET.ParseError:
                continue
            rows_out: list[list[str]] = []
            for row in sroot.iter(f"{S_NS}row"):
                cells: list[str] = []
                for c in row.findall(f"{S_NS}c"):
                    ctype = c.get("t") or ""
                    v = c.find(f"{S_NS}v")
                    val = v.text if v is not None and v.text is not None else ""
                    if ctype == "s":
                        try:
                            val = shared[int(val)]
                        except (ValueError, IndexError):
                            val = ""
                    elif ctype == "inlineStr":
                        val = "".join(t.text or "" for t in c.iter(f"{S_NS}t"))
                    else:
                        is_ = c.find(f"{S_NS}is")
                        if is_ is not None:
                            val = "".join(t.text or "" for t in is_.iter(f"{S_NS}t"))
                    idx = col_index(c.get("r") or "")
                    while len(cells) < idx:
                        cells.append("")
                    cells.append(str(val))
                if any(str(x).strip() for x in cells):
                    rows_out.append(cells)
                if len(rows_out) >= 400:
                    break
            if not rows_out:
                continue
            width = max(len(r) for r in rows_out)
            norm = [r + [""] * (width - len(r)) for r in rows_out]
            head = "".join(f"<th>{_esc(c)}</th>" for c in norm[0])
            body = "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in r) + "</tr>"
                           for r in norm[1:])
            sheets.append({"name": name,
                           "html": f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>",
                           "rows": len(norm), "cols": width})
        return {"sheets": sheets}


def _pptx_slides(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = [n for n in zf.namelist() if re.match(r"ppt/slides/slide\d+\.xml$", n)]
        names.sort(key=lambda n: int(re.search(r"(\d+)", Path(n).stem).group(1)))
        slides = []
        for idx, name in enumerate(names, start=1):
            try:
                root = ET.fromstring(zf.read(name))
            except ET.ParseError:
                continue
            paras: list[str] = []
            for p in root.iter(f"{A_NS}p"):
                text = "".join(t.text or "" for t in p.iter(f"{A_NS}t"))
                if text.strip():
                    paras.append(text)
            slides.append({"index": idx, "title": paras[0] if paras else f"第 {idx} 页",
                           "lines": paras, "count": len(paras)})
        return {"slides": slides, "total": len(slides)}


def _csv_table(text: str, limit: int = 400) -> dict:
    reader = csv.reader(io.StringIO(text))
    rows = []
    for i, row in enumerate(reader):
        if i >= limit:
            break
        rows.append(row)
    if not rows:
        return {"html": "<p class='muted'>（空表）</p>", "rows": 0, "cols": 0}
    width = max(len(r) for r in rows)
    norm = [r + [""] * (width - len(r)) for r in rows]
    head = "".join(f"<th>{_esc(c)}</th>" for c in norm[0])
    body = "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in r) + "</tr>"
                   for r in norm[1:])
    return {"html": f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>",
            "rows": len(norm), "cols": width}


def _hexdump(data: bytes, limit: int = 2048) -> str:
    lines = []
    for off in range(0, min(len(data), limit), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexpart}  |{ascii_part}|")
    return "\n".join(lines)


# ---------- 主入口 ----------


def preview(root: Path, rel: str, max_bytes: int = PREVIEW_LIMIT) -> dict:
    """按扩展名分派预览，返回前端可直接渲染的结构。"""
    path = safe_join(root, rel)
    if not path.exists():
        raise FileNotFoundError(f"文件不存在：{rel}")
    if path.is_dir():
        return {"kind": "dir", "rel": str(rel), **list_dir(root, rel)}
    stat = path.stat()
    suffix = path.suffix.lower()
    size = stat.st_size
    meta = {
        "rel": str(rel),
        "name": path.name,
        "size": size,
        "mtime": int(stat.st_mtime),
        "ext": suffix,
        "raw_url": f"/api/workspace/raw?path={_quote(rel)}",
    }

    if suffix in IMAGE_EXT and size <= 12 * 1024 * 1024:
        return {**meta, "kind": "image"}

    if suffix == ".pdf":
        return {**meta, "kind": "pdf",
                "note": "PDF 不在平台内解析（离线包不引重依赖），可点「原文件」用系统阅读器打开。"}

    if suffix in OFFICE_EXT:
        if size > 40 * 1024 * 1024:
            return {**meta, "kind": "too-large", "note": "Office 文件超过 40MB，请下载查看。"}
        data = path.read_bytes()
        try:
            if suffix.startswith(".doc"):
                res = _docx_html(data)
                return {**meta, "kind": "office-doc", **res}
            if suffix.startswith((".xls",)):
                res = _xlsx_sheets(data)
                return {**meta, "kind": "office-sheet", **res}
            res = _pptx_slides(data)
            return {**meta, "kind": "office-slide", **res}
        except (zipfile.BadZipFile, ET.ParseError, KeyError) as exc:
            return {**meta, "kind": "binary",
                    "note": f"Office 解析失败（{type(exc).__name__}），已降级为二进制预览。"}

    if suffix == ".csv":
        text = path.read_bytes()[:min(size, max_bytes)].decode("utf-8", "replace")
        return {**meta, "kind": "csv", **_csv_table(text)}

    if suffix in TEXT_EXT or suffix in ("", ".md"):
        data = path.read_bytes()
        truncated = len(data) > max_bytes
        text = data[:max_bytes].decode("utf-8", "replace")
        if suffix in (".md", ".markdown"):
            return {**meta, "kind": "markdown", "html": markdown_to_html(text),
                    "source": text if not truncated else text, "truncated": truncated,
                    "language": "markdown"}
        return {**meta, "kind": "text", "content": text, "truncated": truncated,
                "language": LANG_MAP.get(suffix, "text"),
                "lines": text.count("\n") + (1 if text else 0)}

    # 未知扩展名：先试 UTF-8 文本（很多脚本没有扩展名或用了怪后缀）
    head = path.read_bytes()[:4096]
    if b"\x00" not in head:
        try:
            head.decode("utf-8")
            data = path.read_bytes()
            truncated = len(data) > max_bytes
            return {**meta, "kind": "text",
                    "content": data[:max_bytes].decode("utf-8", "replace"),
                    "truncated": truncated, "language": "text",
                    "lines": data[:max_bytes].decode("utf-8", "replace").count("\n") + 1}
        except UnicodeDecodeError:
            pass

    data = path.read_bytes()[:8192]
    return {**meta, "kind": "binary", "hexdump": _hexdump(data),
            "mime": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
            "note": "二进制文件，仅展示头部。可点「原文件」下载。"}


def _quote(text: str) -> str:
    from urllib.parse import quote
    return quote(str(text or ""), safe="")


def read_text(root: Path, rel: str, max_bytes: int = TEXT_LIMIT) -> str:
    """供 diff 引擎与工具读取基线文本。"""
    path = safe_join(root, rel)
    if not path.is_file():
        raise FileNotFoundError(f"文件不存在：{rel}")
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise ValueError(f"文件过大（{len(data)} 字节，上限 {max_bytes}）")
    return data.decode("utf-8", "replace")


def file_stat(root: Path, rel: str) -> dict | None:
    try:
        path = safe_join(root, rel)
    except ValueError:
        return None
    if not path.is_file():
        return None
    stat = path.stat()
    return {"rel": str(rel), "size": stat.st_size, "mtime": int(stat.st_mtime),
            "sha": _quick_hash(path)}


def _quick_hash(path: Path, chunk: int = 65536) -> str:
    import hashlib
    h = hashlib.sha1()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()[:16]
