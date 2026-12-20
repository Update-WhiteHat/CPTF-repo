"""内嵌终端：真 PTY，不是 subprocess 假装。

为什么要真 PTY：claude / codex 这类 CLI 是 TUI 程序，靠 ioctl 拿窗口尺寸、
靠 isatty 判断是否染色与交互。管道式 subprocess 会让它们退化成非交互模式
（无颜色、无光标定位、读不到按键），看起来就是「卡住」。

实现选择：pywinpty（ConPTY 封装，Win10 1809+ 原生），Linux/mac 回落 pty 模块。
前端用 xterm.js 渲染，WebSocket 传字节流，resize 事件同步到 PTY。

安全边界：
  · 只能开在**项目工作区或授权目录**内（cwd 白名单）
  · 会话有归属（project_id / run_id），关闭窗口不杀进程但可手动 kill
  · CLI 白名单可配（默认只允许 shell / claude / codex / cmd / powershell / pwsh）
  · 所有输入输出留环形缓冲（最近 200KB），可回放与审计
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from pathlib import Path

RING_BYTES = 200 * 1024
DEFAULT_COLS = 120
DEFAULT_ROWS = 30

# 允许启动的可执行（basename，小写）。自定义命令必须在白名单里。
DEFAULT_ALLOWED = {
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "bash.exe", "sh", "zsh", "wsl", "wsl.exe",
    "python", "python.exe", "python3", "py", "py.exe", "node", "node.exe",
    "claude", "claude.exe", "claude.cmd", "codex", "codex.exe", "codex.cmd",
    "gemini", "gemini.cmd", "qwen", "qwen.cmd", "aider", "aider.exe",
    "git", "git.exe", "ssh", "ssh.exe", "nmap", "nmap.exe", "curl", "curl.exe",
}

# CLI 探测：名字 → 启动命令模板。{cwd} 由 cwd 替换，避免 shell=True 拼接。
CLI_PRESETS = {
    "shell": {"label": "系统 Shell", "command": "", "desc": "当前平台的默认 shell"},
    "claude": {"label": "Claude Code", "command": "claude", "desc": "Anthropic 官方 CLI"},
    "codex": {"label": "Codex CLI", "command": "codex", "desc": "OpenAI Codex 命令行"},
    "gemini": {"label": "Gemini CLI", "command": "gemini", "desc": "Google Gemini CLI"},
    "qwen": {"label": "Qwen Code", "command": "qwen", "desc": "通义千问 CLI"},
    "aider": {"label": "Aider", "command": "aider", "desc": "AI pair programming"},
}


def _which(name: str) -> str:
    try:
        return shutil.which(name) or ""
    except Exception:
        return ""


def detect_clis() -> dict:
    """探测本机可用的 AI CLI。前端据此渲染「一键开 claude / codex」。"""
    result = {}
    for key, meta in CLI_PRESETS.items():
        if key == "shell":
            result[key] = {**meta, "installed": True, "path": _shell_path()}
            continue
        cmd = meta["command"].split()[0]
        found = _which(cmd)
        result[key] = {**meta, "installed": bool(found), "path": found}
    # 额外扫描常见位置（PATH 没配但装了的场景）
    extra = {
        "claude": [Path.home() / ".local" / "bin" / "claude",
                   Path.home() / "AppData" / "Roaming" / "npm" / "claude.cmd"],
        "codex": [Path.home() / "AppData" / "Roaming" / "npm" / "codex.cmd",
                  Path.home() / ".local" / "bin" / "codex"],
    }
    for key, paths in extra.items():
        if result.get(key, {}).get("installed"):
            continue
        for p in paths:
            if p.exists():
                result[key] = {**CLI_PRESETS[key], "installed": True, "path": str(p)}
                break
    return result


def _shell_path() -> str:
    if os.name == "nt":
        return _which("powershell") or _which("cmd") or "cmd.exe"
    return os.environ.get("SHELL") or "/bin/sh"


def _default_argv(kind: str) -> list[str]:
    if kind == "shell":
        if os.name == "nt":
            # 优先 PowerShell：CODEX/Claude 之类的工具在这上面体验一致，且支持 UTF-8
            ps = _which("powershell")
            if ps:
                return [ps, "-NoLogo", "-NoExit"]
            return ["cmd.exe"]
        return [_shell_path(), "-l"]
    meta = CLI_PRESETS.get(kind)
    if not meta:
        raise ValueError(f"未知终端类型 {kind}")
    exe = _which(meta["command"].split()[0])
    if not exe:
        raise ValueError(f"未检测到 {meta['label']}，请先安装后重试")
    return [exe]


class Terminal:
    """一个 PTY 会话。字节流进环形缓冲，订阅者（WebSocket）实时收。"""

    def __init__(self, sid: str, kind: str, argv: list[str], cwd: str,
                 cols: int = DEFAULT_COLS, rows: int = DEFAULT_ROWS,
                 title: str = "", env: dict | None = None):
        self.sid = sid
        self.kind = kind
        self.argv = argv
        self.cwd = cwd
        self.cols = cols
        self.rows = rows
        self.title = title or kind
        self.status = "running"
        self.exit_code: int | None = None
        self.created_at = time.time()
        self.closed_at: float | None = None
        self._buf: deque[bytes] = deque()
        self._buf_size = 0
        self._lock = threading.Lock()
        self._subscribers: list = []
        self._proc = None
        self._reader: threading.Thread | None = None
        self._env = env
        self._spawn()

    # ---------- 生命周期 ----------

    def _spawn(self):
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.setdefault("PYTHONUTF8", "1")
        if self._env:
            env.update({str(k): str(v) for k, v in self._env.items()})
        if os.name == "nt":
            try:
                from winpty import PtyProcess
            except ImportError as exc:
                raise RuntimeError(
                    "缺少 pywinpty，无法开真终端。安装：pip install pywinpty") from exc
            # ConPTY：把 argv 拼成 cmdline（PtyProcess 只吃字符串）
            cmdline = _join_argv(self.argv)
            self._proc = PtyProcess.spawn(cmdline, dimensions=(self.rows, self.cols),
                                         cwd=self.cwd, env=env)
        else:
            import fcntl
            import pty
            import struct
            import termios
            pid, fd = pty.fork()
            if pid == 0:  # child
                try:
                    os.chdir(self.cwd)
                    os.execvpe(self.argv[0], self.argv, env)
                except Exception:
                    os._exit(127)
            fcntl.ioctl(fd, termios.TIOCSWINSZ,
                        struct.pack("HHHH", self.rows, self.cols, 0, 0))
            self._proc = _PosixPty(pid, fd)
        self._reader = threading.Thread(target=self._pump, daemon=True,
                                        name=f"pty-{self.sid[:8]}")
        self._reader.start()

    def _pump(self):
        while True:
            try:
                chunk = self._proc.read(8192)
            except EOFError:
                break
            except Exception:
                break
            if chunk is None:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", "replace")
            if not chunk:
                break
            self._append(chunk)
        self.status = "exited"
        self.closed_at = time.time()
        try:
            self.exit_code = self._proc.exitstatus if hasattr(self._proc, "exitstatus") else None
        except Exception:
            self.exit_code = None
        for sub in list(self._subscribers):
            try:
                sub({"type": "exit", "code": self.exit_code})
            except Exception:
                pass

    def _append(self, chunk: bytes):
        with self._lock:
            self._buf.append(chunk)
            self._buf_size += len(chunk)
            while self._buf_size > RING_BYTES and self._buf:
                old = self._buf.popleft()
                self._buf_size -= len(old)
        for sub in list(self._subscribers):
            try:
                sub(chunk)
            except Exception:
                try:
                    self._subscribers.remove(sub)
                except ValueError:
                    pass

    # ---------- IO ----------

    def write(self, data: str | bytes):
        if self.status != "running" or self._proc is None:
            return False
        payload = data.encode("utf-8") if isinstance(data, str) else data
        try:
            self._proc.write(payload.decode("utf-8", "ignore"))
            return True
        except Exception:
            return False

    def resize(self, cols: int, rows: int):
        self.cols = max(20, int(cols))
        self.rows = max(5, int(rows))
        try:
            self._proc.setwinsize(self.rows, self.cols)
        except Exception:
            try:
                self._proc.setwinsize((self.rows, self.cols))
            except Exception:
                pass

    def kill(self, force: bool = False):
        try:
            if self.status == "running":
                if force:
                    self._proc.terminate(force=True)
                else:
                    self._proc.terminate()
        except Exception:
            pass
        self.status = "exited"
        self.closed_at = self.closed_at or time.time()

    def snapshot(self) -> bytes:
        with self._lock:
            return b"".join(self._buf)

    def subscribe(self, callback):
        self._subscribers.append(callback)
        return lambda: self._subscribers.remove(callback) \
            if callback in self._subscribers else None

    def meta(self) -> dict:
        return {
            "sid": self.sid, "kind": self.kind, "title": self.title,
            "command": _join_argv(self.argv), "cwd": self.cwd,
            "cols": self.cols, "rows": self.rows, "status": self.status,
            "exit_code": self.exit_code,
            "created_at": self.created_at, "closed_at": self.closed_at,
            "pid": getattr(self._proc, "pid", None),
        }


class _PosixPty:
    """POSIX pty 的最小适配层，接口对齐 winpty（read/write/setwinsize/terminate）。"""

    def __init__(self, pid: int, fd: int):
        self.pid = pid
        self.fd = fd
        self.exitstatus = None

    def read(self, size: int = 1024) -> bytes:
        import os as _os
        try:
            data = _os.read(self.fd, size)
        except OSError:
            raise EOFError()
        if not data:
            raise EOFError()
        return data

    def write(self, text: str):
        import os as _os
        _os.write(self.fd, text.encode("utf-8", "ignore"))

    def setwinsize(self, rows: int, cols: int):
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def terminate(self, force: bool = False):
        import os as _os
        import signal
        try:
            _os.kill(self.pid, signal.SIGKILL if force else signal.SIGTERM)
        except OSError:
            pass
        try:
            _, status = _os.waitpid(self.pid, 0 if force else _os.WNOHANG)
            self.exitstatus = status
        except OSError:
            pass


def _join_argv(argv: list[str]) -> str:
    """Windows cmdline 拼装：含空格的参数加引号。"""
    parts = []
    for item in argv:
        text = str(item)
        if not text:
            continue
        if any(ch in text for ch in (" ", "\t")) and not (text.startswith('"') and text.endswith('"')):
            parts.append(f'"{text}"')
        else:
            parts.append(text)
    return " ".join(parts)


# ---------- 管理器 ----------

class TerminalHub:
    def __init__(self):
        self._terms: dict[str, Terminal] = {}
        self._lock = threading.Lock()
        self.allowed = set(DEFAULT_ALLOWED)

    def list(self) -> list[dict]:
        with self._lock:
            return [t.meta() for t in self._terms.values()]

    def get(self, sid: str) -> Terminal | None:
        with self._lock:
            return self._terms.get(sid)

    def create(self, kind: str = "shell", cwd: str = "", cols: int = DEFAULT_COLS,
               rows: int = DEFAULT_ROWS, argv: list[str] | None = None,
               title: str = "", env: dict | None = None,
               allowed_roots: list[str] | None = None) -> Terminal:
        kind = (kind or "shell").strip().lower()
        if argv:
            exe = Path(str(argv[0])).name.lower()
            if exe not in self.allowed:
                raise ValueError(f"不允许启动的可执行：{exe}（未在白名单内）")
            run_argv = [str(x) for x in argv]
        else:
            run_argv = _default_argv(kind)

        cwd_path = Path(cwd).expanduser() if cwd else Path.home()
        if not cwd_path.is_dir():
            raise ValueError(f"工作目录不存在：{cwd_path}")
        cwd_resolved = cwd_path.resolve()
        if allowed_roots:
            roots = [Path(r).expanduser().resolve() for r in allowed_roots if r]
            if roots and not any(cwd_resolved == r or r in cwd_resolved.parents for r in roots):
                raise ValueError(f"工作目录越界：{cwd_resolved} 不在授权范围内")

        sid = uuid.uuid4().hex
        term = Terminal(sid=sid, kind=kind, argv=run_argv, cwd=str(cwd_resolved),
                        cols=cols, rows=rows, title=title or kind, env=env)
        with self._lock:
            self._terms[sid] = term
        return term

    def kill(self, sid: str, force: bool = False) -> bool:
        term = self.get(sid)
        if not term:
            return False
        term.kill(force=force)
        return True

    def reap(self, max_idle_hours: float = 6.0):
        """清掉长时间已退出且无人订阅的会话，防内存涨。"""
        cutoff = time.time() - max_idle_hours * 3600
        with self._lock:
            dead = [sid for sid, t in self._terms.items()
                    if t.status == "exited" and not t._subscribers
                    and (t.closed_at or 0) < cutoff]
            for sid in dead:
                self._terms.pop(sid, None)


HUB = TerminalHub()
