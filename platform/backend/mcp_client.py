"""最小 MCP 客户端（JSON-RPC 2.0 / MCP 2024-11-05）。

为什么要有这个文件：平台原来对 MCP 只做 TCP/文件存在性探活（store._probe），
侧栏那 4 个 MCP 是状态灯不是能力入口。这里把「真握手 + 列工具 + 调工具」补齐：
  initialize → notifications/initialized → tools/list → tools/call

传输：
  stdio —— 起子进程，按行分隔 JSON-RPC（本项目自带的 cdp/frida server 就是这种）
  http  —— POST JSON-RPC 到端点，响应可能是 application/json 或 SSE(data: 行)

设计取舍：stdio **默认常驻**（Frida attach/spawn 的 session_id 必须跨调用存活）。
探活仍用一次性进程，避免把列表接口绑死在长会话上。
"""
import atexit
import json
import os
import queue
import shlex
import subprocess
import threading
import time
import urllib.error
import urllib.request

MCP_PROTOCOL = "2024-11-05"
CLIENT_INFO = {"name": "CPTF", "version": "0.3.0"}
DEFAULT_TIMEOUT = 30


class McpError(RuntimeError):
    pass


def explain_mcp_exc(exc, endpoint=""):
    text = str(exc)
    refused = "10061" in text or "积极拒绝" in text or "Connection refused" in text
    if refused:
        host = endpoint or "该端点"
        return f"{host} 本机端口没人监听（Yakit/Burp 没开或端口不对），不是平台探活坏了"
    return text[:220]


# ---------- 命令模板 ----------
def resolve_command(template: str, root_dir=None, python_bin: str = "") -> str:
    """把存库的命令模板替换成真实路径。

    支持的占位符：{node} {python} {root} {scripts}
    这样同一份配置在开发态（相对路径）和打包态（_MEIPASS）都能跑。
    """
    import shutil
    import sys
    from pathlib import Path

    if root_dir:
        root = Path(root_dir)
    elif getattr(sys, "_MEIPASS", None):
        # 打包态：mcp-servers 被 --add-data 塞进 _MEIPASS（__file__ 在 PYZ 里不可靠）
        root = Path(sys._MEIPASS)
    else:
        root = Path(__file__).resolve().parents[2]
    node = shutil.which("node") or "node"
    text = template or ""
    replacements = {
        "{node}": node,
        "{python}": python_bin or sys.executable,
        "{root}": str(root),
        "{scripts}": str(root / "scripts"),
    }
    for key, value in replacements.items():
        text = text.replace(key, f'"{value}"' if " " in value else value)
    return text


def split_command(command: str):
    """Windows 友好的命令切分：shlex(posix=False) 会保留引号，这里剥掉。"""
    if not command.strip():
        raise McpError("MCP 启动命令为空")
    parts = shlex.split(command, posix=False)
    return [part[1:-1] if len(part) > 1 and part[0] == part[-1] == '"' else part for part in parts]


# ---------- stdio 会话 ----------
class StdioSession:
    def __init__(self, command: str, env: dict = None, timeout: float = DEFAULT_TIMEOUT,
                 cwd: str = None):
        args = split_command(command)
        merged = dict(os.environ)
        merged.update({str(k): str(v) for k, v in (env or {}).items()})
        merged.setdefault("PYTHONIOENCODING", "utf-8")
        try:
            self.proc = subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
                env=merged, cwd=cwd,
            )
        except FileNotFoundError as exc:
            raise McpError(f"启动命令不存在：{args[0]}（{exc}）") from exc
        except OSError as exc:
            raise McpError(f"启动 MCP 失败：{exc}") from exc
        self.timeout = timeout
        self._seq = 0
        self._lines = queue.Queue()
        self._stderr = []
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self):
        try:
            for line in self.proc.stdout:
                self._lines.put(line)
        except Exception:
            pass
        self._lines.put(None)

    def _pump_stderr(self):
        try:
            for line in self.proc.stderr:
                if len(self._stderr) < 80:
                    self._stderr.append(line.rstrip())
        except Exception:
            pass

    def stderr_tail(self, limit=6):
        return "\n".join(self._stderr[-limit:])

    def _send(self, payload: dict):
        try:
            self.proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise McpError(f"MCP 进程已退出：{exc}｜{self.stderr_tail()}") from exc

    def _read_until(self, want_id, timeout=None):
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            try:
                line = self._lines.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if line is None:
                raise McpError(f"MCP 进程提前退出｜{self.stderr_tail()}")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # 有些 server 会往 stdout 打日志，跳过
            if message.get("id") == want_id:
                if "error" in message:
                    err = message["error"] or {}
                    raise McpError(f"MCP 错误 {err.get('code')}: {err.get('message')}")
                return message.get("result") or {}
        raise McpError(f"MCP 响应超时（{self.timeout}s）｜{self.stderr_tail()}")

    def request(self, method: str, params: dict = None, timeout=None):
        self._seq += 1
        seq = self._seq
        self._send({"jsonrpc": "2.0", "id": seq, "method": method, "params": params or {}})
        return self._read_until(seq, timeout)

    def notify(self, method: str, params: dict = None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def handshake(self):
        result = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL,
            "capabilities": {"roots": {"listChanged": False}, "sampling": {}},
            "clientInfo": CLIENT_INFO,
        })
        self.notify("notifications/initialized")
        return result

    def list_tools(self):
        tools = []
        cursor = None
        for _ in range(6):  # 分页上限，防死循环
            params = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params)
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict = None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


def _normalize_tools(raw_tools):
    out = []
    for item in raw_tools or []:
        out.append({
            "name": item.get("name") or "",
            "description": (item.get("description") or "")[:400],
            "schema": item.get("inputSchema") or item.get("input_schema") or {},
        })
    return [item for item in out if item["name"]]


def _normalize_result(result):
    """把 MCP 的 content[] 摊平成 {text, structured, is_error}。"""
    if not isinstance(result, dict):
        return {"text": str(result)[:4000], "is_error": False}
    texts, structured = [], None
    for block in result.get("content") or []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            texts.append(str(block.get("text") or ""))
        elif block.get("type") == "image":
            texts.append(f"[image {block.get('mimeType')} {len(str(block.get('data') or ''))}B]")
        elif block.get("type") == "resource":
            texts.append(f"[resource {block.get('resource', {}).get('uri', '')}]")
    if "structuredContent" in result:
        structured = result["structuredContent"]
    return {"text": "\n".join(texts)[:8000], "structured": structured,
            "is_error": bool(result.get("isError"))}


# ---------- stdio 一次性调用 ----------
def stdio_probe(command, env=None, timeout=DEFAULT_TIMEOUT):
    session = StdioSession(command, env, timeout)
    try:
        info = session.handshake()
        tools = _normalize_tools(session.list_tools())
        return {"tools": tools, "count": len(tools),
                "server": (info.get("serverInfo") or {}).get("name", ""),
                "version": (info.get("serverInfo") or {}).get("version", "")}
    finally:
        session.close()


_STDIO_POOL = {}
_STDIO_LOCK = threading.Lock()


def _stdio_key(command, env=None):
    items = tuple(sorted((str(k), str(v)) for k, v in (env or {}).items()))
    return (command or "", items)


def _stdio_alive(session):
    proc = getattr(session, "proc", None)
    return bool(proc) and proc.poll() is None


def drop_stdio(command, env=None):
    key = _stdio_key(command, env)
    with _STDIO_LOCK:
        session = _STDIO_POOL.pop(key, None)
    if session:
        try:
            session.close()
        except Exception:
            pass


def stdio_call(command, tool, arguments=None, env=None, timeout=DEFAULT_TIMEOUT):
    """Frida 等有状态 MCP：复用同一个 stdio 进程，session_id 才能跨调用存活。"""
    key = _stdio_key(command, env)
    with _STDIO_LOCK:
        session = _STDIO_POOL.get(key)
        if session is None or not _stdio_alive(session):
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass
            session = StdioSession(command, env, timeout)
            session.handshake()
            _STDIO_POOL[key] = session
    try:
        session.timeout = timeout
        return _normalize_result(session.call_tool(tool, arguments))
    except McpError:
        drop_stdio(command, env)
        raise


def close_stdio_pool():
    with _STDIO_LOCK:
        sessions = list(_STDIO_POOL.values())
        _STDIO_POOL.clear()
    for session in sessions:
        try:
            session.close()
        except Exception:
            pass


atexit.register(close_stdio_pool)


# ---------- HTTP + SSE 传输（MCP 2024-11-05 的另一种形态） ----------
# Burp 的 MCP Server（127.0.0.1:9876）就是这种：
#   GET /  → SSE 流，首帧 `event: endpoint` / `data: ?sessionId=xxx`
#   POST /?sessionId=xxx 发 JSON-RPC，响应从 SSE 流回来（POST 本身只回 202）
# 和"streamable HTTP"（POST 直接回 JSON/SSE）不是一回事，必须分开实现。
class SseSession:
    def __init__(self, endpoint: str, timeout: float = DEFAULT_TIMEOUT):
        self.base = endpoint.rstrip("/") or endpoint
        self.timeout = timeout
        self._events = queue.Queue()
        self._stream = None
        self.session_path = ""
        self._seq = 0
        self._open()

    def _open(self):
        request = urllib.request.Request(
            self.base + "/", headers={"Accept": "text/event-stream"}, method="GET")
        try:
            self._stream = urllib.request.urlopen(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            raise McpError(f"SSE 连接失败 HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"SSE 连接失败：{exc}") from exc
        if "text/event-stream" not in (self._stream.headers.get("Content-Type") or ""):
            raise McpError("该端点不是 SSE 流")
        threading.Thread(target=self._pump, daemon=True).start()
        # 首帧必须是 endpoint，否则不是 MCP SSE
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                event, data = self._events.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event == "endpoint":
                self.session_path = data.strip()
                return
        raise McpError("SSE 首帧没有 endpoint（不是 MCP SSE 服务）")

    def _pump(self):
        event = "message"
        try:
            while True:
                raw = self._stream.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    self._events.put((event, line[5:].strip()))
                elif not line:
                    event = "message"
        except Exception:
            pass
        self.closed = True
        self._events.put(("__closed__", ""))

    def _post(self, payload):
        url = self.base + "/" + self.session_path.lstrip("/")
        request = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"})
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise McpError(f"POST 失败 HTTP {exc.code}: "
                           f"{exc.read().decode('utf-8', 'replace')[:200]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"POST 失败：{exc}") from exc
        # 少数实现直接在 POST 响应里回 JSON-RPC
        body = (body or "").strip()
        if body.startswith("{"):
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                return None
        return None

    def request(self, method: str, params: dict = None, timeout=None):
        self._seq += 1
        seq = self._seq
        immediate = self._post({"jsonrpc": "2.0", "id": seq, "method": method, "params": params or {}})
        if immediate and immediate.get("id") == seq:
            if "error" in immediate:
                err = immediate["error"] or {}
                raise McpError(f"MCP 错误 {err.get('code')}: {err.get('message')}")
            return immediate.get("result") or {}
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            try:
                event, data = self._events.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event == "__closed__":
                raise McpError("SSE 流已关闭")
            if not data.startswith("{"):
                continue
            try:
                message = json.loads(data)
            except json.JSONDecodeError:
                continue
            if message.get("id") != seq:
                continue
            if "error" in message:
                err = message["error"] or {}
                raise McpError(f"MCP 错误 {err.get('code')}: {err.get('message')}")
            return message.get("result") or {}
        raise McpError(f"MCP 响应超时（{self.timeout}s）")

    def notify(self, method: str, params: dict = None):
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def handshake(self):
        result = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL,
            "capabilities": {"roots": {"listChanged": False}, "sampling": {}},
            "clientInfo": CLIENT_INFO,
        })
        self.notify("notifications/initialized")
        return result

    def list_tools(self):
        result = self.request("tools/list", {})
        return result.get("tools") or []

    def call_tool(self, name: str, arguments: dict = None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self):
        try:
            if self._stream:
                self._stream.close()
        except Exception:
            pass


def sse_probe(endpoint, timeout=10):
    session = SseSession(endpoint, timeout)
    try:
        info = session.handshake()
        tools = _normalize_tools(session.list_tools())
        return {"tools": tools, "count": len(tools),
                "server": (info.get("serverInfo") or {}).get("name", ""),
                "version": (info.get("serverInfo") or {}).get("version", "")}
    finally:
        session.close()


def sse_call(endpoint, tool, arguments=None, timeout=DEFAULT_TIMEOUT):
    session = SseSession(endpoint, timeout)
    try:
        session.handshake()
        return _normalize_result(session.call_tool(tool, arguments))
    finally:
        session.close()


# ---------- http 调用 ----------
def _http_post(endpoint: str, payload: dict, timeout: float = 8):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        endpoint, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream",
                 "Mcp-Session-Id": payload.get("_session") or ""},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read().decode("utf-8", "replace")
        headers = dict(response.headers)
    if "text/event-stream" in (headers.get("Content-Type") or ""):
        for line in raw.splitlines():
            if line.startswith("data:"):
                try:
                    return json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
        raise McpError("SSE 响应里没有可解析的 data 行")
    return json.loads(raw or "{}")


class SseSession:
    """MCP 旧版 HTTP+SSE 传输（Burp MCP 就是这种）。

    流程：GET <endpoint> 建立事件流 → 服务端先发 `event: endpoint` / `data: ?sessionId=xxx`
         → 客户端把 JSON-RPC POST 到该 URL → 响应以 `event: message` / `data: {...}` 回到流里。
    实现要点：GET 必须常驻，所以放后台线程读；请求-响应靠 id 匹配。
    """

    def __init__(self, endpoint: str, timeout: float = DEFAULT_TIMEOUT):
        self.endpoint = endpoint.rstrip("/") + "/" if endpoint.endswith("/") else endpoint
        self.timeout = timeout
        self.message_url = ""
        self._events = queue.Queue()
        self._seq = 0
        self._response = None
        self.closed = False
        self.server_name = ""
        self.server_version = ""
        self._open()

    def _open(self):
        url = self.endpoint
        request = urllib.request.Request(url, headers={
            "Accept": "text/event-stream", "Cache-Control": "no-store"})
        try:
            self._response = urllib.request.urlopen(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            raise McpError(f"SSE 连接被拒：HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"SSE 连接失败：{exc}") from exc
        ctype = (self._response.headers.get("Content-Type") or "").lower()
        if "text/event-stream" not in ctype:
            raise McpError(f"该端点不是 SSE（Content-Type={ctype}）")
        threading.Thread(target=self._pump, daemon=True).start()
        # 等服务端告知回传地址
        import urllib.parse as _up
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                event, data = self._events.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event == "endpoint" and data:
                self.message_url = _up.urljoin(url, data)
                return
            if event == "message":
                self._events.put((event, data))  # 先到的响应留着
        raise McpError("SSE 未返回 endpoint（不是标准 MCP SSE 服务？）")

    def _pump(self):
        event = None
        try:
            for raw in self._response:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not line:
                    event = None
                    continue
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    self._events.put((event or "message", line[5:].strip()))
        except Exception:
            pass
        self.closed = True
        self._events.put(("__closed__", ""))

    def request(self, method: str, params: dict = None, timeout=None):
        self._seq += 1
        seq = self._seq
        payload = {"jsonrpc": "2.0", "id": seq, "method": method, "params": params or {}}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.message_url, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                response.read()
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"SSE 投递失败：{exc}") from exc
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            try:
                event, data = self._events.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event == "__closed__":
                raise McpError("SSE 流已关闭")
            if event != "message" or not data:
                continue
            try:
                message = json.loads(data)
            except json.JSONDecodeError:
                continue
            if message.get("id") != seq:
                continue  # 通知/别的响应
            if "error" in message:
                err = message["error"] or {}
                raise McpError(f"MCP 错误 {err.get('code')}: {err.get('message')}")
            return message.get("result") or {}
        raise McpError(f"MCP 响应超时（{timeout or self.timeout}s）")

    def notify(self, method: str, params: dict = None):
        payload = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        request = urllib.request.Request(
            self.message_url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response.read()
        except Exception:
            pass

    def handshake(self):
        result = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        info = (result or {}).get("serverInfo") or {}
        self.server_name = info.get("name", "")
        self.server_version = info.get("version", "")
        self.notify("notifications/initialized")
        return result

    def list_tools(self):
        tools, cursor = [], None
        for _ in range(6):
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name, arguments=None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self):
        # urlopen 的响应关闭会等到 socket 超时（实测 15s），不能阻塞调用方：丢给后台线程收尾
        def _do():
            try:
                self._response.close()
            except Exception:
                pass
        threading.Thread(target=_do, daemon=True).start()


_SSE_POOL = {}
_SSE_LOCK = threading.Lock()


def _sse_session(endpoint: str, timeout: float = DEFAULT_TIMEOUT, fresh: bool = False) -> "SseSession":
    """复用 SSE 会话：MCP 设计上就是长连接，每次新建还要多付一次握手 + 关闭等待。"""
    key = endpoint.rstrip("/")
    with _SSE_LOCK:
        session = None if fresh else _SSE_POOL.get(key)
    if session is not None and not session.closed:
        return session
    session = SseSession(endpoint, timeout)
    session.handshake()
    with _SSE_LOCK:
        _SSE_POOL[key] = session
    return session


def drop_sse(endpoint: str):
    key = endpoint.rstrip("/")
    with _SSE_LOCK:
        session = _SSE_POOL.pop(key, None)
    if session is not None:
        session.close()


def sse_probe(endpoint, timeout=12):
    session = _sse_session(endpoint, timeout, fresh=True)
    try:
        tools = _normalize_tools(session.list_tools())
        info = {"serverInfo": {"name": session.server_name, "version": session.server_version}}
        server = info["serverInfo"]
        return {"tools": tools, "count": len(tools),
                "server": server.get("name", ""), "version": server.get("version", "")}
    finally:
        drop_sse(endpoint)


def sse_call(endpoint, tool, arguments=None, timeout=DEFAULT_TIMEOUT):
    try:
        session = _sse_session(endpoint, timeout)
        return _normalize_result(session.call_tool(tool, arguments))
    except McpError:
        # 会话可能因服务端重启失效：丢掉重连一次
        drop_sse(endpoint)
        session = _sse_session(endpoint, timeout, fresh=True)
        return _normalize_result(session.call_tool(tool, arguments))


def _http_endpoint_candidates(endpoint: str):
    base = endpoint.rstrip("/")
    if base.endswith("/mcp") or base.endswith("/sse") or base.endswith("/rpc"):
        return [base]
    return [f"{base}/mcp", base]


def http_probe(endpoint, timeout=6):
    last = None
    for url in _http_endpoint_candidates(endpoint):
        try:
            data = _http_post(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": {"protocolVersion": MCP_PROTOCOL,
                                               "capabilities": {},
                                               "clientInfo": CLIENT_INFO}}, timeout)
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError,
                json.JSONDecodeError, McpError) as exc:
            last = f"{url}: {exc}"
            continue
        if data.get("error"):
            last = f"{url}: {data['error']}"
            continue
        try:
            listed = _http_post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                      "params": {}}, timeout)
            tools = _normalize_tools((listed.get("result") or {}).get("tools"))
        except Exception:
            tools = []
        info = (data.get("result") or {}).get("serverInfo") or {}
        return {"tools": tools, "count": len(tools), "server": info.get("name", ""),
                "version": info.get("version", "")}
    # streamable HTTP 不通时退到 HTTP+SSE（Burp MCP 就是这种：GET / 拿流，POST /?sessionId= 发消息）
    try:
        return sse_probe(endpoint, timeout=timeout)
    except McpError as exc:
        raise McpError(f"{last or '端点不可用'}｜SSE 也不通：{exc}") from exc


def http_call(endpoint, tool, arguments=None, timeout=DEFAULT_TIMEOUT):
    last = None
    for url in _http_endpoint_candidates(endpoint):
        try:
            data = _http_post(url, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": tool, "arguments": arguments or {}}}, timeout)
        except Exception as exc:
            last = f"{url}: {exc}"
            continue
        if data.get("error"):
            err = data["error"]
            raise McpError(f"MCP 错误：{err.get('message') if isinstance(err, dict) else err}")
        return _normalize_result(data.get("result") or {})
    try:
        return sse_call(endpoint, tool, arguments, timeout=timeout)
    except McpError as exc:
        raise McpError(f"{last or '端点不可用'}｜SSE 也不通：{exc}") from exc
