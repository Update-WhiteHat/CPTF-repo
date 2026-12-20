#!/usr/bin/env python3
# ============================================================
# CPTF MCP Server: Frida 运行时 Hook  (v2.0.0 / CPTF v1.4.0)
# 修复（相对 v1.x）:
#   1. spawn 顺序倒置 -> create_script/load -> resume -> 后台持续收集
#   2. session 即连即断 -> session 池, attach/spawn 返回 session_id 复用
#   3. 二进制数据丢弃 -> data_b64 保留(上限 8KB/条), 输出总量封顶
#   4. JSON-RPC 错误码规范化 (-32601/-32602/-32603)
# 传输: stdio, newline-delimited JSON-RPC (MCP 2024-11-05)
# 依赖: pip install frida
# ============================================================
import json
import sys
import threading
import time
import uuid
import base64

try:
    import frida
except ImportError:
    sys.stderr.write("[cptf-frida] 未安装 frida: pip install frida\n")
    frida = None

# ---- 输出安全上限（防 agent context 被打爆）----
MAX_MESSAGES_PER_SESSION = 500       # 每 session 环形缓冲上限
MAX_MESSAGE_PAYLOAD_CHARS = 4000     # 单条 payload 截断
MAX_BINARY_BYTES = 8192              # 单条二进制 b64 编码前上限
ATTACH_TIMEOUT_SEC = 10

_sessions = {}   # session_id -> Session
_lock = threading.Lock()


class Session:
    """持久 Frida 会话：attach 一次，hook 常驻，消息后台累积。"""

    def __init__(self, session, script, target_desc):
        self.id = uuid.uuid4().hex[:12]
        self.session = session
        self.script = script
        self.target = target_desc
        self.messages = []
        self.dropped = 0
        self.created = time.time()
        self.alive = True
        script.on("message", self._on_message)

    def _on_message(self, message, data):
        entry = {
            "ts": round(time.time() - self.created, 3),
            "type": message.get("type"),
            "payload": str(message.get("payload"))[:MAX_MESSAGE_PAYLOAD_CHARS],
        }
        if message.get("type") == "error":
            entry["stack"] = str(message.get("stack", ""))[:1000]
        if data:
            raw = bytes(data[:MAX_BINARY_BYTES])
            entry["data_b64"] = base64.b64encode(raw).decode()
            entry["data_truncated"] = len(data) > MAX_BINARY_BYTES
        with _lock:
            if len(self.messages) >= MAX_MESSAGES_PER_SESSION:
                self.messages.pop(0)
                self.dropped += 1
            self.messages.append(entry)

    def read(self, clear=True, limit=200):
        with _lock:
            out = self.messages[:limit]
            remaining = len(self.messages) - len(out)
            if clear:
                self.messages = self.messages[limit:]
            return {
                "session_id": self.id,
                "target": self.target,
                "alive": self.alive,
                "messages": out,
                "unread_remaining": remaining if not clear else len(self.messages),
                "dropped_overflow": self.dropped,
            }

    def detach(self):
        self.alive = False
        try:
            self.script.unload()
        except Exception:
            pass
        try:
            self.session.detach()
        except Exception:
            pass


def _register(session, script, desc):
    s = Session(session, script, desc)
    with _lock:
        _sessions[s.id] = s
    return s


def _get_session(args):
    sid = args.get("session_id")
    if not sid:
        raise ValueError("缺少 session_id（attach/spawn 的返回值）")
    s = _sessions.get(sid)
    if not s:
        raise ValueError(f"session 不存在或已释放: {sid}")
    return s


# ---------- 工具实现 ----------
def tool_ps(_args):
    device = frida.get_local_device()
    return [{"pid": p.pid, "name": p.name} for p in device.enumerate_processes()]


def tool_attach(args):
    pid = args.get("pid")
    name = args.get("name")
    script_src = args.get("script")
    if not script_src:
        raise ValueError("script 不能为空（Frida JS 源码）")
    if pid is None and not name:
        raise ValueError("pid 与 name 必须二选一")
    session = frida.attach(pid if pid is not None else name, timeout=ATTACH_TIMEOUT_SEC)
    try:
        script = session.create_script(script_src)
        script.load()
    except Exception:
        session.detach()
        raise
    s = _register(session, script, pid if pid is not None else name)
    return {
        "session_id": s.id, "target": s.target, "status": "hook 已常驻",
        "next": "操作目标客户端后调用 frida_read_messages 收割；结束调 frida_detach",
    }


def tool_spawn(args):
    program = args["program"]
    script_src = args["script"]
    device = frida.get_local_device()
    pid = device.spawn([program])
    session = device.attach(pid)
    try:
        script = session.create_script(script_src)
        script.load()
        device.resume(pid)          # v2 修复：先 load 再 resume，消息持续后台收集
    except Exception:
        session.detach()
        raise
    s = _register(session, script, f"spawn:{program}(pid={pid})")
    return {
        "session_id": s.id, "pid": pid, "resumed": True,
        "next": "frida_read_messages 收割启动期+运行时 hook 输出",
    }


def tool_read(args):
    return _get_session(args).read(
        clear=bool(args.get("clear", True)),
        limit=int(args.get("limit", 200)),
    )


def tool_detach(args):
    s = _get_session(args)
    s.detach()
    with _lock:
        _sessions.pop(s.id, None)
    return {"session_id": s.id, "detached": True}


def tool_sessions(_args):
    return [
        {"session_id": s.id, "target": s.target, "alive": s.alive,
         "unread": len(s.messages), "age_sec": round(time.time() - s.created, 1)}
        for s in _sessions.values()
    ]


SSL_UNPIN_TEMPLATE = """\
// CPTF 通用 SSL Unpinning 骨架 (Android/Java 场景可按需裁剪)
Java.perform(function () {
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
        console.log('[+] Bypassing TrustManagerImpl: ' + host);
        return untrustedChain;
    };
    var CertificatePinner = Java.use('okhttp3.CertificatePinner');
    CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function (hostname, peerCertificates) {
        console.log('[+] Bypassing OkHttp CertificatePinner: ' + hostname);
    };
});
"""

ANTI_DEBUG_TEMPLATE = """\
// CPTF 通用反调试绕过骨架 (Windows/Linux 混合场景按需裁剪)
Interceptor.attach(Module.getExportByName(null, 'IsDebuggerPresent'), {
    onLeave: function (retval) { retval.replace(0); console.log('[+] IsDebuggerPresent -> 0'); }
});
Interceptor.attach(Module.getExportByName(null, 'CheckRemoteDebuggerPresent'), {
    onEnter: function (args) { this.out = args[1]; },
    onLeave: function (retval) {
        if (!retval.isNull()) this.out.writePointer(ptr(0));
        retval.replace(0);
        console.log('[+] CheckRemoteDebuggerPresent -> 0');
    }
});
"""


def tool_template(args):
    kind = args.get("kind", "")
    templates = {"ssl_unpin": SSL_UNPIN_TEMPLATE, "anti_debug": ANTI_DEBUG_TEMPLATE}
    if kind not in templates:
        raise ValueError(f"未知模板: {kind}，可选: {list(templates)}")
    return {"kind": kind, "script": templates[kind]}


# ---------- MCP 工具清单 ----------
TOOLS = [
    {"name": "frida_ps", "description": "枚举本机所有进程（找目标客户端 PID）",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "frida_attach",
     "description": "attach 并注入 Frida JS，hook 常驻（session 池）。返回 session_id，之后用 frida_read_messages 收割",
     "inputSchema": {"type": "object", "properties": {
         "pid": {"type": "integer"}, "name": {"type": "string"},
         "script": {"type": "string", "description": "Frida JS 脚本源码"}}}},
    {"name": "frida_spawn",
     "description": "spawn 启动并注入（先 load 再 resume，启动期+运行时输出均可收割）。返回 session_id",
     "inputSchema": {"type": "object", "properties": {
         "program": {"type": "string"}, "script": {"type": "string"}},
         "required": ["program", "script"]}},
    {"name": "frida_read_messages",
     "description": "收割指定 session 的 hook 输出（默认读后清空；limit 默认 200，缓冲上限 500 条）",
     "inputSchema": {"type": "object", "properties": {
         "session_id": {"type": "string"}, "clear": {"type": "boolean"},
         "limit": {"type": "integer"}}, "required": ["session_id"]}},
    {"name": "frida_sessions", "description": "列出所有存活 session 及未读消息数",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "frida_detach", "description": "显式释放 session（测试结束必须调用）",
     "inputSchema": {"type": "object", "properties": {
         "session_id": {"type": "string"}}, "required": ["session_id"]}},
    {"name": "frida_template", "description": "生成绕过脚本模板：ssl_unpin / anti_debug",
     "inputSchema": {"type": "object", "properties": {
         "kind": {"type": "string", "enum": ["ssl_unpin", "anti_debug"]}},
         "required": ["kind"]}},
]

DISPATCH = {
    "frida_ps": tool_ps, "frida_attach": tool_attach, "frida_spawn": tool_spawn,
    "frida_read_messages": tool_read, "frida_sessions": tool_sessions,
    "frida_detach": tool_detach, "frida_template": tool_template,
}


# ---------- MCP stdio 框架 ----------
def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


class RpcError(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


def handle(req):
    method = req.get("method", "")
    if method == "initialize":
        return {"protocolVersion": req.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cptf-frida", "version": "2.0.0"}}
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        if name not in DISPATCH:
            raise RpcError(-32601, f"未知工具: {name}")
        if frida is None and name != "frida_template":
            raise RpcError(-32603, "frida 未安装: pip install frida")
        try:
            result = DISPATCH[name](params.get("arguments") or {})
        except ValueError as e:
            raise RpcError(-32602, str(e))
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}]}
    raise RpcError(-32601, f"未知方法: {method}")


def main():
    sys.stderr.write("[cptf-frida] v2.0.0 listening on stdio\n")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        try:
            result = handle(req)
            if result is not None:
                send({"jsonrpc": "2.0", "id": req.get("id"), "result": result})
        except RpcError as e:
            send({"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": e.code, "message": e.message}})
        except Exception as err:
            send({"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32603, "message": str(err)}})


if __name__ == "__main__":
    main()
