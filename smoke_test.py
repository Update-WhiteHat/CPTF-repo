"""路由级冒烟测试：不起网络，用 TestClient 把每个端点打一遍。

专门抓「改了 A 忘了 B」这类路由级 NameError / 500。
"""
import os
import sys
import tempfile
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent
BACKEND = ROOT / "platform/backend"
TMP = pathlib.Path(tempfile.mkdtemp(prefix="cptf-smoke-"))
os.environ["CPTF_DATA_DIR"] = str(TMP)
os.environ["CPTF_AGGREGATOR_DB"] = str(TMP / "smoke.db")
sys.path.insert(0, str(BACKEND))

import json
from fastapi.testclient import TestClient
import main

failures, passed = [], []
client_cm = TestClient(main.app)
client = client_cm.__enter__()

def check(name, method, path, payload=None, expect=200, json_body=True):
    try:
        if method == "GET":
            r = client.get(path)
        elif method == "POST":
            r = client.post(path, json=payload if json_body else None)
        elif method == "PUT":
            r = client.put(path, json=payload)
        elif method == "DELETE":
            r = client.delete(path)
        ok = r.status_code == expect
        body = None
        try:
            body = r.json()
        except Exception:
            body = r.text[:120]
        (passed if ok else failures).append((f"{name}", r.status_code, expect,
                                             "" if ok else json.dumps(body, ensure_ascii=False)[:200]))
        return body
    except Exception as exc:
        failures.append((name, "EXC", expect, f"{type(exc).__name__}: {str(exc)[:150]}"))
        return {}

# ---------- 基础只读 ----------
check("board", "GET", "/api/board")
r = check("settings", "GET", "/api/settings")
if isinstance(r, dict) and r.get("version"):
    passed.append(("settings.version", 200, 200, r.get("version")))
else:
    failures.append(("settings.version", "-", "-", json.dumps(r, ensure_ascii=False)[:120]))
check("mcp", "GET", "/api/mcp")
check("chains", "GET", "/api/chains")
check("skills", "GET", "/api/skills")
check("providers", "GET", "/api/providers")
check("agent-profiles", "GET", "/api/agent-profiles")
check("model-status", "GET", "/api/model-status")
check("context-usage", "GET", "/api/context-usage")
check("chat-history", "GET", "/api/chat/history")

# ---------- 供应商导入（粘贴） ----------
r = check("providers/import-粘贴", "POST", "/api/providers/import", {
    "text": json.dumps({"name": "中转站", "base_url": "https://relay.example.com/v1",
                        "model": "gpt-4o", "api_key": "sk-test"}),
    "set_default": True,
})

# ---------- MCP 导入/编辑/删除 ----------
r = check("mcp/import", "POST", "/api/mcp/import", {
    "servers": {"测试 SSE": {"url": "http://127.0.0.1:9999", "type": "sse"}}, "scope": "web"})
rows = client.get("/api/mcp").json()
row = next((x for x in rows if x["name"] == "测试 SSE"), None)
if row:
    check("mcp/update", "PUT", f"/api/mcp/{row['id']}",
          {"name": "测试 SSE", "scope": "global", "transport": "sse",
           "workflow": "web", "command": "", "endpoint": "http://127.0.0.1:9999", "env": {}})
    check("mcp/delete", "DELETE", f"/api/mcp/{row['id']}")

# ---------- 从目标建任务 ----------
r = check("tasks/from-target", "POST", "/api/tasks/from-target", {
    "target": "http://127.0.0.1:8088", "name": "冒烟靶场",
    "workflow": "web", "src_platform": "smoke", "authorized": True, "auto_start": False})
run_id = (r or {}).get("run_id")
if not run_id:
    failures.append(("tasks/from-target 无 run_id", "-", "-", json.dumps(r, ensure_ascii=False)[:120]))

# ---------- 任务级端点 ----------
if run_id:
    check("run/detail", "GET", f"/api/runs/{run_id}")
    check("run/auto-approve 开", "POST", f"/api/runs/{run_id}/auto-approve", {"enabled": True})
    check("run/auto-approve 关", "POST", f"/api/runs/{run_id}/auto-approve", {"enabled": False})
    check("run/report", "POST", f"/api/runs/{run_id}/report")
    r = client.post(f"/api/runs/{run_id}/chat", json={"content": "测试"})
    (passed if r.status_code in (200, 502) else failures).append(("run/chat(无模型502=正常)", r.status_code, "200|502", r.text[:120]))
    check("run/coverage 更新", "POST", f"/api/runs/{run_id}/coverage",
          {"chain": "sql", "state": "VERIFYING", "evidence_ref": "smoke"})
    r = client.post(f"/api/runs/{run_id}/interrupt", json={"action": "pause"})
    (passed if r.status_code in (200, 409) else failures).append(("run/interrupt(非运行409=正常)", r.status_code, "200|409", r.text[:120]))

# ---------- 链动态增删 ----------
r = check("chains/新增", "POST", "/api/chains", {"name": "smoke_chain"})
if isinstance(r, dict) and r.get("name"):
    check("chains/删除", "DELETE", f"/api/chains/{r['name']}")

# ---------- 设置 ----------
r = client.put("/api/settings/thinking-effort", json={"level": "low"})
if r.status_code == 200:
    passed.append(("thinking-effort(PUT)", 200, 200, ""))
else:
    failures.append(("thinking-effort(PUT)", r.status_code, 200, r.text[:120]))
r = client.put("/api/settings/report-root", json={"path": "C:/"})
if r.status_code in (409, 422):
    passed.append(("report-root 磁盘根目录拒绝", r.status_code, "409|422", ""))
else:
    failures.append(("report-root 磁盘根目录拒绝", r.status_code, "409|422", r.text[:120]))
r = client.put("/api/settings/ui", json={"theme": "dark", "font_scale": 110, "minimize_to_tray": True,
                                         "report_email": "hit@example.com"})
if r.status_code == 200:
    passed.append(("settings/ui(PUT)", 200, 200, ""))
else:
    failures.append(("settings/ui(PUT)", r.status_code, 200, r.text[:120]))
s = client.get("/api/settings").json()
if isinstance(s, dict) and s.get("theme") == "dark" and int(s.get("chat_tokens") or 0) >= 4096:
    passed.append(("settings 主题+对话上限", 200, 200, f"{s.get('theme')}/{s.get('chat_tokens')}"))
else:
    failures.append(("settings 主题+对话上限", "-", "-", json.dumps(s, ensure_ascii=False)[:160]))
if isinstance(s, dict) and s.get("report_email") == "hit@example.com":
    passed.append(("settings 报告邮箱", 200, 200, s.get("report_email")))
else:
    failures.append(("settings 报告邮箱", "-", "-", json.dumps(s, ensure_ascii=False)[:160]))
inbox = client.get("/api/notify/inbox")
if inbox.status_code == 200:
    passed.append(("notify/inbox", 200, 200, ""))
else:
    failures.append(("notify/inbox", inbox.status_code, 200, inbox.text[:120]))

# ---------- 结果 ----------
client_cm.__exit__(None, None, None)
print(f"通过 {len(passed)} 项")
if failures:
    print(f"失败 {len(failures)} 项：")
    for name, got, expect, detail in failures:
        print(f"  ✗ {name}: got={got} expect={expect}\n    {detail}")
    sys.exit(1)
print("全部通过 ✅")
