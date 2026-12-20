#!/usr/bin/env python3
# ============================================================
# CPTF 环境探活 (v1.5.0) — tool_status 由探活生成，禁止手填
# 修复 v1.3.1 的 "available:true 与 no process listening 并存" 矛盾。
#
# 用法:
#   python env_probe.py                        # 只打印探活结果
#   python env_probe.py --write --state cptf-state.<target>.json
#       → 把 tool_status + env_check_timestamp 写回 state（其他字段不动）
# ============================================================
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone


def tcp_alive(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def http_alive(url, timeout=3):
    try:
        import urllib.request
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status < 500
    except Exception:
        return False


def frida_status():
    """探 frida：优先本进程，其次外部 Python 桥（打包态 CPTF.exe 不捆绑 frida）。

    打包态 sys.executable 就是 CPTF.exe，绝不能用它跑 -c（那会再拉起一个平台实例）。
    """
    here = os.path.dirname(os.path.abspath(__file__))
    bridge = os.path.join(here, "frida_probe.py")
    candidates = []
    for key in ("CPTF_FRIDA_PYTHON", "CPTF_PYTHON"):
        value = os.environ.get(key)
        if value:
            candidates.append(value)
    if not getattr(sys, "frozen", False):
        candidates.append(sys.executable)
    candidates += ["E:/Python3.11/python.exe", "E:/Python3.12/python.exe", "E:/Python3.13/python.exe"]
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    seen = set()
    for py in candidates:
        if not py or py in seen or not os.path.isfile(py):
            continue
        seen.add(py)
        if os.path.basename(py).lower().startswith("cptf"):
            continue
        try:
            proc = subprocess.run([py, bridge, "--check"],
                                  capture_output=True, text=True, timeout=20)
            lines = (proc.stdout or "").strip().splitlines()
            data = json.loads(lines[-1]) if lines else {}
        except Exception:
            continue
        if data.get("available"):
            return {"available": True, "python": py, "frida": data.get("frida", ""), "note": ""}
    return {"available": False, "python": "", "note": "本机无可用 frida 绑定（装 frida 或设 CPTF_FRIDA_PYTHON）"}


def probe():
    status = {}

    burp_proxy = tcp_alive("127.0.0.1", 8080)
    burp_mcp = http_alive("http://127.0.0.1:9876/")
    status["burp"] = {
        "available": burp_proxy or burp_mcp,
        "proxy_8080": burp_proxy,
        "mcp_9876": burp_mcp,
        "note": "" if (burp_proxy or burp_mcp) else "8080/9876 均未监听",
    }

    cdp_port = tcp_alive("127.0.0.1", 9222)
    status["cdp"] = {
        "available": cdp_port,
        "port": 9222,
        "note": "" if cdp_port else "no process listening on 9222（带 --remote-debugging-port 启动目标后再注入）",
    }

    status["frida"] = frida_status()

    node = shutil.which("node")
    ver = ""
    if node:
        try:
            ver = subprocess.run([node, "--version"], capture_output=True,
                                 text=True, timeout=10).stdout.strip()
        except Exception:
            pass
    status["node"] = {"available": bool(node), "version": ver}

    sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)) + "/reversing")
    try:
        import reverse  # noqa
        ida, ghidra = reverse.find_ida(), reverse.find_ghidra()
    except Exception:
        ida = ghidra = None
    status["ida"] = {"available": bool(ida), "path": ida or ""}
    status["ghidra"] = {"available": bool(ghidra), "path": ghidra or ""}

    status["yakit"] = {"available": tcp_alive("127.0.0.1", 8083),
                       "note": "8083 未监听时仅在需要 Yakit 时启动"}

    nmap = shutil.which("nmap")
    for cand in (os.environ.get("CPTF_NMAP"), r"E:\NMAP\nmap.exe", r"E:\NMAP\nmap",
                 r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
        if not nmap and cand and os.path.isfile(cand):
            nmap = cand
    ver = ""
    if nmap:
        try:
            ver = subprocess.run([nmap, "--version"], capture_output=True,
                                 text=True, timeout=8).stdout.splitlines()[0].strip()
        except Exception:
            pass
    status["nmap"] = {"available": bool(nmap), "path": nmap or "", "version": ver,
                      "note": "" if nmap else "未找到 nmap（装 Nmap 或设 CPTF_NMAP）"}
    return status


def main():
    p = argparse.ArgumentParser(description="CPTF 环境探活")
    p.add_argument("--write", action="store_true")
    p.add_argument("--state", default="cptf-state.json")
    args = p.parse_args()

    status = probe()
    print(json.dumps(status, ensure_ascii=False, indent=2))

    if args.write:
        with open(args.state, encoding="utf-8") as f:
            state = json.load(f)
        state["tool_status"] = status
        meta = state.setdefault("metadata", {})
        meta["env_check_passed"] = True
        meta["env_check_timestamp"] = datetime.now(timezone.utc).isoformat()
        meta.setdefault("env_check_ttl_days", 7)
        with open(args.state, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        print(f"\n[env_probe] tool_status 已写回 {args.state}（探活生成，非手填）")
    return 0


if __name__ == "__main__":
    main()
