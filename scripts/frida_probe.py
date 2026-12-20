#!/usr/bin/env python3
# ============================================================
# CPTF frida 桥 (v1.0) — 给打包态 CPTF.exe 提供 frida 能力
#
# 为什么需要：CPTF.exe 是单文件 PyInstaller，内置 frida 会让包体
# 从 ~45MB 涨到 ~210MB（_frida.pyd 单文件 162MB）。故 exe 不捆绑 frida，
# 改由「本机已装 frida 的 Python」代跑，能力等价、包体不变。
#
# 用法（供 tools._exec_frida_modules / env_probe 调用）：
#   python frida_probe.py --check
#       → {"available": true, "frida": "17.x", "python": "..."}
#   python frida_probe.py --process WeChat --device local
#       → {"available": true, "process": "...", "module_count": N, "modules": [...]}
#   device: local（默认）| usb（root 真机）| host:port（远程 frida-server）
# 失败一律输出 {"available": false, "error": "..."}，退出码 1。
# ============================================================
import argparse
import json
import sys


def _out(payload, code=0):
    print(json.dumps(payload, ensure_ascii=False))
    return code


def main():
    parser = argparse.ArgumentParser(description="CPTF frida 桥")
    parser.add_argument("--check", action="store_true", help="只检查 frida 可用性")
    parser.add_argument("--process", default="", help="目标进程名或 pid")
    parser.add_argument("--device", default="local", help="local | usb | host:port")
    parser.add_argument("--limit", type=int, default=60)
    args = parser.parse_args()

    try:
        import frida
    except Exception as exc:
        return _out({"available": False, "python": sys.executable,
                     "error": f"该 Python 无 frida 绑定：{exc}"}, 1)

    if args.check or not args.process:
        return _out({"available": True, "frida": getattr(frida, "__version__", "?"),
                     "python": sys.executable})

    target, device_arg = args.process.strip(), (args.device or "local").strip().lower()
    try:
        if device_arg == "usb":
            device = frida.get_usb_device(timeout=5)
        elif ":" in device_arg:
            host, _, port = device_arg.partition(":")
            device = frida.get_device_manager().add_remote_device(f"{host}:{port or 27042}")
        else:
            device = frida.get_local_device()
        session = device.attach(int(target) if target.isdigit() else target)
        names = [m.name for m in session.enumerate_modules()][: max(1, args.limit)]
        session.detach()
    except Exception as exc:
        return _out({"available": False, "python": sys.executable, "process": target,
                     "device": device_arg, "error": f"frida 附加失败：{exc}"}, 1)

    return _out({"available": True, "frida": getattr(frida, "__version__", "?"),
                 "python": sys.executable, "process": target, "device": device_arg,
                 "module_count": len(names), "modules": names})


if __name__ == "__main__":
    sys.exit(main())
