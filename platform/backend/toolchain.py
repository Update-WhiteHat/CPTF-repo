"""工具链自动就绪器：检测 Burp(8080)/Chrome-CDP(9222)/Edge-CDP(9223)，
缺哪个就后台拉起锁定版 start-toolchain.ps1（Burp VBS + 双浏览器 + 8 外置扩展），
Chrome 起来后自动跑 CDP Extensions.loadUnpacked 注入扩展（Chrome 137+ 唯一正路）。
桌面工作流前置依赖（IDA/Ghidra/frida/node）一并预检：frida 缺失自动 pip 安装，
IDA/Ghidra 收费/大件只出人工清单。不阻塞执行线程，全部落审计事件（toolchain）。
"""
import socket
import subprocess
import threading
import time
from pathlib import Path

SCRIPT_PS1 = Path(r"E:\0.1_src_lookingup\STCS_Project\tencent\scripts\start-toolchain.ps1")
EXT_LOADER = Path(__file__).resolve().parent / "scripts" / "load_chrome_ext.js"
EXT_PATHS = [
    r"E:\0.1_src_lookingup\STCS_Project\tencent\browser-mcp-edge\1.3.4_0",
    r"E:\3.websafesoftware\FindSomething-master\FindSomething-master",
    r"E:\3.websafesoftware\SnowEyes-v0.3.0\dist",
    r"E:\3.websafesoftware\Phantom1.8.0",
    r"E:\3.websafesoftware\GodEyes-V0.2.0",
    r"E:\3.websafesoftware\Heimdallr\Heimdallr",
    r"E:\3.websafesoftware\VueCrack.V.1.3\VueCrack",
    r"E:\3.websafesoftware\RSC_Detector-master",
]
PORTS = {"burp:8080": 8080, "chrome-cdp:9222": 9222, "edge-cdp:9223": 9223}
CREATE_NO_WINDOW = 0x08000000


def _port_open(port, timeout=1):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _find_node():
    import shutil
    return shutil.which("node")


def toolchain_status():
    return {name: _port_open(port) for name, port in PORTS.items()}


def _desktop_preflight():
    """桌面工作流前置依赖预检：IDA/Ghidra（逆向）、frida（动态）、node（注入/桥）、yakit。

    复用 scripts/env_probe.py 的探测逻辑（单一事实源），不另造轮子。
    """
    import importlib.util
    here = Path(__file__).resolve().parent
    for candidate in (here / "scripts", here.parent / "scripts", here.parent.parent / "scripts"):
        if (candidate / "env_probe.py").is_file():
            script_dir = candidate
            break
    else:
        script_dir = here / "scripts"
    pre = {"ida": False, "ghidra": False, "frida": False, "node": False,
           "yakit": False, "frida_note": ""}
    try:
        spec = importlib.util.spec_from_file_location("cptf_env_probe", script_dir / "env_probe.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        status = module.probe()
        pre["ida"] = bool(status.get("ida", {}).get("available"))
        pre["ghidra"] = bool(status.get("ghidra", {}).get("available"))
        pre["frida"] = bool(status.get("frida", {}).get("available"))
        pre["frida_note"] = status.get("frida", {}).get("note", "")
        pre["node"] = bool(status.get("node", {}).get("available"))
        pre["yakit"] = bool(status.get("yakit", {}).get("available"))
    except Exception as exc:
        pre["error"] = str(exc)[:140]
    return pre


def _pip_install_frida_async(log):
    """frida 缺失时后台自动 pip 安装（frida + frida-tools），按候选 Python 逐个尝试。"""
    import os
    candidates = []
    for key in ("CPTF_FRIDA_PYTHON", "CPTF_PYTHON"):
        value = os.environ.get(key)
        if value:
            candidates.append(value)
    candidates += ["E:/Python3.11/python.exe", "E:/Python3.12/python.exe", "E:/Python3.13/python.exe"]

    def _worker():
        try:
            for py in candidates:
                if Path(py).is_file():
                    out = subprocess.run([py, "-m", "pip", "install", "-q", "frida", "frida-tools"],
                                         capture_output=True, text=True, timeout=600)
                    with open(log, "a", encoding="utf-8") as fh:
                        fh.write("\n[frida-install] " + py + " exit=" + str(out.returncode)
                                 + " " + (out.stdout or "")[-200:] + (out.stderr or "")[-200:])
                    if out.returncode == 0:
                        return
        except Exception as exc:
            try:
                with open(log, "a", encoding="utf-8") as fh:
                    fh.write("\n[frida-install-error] " + str(exc))
            except Exception:
                pass
    threading.Thread(target=_worker, daemon=True, name="cptf-frida-install").start()


def ensure_toolchain(session, run, enabled=True):
    """启动前工具链就绪（完全后台）：同步只做端口快检立即返回，
    预检/拉起/注入/取证事件全部在后台线程完成，不阻塞请求。"""
    from store import SessionLocal, append_event
    if not enabled:
        return {"skipped": "工具链自动拉起未启用"}
    offline = [name for name, port in PORTS.items() if not _port_open(port, timeout=0.4)]
    run_id = run.id
    workspace = Path(run.project.workspace_path or ".")

    def _worker():
        session = SessionLocal()
        try:
            run_obj = session.get(Run, run_id)
            if run_obj is None:
                return
            desktop = _desktop_preflight()
            desktop_missing = [key for key in ("ida", "ghidra", "frida") if not desktop.get(key)]
            offline_now = [name for name, port in PORTS.items() if not _port_open(port)]
            log_dir = Path(workspace) / "proofs"
            log_dir.mkdir(parents=True, exist_ok=True)
            log = log_dir / ("toolchain-" + time.strftime("%Y%m%d-%H%M%S") + ".log")
            note = "检测到离线节点，已后台拉起锁定工具链（Burp/Chrome+8扩展/Edge）"
            if "frida" in desktop_missing:
                note += "；frida 缺失已后台 pip 自动安装"
                _pip_install_frida_async(log)
            if "ida" in desktop_missing or "ghidra" in desktop_missing:
                note += "；IDA/Ghidra 缺失需手动安装（run_skill reverse_binary 依赖）"
            note += "；桌面三件套 host_recon/acl/exec 为内置工具随平台自启"
            if not offline_now and not desktop_missing:
                note = "8080/9222/9223 全部在线；桌面前置（IDA/Ghidra/frida/node）齐备"
            if offline_now and SCRIPT_PS1.is_file():
                try:
                    with open(log, "w", encoding="utf-8") as fh:
                        proc = subprocess.Popen(
                            ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT_PS1)],
                            stdout=fh, stderr=subprocess.STDOUT,
                            creationflags=CREATE_NO_WINDOW)
                        proc.wait(timeout=240)
                    if EXT_LOADER.is_file() and _port_open(9222):
                        node = _find_node()
                        if node:
                            out = subprocess.run([node, str(EXT_LOADER)] + EXT_PATHS,
                                                 capture_output=True, text=True, timeout=120)
                            with open(log, "a", encoding="utf-8") as fh:
                                fh.write("\n=== chrome ext inject ===\n" + (out.stdout or "") + (out.stderr or ""))
                except Exception as exc:
                    with open(log, "a", encoding="utf-8") as fh:
                        fh.write("\n[toolchain-error] " + str(exc))
            append_event(session, run_obj, "toolchain", "ensure", {
                "offline": offline_now, "script": str(SCRIPT_PS1), "log": str(log),
                "desktop": desktop, "desktop_missing": desktop_missing,
                "note": note}, allow_paused=True)
            session.commit()
        except Exception as exc:
            try:
                session.rollback()
            except Exception:
                pass
            try:
                from store import append_event as _ae
                run_obj = session.get(Run, run_id)
                if run_obj is not None:
                    _ae(session, run_obj, "toolchain", "ensure",
                        {"error": str(exc)[:140]}, allow_paused=True)
                    session.commit()
            except Exception:
                pass
        finally:
            session.close()

    threading.Thread(target=_worker, daemon=True, name="cptf-toolchain").start()
    return {"background": True, "offline_ports": offline,
            "note": "工具链预检/拉起已在后台执行，事件流将出现 toolchain 记录"}
