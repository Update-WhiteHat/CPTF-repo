"""探途 桌面启动器：原生 WebView 窗口（非浏览器，不占 Chrome/CDP）。

为什么不走浏览器：agent 要用 CDP(9222) 驱动测试浏览器做漏洞验证；如果平台 UI 也开在
你日常的 Chrome 里，容易和 agent 的调试浏览器抢/串连接。pywebview 用系统原生 WebView
（Win=Edge WebView2，mac=WKWebView），和 Chrome 完全隔离。

数据可写：打包成单文件后包体只读，这里把数据根指到用户数据目录（Win=%APPDATA%\\探途，
mac=~/Library/Application Support/探途），DB/密钥/报告/工作区/附件都落那里。
"""
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path


def _edition() -> str:
    """版本形态：online（生产）/ offline（隔离离线包）。

    隔离策略（用户要求：offline 与 online 生产包必须隔离）：
      · offline 用独立数据目录（CPTF-offline），库/密钥/工作区/日志互不可见
      · offline 声明环境变量 CPTF_EDITION=offline，`/api/settings` 里可读
      · 两者可同时安装、同时运行，互不覆盖数据
    """
    if os.environ.get("CPTF_EDITION", "").strip().lower() == "offline":
        return "offline"
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent.name.lower()
        if "offline" in exe_dir:
            return "offline"
    return "online"


def _user_data_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = str(Path.home() / "Library" / "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    name = "CPTF-offline" if _edition() == "offline" else "CPTF"
    return Path(base) / name


def _prepend_mac_tool_paths():
    if sys.platform != "darwin":
        return
    home = Path.home()
    extra = [
        home / ".local" / "bin",
        home / ".local" / "node" / "bin",
        home / "Library" / "Application Support" / "CPTF" / "toolchains" / "bin",
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
    ]
    current = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    added = [str(p) for p in extra if p.is_dir()]
    os.environ["PATH"] = os.pathsep.join(list(dict.fromkeys(added + current)))


def _bootstrap_env():
    """在 import main 之前把路径环境变量设好——打包态指向用户目录与包内前端。"""
    _prepend_mac_tool_paths()
    frozen = getattr(sys, "frozen", False)
    if frozen:
        data = _user_data_dir()
        data.mkdir(parents=True, exist_ok=True)
        os.environ.setdefault("CPTF_DATA_DIR", str(data))
        os.environ.setdefault("CPTF_AGGREGATOR_DB", str(data / "aggregator.db"))
        os.environ.setdefault("CPTF_AGGREGATOR_SECRETS", str(data / "secrets.json"))
        # 传统客户端布局：顶层分类文件夹（frontend/scripts/mcp-servers）优先，
        # 其次 _internal（PyInstaller onedir 的 contents 目录）。
        exe_dir = Path(sys.executable).resolve().parent
        bundle = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
        for name, env_key in (("frontend", "CPTF_FRONTEND_DIR"), ("scripts", "CPTF_SCRIPTS_DIR"),
                              ("mcp-servers", "CPTF_MCP_DIR")):
            for base in (exe_dir, bundle):
                cand = base / name
                if cand.is_dir():
                    os.environ.setdefault(env_key, str(cand))
                    break
    # 让 import main 能找到同目录模块
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    # 热更新必须在 import main 之前挂上：store/engine/tools 一旦从 PYZ 加载，
    # 再改 sys.path 也救不回来。前端目录同样在这里抢优先级。
    os.environ["CPTF_RUNTIME_MAJOR"] = "3"
    import protected_release
    if frozen and getattr(sys, "_cptf_isolate_update_state", False) is True:
        protected_release.verify_baseline_frontend(sys._MEIPASS, getattr(sys, "_cptf_frontend_baseline", None))
    try:
        import hotupdate as _hot
    except Exception:
        if (protected_release.is_protected_release()
                or (frozen and (hasattr(sys, "_cptf_native_update_root")
                    or os.path.lexists(Path(getattr(sys, "_MEIPASS", "")) / "native-update-baseline.json")))):
            raise
        protected_release.verify_protected_release()
        return None  # 非保护态仍允许缺失可选热更新模块。
    if _hot.is_protected_runtime():
        # 包内 baseline-only PathFinder 校验不能选择合法 signed native。
        # 必须先装精确 meta_path finder，再校验 actual origins，且在 main/core 前。
        import native_updates
        updates = _hot.updates_root()
        # Reject same-major unsigned pointers; preserve/ignore prior 2.x state.
        _hot.current()
        profile = native_updates.bootstrap_updates(updates)
        native_updates.verify_runtime_protected_release(updates)
        _hot._bind_signed_boot(profile)
        # 幂等资源选择：不再 bootstrap，不复制资源，不导入 main/core。
        return _hot.install_to_path(expected_major=3)
    protected_release.verify_protected_release()
    try:
        return _hot.install_to_path(expected_major=3)
    except Exception:
        pass


def _window_title(single_run: int = 0, *, version: str) -> str:
    """窗口标题带形态与版本：offline 与 online 可能同时开着，
    任务栏/Alt-Tab 里必须一眼分清，否则容易在离线包上操作正式服的库。"""
    tag = "OFFLINE" if _edition() == "offline" else "ONLINE"
    base = f"探途 · {tag} · 探寻归途，前路一片坦途~ v{version}"
    return f"{base} · run {single_run}" if single_run else base


def _port_file():
    try:
        return _user_data_dir() / "port.txt"
    except Exception:
        return None


def _remembered_port() -> int:
    """上次用的端口。外部看门狗/脚本按端口找平台，随机端口会让它们失联。"""
    path = _port_file()
    try:
        return int(path.read_text(encoding="utf-8").strip()) if path else 0
    except (OSError, ValueError, AttributeError):
        return 0


def _free_port() -> int:
    # 先复用上次端口（稳定可发现）；被占用再退回随机空闲端口
    last = _remembered_port()
    if last:
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", last))
            return last
        except OSError:
            pass
        finally:
            probe.close()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_ready(port: int, timeout: float = 25) -> bool:
    # 探 /api/license/ready 而不是 /api/settings：用户版未激活时门禁会拦下
    # settings，但窗口仍需能打开到激活页。
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/license/ready", timeout=1)
            return True
        except Exception:
            time.sleep(0.3)
    return False


def _install_crash_log():
    """窗口态没有控制台：把未捕获异常落到用户数据目录 + 结构化 syslog。

    双重保障：crash.log 是纯文本兜底（syslog 本身挂了也能看），
    syslog 给前端「系统日志」栏目提供可查询记录。
    """
    import traceback

    log_path = _user_data_dir() / "crash.log"

    def hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)
            return
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(time.strftime("\n===== %Y-%m-%d %H:%M:%S =====\n"))
                traceback.print_exception(exc_type, exc, tb, file=handle)
        except Exception:
            pass
        # 结构化记录（供前端栏目查询）
        try:
            import syslog as syslog_mod
            syslog_mod.log("crash", "crash", f"未捕获异常：{exc_type.__name__}",
                           detail=str(exc)[:500])
        except Exception:
            pass
        try:
            print("".join(traceback.format_exception(exc_type, exc, tb)),
                  file=sys.stderr, flush=True)
        except Exception:
            pass

    sys.excepthook = hook
    threading.excepthook = lambda args: hook(args.exc_type, args.exc_value, args.exc_traceback)


def _patch_streams():
    """窗口态 sys.stdout/stderr 是 None：uvicorn 配 logging 时会调 .isatty() 直接崩。
    这里把它们接到用户数据目录的 app.log，既修崩溃，又留下可查的运行日志。"""
    if sys.stdout is not None and sys.stderr is not None:
        return
    log_path = _user_data_dir() / "app.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        stream = open(log_path, "a", encoding="utf-8", buffering=1)
    except OSError:
        import io
        stream = io.StringIO()
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def main():
    _install_crash_log()
    _patch_streams()
    _bootstrap_env()
    # 结构化系统日志：记录窗口进程的起停，前端栏目可查
    try:
        import syslog as syslog_mod
        syslog_mod.install_hooks("desktop-window")
        _observe = next((a for a in sys.argv[1:] if a.startswith("--observe-single=")), "")
        syslog_mod.startup_banner("desktop-window", {"run": _observe.split("=")[-1] if _observe else ""})
    except Exception:
        pass
    import uvicorn
    import main as backend  # FastAPI app = backend.app
    import hotupdate
    if hotupdate.is_protected_runtime():
        import importlib
        import protected_release
        import native_updates
        # Real imports, not find_spec-only readiness. The exact finder was
        # installed before main, and no target/model function is called here.
        for module_name in protected_release.CORE_MODULES:
            importlib.import_module(module_name)
        native_updates.verify_runtime_protected_release(hotupdate.updates_root())

    port = _free_port()
    # 端口落盘：外部脚本/看门狗用 %APPDATA%/CPTF/port.txt 找平台，别再靠猜
    try:
        path = _port_file()
        if path is not None:
            path.write_text(str(port), encoding="utf-8")
    except OSError:
        pass
    # Desktop serves the WebView directly; there is no trusted HTTP proxy.
    config = uvicorn.Config(backend.app, host="127.0.0.1", port=port,
                            log_level="warning", proxy_headers=False)
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    if not _wait_ready(port):
        raise SystemExit("后端启动超时，请查看日志")

    single_run = 0
    win_pos = None
    for _arg in sys.argv[1:]:
        if _arg.startswith("--observe-single="):
            _val = _arg.split("=", 1)[1].strip()
            if _val.isdigit():
                single_run = int(_val)
        elif _arg.startswith("--pos="):
            try:
                _x, _y = _arg.split("=", 1)[1].split(",")
                win_pos = (int(_x), int(_y))
            except Exception:
                win_pos = None

    url = f"http://127.0.0.1:{port}/"
    if single_run:
        url = f"http://127.0.0.1:{port}/#/desktop/run/{single_run}"
    try:
        import webview
    except Exception:
        # pywebview 缺失时优雅降级：不崩溃，保持本地服务存活并给出指引。
        print("=" * 60)
        print("[探途] 未检测到 pywebview，已退回「本地服务模式」。")
        print(f"[探途] 平台已在后台运行：{url}")
        print("[探途] 装上原生窗口支持后即可脱离浏览器：")
        print("       pip install pywebview")
        print("[探途] 关闭本终端即退出服务。")
        print("=" * 60)
        try:
            while not server.should_exit:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        server.should_exit = True
        return

    # 默认窗口按 1080p + 125% 缩放取整，避免输入框被任务栏裁掉；可自由拉大

    class _AppApi:
        """JS → Python 桥：工作流独立窗口（pywebview 原生多窗口，不进浏览器）。"""

        def open_standalone(self, path):
            import webview as _wv
            target = url.rstrip("/") + "/" + (path or "").lstrip("/")
            _wv.create_window(f"{_window_title(version=backend.running_version())} · 工作区", target,
                              width=1280, height=860, min_size=(1060, 680))
            return {"opened": target}

        def quit(self):
            _request_quit()
            return {"ok": True}

        def reload(self):
            """桌面窗口没有浏览器 F5：右键菜单 / Ctrl+R 走这里重载前端。

            必须重载「当前页面」而不是启动时的首页——否则停在某个项目/任务上
            按刷新会被弹回首页，丢掉 #/kind/run/id 与查询参数。
            """
            current_url = ""
            try:
                value = window.evaluate_js("location.href")
                current_url = value if isinstance(value, str) else ""
            except Exception:
                current_url = ""
            try:
                window.load_url(current_url or url)
            except Exception:
                try:
                    window.evaluate_js("location.reload()")
                except Exception:
                    return {"ok": False}
            return {"ok": True}

    window = webview.create_window(
        _window_title(single_run, version=backend.running_version()),
        url, width=1320, height=820, min_size=(1060, 680),
        js_api=_AppApi(),
        x=win_pos[0] if win_pos else None,
        y=win_pos[1] if win_pos else None)
    hidden = {"value": False}
    quitting = {"value": False}

    def _minimize_to_tray_enabled():
        try:
            import urllib.request, json as _json
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/settings", timeout=2) as resp:
                data = _json.loads(resp.read().decode("utf-8", "replace"))
            return data.get("minimize_to_tray", True)
        except Exception:
            return True

    def _on_closing():
        # pywebview：handler 返回 False 才会取消关闭。Windows 点 × 默认进托盘；
        # macOS/Linux 无托盘实现，隐藏窗口后无法从 Dock/菜单栏恢复，直接退出。
        if sys.platform != "win32":
            return True
        if quitting["value"] or not _minimize_to_tray_enabled():
            return True
        try:
            window.hide()
            hidden["value"] = True
        except Exception:
            return True
        return False  # 取消关闭，进程留在托盘

    def _show_window():
        try:
            window.show()
            window.restore()
            hidden["value"] = False
        except Exception:
            pass

    def _request_quit():
        quitting["value"] = True
        try:
            window.destroy()
        except Exception:
            pass

    def _load_tray_icon(win32gui, win32con):
        """托盘用平台 icon.ico，找不到再退回系统默认图标。"""
        frozen = getattr(sys, "frozen", False)
        exe_dir = Path(sys.executable).resolve().parent if frozen else Path(__file__).resolve().parents[1]
        bundle = Path(getattr(sys, "_MEIPASS", exe_dir))
        frontend = Path(os.environ.get("CPTF_FRONTEND_DIR") or (exe_dir / "frontend"))
        candidates = [
            exe_dir / "icon.ico",
            bundle / "icon.ico",
            frontend / "assets" / "icon.ico",
            bundle / "frontend" / "assets" / "icon.ico",
            Path(__file__).resolve().parents[1] / "icon.ico",
        ]
        flags = win32con.LR_LOADFROMFILE | win32con.LR_DEFAULTSIZE
        for path in candidates:
            if not path.is_file():
                continue
            try:
                handle = win32gui.LoadImage(0, str(path), win32con.IMAGE_ICON, 0, 0, flags)
                if handle:
                    return handle
            except Exception:
                continue
        try:
            return win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
        except Exception:
            return 0

    def _tray_loop():
        if os.name != "nt":
            return
        try:
            import win32gui, win32con, win32api
        except Exception:
            return
        wc = win32gui.WNDCLASS()
        wc.lpfnWndProc = {win32con.WM_USER + 20: _on_tray, win32con.WM_DESTROY: lambda *_: 0}
        wc.lpszClassName = "探途Tray"
        wc.hInstance = win32api.GetModuleHandle(None)
        class_atom = win32gui.RegisterClass(wc)
        hwnd = win32gui.CreateWindow(class_atom, "探途Tray", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)
        hicon = _load_tray_icon(win32gui, win32con)
        if not hicon:
            return
        nid = (hwnd, 1, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP, win32con.WM_USER + 20, hicon, "探途 · 探寻归途，前路一片坦途~")
        win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
        win32gui.PumpMessages()

    def _on_tray(hwnd, msg, wparam, lparam):
        import win32con
        if lparam in (win32con.WM_LBUTTONDBLCLK, win32con.WM_LBUTTONUP):
            _show_window()
        elif lparam == win32con.WM_RBUTTONUP:
            _show_menu(hwnd)
        return True

    def _show_menu(hwnd):
        try:
            import win32gui, win32con, win32api
            menu = win32gui.CreatePopupMenu()
            win32gui.AppendMenu(menu, win32con.MF_STRING, 1001, "打开窗口")
            win32gui.AppendMenu(menu, win32con.MF_STRING, 1002, "退出 探途")
            pos = win32gui.GetCursorPos()
            win32gui.SetForegroundWindow(hwnd)
            cmd = win32gui.TrackPopupMenu(menu, win32con.TPM_RETURNCMD | win32con.TPM_RIGHTBUTTON, pos[0], pos[1], 0, hwnd, None)
            win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)
            if cmd == 1001:
                _show_window()
            elif cmd == 1002:
                _request_quit()
        except Exception:
            pass

    window.events.closing += _on_closing
    threading.Thread(target=_tray_loop, daemon=True, name="cptf-tray").start()

    def _autostart_run():
        """窗口起来后自动把本进程的 run 跑起来，不走外部后台调度器。

        这样每个可见窗口 = 一个真实在挖的执行体：用户能直接看到每步动作，
        关窗即停，资源只花在开着的窗口上。
        """
        import time as _t
        import urllib.request as _ur
        _t.sleep(2.0)
        for path, payload in (
                (f"/api/runs/{single_run}/auto-approve", {"enabled": True}),
                (f"/api/runs/{single_run}/auto",
                 {"enabled": True, "max_rounds": 80, "max_iters": 10, "max_tokens": 3000})):
            try:
                req = _ur.Request(f"http://127.0.0.1:{port}{path}",
                                  data=json.dumps(payload).encode(),
                                  headers={"Content-Type": "application/json"}, method="POST")
                _ur.urlopen(req, timeout=25).read()
            except Exception:
                pass

    if single_run:
        threading.Thread(target=_autostart_run, daemon=True,
                         name=f"cptf-autostart-{single_run}").start()

    webview.start()
    server.should_exit = True
    if sys.platform == "darwin":
        # WKWebView/AppKit may keep PyInstaller's macOS process alive after the
        # last window closes. Exit explicitly once the webview loop has returned.
        try:
            import os as _os
            _os._exit(0)
        except Exception:
            pass


if __name__ == "__main__":
    main()
