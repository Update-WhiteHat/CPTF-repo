"""CPTF 安装向导（单文件 setup.exe，非 zip / 非 bat）。

功能：
  · UAC 提权安装（PyInstaller --uac-admin）
  · 自定义安装目录
  · 开机自启（HKCU Run）
  · 以管理员权限启动工具（AppCompatFlags Layers RUNASADMIN，解决 agent 执行命令权限不足）
  · 桌面 / 开始菜单快捷方式
  · 控制面板卸载登记 + 自带卸载程序（同一 exe 的 --uninstall 模式）
  · --silent 静默安装（自动化测试 / 批量部署）

用法：
  双击 → 图形向导
  CPTF-Setup.exe --silent --dir=<path> [--autostart] [--runasadmin] [--noshortcuts]
  CPTF-Uninstall.exe --uninstall   （安装目录内，由注册表调用）
"""
from __future__ import annotations

import os
import sys
import shutil
import subprocess
import threading
import traceback
from pathlib import Path

APP_NAME = "CPTF-Offline"
VERSION = "0.9.18"
PUBLISHER = "CPTF"
PAYLOAD = "CPTF-Offline"  # offline 主程序目录
README_NAME = "README.md"
LOG_NAME = "install.log"


def _bundle(name: str) -> Path:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return Path(base) / name


def _default_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "Programs" / APP_NAME


def _reg_set(root, path, name, value, kind="REG_SZ"):
    import winreg
    key = winreg.CreateKeyEx(root, path, 0, winreg.KEY_WRITE)
    winreg.SetValueEx(key, name, 0,
                      winreg.REG_SZ if kind == "REG_SZ" else winreg.REG_DWORD,
                      value)
    winreg.CloseKey(key)


def _reg_del(root, path, name=None):
    import winreg
    try:
        if name:
            key = winreg.OpenKey(root, path, 0, winreg.KEY_WRITE)
            winreg.DeleteValue(key, name)
            winreg.CloseKey(key)
        else:
            winreg.DeleteKey(root, path)
    except OSError:
        pass


def _shortcut(lnk: Path, target: Path, workdir: Path):
    """用系统 PowerShell COM 创建 .lnk（无第三方依赖）。"""
    ps = (
        f'$w=New-Object -ComObject WScript.Shell;'
        f'$s=$w.CreateShortcut("{lnk}");'
        f'$s.TargetPath="{target}";'
        f'$s.WorkingDirectory="{workdir}";'
        f'$s.Description="CPTF 工作流聚合平台";'
        f'$s.Save()'
    )
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                   capture_output=True, timeout=30)


def _writable(dest: Path) -> bool:
    """检测目标目录可写；装到 Program Files 等系统目录时按需 UAC 提权重启自身。"""
    try:
        dest.mkdir(parents=True, exist_ok=True)
        probe = dest / ".__cptf_write_probe__"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except (OSError, PermissionError):
        return False


def _elevate(args):
    """以管理员身份重启安装器（仅目标目录需要提权时）。"""
    import ctypes
    exe = sys.executable
    params = " ".join(f'"{a}"' for a in args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return int(rc) > 32


def install(dest: Path, autostart: bool, runasadmin: bool, shortcuts: bool,
            log, progress=lambda p, msg: None) -> dict:
    import winreg
    dest = Path(dest)
    if not _writable(dest):
        raise PermissionError(f"目录不可写，需要管理员权限：{dest}")
    progress(10, "正在解压主程序…")
    os.environ["CPTF_EDITION"] = "offline"   # 数据目录隔离到 CPTF-offline
    src = _bundle(PAYLOAD)
    if not src.is_dir():
        raise FileNotFoundError(f"安装包缺少 {PAYLOAD} 主程序目录：{src}")
    # 清理旧版 onefile 单文件残留（新版主程序在 CPTF\ 子目录）
    legacy = dest / "CPTF.exe"
    if legacy.is_file():
        try:
            legacy.unlink()
        except OSError:
            pass
    target_dir = dest / PAYLOAD
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
    shutil.copytree(src, target_dir)
    target = target_dir / "CPTF.exe"
    # README 随包放到安装根目录（部署/模块说明）
    readme = _bundle(README_NAME)
    if readme.is_file():
        shutil.copy2(readme, dest / README_NAME)
    # 卸载器 = 安装器自身副本（--uninstall 模式）
    # 体积与安装包一致，容易被误当安装包删掉：写个同目录标记文件说明身份。
    progress(55, "正在写入卸载程序…")
    uninstaller = dest / "CPTF-Uninstall.exe"
    try:
        shutil.copy2(sys.executable, uninstaller)
        try:
            (dest / "如何卸载.txt").write_text(
                "CPTF 卸载说明\r\n"
                "=================\r\n\r\n"
                "1) 双击同目录下的 CPTF-Uninstall.exe 即可卸载（它和安装包体积一样大，"
                "因为就是同一个程序，靠 --uninstall 参数进入卸载模式，不是安装包，不要删）。\r\n"
                "2) 也可以在 Windows「设置 → 应用 → 已安装的应用」里找到 CPTF 卸载。\r\n"
                "3) 卸载只删程序目录，数据目录 %APPDATA%\\CPTF 会保留（任务库/证据/报告）。\r\n"
                "   要彻底清干净，卸载后手动删除该目录。\r\n",
                encoding="utf-8-sig")
        except Exception:
            pass
    except Exception:
        uninstaller = None
    progress(70, "正在登记组件…")
    uninst_cmd = f'"{uninstaller} --uninstall"' if uninstaller else f'"{target}" --uninstall'
    un_key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\CPTF"
    for name, value in (("DisplayName", f"{APP_NAME} · 工作流聚合平台"),
                        ("DisplayVersion", VERSION), ("Publisher", PUBLISHER),
                        ("InstallLocation", str(dest)), ("UninstallString", uninst_cmd),
                        ("DisplayIcon", str(target)), ("NoModify", 1), ("NoRepair", 1)):
        _reg_set(winreg.HKEY_CURRENT_USER, un_key, name,
                 value, "REG_DWORD" if name in ("NoModify", "NoRepair") else "REG_SZ")
    # 开机自启
    run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
    if autostart:
        _reg_set(winreg.HKEY_CURRENT_USER, run_key, APP_NAME, f'"{target}"')
    else:
        _reg_del(winreg.HKEY_CURRENT_USER, run_key, APP_NAME)
    # 工具以管理员权限启动（agent 执行本机命令不再权限不够）
    layers = r"Software\Microsoft\Windows\CurrentVersion\AppCompatFlags\Layers"
    if runasadmin:
        _reg_set(winreg.HKEY_CURRENT_USER, layers, str(target), "RUNASADMIN")
    else:
        _reg_del(winreg.HKEY_CURRENT_USER, layers, str(target))
    progress(85, "正在创建快捷方式…")
    if shortcuts:
        desktop = Path(os.environ.get("USERPROFILE", "")) / "Desktop"
        startmenu = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        for folder in (desktop, startmenu):
            try:
                folder.mkdir(parents=True, exist_ok=True)
                _shortcut(folder / "CPTF.lnk", target, dest)
            except Exception as exc:
                log(f"快捷方式 {folder}: {exc}")
    progress(100, "安装完成")
    return {"target": str(target), "uninstaller": str(uninstaller) if uninstaller else None,
            "autostart": autostart, "runasadmin": runasadmin}


def uninstall(log) -> dict:
    import winreg
    removed = []
    # 从注册表读安装位置
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Uninstall\CPTF")
        dest = Path(winreg.QueryValueEx(key, "InstallLocation")[0])
        winreg.CloseKey(key)
    except OSError:
        dest = _default_dir()
    _reg_del(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\CPTF")
    _reg_del(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", APP_NAME)
    if dest.exists():
        _reg_del(winreg.HKEY_CURRENT_USER,
                 r"Software\Microsoft\Windows\CurrentVersion\AppCompatFlags\Layers", str(dest / PAYLOAD))
    for folder in (Path(os.environ.get("USERPROFILE", "")) / "Desktop",
                   Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"):
        lnk = folder / "CPTF.lnk"
        if lnk.exists():
            lnk.unlink()
            removed.append(str(lnk))
    # 主程序目录与卸载器、说明文件（数据目录 %APPDATA%\CPTF 保留）
    for name in (PAYLOAD, "CPTF-Uninstall.exe", README_NAME, "如何卸载.txt"):
        f = dest / name
        if f.exists():
            try:
                if f.is_dir():
                    shutil.rmtree(f, ignore_errors=True)
                else:
                    f.unlink()
                removed.append(str(f))
            except Exception as exc:
                log(f"删 {f}: {exc}")
    return {"removed": removed, "data_kept": os.path.join(os.environ.get("APPDATA", ""), "CPTF")}


def _silent(args):
    dest = _default_dir()
    autostart = "--autostart" in args
    runasadmin = "--norunasadmin" not in args  # 默认开启（--runasadmin 显式开启也生效）
    shortcuts = "--noshortcuts" not in args
    for a in args:
        if a.startswith("--dir="):
            dest = Path(a[6:].strip('"'))
    log_path = Path(os.environ.get("TEMP", ".")) / "cptf-setup-silent.log"
    def log(msg):
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(str(msg) + "\n")
    try:
        result = install(dest, autostart, runasadmin, shortcuts, log)
        log("OK " + repr(result))
        print("OK " + repr(result))
        return 0
    except Exception:
        log(traceback.format_exc())
        print(traceback.format_exc(), file=sys.stderr)
        return 1


class Wizard:
    """两页式安装向导（tkinter，纯标准库）。"""

    def __init__(self):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.root = tk.Tk()
        self.root.title(f"CPTF {VERSION} 安装程序")
        self.root.geometry("620x420")
        self.root.resizable(False, False)
        self.dir_var = tk.StringVar(value=str(_default_dir()))
        self.auto_var = tk.BooleanVar(value=False)
        self.admin_var = tk.BooleanVar(value=True)
        self.shortcut_var = tk.BooleanVar(value=True)
        self.launch_var = tk.BooleanVar(value=False)
        self.page = 0
        self.dest = None
        self._build()

    def _build(self):
        tk, ttk = self.tk, self.ttk
        self.frame = ttk.Frame(self.root, padding=18)
        self.frame.pack(fill="both", expand=True)
        self._page_options()

    def _clear(self):
        for w in self.frame.winfo_children():
            w.destroy()

    def _header(self, title):
        ttk = self.ttk
        ttk.Label(self.frame, text=title, font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w")
        ttk.Separator(self.frame).pack(fill="x", pady=10)

    def _page_options(self):
        tk, ttk = self.tk, self.ttk
        self._clear()
        self._header(f"安装 CPTF {VERSION} · 工作流聚合平台")
        ttk.Label(self.frame, text="安装目录：").pack(anchor="w")
        row = ttk.Frame(self.frame)
        row.pack(fill="x", pady=(4, 10))
        ttk.Entry(row, textvariable=self.dir_var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="浏览…", command=self._browse).pack(side="right", padx=(6, 0))
        ttk.Checkbutton(self.frame, text="开机自动启动 CPTF", variable=self.auto_var).pack(anchor="w", pady=2)
        ttk.Checkbutton(self.frame, text="以管理员权限启动工具（推荐：agent 执行本机命令需要）",
                        variable=self.admin_var).pack(anchor="w", pady=2)
        ttk.Checkbutton(self.frame, text="创建桌面与开始菜单快捷方式",
                        variable=self.shortcut_var).pack(anchor="w", pady=2)
        ttk.Label(self.frame, text="提示：安装过程会请求一次管理员权限（UAC）。",
                  foreground="#667085").pack(anchor="w", pady=(14, 0))
        self.status = ttk.Label(self.frame, text="", foreground="#0b6bcb")
        self.status.pack(anchor="w", pady=(8, 0))
        self.progress = ttk.Progressbar(self.frame, maximum=100)
        self.progress.pack(fill="x", pady=(4, 0))
        btns = ttk.Frame(self.frame)
        btns.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Button(btns, text="取消", command=self.root.destroy).pack(side="right")
        self.install_btn = ttk.Button(btns, text="安装", command=self._do_install)
        self.install_btn.pack(side="right", padx=(0, 8))

    def _browse(self):
        from tkinter import filedialog
        d = filedialog.askdirectory(initialdir=self.dir_var.get() or "C:/")
        if d:
            self.dir_var.set(str(Path(d) / "CPTF") if Path(d).name != "CPTF" else d)

    def _do_install(self):
        self.dest = Path(self.dir_var.get().strip())
        if not self.dest:
            self.status.config(text="请选择安装目录")
            return
        self.install_btn.config(state="disabled")
        def work():
            log_path = self.dest / LOG_NAME
            def log(msg):
                try:
                    with open(log_path, "a", encoding="utf-8") as f:
                        f.write(str(msg) + "\n")
                except Exception:
                    pass
            try:
                install(self.dest, self.auto_var.get(), self.admin_var.get(),
                        self.shortcut_var.get(), log,
                        lambda p, m: self.root.after(0, self._tick, p, m))
                self.root.after(0, self._page_done)
            except Exception as exc:
                log(traceback.format_exc())
                self.root.after(0, lambda: self.status.config(text=f"安装失败：{exc}"))
                self.root.after(0, lambda: self.install_btn.config(state="normal"))
        threading.Thread(target=work, daemon=True).start()

    def _tick(self, p, msg):
        # 页面切换会销毁控件：守卫避免任何时序下的 TclError
        try:
            if self.progress.winfo_exists():
                self.progress["value"] = p
            if self.status.winfo_exists():
                self.status.config(text=msg)
        except Exception:
            pass

    def _page_done(self):
        ttk = self.ttk
        self._clear()
        self._header("安装完成")
        ttk.Label(self.frame, text=f"CPTF {VERSION} 已安装到：\n{self.dest}").pack(anchor="w", pady=8)
        ttk.Label(self.frame, text=("已设置：开机自启 · 工具以管理员权限启动（下次启动生效）"
                  if self.admin_var.get() else "")).pack(anchor="w")
        ttk.Checkbutton(self.frame, text="立即启动 CPTF", variable=self.launch_var).pack(anchor="w", pady=10)
        ttk.Button(self.frame, text="完成", command=self._finish).pack(side="bottom", anchor="e")

    def _finish(self):
        if self.launch_var.get():
            try:
                subprocess.Popen([str(self.dest / PAYLOAD)], shell=True)
            except Exception:
                pass
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():
    args = sys.argv[1:]
    if "--uninstall" in args and "--from-temp" not in args             and Path(sys.executable).name.lower() == "cptf-uninstall.exe":
        # 正在运行的卸载器无法删除自身：复制到 TEMP，由副本执行卸载
        tmp = Path(os.environ.get("TEMP", ".")) / "CPTF-Uninstall-tmp.exe"
        try:
            shutil.copy2(sys.executable, tmp)
            subprocess.Popen([str(tmp), "--uninstall", "--from-temp"])
            return 0
        except Exception:
            pass  # 复制失败则原地卸载（自身文件保留，其余清理）
    if "--uninstall" in args:
        def log(m): print(m)
        print(repr(uninstall(log)))
        return 0
    if "--silent" in args:
        return _silent(args)
    Wizard().run()
    return 0


def _guarded_main():
    try:
        return main()
    except Exception:
        msg = traceback.format_exc()
        try:
            log = Path(os.environ.get("TEMP", ".")) / "cptf-setup-error.log"
            log.write_text(msg, encoding="utf-8")
        except Exception:
            pass
        try:
            import tkinter.messagebox as mb
            mb.showerror("CPTF 安装程序", "安装过程发生错误，详情已写入 %TEMP%/cptf-setup-error.log" + chr(10) + msg[-800:])
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(_guarded_main())
