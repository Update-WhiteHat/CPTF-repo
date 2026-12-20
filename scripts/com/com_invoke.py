"""COM 本地服务接口调用探针（授权本地组件的判别性验证）。

用法（由 CPTF run_skill 调起）：
  com_invoke.py <clsid> <iid> <method_index> [--arg STR] [--wait SECONDS]

流程：
  1) 当前位数客户端直接 CoCreateInstance（windll 手动查 hr，不让 HRESULT 变成异常）
  2) 失败且本机 64 位 → 自动降级：SysWOW64 32 位 PowerShell 重跑同一探针
     （32 位组件的自定义接口没有跨位数代理存根，64 位客户端会得到 E_NOINTERFACE）
  3) 前后进程快照差集 = 「服务拉起新进程」的判别证据
  4) stdout 输出 JSON；降级成功时合并 32 位结果并标注 client_bitness=32

边界：method_index 必须 >= 3（0-2 是 IUnknown）；本探针只做判别性验证，
不构造攻击载荷；--arg 由调用方给定，先用无害探针（如拉起 whoami/notepad）。
"""
import argparse
import ctypes
import json
import os
import struct
import subprocess
import sys
import time
from ctypes import POINTER, byref, c_void_p, c_wchar_p
from ctypes import wintypes
from pathlib import Path

CLSCTX_LOCAL_SERVER = 0x4
CLSCTX_ALL = 0x17
COINIT_APARTMENTTHREADED = 0x2
RPC_E_CHANGED_MODE = 0x80010106
ole32 = ctypes.windll.ole32
kernel32 = ctypes.windll.kernel32

PS32 = Path(r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe")
PS32_SCRIPT = Path(__file__).resolve().parent / "com_invoke32.ps1"


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]


def guid_from_str(text):
    g = GUID()
    hr = ole32.CLSIDFromString(c_wchar_p(str(text).strip()), byref(g))
    if hr & 0x80000000:
        raise ValueError(f"GUID 解析失败：{text} (hr=0x{hr & 0xFFFFFFFF:08X})")
    return g


def snapshot():
    TH32CS_SNAPPROCESS = 0x2
    INVALID = ctypes.c_void_p(-1).value

    class PE32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_void_p),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    procs = {}
    if snap and snap != INVALID:
        entry = PE32W()
        entry.dwSize = ctypes.sizeof(PE32W)
        ok = kernel32.Process32FirstW(snap, byref(entry))
        while ok:
            procs[int(entry.th32ProcessID)] = str(entry.szExeFile)
            ok = kernel32.Process32NextW(snap, byref(entry))
        kernel32.CloseHandle(snap)
    return procs


def run_native(clsid_s, iid_s, method_index, arg, wait):
    """当前位数客户端的直接调用。返回结果 dict（不抛 HRESULT 异常）。"""
    result = {"clsid": clsid_s, "iid": iid_s, "method_index": method_index,
              "arg": str(arg)[:200], "client_bitness": struct.calcsize("P") * 8}
    if method_index < 3:
        result.update({"ok": False, "error": "method_index 必须 >=3（0-2 是 IUnknown）"})
        return result

    before = snapshot()
    hr = ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
    if hr & 0x80000000 and (hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
        result.update({"ok": False, "error": f"CoInitializeEx hr=0x{hr & 0xFFFFFFFF:08X}"})
        return result

    try:
        clsid = guid_from_str(clsid_s)
        iid = guid_from_str(iid_s)
        ppv = c_void_p()
        hr = ole32.CoCreateInstance(byref(clsid), None, CLSCTX_LOCAL_SERVER, byref(iid), byref(ppv))
        if hr & 0x80000000:
            result["cocreate_localserver_hr"] = f"0x{hr & 0xFFFFFFFF:08X}"
            ppv = c_void_p()
            hr = ole32.CoCreateInstance(byref(clsid), None, CLSCTX_ALL, byref(iid), byref(ppv))
        if hr & 0x80000000:
            result.update({"ok": False,
                           "error": (f"CoCreateInstance hr=0x{hr & 0xFFFFFFFF:08X}"
                                     "（跨位数组件无代理存根时属预期；平台将尝试 32 位客户端降级）")})
            return result
        result["instance_ok"] = True

        vtbl = ctypes.cast(ctypes.cast(ppv, POINTER(c_void_p)).contents, POINTER(c_void_p))
        fn_addr = vtbl[method_index]
        if not fn_addr:
            result.update({"ok": False, "error": "vtable 槽位为空（接口布局与方法序号不匹配）"})
            return result
        proto = ctypes.WINFUNCTYPE(ctypes.HRESULT, c_void_p, c_wchar_p)
        fn = proto(fn_addr)
        t0 = time.time()
        try:
            hr = fn(ppv, arg)
            result["call_hr"] = f"0x{hr & 0xFFFFFFFF:08X}"
            result["call_ok"] = not (hr & 0x80000000)
        except OSError as exc:
            result["call_ok"] = False
            result["call_error"] = str(exc)[:160]
        result["call_seconds"] = round(time.time() - t0, 2)

        try:
            release = ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(vtbl[2])
            result["released"] = bool(release(ppv))
        except Exception:
            pass
    except (ValueError, OSError) as exc:
        result.update({"ok": False, "error": str(exc)[:200]})
        return result
    finally:
        try:
            ole32.CoUninitialize()
        except Exception:
            pass

    time.sleep(max(0, wait))
    after = snapshot()
    new = [{"pid": pid, "name": name} for pid, name in sorted(after.items()) if pid not in before]
    result["new_processes"] = new
    result["proof_hint"] = ("观察到新进程：把本 JSON 保存为 proof 文件后用 proof: 路径引用。"
                            if new else "未观察到新进程：可能方法未执行成功、参数未被接受，或该方法不拉起进程。")
    result["ok"] = bool(result.get("call_ok")) or bool(new)
    return result


def run_downgraded(clsid_s, iid_s, method_index, arg, wait, params="", env_str="", pid=0, flags=0):
    """32 位 PowerShell 客户端降级调用（64 位客户端拿到 E_NOINTERFACE 时的通路）。

    签名对齐 Create*Process：(DWORD pid, BSTR exe, BSTR params, BSTR env, DWORD flags)。
    pid=0 时由 32 位探针替换为 explorer PID。
    """
    if not (PS32.exists() and PS32_SCRIPT.exists()):
        return {"ok": False, "error": "32 位客户端不可用（SysWOW64 PowerShell 或探针脚本缺失）",
                "client_bitness": 32, "downgraded": False}
    cmd = [str(PS32), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-File", str(PS32_SCRIPT),
           "-Clsid", str(clsid_s), "-Iid", str(iid_s),
           "-MethodIndex", str(int(method_index)),
           "-Arg", str(arg), "-Params", str(params), "-EnvStr", str(env_str),
           "-ProcessId", str(int(pid)), "-Flags", str(int(flags)),
           "-Wait", str(max(1, int(wait) + 2))]
    env = {"SystemRoot": r"C:\Windows", "windir": r"C:\Windows",
           "COMPUTERNAME": "CPTF",
           "PATH": r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem",
           # Add-Type 要往 TEMP 写 C# 源文件：必须用户可写（系统目录会报"未找到源文件"）
           "TEMP": os.environ.get("TEMP") or os.path.join(os.environ.get("USERPROFILE", "."), "AppData", "Local", "Temp"),
           "TMP": os.environ.get("TEMP") or os.path.join(os.environ.get("USERPROFILE", "."), "AppData", "Local", "Temp")}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=max(60, int(wait) * 3 + 60), env=env)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "32 位降级调用超时", "client_bitness": 32, "downgraded": True}
    out = (proc.stdout or "").strip()
    try:
        data = json.loads(out[out.index("{"):])
    except Exception:
        return {"ok": False, "downgraded": True, "client_bitness": 32,
                "error": "32 位客户端输出无法解析",
                "stdout_tail": out[-500:], "stderr_tail": (proc.stderr or "")[-500:]}
    data["downgraded"] = True
    spawned = data.get("spawned_processes") or []
    data["proof_hint"] = ("观察到探针进程：把本 JSON 保存为 proof 文件后用 proof: 路径引用。"
                          if spawned or data.get("call_ok") else data.get("proof_hint", ""))
    data["ok"] = bool(data.get("call_ok")) or bool(spawned)
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("clsid")
    ap.add_argument("iid")
    ap.add_argument("method_index", type=int)
    ap.add_argument("--arg", default="")
    ap.add_argument("--params", default="")
    ap.add_argument("--env", dest="env_str", default="")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--flags", type=int, default=0)
    ap.add_argument("--wait", type=int, default=3)
    args = ap.parse_args()

    # 64 位客户端即使 CoCreateInstance 成功，自定义 vtable 布局也与 32 位 LocalServer
    # 不一致（会 AV）。Create*Process 一律走 SysWOW64 32 位五参数探针。
    if struct.calcsize("P") * 8 == 64:
        down = run_downgraded(args.clsid, args.iid, args.method_index, args.arg, args.wait,
                              params=args.params, env_str=args.env_str, pid=args.pid, flags=args.flags)
        print(json.dumps(down, ensure_ascii=False, indent=1))
        return 0 if down.get("ok") else 1
    result = run_native(args.clsid, args.iid, args.method_index, args.arg, args.wait)
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
