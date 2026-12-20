#!/usr/bin/env python3
# ============================================================
# CPTF 屏幕取证（v1.1）— 纯 ctypes，零依赖，打包态可用
#
# 为什么不用第三方：打包态不装 Pillow；PowerShell 的 Add-Type 在部分环境会被安全策略拦。
# ctypes 直接调 GDI32 最稳，PNG 用 zlib 手写（无外部依赖）。
#
# 用法:
#   python screenshot.py --out shot.png                 # 全屏
#   python screenshot.py --out shot.png --title "Burp"  # 指定窗口（找不到则回落全屏）
# 输出: 一行 JSON {"ok":true,...,"source":"screen|window"}
# ============================================================
import argparse
import json
import struct
import sys
import zlib
from ctypes import (POINTER, Structure, WINFUNCTYPE, byref, c_int, c_uint, c_void_p,
                    create_unicode_buffer, windll, wintypes as w)


class BITMAPINFOHEADER(Structure):
    _fields_ = [("biSize", c_uint), ("biWidth", c_int), ("biHeight", c_int),
                ("biPlanes", w.WORD), ("biBitCount", w.WORD),
                ("biCompression", c_uint), ("biSizeImage", c_uint),
                ("biXPelsPerMeter", c_int), ("biYPelsPerMeter", c_int),
                ("biClrUsed", c_uint), ("biClrImportant", c_uint)]


class BITMAPINFO(Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", w.DWORD * 3)]


class RECT(Structure):
    _fields_ = [("left", w.LONG), ("top", w.LONG), ("right", w.LONG), ("bottom", w.LONG)]


def _bind():
    user32, gdi32 = windll.user32, windll.gdi32
    user32.FindWindowW.restype = w.HWND
    user32.FindWindowW.argtypes = [w.LPCWSTR, w.LPCWSTR]
    user32.GetWindowTextLengthW.argtypes = [w.HWND]
    user32.GetWindowTextLengthW.restype = c_int
    user32.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, c_int]
    user32.EnumWindows.argtypes = [c_void_p, w.LPARAM]
    user32.IsWindowVisible.argtypes = [w.HWND]
    user32.IsWindowVisible.restype = w.BOOL
    user32.GetWindowRect.argtypes = [w.HWND, POINTER(RECT)]
    user32.ShowWindow.argtypes = [w.HWND, c_int]
    user32.SetForegroundWindow.argtypes = [w.HWND]
    user32.GetDC.argtypes = [w.HWND]
    user32.GetDC.restype = w.HDC
    user32.ReleaseDC.argtypes = [w.HWND, w.HDC]
    user32.GetSystemMetrics.argtypes = [c_int]
    user32.GetSystemMetrics.restype = c_int
    user32.SetProcessDPIAware()
    gdi32.CreateCompatibleDC.argtypes = [w.HDC]
    gdi32.CreateCompatibleDC.restype = w.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [w.HDC, c_int, c_int]
    gdi32.CreateCompatibleBitmap.restype = w.HBITMAP
    gdi32.SelectObject.argtypes = [w.HDC, w.HGDIOBJ]
    gdi32.BitBlt.argtypes = [w.HDC, c_int, c_int, c_int, c_int, w.HDC, c_int, c_int, w.DWORD]
    gdi32.GetDIBits.argtypes = [w.HDC, w.HBITMAP, c_uint, c_uint, c_void_p,
                                POINTER(BITMAPINFO), c_uint]
    gdi32.DeleteObject.argtypes = [w.HGDIOBJ]
    gdi32.DeleteDC.argtypes = [w.HDC]
    return user32, gdi32


def _find_window(user32, title: str):
    """按标题找**可见且够大**的窗口。

    坑：Electron/WebView 应用常带 1x1 的隐藏辅助窗口，标题还一样；
    只按标题取第一个会截到 1x1 空白图，所以按面积挑最大的。
    """
    candidates = []
    exact = user32.FindWindowW(None, title) != 0
    proc_type = WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

    def callback(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if not length:
                return True
            buffer = create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buffer, length + 1)
            text = (buffer.value or "").lower()
            # 先按精确标题命中；没有精确的才退化为包含匹配（避免截到路径里带关键字的资源管理器）
            if exact and text != title.lower():
                return True
            if not exact and title.lower() not in text:
                return True
            rect = RECT()
            user32.GetWindowRect(hwnd, byref(rect))
            area = max(0, rect.right - rect.left) * max(0, rect.bottom - rect.top)
            if area >= 200 * 150:
                candidates.append((area, hwnd))
        except Exception:
            pass
        return True

    user32.EnumWindows(proc_type(callback), 0)
    if not candidates:
        return 0
    candidates.sort(reverse=True)
    return candidates[0][1]


def _png(width, height, bgra):
    rows = bytearray()
    stride = width * 4
    for y in range(height):
        line = bgra[y * stride:(y + 1) * stride]
        rows.append(0)
        for x in range(0, stride, 4):
            rows += bytes((line[x + 2], line[x + 1], line[x]))

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(rows), 6))
            + chunk(b"IEND", b""))


def _capture_macos(out_path: str):
    """mac 用系统 screencapture（免权限弹窗以外的依赖；-x 关掉快门声）。"""
    import subprocess
    try:
        subprocess.run(["screencapture", "-x", out_path], check=True, timeout=20)
    except Exception as exc:
        raise RuntimeError(f"screencapture 失败：{exc}") from exc
    from struct import unpack
    with open(out_path, "rb") as handle:
        head = handle.read(33)
    if len(head) < 24 or not head.startswith(bytes([137]) + b"PNG"):
        return {"ok": True, "path": out_path, "width": 0, "height": 0, "source": "screen"}
    width, height = unpack(">II", head[16:24])
    return {"ok": True, "path": out_path, "width": width, "height": height, "source": "screen"}


def capture(out_path: str, title: str = ""):
    if sys.platform == "darwin":
        return _capture_macos(out_path)
    if sys.platform != "win32":
        raise RuntimeError(f"当前平台 {sys.platform} 不支持实屏截图（win=GDI / mac=screencapture）")
    user32, gdi32 = _bind()
    handle = _find_window(user32, title) if title else 0
    source = "screen"
    left = top = 0
    if handle:
        user32.ShowWindow(handle, 9)            # SW_RESTORE
        user32.SetForegroundWindow(handle)
        rect = RECT()
        user32.GetWindowRect(handle, byref(rect))
        width, height = rect.right - rect.left, rect.bottom - rect.top
        if width > 0 and height > 0:
            left, top, source = rect.left, rect.top, "window"
        else:
            width = height = 0
    else:
        width = height = 0
    if source == "screen":
        width, height = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
    if width <= 0 or height <= 0:
        raise RuntimeError("截图区域无效（窗口可能已最小化）")

    screen_dc = user32.GetDC(None)
    memory_dc = gdi32.CreateCompatibleDC(screen_dc)
    bitmap = gdi32.CreateCompatibleBitmap(screen_dc, width, height)
    gdi32.SelectObject(memory_dc, bitmap)
    gdi32.BitBlt(memory_dc, 0, 0, width, height, screen_dc, left, top, 0x00CC0020)

    header = BITMAPINFOHEADER()
    header.biSize = struct.calcsize("IiiHHIIiiII")
    header.biWidth = width
    header.biHeight = -height
    header.biPlanes = 1
    header.biBitCount = 32
    header.biCompression = 0
    info = BITMAPINFO()
    info.bmiHeader = header
    buffer = (c_uint * (width * height))()
    gdi32.GetDIBits(memory_dc, bitmap, 0, height, buffer, byref(info), 0)

    gdi32.DeleteObject(bitmap)
    gdi32.DeleteDC(memory_dc)
    user32.ReleaseDC(None, screen_dc)

    with open(out_path, "wb") as handle_out:
        handle_out.write(_png(width, height, bytes(buffer)))
    return {"ok": True, "path": out_path, "width": width, "height": height, "source": source}


def main():
    parser = argparse.ArgumentParser(description="CPTF 屏幕取证")
    parser.add_argument("--out", required=True)
    parser.add_argument("--title", default="")
    args = parser.parse_args()
    try:
        print(json.dumps(capture(args.out, args.title), ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
