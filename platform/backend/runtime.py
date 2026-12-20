"""运行时解释器定位（打包态专用的小工具）。

背景：PyInstaller 单文件模式下 `sys.executable` 就是 CPTF.exe，
任何 `subprocess.run([sys.executable, "-c", ...])` 都会**再拉起一个平台实例**。
所以凡是"要用 Python 跑脚本/探模块"的地方，都必须先经过这里拿真实解释器。
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

_CACHE = {}


def candidates():
    """候选解释器，按优先级。"""
    out = []
    for key in ("CPTF_PYTHON", "CPTF_FRIDA_PYTHON"):
        value = os.environ.get(key)
        if value:
            out.append(value)
    if not getattr(sys, "frozen", False):
        out.append(sys.executable)
    out += ["E:/Python3.11/python.exe", "E:/Python3.12/python.exe", "E:/Python3.13/python.exe"]
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            out.append(found)
    return out


def is_real_python(path: str) -> bool:
    if not path or not Path(path).is_file():
        return False
    return not Path(path).name.lower().startswith("cptf")


def host_python(require: str = ""):
    """返回一个可用的 Python 解释器路径；require 指定需能 import 的模块（如 frida）。

    找不到返回 ""，调用方负责如实报"未就绪"，不允许伪造。
    """
    cache_key = f"py::{require}"
    if cache_key in _CACHE:
        return _CACHE[cache_key]
    seen = set()
    for python in candidates():
        if python in seen or not is_real_python(python):
            continue
        seen.add(python)
        if not require:
            _CACHE[cache_key] = python
            return python
        try:
            proc = subprocess.run([python, "-c", f"import {require}"],
                                  capture_output=True, timeout=25)
        except Exception:
            continue
        if proc.returncode == 0:
            _CACHE[cache_key] = python
            return python
    _CACHE[cache_key] = ""
    return ""
