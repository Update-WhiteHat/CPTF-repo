# IDAPython 无头批处理脚本（CPTF v1.5.0）
# 在 IDA 内部运行，不要在系统 Python 里跑：
#   ida64 -A -S"<本脚本路径>" <目标二进制>
# 输出路径由环境变量 CPTF_OUT 指定（JSON）。
# 产出: 导入/导出表、危险 sink 的 xref 调用点、目标函数反编译（Hex-Rays）
import os
import json

import idaapi
import idautils
import idc
import ida_funcs
import ida_name
import ida_xref

try:
    import ida_hexrays
    HAS_HEX = ida_hexrays.init_hexrays_plugin()
except Exception:
    HAS_HEX = False

OUT = os.environ.get("CPTF_OUT", "ida_audit.json")
# 重点 sink：命令执行 / 危险字符串 / 文件操作 / 加载库
SINKS = [
    "system", "popen", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "CreateProcessA", "CreateProcessW", "strcpy", "strcat", "sprintf",
    "gets", "memcpy", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
    "LoadLibraryExW", "CreateFileA", "CreateFileW", "fopen",
]


def collect_imports():
    imports = []
    nimps = idaapi.get_import_module_qty()
    for i in range(nimps):
        def cb(ea, name, ordinal):
            imports.append({"ea": hex(ea), "name": name or f"ord_{ordinal}"})
            return True
        idaapi.enum_import_names(i, cb)
    return imports


def find_sink_xrefs(imports):
    sink_addrs = {}
    for imp in imports:
        base = (imp["name"] or "").split("@")[0]
        if base in SINKS:
            sink_addrs[int(imp["ea"], 16)] = base
    hits = []
    for ea, name in sink_addrs.items():
        for xr in idautils.XrefsTo(ea):
            func = ida_funcs.get_func(xr.frm)
            caller = ida_name.get_name(func.start_ea) if func else "?"
            hits.append({
                "sink": name,
                "call_site": hex(xr.frm),
                "caller": caller,
                "caller_ea": hex(func.start_ea) if func else None,
            })
    return hits


def decompile_functions(names_or_eas, limit=40):
    """对 sink 调用者做 Hex-Rays 反编译，供 AI 精读 source->sink 数据流。"""
    if not HAS_HEX:
        return {"note": "Hex-Rays 不可用，退回反汇编模式"}
    out = {}
    for ea in names_or_eas[:limit]:
        try:
            cfunc = ida_hexrays.decompile(ea)
            out[hex(ea)] = str(cfunc)[:12000]
        except Exception as e:
            out[hex(ea)] = f"<decompile failed: {e}>"
    return out


def main():
    idaapi.auto_wait()
    imports = collect_imports()
    hits = find_sink_xrefs(imports)
    callers = sorted({int(h["caller_ea"], 16) for h in hits if h["caller_ea"]})
    result = {
        "engine": "ida",
        "ida_version": idaapi.get_kernel_version(),
        "input_file": idc.get_input_file_path(),
        "functions_total": len(list(idautils.Functions())),
        "imports": imports,
        "exports": [
            {"ea": hex(ea), "name": name}
            for _, _, ea, name in idautils.Entries()
        ][:500],
        "sink_xrefs": hits,
        "decompiled_callers": decompile_functions(callers),
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"[CPTF] ida audit -> {OUT} ({len(hits)} sink xrefs)")
    idc.qexit(0)


main()
