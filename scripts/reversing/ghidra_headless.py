# Ghidra 无头批处理脚本（CPTF v1.5.0，Jython）
# 用法（由 reverse.py 调度，也可手工）:
#   analyzeHeadless <proj_dir> <proj_name> -import <目标二进制> \
#       -postScript ghidra_headless.py -deleteProject
# 输出路径由环境变量 CPTF_OUT 指定（JSON）。
# 产出与 ida_headless.py 同构：导入/导出、sink xref、反编译调用者
import os
import json

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

OUT = os.environ.get("CPTF_OUT", "ghidra_audit.json")
SINKS = [
    "system", "popen", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "CreateProcessA", "CreateProcessW", "strcpy", "strcat", "sprintf",
    "gets", "memcpy", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
    "LoadLibraryExW", "CreateFileA", "CreateFileW", "fopen",
]


def main():
    program = currentProgram
    fm = program.getFunctionManager()
    monitor = ConsoleTaskMonitor()

    imports = []
    sink_funcs = {}
    for func in fm.getExternalFunctions():
        name = func.getName()
        imports.append({"name": name, "ea": str(func.getEntryPoint())})
        if name.split("@")[0] in SINKS:
            sink_funcs[name] = func

    hits = []
    callers = {}
    refman = program.getReferenceManager()
    for name, func in sink_funcs.items():
        for ref in refman.getReferencesTo(func.getEntryPoint()):
            src = ref.getFromAddress()
            caller = fm.getFunctionContaining(src)
            cname = caller.getName() if caller else "?"
            hits.append({
                "sink": name,
                "call_site": str(src),
                "caller": cname,
                "caller_ea": str(caller.getEntryPoint()) if caller else None,
            })
            if caller:
                callers[str(caller.getEntryPoint())] = caller

    decompiled = {}
    ifc = DecompInterface()
    ifc.openProgram(program)
    for ea, caller in list(callers.items())[:40]:
        try:
            res = ifc.decompileFunction(caller, 60, monitor)
            decompiled[ea] = str(res.getDecompiledFunction().getC())[:12000]
        except Exception as e:
            decompiled[ea] = "<decompile failed: %s>" % e
    ifc.dispose()

    result = {
        "engine": "ghidra",
        "ghidra_version": str(program.getMetadata().get("Created with Ghidra")),
        "input_file": str(program.getExecutablePath()),
        "functions_total": fm.getFunctionCount(),
        "imports": imports,
        "sink_xrefs": hits,
        "decompiled_callers": decompiled,
    }
    with open(OUT, "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("[CPTF] ghidra audit -> %s (%d sink xrefs)" % (OUT, len(hits)))


main()
