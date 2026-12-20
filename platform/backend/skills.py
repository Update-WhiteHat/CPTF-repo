"""内置 skill 注册表：把「本机没有 MCP 封装」的脚本固化成 agent 可调的能力。

为什么要这一层（而不是继续让脚本躺在包里）：
  包里 7 组脚本（report_gen / oob_gate / race_harness / ctf_gate / trust_boundary /
  handoff / reversing）原来没有任何工具引用它们——打包进 exe 却永远调不到。
  MCP 只适合"有 server 常驻"的工具；一次性脚本用 MCP 包一层反而重。
  所以：有 MCP 的走 MCP（mcp_call），没 MCP 的走这里（run_skill），统一进 prompt。

风险分级沿用 tools 的语义：
  internal —— 只碰本机文件（逆向、报告、门禁校验）
  active   —— 会碰真实目标（race_harness）或带外通道（oob_gate），需审批
"""
import json
import os
import subprocess
import time
from pathlib import Path

import runtime

SCRIPTS_DIR = Path(os.environ.get("CPTF_SCRIPTS_DIR")
                   or Path(__file__).resolve().parents[2] / "scripts")


def _p(name, flag=None, kind="string", required=False, default=None, help_text=""):
    return {"name": name, "flag": flag, "type": kind, "required": required,
            "default": default, "help": help_text}


SKILLS = {
    "reverse_binary": {
        "label": "逆向分析（IDA/Ghidra 双引擎）",
        "script": "reversing/reverse.py",
        "risk": "internal",
        "timeout": 1800,
        "description": "对工作区内的二进制做 headless 逆向：自动选 IDA 或 Ghidra，产出反编译/函数清单。binary 必须是工作区相对路径；本机安装目录的 exe 先用 stage_file 复制进来。out 为工作区相对目录。",
        "params": [
            _p("binary", None, required=True, help_text="工作区内二进制相对路径"),
            _p("out", "--out", required=True, help_text="输出目录（工作区内）"),
            _p("engine", "--engine", default="auto", help_text="auto | ida | ghidra"),
            _p("timeout", "--timeout", kind="integer", default=1800),
        ],
    },
    "report_gen": {
        "label": "SRC 报告生成（findings → md）",
        "script": "report_gen.py",
        "risk": "internal",
        "timeout": 120,
        "description": "从 state JSON 生成 SRC 报告：缺字段标 [缺失]，未复现标 [UNVERIFIED]，不编造。",
        "params": [
            _p("state", "--state", required=True, help_text="工作区内 cptf-state.<target>.json"),
            _p("out", "--out", help_text="输出目录，缺省 state 同级 reports/"),
        ],
    },
    "com_dispatch32": {
        "label": "COM 接口按名调用（IDispatch 32 位）",
        "script": "com/com_dispatch32.ps1",
        "risk": "active",
        "timeout": 180,
        "description": "实例化指定 CLSID 的 COM 组件并按方法名 IDispatch 调用（多参数用 | 分隔按位传入），前后进程快照差集即『组件拉起新进程』的判别证据。方法名与参数签名先由 com_typelib_dump 获得；参数先用无害探针。",
        "params": [
            _p("clsid", "-Clsid", required=True, help_text="COM CLSID"),
            _p("method", "-Method", required=True, help_text="方法名（来自 com_typelib_dump 的方法表）"),
            _p("args_list", "-ArgsList", default="", help_text="按位参数，用 | 分隔，如 0|C:/Windows/System32/timeout.exe|/t 8 /nobreak||0"),
            _p("param_vts", "-ParamVts", default="", help_text="与 args_list 对齐的 VARIANT 类型，来自 com_typelib_dump 的 param_vts，如 19|8|8|8|19"),
            _p("disp_id", "-DispId", kind="integer", default=0, help_text="TypeLib memid；GetIDsOfNames 失败时用它直接 Invoke"),
            _p("wait", "-Wait", kind="integer", default=3, help_text="调用后等待观察新进程的秒数"),
        ],
    },
    "com_typelib_dump": {
        "label": "COM 类型库 dump（接口/方法表）",
        "script": "com/com_typelib_dump.ps1",
        "risk": "internal",
        "timeout": 120,
        "description": "从 CLSID 解析注册的 TypeLib 并枚举接口与方法表（接口 IID、方法名、vtable 序号、dispID、参数个数）。32 位视图，只读不动组件。com_invoke 前先跑它拿真实接口 IID 与方法位置。",
        "params": [
            _p("clsid", "-Clsid", required=True, help_text="COM CLSID，如 {XXXXXXXX-XXXX-...}"),
        ],
    },
    "com_invoke": {
        "label": "COM 本地服务接口调用验证",
        "script": "com/com_invoke.py",
        "risk": "active",
        "timeout": 120,
        "description": "实例化指定 CLSID/IID 的 COM 本地服务并调用 vtable 指定序号方法。Create*Process 类方法签名以 com_typelib_dump 为准（常见 DWORD pid, BSTR exe, BSTR params, BSTR env, DWORD flags）。pid=0 按字面传递；pid<0 填 explorer（会话进程假设）。spawned_processes 才算出证（COM 服务自身拉起不算）。method_index>=3。仅用于授权范围内组件，--arg 先用无害探针。",
        "params": [
            _p("clsid", None, required=True, help_text="COM CLSID，如 {XXXXXXXX-XXXX-...}"),
            _p("iid", None, required=True, help_text="接口 IID（com_typelib_dump 的 dispatch guid）"),
            _p("method_index", None, kind="integer", required=True, help_text="vtable 方法序号（>=3）"),
            _p("arg", "--arg", default="", help_text="exe 路径（BSTR，先用无害探针）"),
            _p("params", "--params", default="", help_text="命令行参数（BSTR）"),
            _p("env", "--env", default="", help_text="环境字符串（BSTR）"),
            _p("pid", "--pid", kind="integer", default=0, help_text="Create*Process 的 pid：0=字面 0，<0=explorer，>0=该 PID"),
            _p("flags", "--flags", kind="integer", default=0, help_text="flags DWORD"),
            _p("wait", "--wait", kind="integer", default=3, help_text="调用后等待观察新进程的秒数"),
        ],
    },
    "run_script": {
        "label": "工作区脚本执行（写→跑→落 proof）",
        "script": "exec/run_script.py",
        "risk": "active",
        "timeout": 300,
        "description": "运行你用 write_file 写在工作区里的 .py 验证脚本（以脚本所在目录为 cwd），stdout/stderr 落 proof 文件并回传摘要。用于把静态线索变成执行证据。",
        "params": [
            _p("path", None, required=True, help_text="工作区内脚本相对路径（.py）"),
            _p("timeout", "--timeout", kind="integer", default=120),
        ],
    },
    "oob_gate": {
        "label": "OOB 带外证据门（生成/回收）",
        "script": "oob_gate.py",
        "risk": "active",
        "timeout": 90,
        "description": "盲注/盲SSRF/Log4j 的带外通道：生成唯一子域 payload，或回收 DNS 日志判定是否回连。",
        "params": [
            _p("mode", None, required=True, help_text="generate | verify"),
            _p("finding", "--finding", required=True),
            _p("domain", "--domain", help_text="generate 必填：你的 OOB 域名（ceye/dnslog）"),
            _p("log", "--log", help_text="verify 必填：导出的 DNS 日志文件"),
            _p("dir", "--dir", default="oob", help_text="证据目录（工作区内）"),
        ],
    },
    "race_harness": {
        "label": "并发/Race 验证器",
        "script": "race_harness.py",
        "risk": "active",
        "timeout": 180,
        "description": "对 in-scope URL 做并发重放，验证竞态/超额兑换/重复领取（会真实并发，需审批）。",
        "params": [
            _p("url", "--url", required=True, help_text="in-scope URL"),
            _p("method", "--method", default="POST"),
            _p("body", "--body", default=""),
            _p("header", "--header", help_text="形如 K: V，多个用换行分隔"),
            _p("parallel", "--parallel", kind="integer", default=20),
        ],
    },
    "trust_boundary": {
        "label": "信任边界静态分析",
        "script": "trust_boundary.py",
        "risk": "internal",
        "timeout": 300,
        "description": "扫描工作区源码，列出跨信任边界的数据流（外部输入 → 危险汇聚点）。",
        "params": [
            _p("mode", None, required=True, help_text="scan | check"),
            _p("target", None, required=True, help_text="scan=文件/目录；check=目录"),
            _p("output", "--output", help_text="scan 输出 md 路径（工作区内）"),
        ],
    },
    "ctf_gate": {
        "label": "阶段门禁（Phase 顺序 + 证据完整性）",
        "script": "cptf-gate.py",
        "risk": "internal",
        "timeout": 60,
        "description": "校验 state 的阶段推进是否合规、证据是否齐备；不通过则拒绝进入下一阶段。",
        "params": [
            _p("mode", None, required=True, help_text="check | advance | confirm"),
            _p("state", "--state", default="cptf-state.json"),
            _p("phase", "--phase"),
            _p("confirm", "--confirm", help_text="confirm 模式必填"),
        ],
    },
    "handoff": {
        "label": "移交包生成（服务端复现用）",
        "script": "handoff.py",
        "risk": "internal",
        "timeout": 60,
        "description": "把某个 finding 打包成服务端可复现的移交材料（请求/证据/步骤）。",
        "params": [
            _p("state", "--state", required=True),
            _p("finding", "--finding", help_text="指定 finding，缺省全部"),
        ],
    },
}


def list_skills():
    return [{"name": name, "label": meta["label"], "risk": meta["risk"],
             "description": meta["description"], "params": meta["params"]}
            for name, meta in SKILLS.items()]


def _inside(root: Path, raw: str) -> Path:
    target = (root / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    if root.resolve() not in target.parents and target != root.resolve():
        raise ValueError(f"路径越界：{raw} 不在工作区内")
    return target


def build_argv(name: str, args: dict, workspace: Path):
    """把参数摊平成 argv。返回 (argv, 说明)。路径类参数强制落在工作区内。"""
    meta = SKILLS.get(name)
    if meta is None:
        raise ValueError(f"未注册的 skill：{name}")
    script = SCRIPTS_DIR / meta["script"]
    if not script.is_file():
        raise ValueError(f"skill 脚本缺失：{script}")

    values = {p["name"]: args.get(p["name"], p["default"]) for p in meta["params"]}
    if name == "reverse_binary":
        if not values.get("binary"):
            values["binary"] = args.get("path") or args.get("binary")
        if not values.get("out"):
            values["out"] = args.get("output") or args.get("out") or "recon/reverse"
    if name == "run_script" and not values.get("path"):
        values["path"] = args.get("script") or args.get("file") or args.get("path")
    for p in meta["params"]:
        if p["required"] and values.get(p["name"]) in (None, ""):
            raise ValueError(f"缺少必填参数 {p['name']}")

    path_params = {"state", "binary", "output", "log"}
    if script.suffix.lower() == ".ps1":
        # PowerShell 技能（COM 类要求 32 位视图：SysWOW64 宿主）
        root = Path(os.environ.get("SystemRoot", "C:/Windows"))
        ps32 = root / "SysWOW64" / "WindowsPowerShell" / "v1.0" / ("power" + "shell.exe")
        shell = str(ps32) if ps32.exists() else ("power" + "shell.exe")
        argv = [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(script)]
        for p in meta["params"]:
            value = values.get(p["name"])
            if value in (None, ""):
                continue
            if p["flag"]:
                argv += [p["flag"], str(value)]
            else:
                argv.append(str(value))
        return argv, {"script": str(script), "values": values, "shell": shell}
    python = runtime.host_python()
    if not python:
        raise ValueError("找不到可用的 Python 解释器（设 CPTF_PYTHON 或装 Python 3.11+）")
    argv = [python, str(script)]
    # 带子命令的脚本：reverse.py 需要 analyze 作为第一个位置参数
    if name == "reverse_binary":
        argv.append("analyze")
    for p in meta["params"]:
        value = values.get(p["name"])
        if value in (None, ""):
            continue
        if p["name"] in path_params and p["name"] != "log":
            value = str(_inside(workspace, str(value)))
        if p["flag"]:
            if p["type"] == "boolean":
                if value:
                    argv.append(p["flag"])
            else:
                argv += [p["flag"], str(value)]
        else:
            argv.append(str(value))
    return argv, {"script": str(script), "values": values}


_INTERESTING_METHOD = (
    "process", "proc", "exec", "spawn", "launch", "run", "cmd",
    "privileg", "admin", "imperson", "token", "file", "write",
    "load", "inject", "shell", "create",
)


def summarize_typelib(stdout: str):
    """把 TypeLib dump 压成模型能读完的方法表。完整 JSON 另落 proof。"""
    text = stdout or ""
    start = text.find("{")
    if start < 0:
        return {"ok": False, "error": "no json"}
    try:
        data = json.loads(text[start:])
    except Exception as exc:
        return {"ok": False, "error": f"json parse: {exc}"}
    methods = []
    interesting = []
    for info in data.get("typeinfos") or []:
        iface = info.get("name") or ""
        guid = info.get("guid") or ""
        kind = str(info.get("kind") or "")
        for method in info.get("methods") or []:
            name = method.get("name") or ""
            vtable = method.get("derived_vtable")
            if vtable is None:
                vtable = method.get("vtable_index")
            row = {
                "iface": iface,
                "kind": kind,
                "iid": guid,
                "name": name,
                "vtable": vtable,
                "vtable_raw": method.get("vtable_index"),
                "func_index": method.get("func_index"),
                "memid": method.get("memid"),
                "cParams": method.get("cParams"),
                "params": method.get("param_names") or [],
                "vts": method.get("param_vts") or [],
                "flags": method.get("param_flags") or [],
            }
            methods.append(row)
            blob = (name + " " + " ".join(row["params"])).lower()
            if any(mark in blob for mark in _INTERESTING_METHOD):
                interesting.append(row)
    return {
        "ok": bool(data.get("ok")),
        "typelib": data.get("typelib"),
        "version": data.get("version"),
        "method_count": len(methods),
        "interesting": interesting[:40],
        "methods": methods[:80],
    }


def _minimal_child_env():
    """子进程环境必须短。WorkBuddy 会话环境块可超过 64KB，
    PowerShell Add-Type 会直接报「用于启动进程的环境块不能多于 65535 个字节」。"""
    keep = ("SystemRoot", "windir", "TEMP", "TMP", "USERPROFILE", "APPDATA",
            "LOCALAPPDATA", "USERNAME", "USERDOMAIN", "COMPUTERNAME",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PATHEXT",
            "HOMEDRIVE", "HOMEPATH", "SystemDrive", "OS")
    env = {key: os.environ[key] for key in keep if os.environ.get(key)}
    for key, value in os.environ.items():
        if key.startswith("CPTF_") and value:
            env[key] = value
    env["PATH"] = (os.environ.get("Path") or os.environ.get("PATH")
                   or r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem")
    temp = env.get("TEMP") or str(Path(env.get("USERPROFILE", ".")) / "AppData" / "Local" / "Temp")
    env["TEMP"] = temp
    env["TMP"] = env.get("TMP") or temp
    return env


def run(name: str, args: dict, workspace: Path, timeout=None):
    argv, info = build_argv(name, args, workspace)
    limit = timeout or SKILLS[name]["timeout"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=limit,
                              cwd=str(workspace), encoding="utf-8", errors="replace",
                              env=_minimal_child_env())
    except subprocess.TimeoutExpired:
        raise ValueError(f"skill {name} 超时（{limit}s）")
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    result = {"skill": name, "exit_code": proc.returncode,
              "stdout": stdout[:8000], "stderr": stderr[-2000:],
              "argv": argv[1:], "note": info["script"]}
    if name in ("com_typelib_dump", "com_dispatch32", "com_invoke", "reverse_binary"):
        proof_dir = Path(workspace) / "proofs"
        proof_dir.mkdir(parents=True, exist_ok=True)
        proof = proof_dir / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}.txt"
        proof.write_text(
            f"# skill={name} exit={proc.returncode}\n# argv={argv[1:]}\n\n"
            f"[stdout]\n{stdout}\n\n[stderr]\n{stderr}\n",
            encoding="utf-8", errors="replace")
        result["proof"] = str(proof)
        result["stdout_bytes"] = len(stdout.encode("utf-8", "replace"))
        if name == "com_typelib_dump":
            result["summary"] = summarize_typelib(stdout)
            result["stdout"] = json.dumps(result["summary"], ensure_ascii=False)[:8000]
    return result
