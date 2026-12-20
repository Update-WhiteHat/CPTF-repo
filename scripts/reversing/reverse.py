#!/usr/bin/env python3
# ============================================================
# CPTF 逆向调度器 (v1.5.0) — IDA / Ghidra 双引擎统一入口
# 把 Phase 2 从 "strings 侦察级" 升级为 "反编译+ xref 数据流审计级"
#
# 用法:
#   python reverse.py check                          # 探测本机引擎可用性
#   python reverse.py analyze <二进制> --out audits/<target>/reverse
#       [--engine ida|ghidra|auto] [--timeout 1800]
#
# 引擎解析顺序: --engine > CPTF_REVERSE_ENGINE 环境变量 > auto(ida 优先)
# 路径解析: CPTF_IDA / CPTF_GHIDRA 环境变量，或常见安装位置自动搜索
# 产物: <out>/reverse_audit.json（两引擎同构 schema，供 AI 精读 sink 调用者）
# ============================================================
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def find_ida():
    env = os.environ.get("CPTF_IDA")
    if env and os.path.exists(env):
        return env
    for name in ("ida64", "ida"):
        p = shutil.which(name)
        if p:
            return p
    patterns = [
        r"C:\Program Files\IDA*\ida64.exe",
        r"C:\Program Files*\IDA*\ida64.exe",
        r"E:\IDA*\ida64.exe",
        r"E:\CPTF\IDA*\ida64.exe",
        r"E:\CPTF\IDA*\idat.exe",
        r"E:\CPTF\IDA*\ida.exe",
        "/opt/ida*/ida64",
        os.path.expanduser("~/ida*/ida64"),
    ]
    for pat in patterns:
        m = glob.glob(pat)
        if m:
            return m[0]
    return None


def find_ghidra():
    env = os.environ.get("CPTF_GHIDRA")
    if env and os.path.exists(env):
        # 允许 CPTF_GHIDRA 指向安装根目录：自动拼 support/analyzeHeadless
        if os.path.isdir(env):
            for rel in ("support/analyzeHeadless.bat", "support/analyzeHeadless",
                        "analyzeHeadless.bat"):
                cand = os.path.join(env, rel)
                if os.path.exists(cand):
                    return cand
        return env
    p = shutil.which("analyzeHeadless")
    if p:
        return p
    patterns = [
        r"C:\ghidra*\support\analyzeHeadless.bat",
        r"E:\ghidra*\support\analyzeHeadless.bat",
        r"C:\Tools\ghidra*\support\analyzeHeadless.bat",
        "/opt/ghidra*/support/analyzeHeadless",
        os.path.expanduser("~/ghidra*/support/analyzeHeadless"),
    ]
    for pat in patterns:
        m = glob.glob(pat)
        if m:
            return m[0]
    return None


def cmd_check(_args):
    ida, ghidra = find_ida(), find_ghidra()
    print(json.dumps({
        "ida": ida or "未找到（设 CPTF_IDA）",
        "ghidra": ghidra or "未找到（设 CPTF_GHIDRA）",
        "recommended": "ida" if ida else ("ghidra" if ghidra else "none"),
    }, ensure_ascii=False, indent=2))
    return 0 if (ida or ghidra) else 1


def cmd_analyze(args):
    engine = args.engine or os.environ.get("CPTF_REVERSE_ENGINE", "auto")
    ida, ghidra = find_ida(), find_ghidra()
    if engine == "auto":
        engine = "ida" if ida else "ghidra"
    if engine == "ida" and not ida:
        print("IDA 不可用：设 CPTF_IDA 或改用 --engine ghidra")
        return 1
    if engine == "ghidra" and not ghidra:
        print("Ghidra 不可用：设 CPTF_GHIDRA 或改用 --engine ida")
        return 1

    os.makedirs(args.out, exist_ok=True)
    out_json = os.path.abspath(os.path.join(args.out, "reverse_audit.json"))
    target = os.path.abspath(args.binary)

    def attempt(eng):
        env = dict(os.environ, CPTF_OUT=out_json)
        try:
            if os.path.exists(out_json):
                os.remove(out_json)
        except OSError:
            pass
        if eng == "ida":
            script = os.path.join(HERE, "ida_headless.py")
            cmd = [ida, "-A", f"-S{script}", target]
        else:
            script = os.path.join(HERE, "ghidra_headless.py")
            proj = tempfile.mkdtemp(prefix="cptf_ghidra_")
            cmd = [ghidra, proj, "cptf", "-import", target,
                   "-postScript", script, "-deleteProject"]
        print(f"[reverse] engine={eng}")
        print(f"[reverse] {' '.join(cmd)}")
        try:
            proc = subprocess.run(cmd, env=env, timeout=args.timeout,
                                  capture_output=True, text=True, errors="replace")
            sys.stdout.write(proc.stdout[-4000:])
            sys.stderr.write(proc.stderr[-2000:])
        except subprocess.TimeoutExpired:
            print(f"[reverse] {eng} 超时（{args.timeout}s），大二进制请加大 --timeout")
            return False
        if proc.returncode != 0:
            print(f"[reverse] {eng} 退出码 {proc.returncode}")
        return os.path.exists(out_json)

    ok = attempt(engine)
    if not ok and engine == "ida" and ghidra:
        print("[reverse] IDA 未产出结果，自动回退 Ghidra")
        ok = attempt("ghidra")
    if not ok:
        print("[reverse] 未产出 reverse_audit.json，检查上方日志")
        return 1
    with open(out_json, encoding="utf-8") as f:
        data = json.load(f)
    print(f"[reverse] 完成: {out_json}\n"
          f"  函数 {data.get('functions_total')} / sink xref {len(data.get('sink_xrefs', []))} / "
          f"反编译调用者 {len(data.get('decompiled_callers', {}))}")
    print("[reverse] 下一步：把 sink_xrefs 的 caller 交给 AI 精读 decompiled_callers，"
          "按 source->sink 判可达性，命中写入 findings（status=draft）")
    return 0


def main():
    p = argparse.ArgumentParser(description="CPTF 逆向调度（IDA/Ghidra 双引擎）")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check").set_defaults(fn=cmd_check)
    a = sub.add_parser("analyze")
    a.add_argument("binary")
    a.add_argument("--out", required=True)
    a.add_argument("--engine", choices=["auto", "ida", "ghidra"], default="auto")
    a.add_argument("--timeout", type=int, default=1800)
    a.set_defaults(fn=cmd_analyze)
    args = p.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
