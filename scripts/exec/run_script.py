"""工作区脚本执行器（run_skill: run_script）。

用法：run_script.py <脚本相对路径> [--timeout SECONDS]
- 脚本必须是工作区内的 .py 文件（平台已做路径校验）。
- 以脚本所在目录为 cwd 运行，stdout/stderr 落 proof 文件并输出 JSON。
- 用途：把静态线索变成执行证据（自写验证客户端/探针）。
"""
import argparse
import json
import os
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    path = os.path.abspath(args.path)
    if not os.path.isfile(path):
        print(json.dumps({"ok": False, "error": f"脚本不存在：{path}"}))
        return 1
    if not path.lower().endswith(".py"):
        print(json.dumps({"ok": False, "error": "只允许执行 .py 脚本"}))
        return 1

    t0 = time.time()
    try:
        proc = subprocess.run([sys.executable, path], capture_output=True,
                              text=True, errors="replace", timeout=args.timeout,
                              cwd=os.path.dirname(path) or ".")
        code, out, err = proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "error": f"脚本超时（{args.timeout}s）"}))
        return 1
    elapsed = round(time.time() - t0, 1)

    proof_dir = os.path.join(os.path.dirname(path) or ".", "proofs")
    os.makedirs(proof_dir, exist_ok=True)
    proof = os.path.join(proof_dir, "run_script-" + time.strftime("%Y%m%d-%H%M%S") + ".txt")
    with open(proof, "w", encoding="utf-8") as f:
        f.write(f"# run_script {path}\n# exit={code} elapsed={elapsed}s\n\n[stdout]\n{out}\n\n[stderr]\n{err}\n")

    result = {"ok": code == 0, "script": path, "exit_code": code, "elapsed": elapsed,
              "stdout_tail": out[-2500:], "stderr_tail": err[-1200:], "proof": proof}
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
