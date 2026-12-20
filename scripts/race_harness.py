#!/usr/bin/env python3
# ============================================================
# CPTF Race / TOCTOU 验证器 (v1.5.0)
# 覆盖两类高发面：
#   A. HTTP 竞态：license 校验/兑换/限额接口 ——  Barrier 同步的 last-byte 并发
#   B. 本地 TOCTOU：更新包校验-执行窗口、单实例锁、临时文件权限
#
# 用法（A）:
#   python race_harness.py http --url https://target/api/redeem \
#       --method POST --body '{"code":"X"}' --header 'Cookie: ...' \
#       --parallel 20 --confirm-scope
# 用法（B）: 见 docs/reference/race_toctou.md 的本地窗口观测 SOP（Procmon/inotify）
#
# 判定标准：同一资源被处理 >1 次（如两次都返回 success/生成两笔记录）= race 成立
# 合规：必须 --confirm-scope；默认并行 <=30；仅打授权目标
# ============================================================
import argparse
import http.client
import json
import ssl
import sys
import threading
import time
from urllib.parse import urlparse


def race_http(args):
    url = urlparse(args.url)
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    path = url.path + (f"?{url.query}" if url.query else "")
    headers = {}
    for h in args.header or []:
        k, _, v = h.partition(":")
        headers[k.strip()] = v.strip()
    body = args.body or ""
    headers.setdefault("Content-Type", "application/json")
    headers["Content-Length"] = str(len(body.encode()))

    barrier = threading.Barrier(args.parallel)
    results = []
    lock = threading.Lock()

    def worker(i):
        # last-byte 思想：所有线程先建好连接、发完头部，Barrier 后统一发 body
        conn = conn_cls(url.host, url.port or (443 if url.scheme == "https" else 80),
                        timeout=15, context=ssl.create_default_context() if url.scheme == "https" else None)
        try:
            conn.connect()
            head = f"{args.method} {path} HTTP/1.1\r\nHost: {url.host}\r\n"
            head += "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
            conn.sock.sendall(head.encode())
            barrier.wait()  # 所有线程在此对齐，最后一字节齐发
            t0 = time.time()
            conn.sock.sendall(body.encode())
            resp = conn.sock.makefile("rb").read(65536)
            elapsed = round(time.time() - t0, 3)
            status = resp.split(b" ", 2)[1].decode() if b" " in resp else "?"
            with lock:
                results.append({"worker": i, "status": status,
                                "bytes": len(resp), "elapsed": elapsed,
                                "body_tail": resp[-200:].decode("utf-8", "replace")})
        except Exception as e:
            with lock:
                results.append({"worker": i, "error": str(e)[:120]})
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(args.parallel)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    ok = [r for r in results if r.get("status", "").startswith("2")]
    verdict = {
        "total": len(results),
        "success_2xx": len(ok),
        "race_suspected": len(ok) > 1,
        "note": "success>1 只是疑似：必须到查询接口核实同一资源被处理多次（双记录/双余额）才算 HIT；"
                "只读核实，不得再追加写操作",
        "results": results,
    }
    print(json.dumps(verdict, ensure_ascii=False, indent=2))
    return 0 if not verdict["race_suspected"] else 3  # 3 = 疑似命中，需人工核实


def main():
    p = argparse.ArgumentParser(description="CPTF Race/TOCTOU 验证器")
    sub = p.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("http")
    h.add_argument("--url", required=True)
    h.add_argument("--method", default="POST")
    h.add_argument("--body", default="")
    h.add_argument("--header", action="append")
    h.add_argument("--parallel", type=int, default=20)
    h.add_argument("--confirm-scope", action="store_true", required=True)
    args = p.parse_args()
    if args.parallel > 30:
        print("拒绝：parallel>30 违反测试强度预算（竞态验证 20 并发足够）")
        sys.exit(2)
    sys.exit(race_http(args))


if __name__ == "__main__":
    main()
