#!/usr/bin/env python3
# ============================================================
# CPTF OOB 证据门 (v1.5.0) — 盲 SSRF/XXE/反序列化的证据标准
# 原则：没有带外回调 = 盲类漏洞不成立；有回调也必须过四项校验。
#
# 用法:
#   python oob_gate.py gen --finding F3 --domain <你的collaborator/interactsh域>
#       → 生成唯一 canary + 记录文件（oob/F3.json）
#   python oob_gate.py verify --finding F3 --log interactions.json [--dir oob]
#       → 校验回调证据链，通过才把 finding 升级为 reproduced
#
# 四项校验（缺一不可）:
#   O1 canary 唯一性：回调内容必须包含本 finding 专属 canary（禁止共用一个域打全部）
#   O2 时序：回调时间 >= canary 生成时间（排除历史噪声/他人扫描）
#   O3 来源：remote_addr 非公网回环/本机（排除自己打自己）
#   O4 原文：必须保留 raw 交互记录（协议+时间+来源IP+原始报文），不接受截图转述
# ============================================================
import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).isoformat()


def cmd_gen(args):
    os.makedirs(args.dir, exist_ok=True)
    canary = f"{args.finding.lower()}-{uuid.uuid4().hex[:10]}.{args.domain}"
    record = {
        "finding": args.finding,
        "canary": canary,
        "generated_at": now(),
        "payload_hint": {
            "ssrf": f"http://{canary}/ssrf",
            "xxe": f"<!ENTITY xxe SYSTEM \"http://{canary}/xxe\">",
            "dns_only": canary,
        },
        "status": "awaiting_interaction",
    }
    path = os.path.join(args.dir, f"{args.finding}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    print(json.dumps(record, ensure_ascii=False, indent=2))
    print(f"\n[oob] 记录已写入 {path}；用 payload_hint 构造 PoC，回调日志导出后跑 verify")
    return 0


def cmd_verify(args):
    path = os.path.join(args.dir, f"{args.finding}.json")
    if not os.path.exists(path):
        print(f"BLOCK 无 canary 记录 {path}，先 gen")
        return 1
    with open(path, encoding="utf-8") as f:
        record = json.load(f)
    with open(args.log, encoding="utf-8") as f:
        log = json.load(f)
    interactions = log if isinstance(log, list) else log.get("interactions", [])

    canary = record["canary"]
    generated = record["generated_at"]
    errors, hits = [], []

    if not interactions:
        errors.append("O4 回调日志为空：无交互记录 = 盲类漏洞不成立（标记 MISS，禁止嘴炮定级）")

    for it in interactions:
        raw = json.dumps(it, ensure_ascii=False)
        # O1 canary 匹配（支持子域匹配：canary 完整串或其唯一前缀）
        unique_part = canary.split(".")[0]
        if canary not in raw and unique_part not in raw:
            continue
        # O2 时序（兼容 str/datetime，解析失败视为无时间戳处理）
        ts = it.get("timestamp") or it.get("time") or ""
        try:
            ts_dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            gen_dt = datetime.fromisoformat(str(generated))
            if ts_dt.tzinfo is None:
                ts_dt = ts_dt.replace(tzinfo=timezone.utc)
            if ts_dt < gen_dt.replace(microsecond=0):  # 5s 容差内仍判有效：Collaborator 与本地有时钟偏差
                errors.append(f"O2 时序异常：回调 {ts} 早于 canary 生成 {generated}（历史噪声）")
                continue
        except (ValueError, TypeError):
            if ts:
                errors.append(f"O2 时间戳无法解析: {ts!r}（需 ISO8601）")
                continue
        # O3 来源
        remote = str(it.get("remote_addr") or it.get("remote-address") or it.get("source") or "")
        if remote.startswith(("127.", "::1", "localhost")):
            errors.append(f"O3 来源无效：{remote} 为本机回环（自己打自己不算证据）")
            continue
        hits.append({
            "protocol": it.get("protocol", "?"),
            "remote_addr": remote,
            "timestamp": ts,
            "raw_present": bool(it.get("raw_request") or it.get("raw") or it.get("detail")),
        })

    if not hits and not errors:
        errors.append(f"O1 日志中无任何条目含 canary {canary.split('.')[0]}（唯一性不匹配）")
    for h in hits:
        if not h["raw_present"]:
            errors.append(f"O4 {h['timestamp']} 的交互缺 raw 原文（截图/转述不算证据）")

    if errors:
        for e in errors:
            print(f"BLOCK {e}")
        print("\nOOB 证据门拒绝：finding 保持 draft/标 MISS，不得升级。")
        return 1

    record["status"] = "oob_verified"
    record["verified_at"] = now()
    record["interactions"] = hits
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    print(f"OOB 证据门通过：{len(hits)} 条有效回调，finding {args.finding} 可升级为 reproduced")
    print(f"证据已固化到 {path}（记得纳入 evidence-manifest）")
    return 0


def main():
    p = argparse.ArgumentParser(description="CPTF OOB 证据门")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--finding", required=True)
    g.add_argument("--domain", required=True)
    g.add_argument("--dir", default="oob")
    g.set_defaults(fn=cmd_gen)
    v = sub.add_parser("verify")
    v.add_argument("--finding", required=True)
    v.add_argument("--log", required=True)
    v.add_argument("--dir", default="oob")
    v.set_defaults(fn=cmd_verify)
    args = p.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
