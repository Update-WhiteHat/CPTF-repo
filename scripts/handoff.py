#!/usr/bin/env python3
# ============================================================
# CPTF HAND-OFF (v1.5.0) — "客户端→服务端"攻击链移交
# 客户端挖出的 CORS/JSONP/API/SSRF 面不能烂在 state 里：
# 导出成 web 工作流可直接消费的移交包，并标注建议 Lane。
#
# 用法:
#   python handoff.py --state cptf-state.<target>.json [--finding F4 F7]
#       → 输出 handoff.<target>.json + 控制台 Lane 建议
# ============================================================
import argparse
import json
import re
from datetime import datetime, timezone

# finding 标题/证据关键词 → 建议的 web 侧 Lane
LANE_RULES = [
    (r"(?i)cors|跨域", "web-cors", "验证反射 Origin + credentials 组合；写无害 PoC 页面"),
    (r"(?i)jsonp", "web-jsonp", "枚举 callback 参数与 Referer/Cookie 域；核对敏感字段"),
    (r"(?i)ssrf|回调|callback url", "oob-verification", "走 oob_gate.py gen/verify，盲打必须有带外证据"),
    (r"(?i)idor|越权|uin|uid", "web-authz", "双账号隔离对比（A/B 账号），只读验证"),
    (r"(?i)inject|sql|注入", "web-injection", "SELECT-only 布尔/UNION 探测，串行零并发"),
    (r"(?i)upload|上传", "web-upload", "扩展名/MIME/内容检测矩阵，落地后同源渲染验证"),
    (r"(?i)token|cookie|凭据|session", "web-session", "用窃得凭据重放授权接口，验证会话绑定与失效策略"),
    (r"(?i)race|toctou|竞争", "race-condition", "race_harness.py http --parallel 20，成功后只读核实"),
]


def suggest_lanes(finding):
    text = json.dumps(finding, ensure_ascii=False)
    lanes = []
    for pat, lane, action in LANE_RULES:
        if re.search(pat, text):
            lanes.append({"lane": lane, "action": action})
    return lanes or [{"lane": "web-manual", "action": "人工评估攻击面归属"}]


def main():
    p = argparse.ArgumentParser(description="CPTF 服务端移交包生成")
    p.add_argument("--state", required=True)
    p.add_argument("--finding", nargs="*")
    args = p.parse_args()

    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    target = state.get("scope", {}).get("target_name", "target")
    findings = state.get("findings", [])
    if args.finding:
        findings = [f for f in findings if f.get("id") in args.finding]
    if not findings:
        print("无可移交 finding（用 --finding 指定，或先在 state 中记录）")
        return 1

    packet = {
        "handoff_at": datetime.now(timezone.utc).isoformat(),
        "source_framework": "CPTF v1.5.0",
        "target": target,
        "scope_ref": {
            "src_platform": state.get("scope", {}).get("src_platform"),
            "bounty_scope": state.get("scope", {}).get("src_rules", {}).get("bounty_scope"),
            "data_redline": state.get("scope", {}).get("src_rules", {}).get("data_redline"),
            "rate_limit": state.get("scope", {}).get("src_rules", {}).get("rate_limit"),
        },
        "items": [
            {
                "finding": f,
                "suggested_lanes": suggest_lanes(f),
                "evidence_path": f.get("evidence", ""),
            }
            for f in findings
        ],
    }
    out = f"handoff.{target}.json"
    with open(out, "w", encoding="utf-8") as fp:
        json.dump(packet, fp, ensure_ascii=False, indent=2)
    print(f"移交包: {out}（{len(findings)} 项）")
    for item in packet["items"]:
        fid = item["finding"].get("id")
        for lane in item["suggested_lanes"]:
            print(f"  {fid} → {lane['lane']}: {lane['action']}")
    print("\n纪律：移交包必须连同 scope 红线一起交给 web 侧；客户端 clearance 不自动覆盖服务端。")
    return 0


if __name__ == "__main__":
    main()
