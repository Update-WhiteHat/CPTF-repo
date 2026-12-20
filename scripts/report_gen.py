#!/usr/bin/env python3
# ============================================================
# CPTF REPORT GEN (v1.6.0) — 从 state 自动生成 SRC 报告
# 痛点1：证据链全了，但手工写报告耗掉大量众测时间窗。
# 本脚本把 findings[] + evidence + backtrack_log 组装成
# report-template.md v2 结构的报告，人工只需补描述性字段。
#
# 用法:
#   python report_gen.py --state cptf-state.<target>.json [--finding F1 F2] [--out reports/]
#       → 每个 finding 生成 reports/<target>.<FID>.md
#       → --out 缺省 reports/（相对 state 所在目录）
#
# 纪律（与诚实性规则对齐）:
#   - 缺失字段标 [缺失:字段名]，绝不编造
#   - status < reproduced 的报告头标 [UNVERIFIED] 禁止提交
#   - evidence 路径逐个做存在性校验，缺失标 [证据缺失]
# ============================================================
import argparse
import json
import os
import sys
from datetime import datetime, timezone

STATUS_RANK = {"draft": 0, "poc": 1, "reproduced": 2, "reported": 3, "accepted": 4, "rejected": 0}
SEVERITY_CN = {
    "critical": "严重", "high": "高危", "medium": "中危",
    "low": "低危", "info": "信息",
}


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def load_state(state_path):
    with open(state_path, encoding="utf-8") as f:
        return json.load(f)


def field(obj, *keys, default=""):
    """按序取第一个非空字段（兼容 finding 结构差异）"""
    for k in keys:
        if isinstance(obj, dict) and obj.get(k):
            return obj[k]
    return default


def evidence_paths(ev):
    """evidence 字段允许 str（路径/多路径空格分隔）或 dict{static,dynamic,manual}"""
    if isinstance(ev, dict):
        paths = []
        for k in ("static", "dynamic", "manual", "poc", "screenshot"):
            v = ev.get(k)
            if isinstance(v, str):
                paths.append(v)
        return paths
    if isinstance(ev, str):
        return [p for p in ev.split() if p]
    return []


def check_evidence(ev, base):
    """返回 (list[(path, ok, note)])，路径缺失/越界标红"""
    out = []
    for p in evidence_paths(ev):
        full = p if os.path.isabs(p) else os.path.join(base, p)
        ok = os.path.exists(full)
        out.append((p, ok, "" if ok else "[证据缺失:文件不存在]"))
    return out


def render_matrix(state):
    """环境矩阵：scope.platforms × 验证结果。未验证如实标 ⬜。"""
    platforms = (state.get("scope") or {}).get("platforms") or []
    rows = []
    for p in platforms:
        rows.append(f"| {p} | ⬜ 未验证 |")
    return "\n".join(rows) if rows else "| 环境 | 版本 | 验证结果 |\n|---|---|---|\n| ⬜ 待补 | ⬜ 待补 | ⬜ 未验证 |"


def render_negative(state, finding_id=None):
    """已排除项/负结果：backtrack_log + 被拒 finding。没有则明示。"""
    lines = []
    for item in state.get("backtrack_log") or []:
        fid = item.get("finding") or item.get("from") or "-"
        if finding_id and fid != finding_id:
            continue
        lines.append(f"| {fid} | {item.get('reason', '[缺失:reason]')} | {item.get('resolution', '[缺失:resolution]')} |")
    # 当前 finding 若为 rejected
    for f in state.get("findings") or []:
        if finding_id and f.get("id") != finding_id:
            continue
        if f.get("status") == "rejected":
            lines.append(f"| {f.get('id')} | {f.get('phase_3_result', '[缺失:phase_3_result]')} | 已排除（rejected） |")
    if not lines:
        return "| 假设 | 判定 | 依据 |\n|---|---|---|\n| 无负结果记录（补：测试覆盖边界） | — | — |"
    return "| 假设 | 判定 | 依据 |\n|---|---|---|\n" + "\n".join(lines)


def render_report(state, finding, base, state_path):
    fid = finding.get("id", "F?")
    target = (state.get("scope") or {}).get("target_name", "[缺失:target_name]")
    version = (state.get("scope") or {}).get("target_version", "[缺失:target_version]")
    severity = finding.get("severity", "")
    sev_cn = SEVERITY_CN.get(severity, "[缺失:severity]")
    status = finding.get("status", "draft")
    vtype = finding.get("type") or finding.get("cwe") or "[缺失:type/cwe]"
    impact = finding.get("impact") or finding.get("phase_3_result") or "[缺失:impact]"

    # 标题: [产品名 vX.X] [漏洞类型] 导致 [具体影响]
    title = finding.get("title")
    if not title:
        title = f"[{target} {version}] [{vtype}] 导致 [{impact}]"

    unverified = STATUS_RANK.get(status, 0) < 2
    banner = ""
    if unverified:
        banner = ("> **WARNING [UNVERIFIED]** 该 finding 状态为 `{}`，尚未完成动态验证（status≥reproduced 才可提交）。"
                  "以下报告仅为草稿，禁止直接提交 SRC。\n\n").format(status)

    # 证据校验
    ev_checks = check_evidence(finding.get("evidence"), base)
    ev_lines = []
    for path, ok, note in ev_checks:
        ev_lines.append(f"- [{'x' if ok else ' '}] `{path}` {note}")
    if not ev_checks:
        ev_lines.append("- [ ] [缺失:evidence 未记录]")

    repro = finding.get("repro_steps") or finding.get("poc_direction") or finding.get("manual_repro")
    if isinstance(repro, list):
        repro_text = "\n".join(f"{i+1}. {step}" for i, step in enumerate(repro))
    elif repro:
        repro_text = str(repro)
    else:
        repro_text = "1. [缺失:repro_steps/poc_direction 未记录]"

    fix = finding.get("fix") or finding.get("remediation")
    if not fix:
        fix = "[缺失:fix/remediation]"

    cause = finding.get("cause") or finding.get("data_flow") or finding.get("source_sink")
    if not cause:
        src = finding.get("source", "[缺失:source]")
        sink = finding.get("sink", "[缺失:sink]")
        cause = f"Source: {src}\nSink: {sink}"

    overview = finding.get("overview") or finding.get("description")
    if not overview:
        overview = "[缺失:overview/description 一句话描述]"

    poc = finding.get("poc")
    if isinstance(poc, list):
        poc_text = "\n".join(f"```\n{p}\n```" for p in poc)
    elif poc:
        poc_text = str(poc)
    else:
        poc_text = "[缺失:poc 未记录]"

    env_matrix = render_matrix(state)
    negative = render_negative(state, finding_id=fid)

    manifest_ref = os.path.join(base, "evidence-manifest.json")
    manifest_line = (f"- evidence-manifest.json 随附（每文件 sha256 + UTC 生成时间）\n"
                     f"- 校验方式：`python scripts/cptf-gate.py manifest verify {base}`\n"
                     f"- manifest 文件：`{'存在' if os.path.exists(manifest_ref) else '缺失 [证据完整性未固化]'}`")

    gen_at = now_utc()
    src_platform = (state.get("scope") or {}).get("src_platform", "[缺失:src_platform]")

    md = f"""# {title}

> 由 CPTF report_gen.py 自动生成（{gen_at}）| 目标平台: {src_platform}

{banner}## 1. 漏洞概述
{overview}

## 2. 影响范围与环境矩阵
- 受影响产品/版本：{target} {version}
- 受影响平台：{', '.join((state.get('scope') or {}).get('platforms', [])) or '[缺失:platforms]'}
- 定级建议：{sev_cn}{('（' + severity + '）') if severity else ''}
- 用户交互：{finding.get('user_interaction', '[缺失:user_interaction]')}
- 前置条件：{finding.get('precondition', '[缺失:precondition]')}

| 环境 | 版本 | 验证结果 |
|---|---|---|
{env_matrix}

> 未验证环境如实标 ⬜，禁止写"全平台受影响"的推断话。

## 3. 复现步骤
{repro_text}
- 复现成功率：{finding.get('repro_rate', '[缺失:repro_rate 必现/概率触发]')}

## 4. PoC / Exploit
{poc_text}

> PoC 默认无害化：固定 canary 字符串证明存在即可，真实利用负载不随报告分发。

## 5. 漏洞成因分析
{cause}

## 6. 修复建议
{fix}

## 7. 已排除项 / 负结果
{negative}

## 8. 证据完整性清单
{manifest_line}

## 9. 附件
- [ ] 复现录屏（含 UTC 时间戳水印）
- [ ] Burp 请求/响应原文（未脱敏部分单独加密提交，不公开分发）
- [ ] PoC 源码（无害版）
- [ ] evidence-manifest.json
{''.join(ev_lines)}

---
*生成自 `{os.path.basename(state_path)}`，人工审核后提交。*
"""
    return md


def main():
    p = argparse.ArgumentParser(description="CPTF 自动报告生成（state → SRC 报告 md）")
    p.add_argument("--state", required=True, help="cptf-state.<target>.json 路径")
    p.add_argument("--finding", nargs="*", help="只生成指定 finding（缺省全部）")
    p.add_argument("--out", help="输出目录（缺省: state 所在目录/reports/）")
    args = p.parse_args()

    state_path = os.path.abspath(args.state)
    base = os.path.dirname(state_path)
    state = load_state(state_path)
    findings = state.get("findings") or []
    if not findings:
        print("state 中无 findings，无可生成的报告。")
        return 1
    if args.finding:
        findings = [f for f in findings if f.get("id") in args.finding]
    if not findings:
        print(f"指定 finding {args.finding} 在 state 中不存在。")
        return 1

    out_dir = args.out or os.path.join(base, "reports")
    os.makedirs(out_dir, exist_ok=True)
    target = (state.get("scope") or {}).get("target_name", "target")

    for f in findings:
        md = render_report(state, f, base, state_path)
        fid = f.get("id", "F?")
        out_path = os.path.join(out_dir, f"{target}.{fid}.md")
        with open(out_path, "w", encoding="utf-8") as fp:
            fp.write(md)
        # 生成摘要
        status = f.get("status", "draft")
        sev = f.get("severity", "?")
        flag = "[UNVERIFIED]" if STATUS_RANK.get(status, 0) < 2 else ""
        missing = [m for m in ("overview", "impact", "repro_steps", "fix", "poc", "evidence")
                   if not field(f, m)]
        w = f"  缺失字段: {', '.join(missing)}" if missing else ""
        print(f"  {fid} [{sev}] {status} {flag} → {out_path}{w}")

    print(f"\n报告已生成 {len(findings)} 份到 {out_dir}/")
    print("纪律: [UNVERIFIED]/[缺失] 标注项补齐并验证后再提交；evidence 存在性已校验。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
