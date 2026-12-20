#!/usr/bin/env python3
# ============================================================
# CPTF 门禁脚本 (v1.4.0) — 把"Phase 顺序锁死"从口号变成代码
# 零依赖（Python 3.8+ 标准库）
#
# 用法:
#   python cptf-gate.py check   [--state cptf-state.json]   # 校验当前状态可否推进
#   python cptf-gate.py advance --phase phase_2 --notes "..."  # 校验通过才写入 phase_history
#   python cptf-gate.py manifest build  <evidence_dir>      # 生成证据 sha256 清单
#   python cptf-gate.py manifest verify <evidence_dir>      # 校验证据未被篡改
#   python cptf-gate.py set-clearance --confirm "我已阅读SRC规则并获授权"  # 唯一可写 legal_clearance 的入口
#   python cptf-gate.py submit --finding F1 --confirm "已排除公开已知漏洞并确认先到先得窗口内提交"
#       # v1.6.0 提交前自查门禁：状态达标(>=reproduced)+证据齐+人工确认串 → 置 reported
#   python cptf-gate.py track --finding F1 --result accepted --bounty 2000 --note "..."
#       # v1.6.0 提交后运营：回填 accepted/rejected/duplicate + bounty + 申诉记录
#   python cptf-gate.py metrics  # 含 v1.6.0 SRC 反馈环（提交数/通过率/赏金总额）
#
# 校验项（对应补充审计 #7/#8/#9/#15）:
#   G1 scope 必填字段 + legal_clearance=true
#   G2 env_check 未过期（TTL 默认 7 天）
#   G3 phase_history 拓扑连续：进 phase_N 前 phase_0..N-1 必须有记录（跳步物证拦截）
#   G4 findings 枚举合法：severity/status 只允许枚举值
#   G5 status>=poc 的 finding 必须有 evidence 文件且文件存在
#   G6 evidence manifest（若存在）sha256 全部匹配
# ============================================================
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

PHASES = ["env_check", "phase_0", "phase_1", "phase_2", "phase_3", "phase_4", "phase_5"]
SEVERITIES = {"info", "low", "medium", "high", "critical"}
STATUSES = {"draft", "poc", "reproduced", "reported", "accepted", "rejected", "duplicate"}
STATUS_RANK = {"draft": 0, "poc": 1, "reproduced": 2, "reported": 3, "accepted": 4, "rejected": 0, "duplicate": 0}
REQUIRED_SCOPE_FIELDS = ["target_name", "target_version", "platforms", "src_platform", "src_rules"]
REQUIRED_COVERAGE = [
    "sql", "xxe", "ssrf", "command_execution", "deserialization_jndi",
    "ssti", "upload_parser", "second_stage_execution",
]
COVERAGE_STATES = {"未覆盖", "无入口", "VERIFYING", "HIT", "MISS", "OOB-PARTIAL"}
MANIFEST_NAME = "evidence-manifest.json"

# v1.6.0: submit 子命令的提交前自查清单（硬性确认串）
# 重复判定在提交前不可知（平台报告区修复前不可见），能做的只有三件事：
#   排除公开已知漏洞 / 确认先到先得窗口内 / 证据三要素已齐
SUBMIT_CONFIRM_TAIL = "已排除公开已知漏洞并确认先到先得窗口内提交"
SUBMIT_REQUIRED_MIN_RANK = 2  # status >= reproduced 才可提交（draft/poc 禁止）


class Gate:
    def __init__(self, state_path):
        self.state_path = state_path
        self.errors = []
        self.warnings = []
        with open(state_path, encoding="utf-8") as f:
            self.state = json.load(f)

    def err(self, gid, msg):
        self.errors.append(f"[{gid}] {msg}")

    def warn(self, gid, msg):
        self.warnings.append(f"[{gid}] {msg}")

    # ---------- G1 ----------
    def check_scope(self):
        scope = self.state.get("scope") or {}
        for field in REQUIRED_SCOPE_FIELDS:
            if not scope.get(field):
                self.err("G1", f"scope.{field} 缺失")
        if scope.get("legal_clearance") is not True:
            self.err("G1", "legal_clearance != true（唯一写入入口: cptf-gate.py set-clearance）")
        redline = (scope.get("src_rules") or {}).get("data_redline")
        if not redline:
            self.warn("G1", "src_rules.data_redline 未填写")

    # ---------- G2 ----------
    def check_env(self):
        meta = self.state.get("metadata") or {}
        if meta.get("env_check_passed") is not True:
            self.err("G2", "metadata.env_check_passed != true，先跑环境自检")
            return
        ts = meta.get("env_check_timestamp")
        ttl = int(meta.get("env_check_ttl_days", 7))
        try:
            t = datetime.fromisoformat(str(ts)).replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) - t > timedelta(days=ttl):
                self.err("G2", f"env_profile 已过期（{ts}，TTL {ttl} 天），需重检")
        except (ValueError, TypeError):
            self.err("G2", f"env_check_timestamp 无法解析: {ts!r}（要求 ISO8601）")

    # ---------- G3 ----------
    def check_topology(self, target_phase=None):
        history = [h.get("phase") for h in self.state.get("phase_history") or []]
        target = target_phase or self.state.get("current_phase")
        if target not in PHASES:
            self.err("G3", f"current_phase 非法: {target!r}")
            return
        idx = PHASES.index(target)
        # 当前 phase 之前的所有 phase 必须都已在 history 中（允许同 phase 多条）
        env_passed = (self.state.get("metadata") or {}).get("env_check_passed") is True
        for prev in PHASES[:idx]:
            # env_check 有独立的通过标记（G2 已校验时效），此处不强制要求 history 条目
            if prev == "env_check" and env_passed:
                continue
            if prev not in history:
                self.err("G3", f"跳步检测: 处于 {target} 但 phase_history 缺少 {prev} 记录（v1.3.1 的 QQMusic state 即死于此项）")

    # ---------- G4 ----------
    def check_findings(self):
        for f in self.state.get("findings") or []:
            fid = f.get("id", "?")
            sev = f.get("severity")
            st = f.get("status")
            if sev not in SEVERITIES:
                self.err("G4", f"{fid}: severity={sev!r} 非法（枚举: {sorted(SEVERITIES)}，禁止 low-medium 半级）")
            if st not in STATUSES:
                self.err("G4", f"{fid}: status={st!r} 非法（枚举: {sorted(STATUSES)}）")

    # ---------- G5 ----------
    def check_evidence(self):
        base = os.path.dirname(os.path.abspath(self.state_path))
        for f in self.state.get("findings") or []:
            fid = f.get("id", "?")
            st = f.get("status", "draft")
            if STATUS_RANK.get(st, 0) >= 1 and st not in ("rejected", "duplicate"):
                ev = f.get("evidence")
                if not ev:
                    self.err("G5", f"{fid}: status={st} 但无 evidence 字段")
                    continue
                # evidence 字段允许 "路径 + 说明"，取第一个 token 做存在性检查
                path = str(ev).split()[0]
                full = path if os.path.isabs(path) else os.path.join(base, path)
                if not os.path.exists(full):
                    self.err("G5", f"{fid}: evidence 文件不存在: {path}")

    # ---------- G6 ----------
    def check_manifest(self):
        base = os.path.dirname(os.path.abspath(self.state_path))
        manifest = os.path.join(base, MANIFEST_NAME)
        if not os.path.exists(manifest):
            self.warn("G6", f"无 {MANIFEST_NAME}（建议 manifest build 固化证据完整性）")
            return
        bad = verify_manifest(base, manifest)
        for item in bad:
            self.err("G6", f"证据完整性失败: {item}")

    def check_coverage(self):
        coverage = self.state.get("coverage") or {}
        for chain in REQUIRED_COVERAGE:
            state = coverage.get(chain)
            if state not in COVERAGE_STATES:
                self.err("G7", f"coverage.{chain} 缺失或非法；高危链不能以未检查状态结束")
            elif state == "未覆盖":
                self.err("G7", f"coverage.{chain} 仍是未覆盖；无入口也必须明确记录")

    def run_all(self, target_phase=None):
        self.check_scope()
        self.check_env()
        self.check_topology(target_phase)
        self.check_findings()
        self.check_evidence()
        self.check_manifest()
        self.check_coverage()
        return self.errors


# ---------- manifest ----------
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root):
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in sorted(filenames):
            if name == MANIFEST_NAME:
                continue
            full = os.path.join(dirpath, name)
            entries.append({
                "path": os.path.relpath(full, root),
                "sha256": sha256_file(full),
                "bytes": os.path.getsize(full),
            })
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": os.path.basename(os.path.abspath(root)),
        "files": entries,
    }
    out = os.path.join(root, MANIFEST_NAME)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return out, len(entries)


def verify_manifest(root, manifest_path=None):
    manifest_path = manifest_path or os.path.join(root, MANIFEST_NAME)
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    bad = []
    for item in manifest.get("files", []):
        full = os.path.join(root, item["path"])
        if not os.path.exists(full):
            bad.append(f"{item['path']} 丢失")
        elif sha256_file(full) != item["sha256"]:
            bad.append(f"{item['path']} sha256 不匹配（已被修改）")
    return bad


# ---------- 子命令 ----------
def cmd_check(args):
    gate = Gate(args.state)
    errors = gate.run_all(target_phase=args.phase)
    for w in gate.warnings:
        print(f"WARN  {w}")
    if errors:
        for e in errors:
            print(f"BLOCK {e}")
        print(f"\n门禁拒绝: {len(errors)} 项未通过。修复后重跑。")
        return 1
    print("门禁通过：scope/环境/拓扑/findings/证据/完整性 全部合规。")
    return 0


def cmd_advance(args):
    if args.phase not in PHASES:
        print(f"非法 phase: {args.phase}（可选 {PHASES}）")
        return 2
    gate = Gate(args.state)
    # 推进前按目标 phase 校验拓扑与全部条件
    errors = gate.run_all(target_phase=args.phase)
    if errors:
        for e in errors:
            print(f"BLOCK {e}")
        print("推进被拒绝。")
        return 1
    state = gate.state
    state.setdefault("phase_history", []).append({
        "phase": args.phase,
        "at": datetime.now(timezone.utc).isoformat(),
        "result": args.result or "completed",
        "notes": args.notes or "",
    })
    state["current_phase"] = args.phase
    state["last_updated"] = datetime.now(timezone.utc).isoformat()
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    print(f"已推进至 {args.phase} 并写入 phase_history。")
    return 0


def cmd_set_clearance(args):
    expected = "我已阅读SRC规则并获授权"
    if args.confirm != expected:
        print(f'拒绝：必须显式 --confirm "{expected}"（本入口是唯一可写 legal_clearance 的地方）')
        return 2
    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    state.setdefault("scope", {})["legal_clearance"] = True
    state["scope"]["clearance_at"] = datetime.now(timezone.utc).isoformat()
    state["scope"]["clearance_by"] = "human-confirmed"
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    print("legal_clearance=true 已写入（含时间戳与人工确认标记）。")
    return 0


def cmd_manifest(args):
    if args.action == "build":
        out, n = build_manifest(args.dir)
        print(f"manifest 已生成: {out}（{n} 个文件）")
        return 0
    bad = verify_manifest(args.dir)
    if bad:
        for b in bad:
            print(f"FAIL {b}")
        return 1
    print("证据完整性校验通过。")
    return 0


def cmd_metrics(args):
    """M 度量：把'挖洞战绩'从感觉变成数字（对应原审计 P1 度量缺失）
    v1.6.0: 增加 SRC 反馈指标（submitted/accepted/rejected/duplicate/bounty_total），
    形成"提交结果 → 打法有效性"的反馈环。"""
    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    findings = state.get("findings") or []
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    by_sev, by_status = {}, {}
    for f in findings:
        by_sev[f.get("severity", "?")] = by_sev.get(f.get("severity", "?"), 0) + 1
        by_status[f.get("status", "?")] = by_status.get(f.get("status", "?"), 0) + 1
    reproduced = sum(1 for f in findings if STATUS_RANK.get(f.get("status"), 0) >= 2)
    history = state.get("phase_history") or []
    first_ts = None
    for h in history:
        try:
            t = datetime.fromisoformat(str(h.get("at")))
            if first_ts is None or t < first_ts:
                first_ts = t
        except (ValueError, TypeError):
            pass
    reportable = [f for f in findings if STATUS_RANK.get(f.get("status"), 0) >= 1
                  and f.get("status") not in ("rejected", "duplicate")]
    # 已提交 = 有过 submit 动作（submitted_at 时间戳存在），与当前 status 解耦
    # （accepted/rejected/duplicate 都算"提交过"，不能用 rank 判定——rank 会归零）
    submitted = [f for f in findings if (f.get("submission") or {}).get("submitted_at")]
    accepted = [f for f in findings if f.get("status") == "accepted"]
    rejected = [f for f in findings if f.get("status") == "rejected"]
    duplicated = [f for f in findings if f.get("status") == "duplicate"]
    bounty_total = 0
    bounty_by_finding = {}
    for f in submitted:
        b = 0
        try:
            b = int(f.get("bounty") or 0)
        except (TypeError, ValueError):
            pass
        bounty_total += b
        if b:
            bounty_by_finding[f.get("id", "?")] = b
    metric = {
        "target": state.get("scope", {}).get("target_name"),
        "findings_total": len(findings),
        "reportable": len(reportable),
        "reproduced": reproduced,
        "reproduce_rate": round(reproduced / len(findings), 2) if findings else None,
        "by_severity": dict(sorted(by_sev.items(), key=lambda kv: -rank.get(kv[0], -1))),
        "by_status": by_status,
        "backtrack_miss_count": len(state.get("backtrack_log") or []),
        "negative_result_ratio": round(len(state.get("backtrack_log") or []) /
                                       (len(findings) + len(state.get("backtrack_log") or [])), 2)
        if (findings or state.get("backtrack_log")) else None,
        "sessions_in_history": len(history),
        "phase_span_days": (datetime.now(timezone.utc) - first_ts).days if first_ts else None,
        # v1.6.0 SRC 反馈环
        "src_submitted": len(submitted),
        "src_accepted": len(accepted),
        "src_rejected": len(rejected),
        "src_duplicate": len(duplicated),
        "src_acceptance_rate": round(len(accepted) / len(submitted), 2) if submitted else None,
        "src_bounty_total": bounty_total,
        "src_bounty_by_finding": bounty_by_finding,
    }
    print(json.dumps(metric, ensure_ascii=False, indent=2))
    return 0


def cmd_submit(args):
    """提交前自查门禁：标记 finding 为 reported 前，硬性确认三件事。
    S1 状态达标（>= reproduced，draft/poc 禁止提交）
    S2 证据三要素已齐（复用 G5 存在性校验）
    S3 人工确认串（排除公开已知漏洞 + 先到先得窗口内）
    """
    gate = Gate(args.state)
    gate.check_evidence()
    if gate.errors:
        for e in gate.errors:
            print(f"BLOCK {e}")
        print("证据未齐，禁止提交。先补齐证据（cptf-gate.py manifest build 固化完整性）。")
        return 1
    if args.confirm != SUBMIT_CONFIRM_TAIL:
        print(f'拒绝：必须显式 --confirm "{SUBMIT_CONFIRM_TAIL}"\n'
              "注：重复判定在提交前不可知（平台报告区修复前不可见），此确认只覆盖三件可做的事：\n"
              "  ① 已排除公开已知漏洞（平台已披露报告/该客户端已知 CVE/公开 PoC）\n"
              "  ② 已确认先到先得窗口内提交（拼速度是重复规避的唯一硬手段）\n"
              "  ③ 证据三要素已齐且报告已生成（report_gen.py）")
        return 2
    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    findings = state.get("findings") or []
    targets = [f for f in findings if f.get("id") in args.finding] if args.finding else findings
    if not targets:
        print(f"指定 finding {args.finding} 在 state 中不存在。")
        return 1
    blocked = [f.get("id", "?") for f in targets if STATUS_RANK.get(f.get("status"), 0) < SUBMIT_REQUIRED_MIN_RANK]
    if blocked:
        print(f"S1 拦截: 以下 finding 状态未达标（需 >= reproduced）: {blocked}")
        return 1
    now = datetime.now(timezone.utc).isoformat()
    for f in targets:
        f["status"] = "reported"
        f.setdefault("submission", {})
        f["submission"]["submitted_at"] = now
        f["submission"]["src_platform"] = (state.get("scope") or {}).get("src_platform")
        f["submission"]["dup_checklist"] = {
            "known_vuln_excluded": True,      # 已排除公开已知漏洞
            "window_race_confirmed": True,    # 先到先得窗口内
            "evidence_complete": True,        # 证据三要素已齐
        }
        f["submission"]["appeal_log"] = []
    state["last_updated"] = now
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    print(f"已提交 {len(targets)} 项: {[f.get('id') for f in targets]}（status=reported，时间戳已记）")
    return 0


def cmd_track(args):
    """提交后运营：回填平台审核结果（accepted/rejected/duplicate + bounty + 申诉记录）。"""
    if args.result not in ("accepted", "rejected", "duplicate"):
        print(f"非法 result: {args.result}（可选 accepted/rejected/duplicate）")
        return 2
    if args.result == "accepted" and not args.bounty:
        args.bounty = None  # 允许无赏金（积分制平台），不强制
    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    findings = state.get("findings") or []
    targets = [f for f in findings if f.get("id") in args.finding] if args.finding else []
    if not targets:
        print(f"指定 finding {args.finding} 在 state 中不存在。")
        return 1
    now = datetime.now(timezone.utc).isoformat()
    for f in targets:
        if f.get("status") != "reported" and f.get("status") != "accepted":
            print(f"警告: {f.get('id')} 当前 status={f.get('status')}，track 前应先 submit")
        f["status"] = args.result
        f.setdefault("submission", {})
        f["submission"]["platform_response"] = args.result
        f["submission"]["responded_at"] = now
        if args.bounty:
            f["bounty"] = args.bounty
        if args.note:
            f["submission"]["appeal_log"] = (f["submission"].get("appeal_log") or []) + [{
                "at": now, "note": args.note,
            }]
    state["last_updated"] = now
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    for f in targets:
        extra = f" bounty={f.get('bounty')}" if f.get("bounty") else ""
        print(f"  {f.get('id')} → {args.result}{extra}")
    print("提示: 若被标 duplicate，先要求平台给重复报告时间戳与根因；同根因不同端点可依平台规则申诉拆分。")
    return 0


def main():
    p = argparse.ArgumentParser(description="CPTF 门禁（Phase 顺序硬校验 + 证据完整性）")
    p.add_argument("--state", default="cptf-state.json")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--phase", help="按指定目标 phase 校验（默认按 current_phase）")
    c.set_defaults(fn=cmd_check)
    a = sub.add_parser("advance")
    a.add_argument("--phase", required=True)
    a.add_argument("--result")
    a.add_argument("--notes")
    a.set_defaults(fn=cmd_advance)
    s = sub.add_parser("set-clearance")
    s.add_argument("--confirm", required=True)
    s.set_defaults(fn=cmd_set_clearance)
    m = sub.add_parser("manifest")
    m.add_argument("action", choices=["build", "verify"])
    m.add_argument("dir")
    m.set_defaults(fn=cmd_manifest)
    mt = sub.add_parser("metrics")
    mt.set_defaults(fn=cmd_metrics)
    sm = sub.add_parser("submit", help="提交前自查门禁（标记 finding 为 reported）")
    sm.add_argument("--finding", nargs="*")
    sm.add_argument("--confirm", required=True, help=f'确认串，必须等于 "{SUBMIT_CONFIRM_TAIL}"')
    sm.set_defaults(fn=cmd_submit)
    tk = sub.add_parser("track", help="提交后回填平台审核结果")
    tk.add_argument("--finding", nargs="*", required=True)
    tk.add_argument("--result", required=True, choices=["accepted", "rejected", "duplicate"])
    tk.add_argument("--bounty", help="赏金金额（数字，可选）")
    tk.add_argument("--note", help="申诉/备注追加记录")
    tk.set_defaults(fn=cmd_track)
    args = p.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
