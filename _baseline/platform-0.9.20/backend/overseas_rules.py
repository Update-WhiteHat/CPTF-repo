"""海外 SRC 渗透测试规则 + 防误报纪律（2026-11-16）。

定位：不替代平台授权闸门（authz/tools 四道闸仍硬拦），而是在其之上加一层
「海外项目特有的约束 + 证据标准」。国内 SRC 不受影响——project.rules_snapshot
里 src_platform 命中 OVERSEAS_PLATFORMS 或 flags.overseas=true 才启用。

海外 vs 国内的关键差异（据主流 bug bounty 公开规则归纳）：
  - 破坏性面更窄：DoS/压力测试、社工、物理、第三方供应链默认禁止；
  - 数据面更严：不得访问/留存真实用户数据，最小化 POC 账号；
  - 频率更严：禁止高并发自动化，速率上限由 program 指定；
  - 证据更严：必须 PoC 可复现 + 影响面说明，纯指纹/版本信息一律不收（RFD 风险）；
  - 披露更严：不得公开细节直到修复，报告需含 CWE/CVSS 与复现步骤。

防误报纪律（海外更严，但不降国内门槛）：
  1. 证据必须可回放：burp:<request-id> / shot:<实屏> / proof:<落盘> 三选一；
  2. 纯文字推理、状态码自述、组件版本号 → 一律不构成 reproduced；
  3. 越权类必须有 A/B 双账号对照证据（只换对象 ID，token 分离）；
  4. 影响面必须写明：谁能触发、能读到/改到什么、是否需要用户交互；
  5. HIT 前做一次「反向检查」：同一请求去掉攻击参数是否恢复正常 → 排除缓存/误报；
  6. 水洞清单（日报/版本泄露/纯 banner/自测反射）海外直接拒收，不进 findings。
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

# 主流海外 SRC 平台关键词（命中即启用海外规则；未列全时可手工在 flags 里标 overseas）
OVERSEAS_PLATFORMS = (
    "hackerone", "bugcrowd", "intigriti", "yeswehack", "synack",
    "bountyfactory", "zerocopter", "crowdshield", "hackenproof",
    "immunefi", "hackerone.com", "bugcrowd.com", "海外",
)

# 默认禁止的测试类型（海外项目硬拦，除非 rules_snapshot.overseas_allow 显式放行）
DEFAULT_BLOCKED = (
    "dos", "ddos", "stress", "load_test", "flood", "brute_force_high_rate",
    "social_engineering", "phishing", "physical", "supply_chain",
    "spam", "content_injection_publish", "rce_destructive", "wipe", "delete_prod",
)

# 水洞/低价值：海外一律不收（纯配置/纯指纹类）
LOW_VALUE = (
    "missing csp", "banner", "version disclosure", "版本号",
    "fingerprint", "指纹", "self-xss", "自测反射", "clickjacking without impact",
    "http methods allowed", "options method", "directory listing（无敏感内容）",
)

# 【有条件收录】CORS / CSRF / 开放重定向 / 点击劫持：
#   HackerOne Core Ineligible 明确「permissive CORS without demonstrated impact」「CSRF on
#   forms with no sensitive actions」不收；但 Fireblocks / Bugcrowd 等 program 明确收
#   「CSRF for sensitive functions in a privileged context」。所以不能一刀切拒，
#   必须要求「影响证明 + 可回放物证」才放行。
CONDITIONAL = {
    "cors": ("跨源读取已认证敏感数据", "证明 A 站能带凭证读到 B 用户的敏感响应（burp 对照 + 响应体）"),
    "跨域": ("跨源读取已认证敏感数据", "证明 A 站能带凭证读到 B 用户的敏感响应（burp 对照 + 响应体）"),
    "csrf": ("特权上下文的敏感状态变更", "证明能跨站触发已认证用户的敏感操作（A/B 双账号 + 变更前后对照）"),
    "开放重定向": ("可导致凭证泄露的跳转链", "证明能借此窃取 token/OAuth code（完整跳转链 + burp）"),
    "open redirect": ("可导致凭证泄露的跳转链", "证明能借此窃取 token/OAuth code（完整跳转链 + burp）"),
    "clickjacking": ("敏感操作可被框劫持", "证明在有敏感动作页面能实际完成状态变更（ PoC 页面 + shot）"),
    "host header": ("可投毒缓存或接管中间代理", "证明能影响下游缓存/密码重置链接（burp 对照）"),
}

_EVIDENCE_RE = re.compile(r"(burp:|shot:|proof:)", re.I)


def detect_from_text(text: str) -> tuple:
    """从用户自然语言里判国内/海外。返回 (is_overseas, matched, confidence)。

    这是「agent 能否判别我在让它挖国内还是海外」的底层逻辑：
    不在提示词里靠模型猜，而是在建任务时由平台确定性识别并写进 rules_snapshot.overseas，
    之后所有闸门（提示词/证据/水洞/报告）读同一个布尔值，零歧义。
    """
    raw = str(text or "")
    low = raw.lower()
    for name in OVERSEAS_PLATFORMS:
        if name in low:
            return True, name, "explicit"
    # 中文语境下的海外暗示（program/奖励美元/披露政策），仅在无国内关键词时生效
    oversea_hints = ("h1", "hackerone", "bugcrowd", "intigriti", "yeswehack", "synack",
                     "外企", "海外src", "国外src", "美元赏金", "usd bounty", "disclosure")
    domestic_hints = ("补天", "教育行业src", "cncert", "cnnvd", "360src", "百度src",
                      "腾讯src", "阿里src", "美团src", "字节src", "国内src")
    if any(h in low for h in domestic_hints):
        return False, "", "explicit_domestic"
    for h in oversea_hints:
        if h in low:
            return True, h, "hint"
    return False, "", "unspecified"


def annotate_rules(rules: dict | None, text: str) -> tuple:
    """把自然语言判定结果写进 rules_snapshot，返回 (新 rules, 判定说明)。"""
    rules = dict(rules or {})
    if rules.get("overseas") is True or rules.get("flags", {}).get("overseas") is True:
        return rules, "显式海外"
    if rules.get("overseas") is False:
        return rules, "显式国内"
    yes, matched, how = detect_from_text(text)
    rules["overseas"] = yes
    rules["overseas_detected_by"] = how
    rules["overseas_matched"] = matched or ""
    label = "海外SRC" if yes else "国内SRC（未明示）"
    return rules, f"平台判定 {label}（依据 {how or '默认'}{'：' + matched if matched else ''}）"


def is_overseas(session=None, rules: dict | None = None) -> bool:
    rules = rules or {}
    flags = rules.get("flags") or {}
    if flags.get("overseas") is True:
        return True
    if rules.get("overseas") is True:
        return True
    src = str(rules.get("src_platform") or rules.get("bounty_platform") or "").lower()
    return any(name in src for name in OVERSEAS_PLATFORMS)


def project_is_overseas(project) -> bool:
    return is_overseas(rules=(project.rules_snapshot or {}))


def blocked_types(rules: dict | None = None) -> tuple:
    rules = rules or {}
    explicit = set(str(x).lower() for x in (rules.get("overseas_allow") or []))
    return tuple(x for x in DEFAULT_BLOCKED if x not in explicit)


def check_action(action: str, rules: dict | None = None) -> tuple:
    """海外动作闸门：被禁类型返回 (False, 原因)。国内 always True。"""
    if not is_overseas(rules=rules):
        return True, ""
    low = str(action or "").lower()
    for name in blocked_types(rules):
        if name in low:
            return False, f"海外 SRC 禁止 {name} 类测试（program 规则）；如需放行请在授权快照 overseas_allow 显式声明"
    return True, ""


def check_evidence(evidence: str, rules: dict | None = None) -> tuple:
    """海外证据闸：必须可回放；纯文字一律拒（比国内更严的部分在这里）。"""
    if not is_overseas(rules=rules):
        return True, ""
    if not _EVIDENCE_RE.search(str(evidence or "")):
        return False, "海外 SRC 要求可回放物证（burp:/shot:/proof:），文字自述不构成复现"
    return True, ""


def check_low_value(title: str, rules: dict | None = None, detail: str = "") -> tuple:
    """水洞判定：纯配置/纯指纹一律拒；CORS/CSRF 等【有条件收录】。

    海外口径（HackerOne Core Ineligible + Bugcrowd 实战项目）：
      - permissive CORS without demonstrated impact → 不收；能读他人敏感响应 → 收；
      - CSRF on forms with no sensitive actions → 不收；特权上下文敏感状态变更 → 收。
    所以这两个不能一刀切拒，必须查 detail 里有没有影响证明关键词。
    """
    if not is_overseas(rules=rules):
        return True, ""
    low = f"{title or ''}".lower()
    for marker in LOW_VALUE:
        if marker in low:
            return False, f"海外 SRC 不收低价值问题（{marker}），避免 RFD/噪音"
    blob = f"{title or ''} {detail or ''}".lower()
    _impact_marks = ("impact", "影响", "敏感", "sensitive", "读", "窃取", "state_change",
                     "状态变更", "victim", "受害者", "跨账号", "a/b", "跨源读取", "privileged", "特权")
    _has_impact = any(m in blob for m in _impact_marks)
    for marker, (impact, proof) in CONDITIONAL.items():
        if marker in low:
            if not _has_impact:
                return False, (f"海外 SRC 对 {marker} 有条件收录：纯配置不收。"
                               f"需证明「{impact}」，证据要求：{proof}。"
                               f"在发现 detail 里写明影响后再提交。")
            return True, f"有条件放行 {marker}：须附「{proof}」"
    return True, ""


def overseas_prompt_section(session=None, rules: dict | None = None) -> str:
    """注入 planner/worker 提示词的海外纪律段落；国内返回空串，零 token 开销。"""
    if not is_overseas(rules=rules):
        return ""
    bans = "、".join(blocked_types(rules)[:8])
    return (
        "\n【海外 SRC 纪律（该项目启用）】\n"
        f"- 禁止测试类型：{bans} 等，除非授权快照 overseas_allow 显式放行；\n"
        "- 不得访问/留存真实用户数据，使用最小权限测试账号，测试后还原状态；\n"
        "- 禁止高并发自动化，按 program 指定速率上限；\n"
        "- 越权类必须 A/B 双账号对照（只换对象 ID，token 分离）；\n"
        "- 每条发现写明影响面：谁能触发 / 能读到改到什么 / 是否需用户交互；\n"
        "- 判 HIT 前反向验证：去掉攻击参数是否恢复正常，排除缓存与巧合；\n"
        "- 证据必须 burp:/shot:/proof: 可回放，纯指纹/版本号/状态码自述不收；\n"
        "- CORS/CSRF 是【有条件收录】：纯配置不收，但能证明影响的要收，不要漏——\n"
        "  CORS 需证明跨源读到他人敏感响应；CSRF 需证明特权上下文敏感状态变更（A/B 对照）；\n"
        "  开放重定向需证明可致凭证泄露；点击劫持需证明敏感操作可被实际框劫持。\n"
        "- 报告含 CWE / CVSS / 复现步骤；修复披露前不得外传细节。\n"
    )


def report_headers(session=None, rules: dict | None = None) -> dict:
    return {
        "standard": "overseas-bug-bounty" if is_overseas(rules=rules) else "domestic-src",
        "requires_cwe": is_overseas(rules=rules),
        "requires_cvss": is_overseas(rules=rules),
        "disclosure": "coordinated" if is_overseas(rules=rules) else "standard",
    }
