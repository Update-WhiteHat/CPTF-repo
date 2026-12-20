"""组件指纹规则库（被动识别 → RCE 敏感度）。

对应 RDPT 10 号模块 §1 的可执行子集。区别：
  10 号模块跑在 Burp XML 导出上（离线）；
  这里跑在活流量上（http_probe / burp_replay 的响应头+正文），一次请求零额外探测。

规则只做**被动特征匹配**：不主动发包、不猜版本号、不把"像"当"是"。
命中只产出 VERIFYING 假设（下一步怎么验写清楚），不等于漏洞。
"""
import re

# (id, 名称, 匹配位置, 正则, CVE/风险提示, 建议下一步)
RULES = [
    ("shiro", "Apache Shiro", "any", r"rememberMe=deleteMe|Shiro|shiro\.jar",
     ["CVE-2016-4437 Shiro-550（rememberMe AES 硬编码 → 反序列化 RCE）",
      "CVE-2020-1957 路径绕过", "CVE-2023-34478 路径穿越"],
     "带 rememberMe=deleteMe 发一次请求，看响应是否回 deleteMe；再用 Shiro-550 检测器验 key"),
    ("fastjson", "Fastjson", "body", r"fastjson|com\.alibaba\.fastjson|autoType",
     ["1.2.24 autoType RCE", "1.2.47 缓存绕过", "1.2.68 safeMode 绕过"],
     "在 JSON body 里塞 {\"@type\":\"java.net.Inet4Address\",\"val\":\"OOB域名\"}，看是否触发 DNS 回连"),
    ("jackson", "Jackson", "body", r"jackson|com\.fasterxml",
     ["CVE-2020-24616 / CVE-2019-14379 多态反序列化"],
     "找接受 JSON 且回显异常栈的接口，测试 enableDefaultTyping 的多态 gadget 字段"),
    ("struts2", "Struts2", "any", r"struts|\.action\b|S2-",
     ["S2-045/046（Content-Type OGNL）", "S2-048/052/057/059/061/062"],
     "对 .action 端点用 Content-Type OGNL 探针（OOB 优先，避免盲打）"),
    ("log4j", "Log4j2", "any", r"log4j|log4j-core",
     ["CVE-2021-44228 JNDI RCE", "CVE-2021-45046", "CVE-2021-45105 DoS"],
     "任何会被记日志的字段（UA/XFF/参数）注入 ${jndi:ldap://OOB/a}，看 OOB 回连"),
    ("spring_actuator", "Spring Boot Actuator", "body",
     r"\"_links\"|/actuator|Whitelabel Error Page|spring-boot",
     ["actuator/env 泄露（可改 eureka/配置）", "actuator/heapdump 内存取凭据",
      "jolokia/loggers 写文件 → RCE 链"],
     "探 /actuator、/actuator/env、/actuator/heapdump；env 可读即高价值"),
    ("swagger", "Swagger/OpenAPI", "body", r"swagger-ui|swagger-resources|openapi\":\"3",
     ["接口全量暴露（隐藏接口/内部接口）"],
     "拉 /v2/api-docs 或 /v3/api-docs，把接口清单回灌成假设表（每接口一条越权/注入假设）"),
    ("nacos", "Nacos", "body", r"nacos|Nacos",
     ["默认口令 nacos/nacos", "CVE-2021-29441 User-Agent 绕过鉴权", "配置泄露含 DB 口令"],
     "试 /nacos/v1/auth/users?pageNo=1&pageSize=9 与默认口令；能读配置即拿数据库"),
    ("druid", "Druid 监控", "body", r"druid|Druid Stat",
     ["/druid/index.html 未授权", "session 明文 → 会话劫持"],
     "直接开 /druid/index.html；能进就翻 SQL 监控拿真实查询"),
    ("xxljob", "XXL-JOB", "body", r"xxl-job|XXL-JOB",
     ["默认口令 admin/123456", "执行器未授权 → GLUE 模式 RCE"],
     "登录后台 → 执行器管理 → GLUE(Java) 写命令；默认口令先试"),
    ("weblogic", "WebLogic", "any", r"WebLogic|weblogic",
     ["CVE-2020-14882/14883 未授权 RCE", "CVE-2019-2725", "CVE-2017-10271 XMLDecoder"],
     "先打 14882 未授权控制台，再按版本选 XMLDecoder/T3 链"),
    ("tomcat", "Tomcat", "any", r"Apache-Coyote|Tomcat",
     ["manager/html 弱口令 → war 部署", "CVE-2017-12615 PUT 任意写", "Ghostcat AJP 文件读取"],
     "探 /manager/html 与 AJP 8009；PUT 先看是否 405"),
    ("jboss", "JBoss", "any", r"JBoss|jboss",
     ["CVE-2017-12149 反序列化", "jmx-console 未授权部署 war"],
     "探 /jmx-console、/invoker/readonly"),
    ("jenkins", "Jenkins", "any", r"Jenkins|X-Jenkins",
     ["未授权 script 控制台 → RCE", "CVE-2018-1000861", "CVE-2024-23897 任意文件读"],
     "探 /script、/manage；23897 用 CLI 读 /etc/passwd 证明即可"),
    ("gitlab", "GitLab", "any", r"GitLab|gitlab",
     ["CVE-2021-22205 ExifTool RCE", "CVE-2023-2825 路径穿越"],
     "看版本号（/help 页），<13.10.3 试 22205 图片上传"),
    ("confluence", "Confluence", "any", r"Confluence|confluence",
     ["CVE-2023-22515 提权管理员", "CVE-2022-26134 OGNL RCE", "CVE-2023-22527 模板注入"],
     "探 /setup/setupadministrator.action（22515）或 URI 直接 OGNL（26134）"),
    ("thinkphp", "ThinkPHP", "body", r"ThinkPHP|thinkphp",
     ["5.0.23/5.1.31 多版本 RCE（s=index/\\think\\app/invokefunction）"],
     "打 invokefunction&function=call_user_func_array 的 phpinfo 探针（无害回显）"),
    ("laravel", "Laravel", "body", r"laravel|Laravel",
     ["CVE-2021-3129 Ignition RCE（debug=true）"],
     "看是否开 debug（错误页 Ignition 面板），再打 3129 日志投毒链"),
    ("php", "PHP", "header", r"X-Powered-By:\s*PHP",
     ["版本泄露 → 已知 CVE", "PHP-FPM 未授权(9000)"],
     "记版本，查对应 CVE；顺手探 9000 端口"),
    ("dotnet", "ASP.NET", "header", r"X-AspNet|ASP\.NET|\.aspx",
     ["ViewState 反序列化（machineKey 泄露时）", "CVE-2020-0688"],
     "看 ViewState 是否可预测/未签名"),
    ("grafana", "Grafana", "any", r"Grafana|grafana",
     ["CVE-2021-43798 任意文件读", "CVE-2024-9264 SQL 表达式 RCE"],
     "直接打 /public/plugins/alertlist/../../../../etc/passwd（43798）"),
    ("kibana", "Kibana", "any", r"Kibana|kibana",
     ["CVE-2019-7609 原型污染 RCE"],
     "看版本，<6.6.1 试 Timeline 原型链"),
    ("elasticsearch", "Elasticsearch", "body", r"\"cluster_name\"|You Know, for Search",
     ["未授权访问 → 全量数据", "CVE-2015-1427 Groovy 沙箱绕过 RCE"],
     "GET /_cat/indices 看是否未授权；有数据即高危"),
    ("redis", "Redis", "body", r"-ERR unknown command|redis_version",
     ["未授权 → 写 crontab/SSH key/webshell", "主从复制 RCE"],
     "redis-cli -h 直连 INFO；未授权先证明只读，再评估写路径"),
    ("minio", "MinIO", "any", r"MinIO|minio",
     ["CVE-2023-28432 信息泄露（凭据）", "默认口令 minioadmin"],
     "POST /minio/bootstrap/v1/verify 拿 env 里的密钥（28432）"),
    ("zabbix", "Zabbix", "any", r"Zabbix|zabbix",
     ["CVE-2022-23131 会话伪造", "CVE-2024-22120 SQL 注入"],
     "看 /index.php 版本；23131 用 saml 签名绕过拿 admin"),
    ("solr", "Solr", "any", r"Solr|solr",
     ["CVE-2019-17558 Velocity 模板 RCE", "CVE-2017-12629"],
     "探 /solr/admin/cores 是否未授权；开 params.resource.loader 后打 velocity"),
    ("ofbiz", "Apache OFBiz", "any", r"OFBiz|ofbiz",
     ["CVE-2023-51467 鉴权绕过", "CVE-2023-49070 XML-RPC RCE"],
     "打 /webtools/control/xmlrpc;/?USERNAME=&PASSWORD=&requirePasswordChange=Y"),
]

_COMPILED = []
for _rid, _name, _where, _pattern, _cves, _next in RULES:
    _COMPILED.append((_rid, _name, _where, re.compile(_pattern, re.I), _cves, _next))


def _header_text(headers) -> str:
    if isinstance(headers, dict):
        return "\n".join(f"{k}: {v}" for k, v in headers.items())
    return str(headers or "")


def scan(headers=None, body: str = "", cookies: str = ""):
    """被动匹配。返回命中列表（含证据片段与建议下一步），外加 RCE 敏感度汇总。"""
    header_text = _header_text(headers)
    body_text = (body or "")[:200000]
    cookie_text = cookies or ""
    hits = []
    for rid, name, where, pattern, cves, next_step in _COMPILED:
        haystacks = []
        if where in ("any", "header"):
            haystacks.append(("header", header_text))
        if where in ("any", "body"):
            haystacks.append(("body", body_text))
        if where in ("any", "cookie"):
            haystacks.append(("cookie", cookie_text))
        for source, text in haystacks:
            match = pattern.search(text or "")
            if not match:
                continue
            start = max(0, match.start() - 40)
            hits.append({
                "id": rid, "component": name, "where": source,
                "evidence": (text[start:match.end() + 40] or "").replace("\n", " ")[:180],
                "cves": cves, "next_step": next_step,
            })
            break
    rce_like = {"shiro", "fastjson", "struts2", "log4j", "weblogic", "jboss", "jenkins",
                "confluence", "thinkphp", "laravel", "xxljob", "solr", "ofbiz", "grafana",
                "elasticsearch", "redis", "minio", "spring_actuator", "nacos", "druid"}
    level = "high" if any(h["id"] in rce_like for h in hits) else ("medium" if hits else "none")
    return {"hit_count": len(hits), "rce_sensitivity": level, "hits": hits,
            "note": "被动指纹=候选，不是漏洞。命中后按 next_step 生成 VERIFYING 假设再验。"}
