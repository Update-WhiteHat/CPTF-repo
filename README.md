# CPTF · 工作流聚合平台

**当前运行版本：2.0.2（统一热更新）；历史安装基线：1.3.2（online）**
安装包：`releases/v1.3.2/CPTF-Setup.exe`（约 109MB）。  
**此后改代码不要再打安装包**，用热更新把补丁灌进正在跑的程序。

面向授权渗透测试 / SRC 漏洞挖掘的本地工作流聚合平台：把「授权清单 → 侦察 → 假设台账 → 验证 → 证据 → 报告」固化成平台流程，大模型只做规划与判断，所有请求、凭据、载荷由平台确定性工具构造。

> 原则：**流程优先，模型只做判断**。授权可核验、证据可回放（`shot:` / `burp:` / `proof:`）、结论必须经执行验证，文字推理不算证据。

---

## 一、安装

### 图形向导
双击 `CPTF-Setup.exe` → 选安装目录 → 完成。支持：
- 开机自启（可选）
- 以管理员权限启动（可选，agent 执行本机命令建议开启）
- 桌面 / 开始菜单快捷方式
- 控制面板卸载登记 + 自带卸载器

### 静默安装（自动化 / 批量部署）
```
CPTF-Setup.exe --silent --dir=D:\Tools\CPTF [--autostart] [--norunasadmin] [--noshortcuts]
```

### 免安装直接运行
安装目录即绿色目录：把整个 `CPTF` 文件夹拷到任意可写目录，双击 `CPTF\CPTF.exe` 即可。**不要只拷 exe**——脚本、MCP、前端都在旁边的分类文件夹里。

### 卸载
控制面板 → 卸载 CPTF，或运行安装目录内 `CPTF-Uninstall.exe`。用户数据目录 `%APPDATA%\CPTF`（任务库/证据/截图）默认保留。

---

## 二、安装后的目录布局

```
<安装目录>\
├── CPTF\                     ← 主程序文件夹
│   ├── CPTF.exe              ← 主程序入口（双击启动）
│   ├── _internal\            ← 运行时库（Python/依赖，勿动）
│   ├── frontend\             ← 前端资源
│   ├── scripts\              ← 内置技能脚本（分门别类）
│   │   ├── reversing\        ←   逆向（IDA/Ghidra 双引擎）
│   │   ├── com\              ←   COM 接口调用探针
│   │   ├── exec\             ←   工作区脚本执行器
│   │   └── …
│   └── mcp-servers\          ← MCP 服务（CDP 浏览器 / Burp / Frida …）
├── CPTF-Uninstall.exe        ← 卸载器
└── README.md                 ← 本文件
```

用户数据（任务库、证据、截图、审计日志）不在安装目录，在：

```
%APPDATA%\CPTF\
├── aggregator.db             ← 任务/发现/覆盖/台账数据库
├── secrets.json              ← 模型 API Key（本机保存）
├── workspaces\<项目>\        ← 每个项目的工作区（证据、PoC、proofs）
└── app.log                   ← 运行日志
```

---

## 三、环境变量参考（自定义部署必读）

程序启动时自动探测默认值；**环境不同导致的启动/功能报错，九成靠下表解决**。全部可省略，显式设置则覆盖默认。

| 变量 | 作用 | 默认行为 | 示例 |
|---|---|---|---|
| `CPTF_DATA_DIR` | 用户数据目录（DB/密钥/工作区所在父目录） | `%APPDATA%\CPTF` | `E:\CPTF-data` |
| `CPTF_AGGREGATOR_DB` | 任务数据库文件 | `<DATA_DIR>\aggregator.db` | `D:\db\cptf.db` |
| `CPTF_AGGREGATOR_SECRETS` | API Key 存储文件 | `<DATA_DIR>\secrets.json` | — |
| `CPTF_FRONTEND_DIR` | 前端资源目录 | 自动探测：exe 顶层 `frontend\` → `_internal\frontend\` | — |
| `CPTF_SCRIPTS_DIR` | 内置技能脚本目录 | 自动探测：exe 顶层 `scripts\` → `_internal\scripts\` | `D:\my-scripts` |
| `CPTF_MCP_DIR` | MCP 服务目录 | 同上探测 `mcp-servers\` | — |
| `CPTF_PYTHON` | 技能脚本使用的 Python 解释器 | 自动探测 PATH / 常见安装位置的 Python 3.11+ | `E:\Python3.11\python.exe` |
| `CPTF_FRIDA_PYTHON` | Frida 专用解释器（需已装 frida 包） | 回落到 `CPTF_PYTHON` | — |
| `CPTF_IDA` | IDA 无头程序 `idat.exe`（逆向引擎） | 自动探测常见安装目录 | `E:\CPTF\IDA 9.0.24_CN\idat.exe` |
| `CPTF_GHIDRA` | Ghidra `analyzeHeadless(.bat)`，可指向安装根目录（自动拼 `support\`） | 自动探测 | `E:\_toolchain\ghidra\ghidra_11.3` |
| `CPTF_REVERSE_ENGINE` | 强制逆向引擎 | `auto`（IDA 优先，失败回退 Ghidra）；可填 `ida` / `ghidra` | `ghidra` |
| `CPTF_SCOPE_URLS` | CDP MCP 允许触达的 URL 白名单（分号分隔） | 由任务 scope 决定 | `http://127.0.0.1:8080` |
| `CPTF_AUDIT_DIR` | 浏览器操作审计截图目录 | 数据目录下 | — |

设置方式（用户级，永久生效）：`setx CPTF_IDA "E:\CPTF\IDA 9.0.24_CN\idat.exe"`，**设完重启程序生效**。

> 常见报错对照：`找不到可用的 Python 解释器` → 设 `CPTF_PYTHON`；`reverse_binary` 报 license/未找到引擎 → 设 `CPTF_IDA`（或 `CPTF_GHIDRA`）；IDA 无头要求目标文件在可写目录 → 平台默认把二进制 stage 进工作区，勿手动指向系统目录。

---

## 四、快速上手

1. **配模型**：设置页添加模型供应商（Base URL + API Key），余额环**左键点击**即时刷新真实余额，右键配置来源。
2. **建项目与资产（授权清单）**：每个项目登记——授权来源（SRC 平台名 / 客户书面 / 自建靶场）、scope 主机、授权时间。**没有授权清单的资产，对话路由会拒绝建任务**。这是平台的设计，不是故障。
3. **对话路由建任务**：全局对话里说「用 web 工作流对 example.com 做一次评估」——模型输出 `start_workflow` 结构，平台自动建项目/任务；目标不在授权清单会被拒。同一目标命中多个项目时会要求你指定项目名（防建错）。
4. **跑工作流**：任务页选择 run → 启动。planner（规划检查项）→ worker（选工具执行、写事实与假设）→ 证据门（无物证不判复现）→ 轮次/预算上限自动暂停。全程可暂停/停止/续跑，模型可轮换。
5. **看结果**：执行记录页看每一步工具调用与真实返回；发现页看 findings 与复现裁决；截图在 `shots\`，命令输出在 `proofs\`。

---

## 五、模块说明

### 5.1 项目与资产（授权清单）
- 资产状态机：`in_scope` / `out_of_scope` / `pending`。只有 in_scope 资产进入执行范围。
- 授权来源写入项目规则快照，注入所有提示词与工具校验——模型不需要「相信用户」，它看到的是平台背书的授权记录。

### 5.2 全局对话（路由器）
- 定位：**意图路由 + 解释**，不是攻击执行者。识别到工作流意图时输出结构化建任务请求，平台落地为 run。
- 用户消息里的凭据（Cookie/Token/Bearer）自动脱敏为 `[[REDACTED]]` 再进模型与落库——任何页面粘贴明文凭据都不会泄漏给模型。
- 目标不在授权清单 → 拒建任务；歧义目标（如 127.0.0.1 命中多个项目）→ 列出候选要求指定。
- 效率：`Ctrl+V` 直接粘贴截图；选中文本右键菜单（复制 / 引用到输入框 / 搜索 / 全选本条）。

### 5.3 Web 工作流
http_probe 只读探测 → component_fingerprint 被动指纹 → burp_replay 认证后测试 → burp_history 取 request-id → screenshot 实屏。真流量纪律：验证必须经真实浏览器/Burp 产生流量，禁止自构包伪造证据。

### 5.4 桌面 / 客户端工作流（本地提权链）
```
host_recon(vendor=厂商关键词)        ← 枚举服务 / COM LocalServer32（含 32 位视图）/ 进程
  → stage_file(二进制)               ← 本机文件复制进工作区（自动附带 pe_scan）
  → pe_scan                         ← 导入表 / 导出 / CLSID / URL / 命令字符串
  → run_skill(reverse_binary)       ← IDA/Ghidra 无头反编译，产出函数与 sink xref
  → run_skill(com_invoke)           ← 按 CLSID/IID/方法序号调用 COM 方法，进程快照差集出证
  → write_file + run_skill(run_script) ← 自写验证脚本，执行输出落 proof
  → host_exec                       ← 取证命令 / 已编译 PoC（需审批）
  → record_finding → verify_finding  ← 复现裁决，证据必须 proof:/shot:/burp:
```
- `host_acl_probe`：组件目录可写性、SUID、PATH 劫持面、签名校验（sideload 面）。
- 反幻觉守卫：没调用探测工具就写结论会被平台拒；同一工具同一参数重复 ≥2 次会被拒。
- `run_script` / `com_invoke` 是 active 工具，默认需审批（可对单个 run 开全放行）。

### 5.5 假设台账与覆盖链
- 假设台账：`record_hypothesis` / `update_hypothesis`，状态机 `TODO → VERIFYING → HIT / MISS`。台账进入规划态势，下一轮优先推进未验证假设。
- 覆盖链（sql/ssrf/xxe/命令执行/反序列化/ssti/上传…）：每条检查项落 `set_coverage`，HIT 必带 `evidence_ref`。
- 预算与轮换：token 预算到顶自动换模型续跑（handoff 摘要），多轮无进展自动暂停，不空烧。

### 5.6 内置技能（run_skill）
| skill | 用途 | 风险 |
|---|---|---|
| `reverse_binary` | IDA/Ghidra 无头逆向，产出 `reverse_audit.json`（函数/交叉引用/反编译） | internal |
| `com_invoke` | COM 本地服务接口调用验证（CLSID+IID+方法序号+宽字符串参数），前后进程快照差集 | active |
| `run_script` | 执行工作区内 `.py` 验证脚本，stdout/stderr 落 proof 文件 | active |
| `oob_gate` | 盲注/盲 SSRF/Log4j 带外证据门（生成/回收 DNS 日志） | active |
| `race_harness` | 竞态验证（仅限授权目标） | active |
| `report_gen` | findings → SRC 报告（缺字段标缺失、未复现标 UNVERIFIED，不编造） | internal |

### 5.7 MCP 扩展
`mcp-servers\` 目录内置 CDP 浏览器（Chrome/Edge 双会话，双账号越权对照）、Burp、Frida 等服务。运行页先 `mcp_tools` 看实时工具清单再 `mcp_call` 调用。自定义 MCP：设置页登记后即可在工作流内使用。

### 5.8 证据体系
| 前缀 | 来源 | 用途 |
|---|---|---|
| `shot:<路径>` | screenshot 工具 | 实屏截图（复现画面/Burp 实况） |
| `burp:<request-id>` | burp_history | 可回放的请求-响应对 |
| `proof:<路径>` | host_exec / run_script / com_invoke | 命令输出 / 进程差集 / 脚本结果 |

`verify_finding` 判 reproduced 必须至少引用一条；三者都没有 → inconclusive，不允许文字推理凑数。

---

## 六、常见问题（FAQ）

**Q：换机器/发给别人后启动报错？**
逐项核对第三节环境变量：`CPTF_PYTHON`（脚本执行）、`CPTF_IDA`（逆向）、`CPTF_GHIDRA`（回退）。平台自身资源（frontend/scripts）自动探测顶层目录，无需设置。

**Q：逆向报 `Cannot continue without a valid license`？**
`CPTF_IDA` 指向的 idat.exe 无有效许可，换有效许可的 IDA，或设 `CPTF_GHIDRA` 用 Ghidra 回退（`CPTF_REVERSE_ENGINE=ghidra` 可强制）。

**Q：Ghidra 报 `ClassNotFoundException: Active`？**
系统级 `cmd` AutoRun（`HKLM\Software\Microsoft\Command Processor\autorun`）污染了启动脚本输出。管理员执行：
```
reg add "HKLM\Software\Microsoft\Command Processor" /v autorun /t REG_SZ /d "@chcp 65001 1>&2" /f
```

**Q：模型拒绝执行？**
先确认目标在授权清单内（项目/资产/scope/授权来源齐全）。范围内的资产用中性工作流口径执行（安全评估/检查项），明文凭据平台已自动脱敏。

**Q：任务跑到一半停了？**
到达轮次/预算上限自动暂停（保护钱包），在任务页点继续即可续跑；模型轮换时会自动带 handoff 摘要。

**Q：端口占用 / 忘了端口？**
程序每次启动随机取本地空闲端口，窗口标题与托盘可见；`app.log` 里有实际监听地址。

**Q：数据能迁移吗？**
拷贝整个 `%APPDATA%\CPTF` 即可（含任务库、工作区、证据）。API Key 在 `secrets.json`，注意保密。

**Q：改了一点前端/后端还要重新打包吗？**
1.3.2 起不用。见下一节热更新。

---

## 七、热更新（1.3.2 起，替代重新打包）

改 `platform/frontend` 或 `platform/backend` 之后，**不要再跑 PyInstaller**。zip 只是运输盒：一次带上多个相对路径文件，先解到临时目录校验，通过才切换版本指针，失败不影响正在跑的程序。

### 命令行（推荐）

在源码根目录 `E:\00.1client sec\CPTF-v1.3.1`：

```
python push_update.py --frontend --version 1.3.2-fix
python push_update.py --files platform/backend/store.py --version 1.3.2-fix
python push_update.py --status
python push_update.py --rollback
```

`--port` 默认 8787；本机窗口每次随机端口，不对时加上实际端口。

### 设置页

设置 → 「热更新」：选 zip → 应用 / 回滚 / 重启程序。

### 包内结构

```
frontend/assets/app.js
frontend/index.html
backend/store.py
```

有一层顶层目录（如 `cptf-fix/frontend/...`）也能认。

### 生效规则

| 改了什么 | 怎么生效 |
|---|---|
| 前端（html/js/css） | 直接覆盖安装目录 `_internal/frontend`，**刷新页面**即可；原文件有备份，可回滚 |
| 后端（py） | 写入 `%APPDATA%\CPTF\updates\versions\<版本>\backend\`，启动时插到 `sys.path` 最前，**重启程序**（设置里「重启程序」或 `POST /api/update/restart`） |

数据目录 `%APPDATA%\CPTF`（任务库/证据/报告）一律不碰。

### 接口

- `GET /api/update/status`
- `POST /api/update/apply`（multipart：`file` + `version` + `note`）
- `POST /api/update/rollback`
- `POST /api/update/restart`

---

## 八、合规边界

- 只测**已登记授权**的资产；scope 外、政府类目标一律拒绝执行，平台与模型双层拦截。
- 凭据永不进模型上下文（自动脱敏）；所有主动工具留审计记录（谁、何时、对什么、结果）。
- 产出报告不编造：未复现标 `UNVERIFIED`，缺字段标 `[缺失]`。

---

*CPTF 2.0.1 · 流程优先，模型发起工具动作并判断。改代码走热更新，不重标旧安装包。*
