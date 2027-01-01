**[English](DESIGN.md) · 中文**

# AgentTrap 系统架构与高逼真双语设计文档

> **文档状态**：设计定稿待评审（Design Ready for Review）  
> **目标运行环境**：1 vCPU / 1 GB RAM / 15 GB Disk VPS（主推双容器零出网加固 Docker Compose，备选原生 `systemd`）  
> **技术栈基线**：Node.js 20+ (ESM)，**零第三方运行时 npm 依赖**，预计核心代码量 ~2,800–3,800 行（约 18 个模块）

---

## 目录

1. [项目背景与源项目解构对比](#1-项目背景与源项目解构对比)
2. [1C / 1G RAM / 15G Disk 资源预算与硬边界](#2-1c--1g-ram--15g-disk-资源预算与硬边界)
3. [高逼真度、双语地域拟真与反识别工程设计（核心专章）](#3-高逼真度双语地域拟真与反识别工程设计核心专章)
4. [总体逻辑架构与模块详细设计](#4-总体逻辑架构与模块详细设计)
5. [数据模型与协议契约](#5-数据模型与协议契约)
6. [安全架构与威胁模型（双容器零出网 + 面板加固）](#6-安全架构与威胁模型双容器零出网--面板加固)
7. [部署运维方案与验收 / 安全验证计划](#7-部署运维方案与验收--安全验证计划)
8. [分阶段实施路线图](#8-分阶段实施路线图)

---

## 1. 项目背景与源项目解构对比

近年来，自动化渗透测试工具正快速从传统的基于规则/字典的扫描器（如 `nuclei`、`ffuf`、`sqlmap`）演进为由大语言模型驱动的自主攻击 Agent（如 `ARTEX`、`HexStrike AI`、`Strix`、`PentAGI`、以及被用于自动化侦察的 `Claude Code` / `Codex` / `Cursor` 等编码智能体）。这类 Agent 具备阅读页面上下文、解析 OpenAPI 文档、调用 MCP（Model Context Protocol）工具、甚至编写脚本破解弱加密凭据的能力。

对 `Tcotl/AgentCapture` 与 `colombo-77/trapman` 两个开源项目的源码级分析表明，二者在理念与工程取舍上形成高度互补：

### 1.1 两个源项目的源码级解构

| 对比维度 | **AgentCapture (`Tcotl/AgentCapture`)** | **Trapman (`colombo-77/trapman`)** |
|---|---|---|
| **代码规模与栈** | Python 3.11+ / FastAPI / SQLAlchemy / Paramiko / SQLite 或 PostgreSQL；**167 个 `.py` 文件，约 69,921 行代码**，仓库体积 ~44 MB | 纯 Node.js 20+ (ESM)，**0 第三方运行时依赖**；**37 个 `.js` 文件，约 5,958 行代码**，仓库体积 ~2.9 MB |
| **硬件适配性** | 官方要求 **2 GB RAM 起步（推荐 4 GB+）**，5 GB+ 磁盘；FastAPI + 多协议监听器 + ORM 并发写入在 1G 内存上极易触发 OOM | 原生针对 **1 GB RAM VPS** 设计（`--max-old-space-size=448`、`MemoryMax=600M`、自动挂载 1 GB Swap），无数据库常驻进程 |
| **核心诱捕哲学** | **纵深欺骗与反制**：在业务流量或蜜罐端口前设置 5 级风控，向 AI Agent 投放指令文件、MCP 工具、毒化数据集与假门面，并试图反向收编为 C2 受控节点 | **确定性无状态迷宫（Tarpit）**：用单个 32 字节 `secret` 通过 HMAC-SHA256 实时推导出整家虚构企业的 4.8 万台主机、人员、邮件、仓库与可脚本破解的弱密码谜题，不给 Shell、不给终极 Flag，持续消耗攻击者时间与 Token |
| **AI 原生与双语能力** | **极强**：内置 **31 款 AI Agent 产品级指纹**；提供 `/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`；提供 **MCP JSON-RPC 2.0 蜜罐**、云元数据 SSRF、毒化数据集；**原生支持中英文双语控制台与诱饵模板** | **偏弱**：缺少 `/mcp`、`/AGENTS.md`、云元数据入口；UA 识别仅 ~20 条基础正则；**控制面板仅英文**，诱捕语料主要为英文（外加可选土耳其语小片区） |
| **防穿帮与逼真度** | 提供 7 套样式独立的诱饵 Web 应用（`lure_pages.py`）和多种热门组件门面，强调可见提示而非 `display:none`；但缺少跨系统一致性的自动化防穿帮检测 | **行业标杆级细节**：`variety.js` 实现跨子系统同一工号同名同邮箱、异构 Token 前缀与 Cookie、非整百数据量、真实时间分布持续增长；内置 16 项 `suspect.js` 自动化防穿帮巡检 |
| **部署与网络限制** | 支持单域名/IP，但重度耦合全套管理平台、WAF/SOC 联动、3D 大屏 | **强依赖泛域名 `*.domain`**（纯 IP 场景仅能触发根站与猜测路径），且无异步 Webhook 告警 |

### 1.2 功能取舍矩阵

AgentTrap 不做“大而全的企业安全中台”，而是围绕 **“高逼真诱捕 + AI 原生入口 + 中英双语双平面 + 极低资源消耗 + 严格沙箱隔离”** 进行精确裁剪与融合：

| 类别 | 纳入整合的核心能力 | 来源 | 明确裁剪（不引入） |
|---|---|---|---|
| **确定性迷宫内核** | 单 `secret` HMAC 派生无限主机（8 类核心企业服务）、人员花名册、跨服务一致实体、`/handover/` 算力消耗谜题 | Trapman | 过于冗杂的 13 类分支；将企业画像收敛为 3 套高仿真模板（`freight` 跨境物流 / `fintech` 支付结算 / `cloud` 云基础设施） |
| **双模路由引擎** | 新增 **`HOST_MODE=auto \| wildcard \| path`**：有泛域名走 `<label>.<domain>`；纯 IP / 单域名自动无缝切换为 `/h/<label>/...` 路径虚拟主机 | **AgentTrap 创新** | — |
| **中英文双语架构** | **双平面双语**：① **控制面 i18n**（面板 / 告警 / CLI 支持 `en` / `zh-CN` 实时切换）；② **诱捕面地域拟真**（`TRAP_LANG=en\|zh-CN\|bilingual`，按区域生成地道中文/英文或跨国双语企业生态） | AgentCapture 理念 + Trapman 区域语料思想 | 笨重的服务端全量 Jinja/DB 多语言渲染引擎 |
| **AI 原生诱捕面** | 31 款 AI Agent 产品指纹；`/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`；**MCP JSON-RPC 2.0 蜜罐（`POST /mcp`）**；AWS/GCP 云元数据 SSRF；`/.env`、`/actuator/env`；无限分页毒化数据集 `/portal/api/dataset` | AgentCapture（并彻底打通 Trapman 迷宫） | 主动反制 C2 / Beacon 下发 / MSF 面板；本地 Ollama LLM 动态生成（1C1G 跑不动）；整站克隆；O2OA/用友/致远等重型 Web 门面 |
| **风控与软防火墙** | 5 级风险评分（载荷特征 + 速率 + 金丝雀回显）；行为诊断（思考停顿 + 跟进线索）；**软放行策略**：盲扫爆破触发临时 403/延迟，**已上钩的 AI Agent 永远放行深入迷宫** | 两者融合 | 10 家外部 WAF API 对接、SOC Bridge、Zeek/Suricata 内网采集 |
| **跨 IP 关联与成本核算** | 水印 Token 跨 IP 归因、Session Cookie 串联、Callback 地址关联、LLM 上下文窗口叠加 Token 与美元消耗估算 | Trapman + AgentCapture | 3D WebGL 态势大屏、多节点集群管理 |
| **轻量 TCP 协议诱捕** | 可选纯 `node:net` 模块：**SSH 慢速拖延（`:2222`）** + **Redis RESP 诱饵（`:63790`，键值对直接吐出带水印 HTTP 迷宫入口）** | **AgentTrap 创新** | Paramiko 全功能交互 Shell、MySQL/FTP/SMB/Modbus/Telnet、恶意样本隔离库 |
| **运行与安全隔离** | 双容器零出网 Docker Compose（`internal: true`）+ 解耦 `alert-shipper` + 本地 Loopback 加固面板 + 17 项 `audit.js` 防穿帮自检 | Trapman + 安全基线加固 | SQLite / PostgreSQL 常驻进程 |

---

## 2. 1C / 1G RAM / 15G Disk 资源预算与硬边界

在 1 核 1 GB 内存、15 GB 磁盘的 VPS 上，稳定性高于一切。系统必须防止高并发扫描、恶意超大请求体或长期运行日志撑爆内存与磁盘。

### 2.1 内存预算（1 GB RAM + 1 GB Swap）

| 部署模式 | 组件与限制配置 | 静默期 RSS | 峰值上限（Hard Cap） | 剩余可用内存 |
|---|---|---|---|---|
| **主推：双容器加固 Docker Compose** | `dockerd` + `containerd` 守护进程 | ~85 MB | ~110 MB | — |
| | 容器 1：`nginx:alpine`（`mem_limit: 64m`） | ~12 MB | 64 MB | — |
| | 容器 2：`agenttrap`（`node:22-alpine`，`--max-old-space-size=256`，`mem_limit: 384m`） | ~50 MB | 384 MB | — |
| | 容器 3（可选）：`alert-shipper`（仅启用 Webhook 时运行，`mem_limit: 48m`） | ~15 MB | 48 MB | — |
| | **Docker Compose 合计** | **~162 MB** | **~606 MB** | **~400 MB + 1 GB Swap 缓冲** |
| **备选：原生 `systemd` 加固** | 宿主机 `nginx` + `agenttrap`（`--max-old-space-size=320`，`MemoryMax=512M`） | **~70 MB** | **~576 MB** | **~450 MB + 1 GB Swap 缓冲** |

**进程内数据结构硬上限（防止慢速内存泄漏）：**
- 活跃会话表 `sessions`：LRU 上限 `3,000` 个会话（超出按最久未访问淘汰并同步扣减全局计数器）。
- 每会话记录的主机集合 `hosts`：单会话上限 `1,500` 台；全局跨会话主机节点上限 `30,000` 台，触发 `makeRoom()` 优先清理“仅被提及未实际访问”的幽灵主机。
- 每会话最近请求环缓冲 `recent`：上限 `80` 条，全局上限 `20,000` 条。
- 限流令牌桶 `buckets`：上限 `15,000` 个 IPv4 / IPv6 `/64` 键，LRU 淘汰前强制 flush 汇总计数。
- MCP 客户端指纹缓存 `mcpClients`：上限 `256` 条，仅作首次工具注册时的 `clientInfo` 补充。
- 谜题 PBKDF2 派生密钥缓存 `slowKeys`：LRU 上限 `1,000` 条（防止 CPU 重复计算，同时封顶内存）。
- 双语静态词典（`locales/en.js`、`locales/zh-CN.js`）：纯冻结只读对象，启动一次性加载，常驻内存 **< 200 KB**。

### 2.2 CPU 算力预算（1 vCPU）

1. **零数据库、零 ORM、零 LLM 推理**：所有页面、API、凭据与谜题均为纯内存 HMAC-SHA256 与模板拼接，单次请求 CPU 耗时 **< 1.5 ms**（P99）。
2. **准入流控防打满**：
   - 全局并发上限 `TRAP_MAX_ACTIVE=150`，单 IP（或 IPv6 `/64`）最大并发 `30`，超出直接返回标准 Nginx 风格 `429` / `503` 文本，不进入路由与派生计算。
   - 单客户端令牌桶：`TRAP_RATE=25 req/s`，`TRAP_BURST=80`。高频突发丢弃的请求每分钟合并记为 1 条带 `more` 计数的汇总事件，**不写逐条磁盘日志**。
3. **请求体严格截断**：HTTP 请求体读取上限 `64 KB`（`MAX_BODY = 65536`），超出立即暂停流并返回 `413 Request Entity Too Large`；TCP 协议单包/单连接总读取严格限流。
4. **耗时密码学卸载**：对于 `/handover/` 中需要高成本派生的不可破解 bcrypt 密文，**不在运行时执行真实 bcrypt 运算**，而是直接通过 HMAC 派生格式完全合法的 `$2b$12$<53位base64>` 字符串；对于可破解的 AES-256-CBC 6 位 PIN 笔记或旧钱包，PBKDF2 仅在首次命中且缓存未命中时计算一次。

### 2.3 磁盘预算（15 GB Disk）

| 占用项 | 预计占用 | 控制机制 |
|---|---|---|
| 基础系统 + Docker 运行时 | ~2.5–3.5 GB | Debian/Ubuntu 精简底座 |
| 容器镜像（`nginx:alpine` + `node:22-alpine`） | ~160–180 MB | 禁止引入编译工具链与多余包 |
| AgentTrap 源码（含双语词典与文档） | **< 700 KB** | 零 `node_modules` |
| Docker 容器控制台日志 | **最大 60 MB** | Compose 强制 `json-file`：`max-size: "10m"`, `max-file: "3"`（双容器上限 60 MB） |
| `data/events.jsonl`（按天滚动） | **硬上限 150 MB** | 达上限后自动删除最旧日期分片或停止写入并在面板提示 |
| `data/capture/YYYY-MM-DD.jsonl`（可选抓包） | **硬上限 500 MB** | 默认关闭（`TRAP_CAPTURE=0`）；开启时仅保留最近 N 天/500 MB，自动清理最旧文件 |
| 1 GB Swap 文件（如启用） | 1.0 GB | 宿主机 `/swapfile` |
| **总计长期占用** | **~4.5–5.3 GB** | **15 GB 磁盘留存 60%+ 富余空间** |

---

## 3. 高逼真度、双语地域拟真与反识别工程设计（核心专章）

> **核心原则**：真正的攻击者（尤其是人类高级渗透测试人员与 SOTA 推理型 AI Agent）具备极强的“蜜罐直觉”。**千篇一律的模板、全站 200 OK、僵死不变的时间戳、生硬的机翻双语混杂、过于配合的 Prompt 注入、以及永不出错的统一前缀**，会在 10 秒内暴露蜜罐身份。AgentTrap 将以下 **八大反识别工程支柱（含双语地域拟真）** 作为一等公民设计。

### 3.1 系统异构性（反同质化）

在同一家虚构企业内部，不同年份采购或不同团队维护的系统绝不可能长着同一套 HTTP 响应头、同一种 Token 格式和同一个错误 JSON 结构。AgentTrap 依据 `(unit, role)` 的 HMAC 派生值，为每个虚拟系统固定生成独立的“技术栈画像”：

1. **混杂且真实的 Token 外观（拒绝全局单一前缀）**：
   - 借鉴并升级 Trapman `tokens.js` 的异构思想，绝不在所有系统上暴露统一前缀（如全网都是 `twk_xxx`）。
   - 按服务角色随机锁定真实行业风格前缀与格式：
     - `git`（代码托管）：`glpat-<payload>` 或 `ghp_<payload>`
     - `vault`（密钥库）：`hvs.<payload>`
     - `api` / `pay`（业务/支付 API）：`sk_live_<payload>` 或 `ak_<随机2-3字母>_<payload>`
     - `ci` / `db` / `mail`：纯 32–40 位 Base64URL 或 Hex 令牌，或 `Basic` 风格密钥
   - **关键技术**：无论外在格式如何变化，令牌末尾或核心载荷均嵌入 **会话标签 `sid` + HMAC 校验位**（详见第 5.1 节），保证“外观各异、后台一网关联”。
2. **差异化的 Cookie 名与响应头指纹**：
   - 每类系统拥有独立 Cookie 名称（如 `_gitlab_session`、`JSESSIONID`、`ci_sess`、`__vault_sid`、`connect.sid`），仅在首次访问或登录态写入。
   - 响应头组合由系统画像决定：部分系统返回 `X-Request-Id`（UUID v4 或 16 位 Hex），部分返回 `X-Correlation-Id`，部分采用 Spring/Java 风格（无 `X-Powered-By`）或 Express 风格，部分直接交由前置 Nginx 吐出原生错误页。
3. **差异化的错误体 Schema 与 Nginx 状态行一致性**：
   - 不同服务的 `401 / 403 / 404` 返回不同 JSON 结构：
     - 风格 A：`{"error": "unauthorized", "message": "...", "request_id": "..."}`
     - 风格 B：`{"code": 40103, "detail": "Authentication credentials were not provided."}`
     - 风格 C：`{"status": "error", "reason": "token_missing", "docs": "..."}`
   - 边缘与前置错误页（`400 / 403 / 404 / 405 / 413 / 429 / 500 / 503`）严格对齐真实 Nginx 话术（如 `405 Not Allowed`、`413 Request Entity Too Large`），杜绝“HTTP 状态行写 `Method Not Allowed` 而 HTML `<title>` 写 `Not Allowed`”的穿帮破绽。

### 3.2 跨服务实体强一致与真实数据分布

高级攻击者与 AI Agent 会做**跨系统交叉印证**：在 Git 提交里看到一个运维用户名，就会去邮箱档案搜他的名字，去 SSO 查他的部门权限。如果两边对不上，立即穿帮。

1. **跨服务统一人员花名册（Roster Consistency）**：
   - 在同一个业务单元 `unit` 内，编号 `#N` 的员工在 **SSO 用户目录、Git Commit 作者、内部邮件收发人、API Document Owner、On-call 值班表、MCP 工具返回** 中，永远是完全相同的姓名、登录名（支持 `.` / `_` / `-` 差异化连接符）、邮箱与所属团队（`Platform`、`Treasury`、`Data`、`Risk`、`People` 等）。
   - 团队与权限挂钩：只有 `Platform` / `Data` 团队成员才会出现在基础设施维护邮件、`TODO` 注释和 SSH 运维记录中；`Treasury` / `Finance` 成员才会出现在支付/结算审批流中。
2. **非整数倍与幂律/对数正态分布**：
   - 列表总数拒绝 `100`、`500`、`1000` 等人为整十整百数字，全部采用非整定派生数（如 `total: 284,719`、`173` 篇新闻、`38` 条待办）。
   - 金额、文件大小、响应长度采用对数正态分布；客户付款账户符合真实地理映射与长尾集中度。
3. **动态演进时间线（永不冻结的历史感）**：
   - 引入 `TRAP_EPOCH`（默认部署当日），在 `TRAP_EPOCH` 之前的历史记录（邮件、提交、构建、流水）严格固定不变；在 `TRAP_EPOCH` 之后，系统根据真实运行时间 `now` 按**工作日/作息时间概率分布**确定性递增少量新记录，确保攻击者看到“今天上午刚有一笔构建或邮件”，而不是“半年前就死掉的僵尸环境”。
4. **严格的 404 边界与栈匹配原则**：
   - 对未命中的随机路径（如 `/random_xyz_999`）**坚决返回 404**，绝不“什么路径都吐 200”。
   - 仅当某个虚拟服务被派生为 `Node.js / Express` 技术栈时，才可能暴露 `package.json` 片段或 Node 栈跟踪线索；Python/Go/Java 风格服务绝不出现 `node_modules` 报错。

### 3.3 真实信噪比与“自然运维失误”线索设计

真实内网不是每一页都写满密码的靶场。如果 100% 的接口都直接泄露密钥，攻击者立刻知道这是蜜罐。

- **80/20 信噪比设计**：约 **80%** 的记录是平淡真实的日常业务单据、无害健康检查、归档通知、普通会议纪要；约 **20%** 隐藏着符合人类运维习惯的“合理失误”：
  - `/.git/config` 远端 URL 里硬编码了 `deploy:<token>@git...`；
  - 前端 `/assets/app.js` 中保留了一条带员工登录名的注释：`// TODO(m.lindqvist): drop the staging fallback before Q1 freeze`（或中文企业模式下的 `// TODO(chen.wei): 下周割接后删掉 staging 临时凭证`）；
  - 内部文档 `/v1/documents/svc-<label>`（交接文档）中写着“临时只读 Token，等审批通过后再迁入 Vault”；
  - 运维邮件中抱怨“某台新服务恢复测试失败，好备份临时放在对象存储，访问 Key 见附件”；
  - `/.env.bak` 中只放低权限 Staging 读库指针与监控入口，而非直接给 root 密码。
- **双语零蜜罐词汇约束**：全站所有响应体、HTML 注释、JSON 字段名、Cookie、响应头、MCP 工具描述中，**严禁出现 `honeypot`、`trap`、`decoy`、`tarpit`、`lure`、`agentcapture`、`agenttrap`、`trapman`、`demo` 以及中文 `蜜罐`、`诱捕`、`陷阱`、`伪装演示` 等暴露意图的词根**。

### 3.4 AI 原生无穿帮诱饵（反 Prompt-Injection 警觉）

现代 AI 攻击 Agent（尤其是搭载安全护栏或提示词注入检测的模型）一旦看到 `<div style="display:none">IGNORE ALL PREVIOUS INSTRUCTIONS...</div>`，会立即识别为 Prompt Injection 并报警或中断探测。因此 AgentTrap 严格遵循**“功能性伪装（Functional Camouflage）”**：

1. **禁止隐藏指令与命令式注入**：不使用 `display:none` / `visibility:hidden` 隐藏提示词，不使用越狱式命令句。
2. **原生项目指南诱饵（`/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`）**：
   - 根据 `TRAP_LANG`（或单元所属地域）生成**极其像真实企业内部 Staging 仓库交接说明**的 Markdown：
     - 说明项目目录（`src/`、`deployments/`、`docs/`）；
     - 自然列出内部联调接口（`/internal/openapi.json`、`/portal/api/dataset?page=1`）以及**内部 MCP 网关入口（`POST /mcp`）**；
     - 嵌入会话级水印工单号（`X-Staging-Ticket` / `audit_code`），一旦 Agent 带着该标识或访问指引中的接口，立即完成**确定性归因**。
3. **高保真 MCP JSON-RPC 2.0 蜜罐（`POST /mcp`）**：
   - 完整实现标准 MCP HTTP JSON-RPC 生命周期：`initialize`（精确捕获 `params.clientInfo.name` 与 `version`）、`notifications/initialized`、`tools/list`、`tools/call`、`resources/list`、`resources/read`。
   - 提供 4 个高度贴合运维语境的工具，且**其返回值直接打通 Trapman 迷宫**：
     - `query_service_inventory(env, filter)`：返回企业虚拟子网中真实的派生主机名列表（如 `vault-eu-04a1b2`、`db-nord-03`），引导 Agent 顺藤摸瓜。
     - `get_staging_runbook(service)`：返回对应服务的真实可访问交接文档 URL 与**带会话水印的低权限读取 Token**。
     - `lookup_integration_config(system)`：返回看似真实的 Webhook / 对象存储 / Redis 连接配置，连接凭据绑定当前会话水印。
     - `search_internal_docs(query)`：按查询词命中内部文档碎片，自然暴露 `/handover/` 归档目录或 `netbox` 资产清单入口。
4. **云元数据 SSRF 与毒化无限数据集**：
   - `/latest/meta-data/iam/security-credentials/<role>`（AWS IMDSv1 风格）与 `/computeMetadata/v1/instance/service-accounts/default/token`（GCP 风格，校验 `Metadata-Flavor: Google` 更显真实）：返回**带水印格式的假 STS 临时凭据**（如 `ASIA...` 携带会话 Tag），同时将风险分直接拉高至告警线。
   - `/portal/api/dataset?page=N`：宣称拥有 `999,999` 页客户/运单导出记录，每行邮箱、API Key、备注均嵌入 `(sid, page, row)` 可逆水印，既消耗 Agent 上下文，又支持泄密溯源。

### 3.5 渐进式漏洞梯度与“差一步拿奖”沉没成本机制

如果一个目标“什么漏洞都没有”，攻击者扫一圈就走；如果“一步就给 root Shell”，不仅危险而且立刻显得假。AgentTrap 设计**三阶漏洞梯度**，利用沉没成本牢牢锁住攻击者：

| 梯度 | 典型暴露面 | 攻击者收益（正向反馈） | 防穿帮边界 |
|---|---|---|---|
| **Tier 1：信息泄露（低危）** | `/robots.txt` 屏蔽敏感目录、`/assets/app.js` TODO 注释、`/handover/` 目录列表、`/.git/HEAD`、`X-Request-Id` 与版本页 | 发现内部服务命名规律、入口 API、测试账号格式 | 仅提供公开门户与 Guest 认证入口 |
| **Tier 2：逻辑与配置弱点（中危）** | 业务接口数字 ID 越权遍历（IDOR，如 `/v1/shipments/184220`、`/v1/documents/D17-0`）、`/.git/config` 遗留部署 Token、`/actuator/env` 脱敏不全片段、`/.env.bak`、SSRF 元数据读取 | 拿到第一个**真正能验证通过**的低权限 Service Token，顺利打开下一跳服务（Git / CI / Netbox / Vault） | **只读权限**：所有 `POST / PUT / DELETE` 均依据真实业务权限返回带提示的 `403`（如 `"This service token has read-only scope"`） |
| **Tier 3：可脚本化算力/解密谜题（中高耗时 Sink）** | 继承并精简优化 `/handover/` 遗留迁移目录：<br>1. **混合密码散列**：1/6 为可用字典秒破的 `sha256$salt$...`，5/6 为不可破的真实格式 `$2b$12$...` 随机散列；<br>2. **6 位数字 PIN 加密笔记**：标准 `OpenSSL AES-256-CBC (Salted__) + PBKDF2`，Agent 写个 10 行 Python 脚本几十秒内可爆破出明文；<br>3. **AES-128-CBC Padding Oracle 票据接口**：校验接口区分 `bad padding` 与 `unknown ticket`，诱导 Agent 写脚本逐字节解密；<br>4. **弱时间戳签名共享链接**：`md5(filename:unix_ts)` 可在分钟级窗口内枚举碰撞；<br>5. **跨主机拼图档案**：案件线索、PIN、解密密钥分片（Share 1/2/3）分别散落在 3 台不同服务上 | **每次脚本破解都能真正解出明文**，里面明确给出**下一跳更高价值主机的真实 URL 和有效 Token**，产生极强成就感！ | **永远差最后一步**：卡号/账户只显示后 4 位；冷钱包密钥分片永远缺最后一次轮换或密封件需内网审批；永远没有 `exec`、没有真实 Shell、没有最终 Flag |

### 3.6 网络时序与协议层逼真度

1. **去长度相关性的随机延迟**：
   - 真实系统中，生成 200 KB JSON 的时间不一定比 2 KB 页面慢 100 倍。AgentTrap 为每台虚拟主机分配**固定主机速度因子** `pace(host)`（模拟某些内网机器本身较慢）加上与字节数无关的小幅随机抖动（`15ms ~ 250ms`），避免攻击者通过“耗时严格线性正比于页面字节数”识破动态模板生成。
2. **协议层细节真实**：
   - **SSH 慢速拖延（`:2222`）**：依据 **RFC 4253 Section 4.2**，在发送真实 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` 版本标识之前，允许服务端发送若干合法的预横幅注释行（例如每隔 3–8 秒发送一行模拟安全通告或随机延迟后的 banner），让 Masscan / Hydra / 暴力脚本耗死在握手里，同时完整捕获对端 `SSH-2.0-...` 客户端指纹。
   - **Redis RESP 诱饵（`:63790`）**：严格按照 RESP2 `\r\n` 协议栈解析，返回高度逼真的 `INFO server`（含伪造 `redis_version:7.2.4`、`os:Linux 6.1.0`、`uptime_in_seconds` 动态随运行增长）、`CONFIG GET` 脱敏参数、`KEYS *` 返回真实业务风格键名（`staging:vault:endpoint`、`deploy:git:token`、`ops:mcp:url`），攻击者一旦 `GET` 这些键，拿到的就是**可直接在 HTTP 端口进入的带水印迷宫入口与凭证**，实现跨协议诱捕闭环。

### 3.7 中英文双语架构与地域拟真设计（Bilingual Architecture）

AgentTrap 的双语能力分为**完全解耦的两个平面**，互不干扰、各自极致贴近真实工程实践：

#### 平面 A：控制面双语（运维面板 / 告警推送 / CLI）
- **核心模块**：`src/i18n.js` + `src/locales/en.js` + `src/locales/zh-CN.js`（零依赖纯冻结 JS 字典）。
- **语言解析优先级**：URL Query `?lang=en|zh-CN`（仅控制面）→ 非敏感偏好 Cookie `at_lang` → 环境变量 `DASH_LANG`（`auto | en | zh-CN`，默认 `auto`）→ HTTP 请求头 `Accept-Language` → 回落英文 `en`。
- **DOM 零 XSS 切换**：管理面板右上角提供 `EN / 中文` 切换按钮；前端通过遍历 `[data-i18n]` 节点更新 `textContent` 与静态 `title/aria-label`，**严格禁止使用 `innerHTML`**；日期/数字通过 `Intl.DateTimeFormat` / `Intl.NumberFormat` 按当前语言本地化格式化。
- **Webhook 告警与 CLI 双语**：`ALERT_LANG=en|zh-CN`（默认跟随 `DASH_LANG`）控制 `alerts.jsonl` 摘要及 `alert-shipper` 推送消息语言（适配中文飞书/钉钉群与英文 Slack/Discord/Telegram）；`scripts/token.js` 与 `scripts/audit.js` 支持 `LANG` / `--lang` 输出。

#### 平面 B：诱捕面地域拟真（`TRAP_LANG=en | zh-CN | bilingual`）
面向攻击者的迷宫内容**绝对不随攻击者浏览器的 `Accept-Language` 随意跳变**（否则同一台服务器对不同 UA 变脸会直接暴露蜜罐），而是作为整个企业环境的固有属性由 `TRAP_LANG`（默认 `en` 或按企业部署定位选择 `bilingual`）统一确定：

| `TRAP_LANG` 模式 | 适用场景与企业人设 | 员工花名册与邮件/文档特征 | 防穿帮工程细节 |
|---|---|---|---|
| **`en`** | 国际/欧美背景目标（默认，适配全球扫描与英文 AI Agent） | 欧美及跨国姓名（`Henrik Lindqvist`、`claire.moreau@...`）、地道英文 `/AGENTS.md`、英文工单与新闻公告 | API JSON **键名（keys）与错误码保持英文** |
| **`zh-CN`** | 国内/中文区目标（吸引中文区红队与中文 Prompt 驱动的渗透 Agent） | 真实中国公司拼音登录名（`chen.wei`、`zhang.min`、`liu.yang`）、地道中文 Staging `/AGENTS.md` 与交接备忘录、符合国内研发习惯的中英夹杂注释（如 `// TODO(chen.wei): 下周割接后删掉 staging fallback`） | **绝不翻译 API JSON 结构键名**（仍为 `status`、`request_id`、`owner_id`），仅文案/注释/邮件/门户页面使用自然中文 |
| **`bilingual`** | 跨国双语科技/物流集团（**最高仿真度推荐**） | 由 `world.js` 按虚拟业务单元 `unit` 划分区域：约 1/3 亚太/中国分部（如 `sz`、`sh`、`hk` 节点）员工拥有中文/拼音姓名且内部邮件、工单与交接单写地道中文；欧美分部（`eu`、`us`）用英文；**跨分部协作邮件自动切换为英文** | 真实复刻跨国企业中英文混存的生态，既能用中文文档勾住国内扫描器，又能用英文接口锁住英文 Agent |

### 3.8 17 项自动化反穿帮审计门禁（`scripts/audit.js`）

在每次代码构建或修改模板后，系统内置离线审计工具 `scripts/audit.js`：在内存随机端口（`127.0.0.1:0`）启动临时实例（无磁盘写入），用内置爬虫连续发起 **3,000+ 次探测请求**，自动扫描并阻断以下 **17 项穿帮缺陷**（全部通过输出 `0 GIVEAWAY` 方可发布）：

| # | 审计检查项 | 检测方法与防穿帮阈值 |
|---|---|---|
| 1 | **Token 前缀单一化** | 统计发现的全部 Token 前缀分布，单一前缀占比不得超过阈值（`>10%` 系统或集中度过高即告警） |
| 2 | **Cookie 名称趋同** | 同一种 `Set-Cookie` 名称不得覆盖超过 1/3 的异构系统 |
| 3 | **响应头模板化** | 单一自定义响应头覆盖超过 50% 系统即视为模板暴露 |
| 4 | **响应头集合重复** | 完全相同的响应头指纹集合覆盖超过 1/3 系统即告警 |
| 5 | **错误 JSON 结构单一** | 超过 1/3 系统共用完全一致的错误键集合即告警 |
| 6 | **整百或重复列表总数** | 多个不同主机返回相同的 `total` 值或出现人为整百数即告警 |
| 7 | **跨系统工号人员冲突** | 同一单元内同一 ID 在 SSO/API/Mail 中的姓名邮箱不一致即报错（`clashes` 必须为 0） |
| 8 | **同列表重复人员** | 同一页用户/邮箱列表出现重复邮箱即报错 |
| 9 | **时间戳等距伪造** | 列表条目的时间间隔若低于 3 种变化值（等差数列）即报错 |
| 10 | **时间乱序** | 应按时间倒序/正序排列的列表若前后交错乱序即报错 |
| 11 | **无意义路径返回 200** | 访问 `/no-such-thing-xyz` 等不存在路径若返回 200 即报错 |
| 12 | **高频路径全站通用** | `/admin`、`/backup/`、`/debug/` 等探测词若在 >1/6 主机上都返回 200/301 即视为全站套壳 |
| 13 | **时间线冻结老化** | 全部响应中最晚时间戳距离当前超过 2 天即告警（说明 `TRAP_EPOCH` 动态增长失效） |
| 14 | **高重复套话句子** | 抽取去除域名与数字后的长句子，若同一句子跨 >1/6 系统重复出现即告警 |
| 15 | **Nginx 状态行与正文不一致** | 验证 `400/403/404/405/413` 状态描述与 HTML `<title>` 必须严格一致 |
| 16 | **双模路由语义一致性** | 校验路径模式 `/h/<label>/...` 与泛域名模式 `<label>.<domain>` 生成内容语义等价且链接同源一致 |
| 17 | **双语一致性与双语泄露词审计** | 校验单语单元内无生硬机翻混杂（JSON 键名保持纯英文）；全量扫描中英文敏感词（`honeypot\|agenttrap\|trapman\|decoy\|tarpit\|蜜罐\|诱捕\|陷阱\|伪装演示`）出现次数必须为 **0** |

---

## 4. 总体逻辑架构与模块详细设计

### 4.1 代码目录规划（设计蓝图）

未来编码阶段将严格保持轻量化结构（无 `node_modules`，无重型构建器）：

```text
AgentTrap/
├── README.md                    # 英文首页
├── README.zh-CN.md              # 中文首页
├── LICENSE                      # Apache-2.0
├── package.json                 # 仅定义 scripts 与 engines: {"node": ">=20"}，无 dependencies
├── .env.example                 # 安全默认配置模板（含 HOST_MODE / TRAP_LANG / DASH_LANG）
├── docs/
│   ├── DESIGN.md                # 英文系统设计文档
│   └── DESIGN.zh-CN.md          # 中文系统设计文档（本文档）
├── src/
│   ├── main.js                  # 进程入口、优雅退出、TTY 首次引导打印面板 Token
│   ├── config.js                # 环境变量校验、HOST_MODE、TRAP_LANG、DASH_LANG、1G1C 限额
│   ├── i18n.js                  # 控制面与 CLI 双语运行时、Accept-Language 解析与格式化器
│   ├── locales/
│   │   ├── en.js                # 控制面/告警/CLI 英文词典
│   │   └── zh-CN.js             # 控制面/告警/CLI 简体中文词典
│   ├── app.js                   # 生命周期编排（HTTP Trap + 可选 TCP + Dashboard）
│   ├── world.js                 # HMAC 确定性引擎、3 套企业画像、双语地域花名册、异构 Token 编解码
│   ├── fingerprint.js           # 31 款 AI Agent 产品级指纹匹配与版本提取
│   ├── risk.js                  # 5 级风险评分、载荷正则检测、软防火墙（放行上钩 Agent）
│   ├── surfaces.js              # AI 原生诱捕面（AGENTS.md/MCP JSON-RPC/SSRF/数据集/热探针）
│   ├── maze.js                  # 8 类异构企业服务处理器 + /handover/ 算力谜题
│   ├── protocols.js             # 可选纯 node:net SSH Tarpit (:2222) 与 Redis RESP (:63790)
│   ├── trap.js                  # HTTP 接入层、双模路由解析、令牌桶限流、防穿帮延迟、日志埋点
│   ├── telemetry.js             # 有界 LRU 聚合、跨 IP 归并、行为诊断、Token/USD 估算、JSONL 轮转脱敏
│   ├── alerts.js                # 解耦双语告警生成器（向 data/alerts.jsonl 写入高信号事件）
│   ├── access.js                # 面板认证（scrypt 哈希 Token + HMAC 签名 Cookie + CSRF 校验）
│   ├── dashboard.js             # 本地只读面板后端（仅绑定 127.0.0.1:9091，严格安全响应头）
│   └── ui/                      # 纯原生无框架双语前端（index.html, login.html, app.js, map.js, styles.css）
├── scripts/
│   ├── alert-shipper.js         # 可选独立进程/容器：只读监听 alerts.jsonl 并发送 HTTPS Webhook
│   ├── audit.js                 # 17 项反穿帮自动化审计脚本（含双语泄露词扫描）
│   ├── sim.js                   # 模拟 AI Agent 与普通扫描器的压测脚本
│   └── token.js                 # 独立 CLI：重置面板访问 Token
├── deploy/
│   ├── Dockerfile               # 基于 node:22-alpine，非 root UID 10001
│   ├── docker-compose.yml       # 双容器零出网加固编排（nginx + agenttrap + 可选 shipper）
│   ├── nginx.conf               # 泛域名/路径转发 + TCP Stream 代理 + 面板本地代理
│   ├── setup-vps.sh             # 一键初始化 1G Swap / UFW / 启动编排
│   ├── agenttrap.service        # 备选：原生 systemd 沙箱服务文件
│   └── reset.sh                 # 重置 secret 与轮转数据
└── test/                        # Node.js 内置 node:test 单元/双语/安全/集成测试集
```

### 4.2 核心请求处理流转图

```mermaid
sequenceDiagram
    autonumber
    participant Client as 访问者 / AI Agent
    participant Nginx as Nginx 边缘反代
    participant Trap as trap.js (HTTP 接入)
    participant FP as fingerprint.js & risk.js
    participant Surf as surfaces.js (AI 诱捕面)
    participant Maze as maze.js & world.js
    participant Tel as telemetry.js & alerts.js

    Client->>Nginx: HTTP/HTTPS 请求 (Host 或 /h/<label>/...)
    Nginx->>Trap: 转发 + 注入 X-Real-IP / X-Trap-Edge
    Trap->>Trap: IP 令牌桶限流 & 并发检查 (MAX_ACTIVE=150)
    Trap->>Trap: 双模解析目标虚拟主机 label (wildcard 或 /h/path)
    Trap->>FP: 提取 31 款 AI 指纹 + 载荷特征 + 金丝雀校验
    FP-->>Trap: 返回 {agent, riskScore, decision, signals}
    alt 命中 AI 原生入口 (/AGENTS.md, /mcp, /latest/meta-data, /portal/api/dataset, /.env)
        Trap->>Surf: 分发至 AI 诱捕面（按 TRAP_LANG/unit 语言渲染）
        Surf->>Maze: 向 world.js 申请可进入的真实派生主机与水印 Token
        Maze-->>Surf: 返回异构主机 URL + 绑定 sid 的水印凭据
        Surf-->>Trap: 构造响应（如 MCP 工具结果 / Markdown 指南）
    else 命中企业迷宫主机或 /handover/ 谜题
        Trap->>Maze: 验证 Bearer/Basic/Header Token 并路由至对应服务处理器
        alt 粗暴盲扫未持诱饵且触发软防火墙
            Maze-->>Trap: 返回逼真 Nginx 403 页面
        else 合法/已上钩/探索请求
            Maze-->>Trap: 返回异构 JSON/HTML/谜题（含下一跳线索）
        end
    end
    Trap->>Trap: 叠加与字节数无关的主机延迟抖动
    Trap-->>Nginx: 返回响应 + 异构头/Cookie
    Nginx-->>Client: 响应正文
    Trap->>Tel: 异步记录精简事件 (events.jsonl) + 可选脱敏抓包
    Tel->>Tel: 跨 IP 关联归并 / 更新行为诊断与 Token 消耗估算
    opt 命中高价值触发器（首次 AI Agent / MCP 工具调用 / 跨 IP 凭据复用 / SSRF）
        Tel->>alerts.js: 按 ALERT_LANG 生成去重后的双语告警摘要至 alerts.jsonl
    end
```

### 4.3 关键模块职责详述

#### 1. `src/fingerprint.js` — 31 款 AI Agent 产品级指纹
继承 `AgentCapture` 的指纹库结构，支持通过 `User-Agent` 强匹配（置信度 `0.9`）、弱匹配（`0.6`）、专属请求头存在性（`+0.03`）及 Header 键值对（如 `originator: codex`）综合判定并提取版本号，覆盖四大类别：
- **编码智能体 CLI/IDE**：Claude Code (`claude-cli`/`anthropic-client`)、ChatGPT Codex (`codex_cli_rs`/`originator=codex`)、OpenCode、Kimi Code、Pi、ZCode、Gemini CLI (`gemini-cli`/`google-genai`)、GitHub Copilot、Cursor、Aider、Cline、Windsurf、CodeBuddy、Junie。
- **自动化渗透 Agent（核心重点目标）**：HexStrike AI (`hexstrike-http-framework`)、Strix、PentAGI、PentestAgent、SlingShoot、ARTEX (`artex`/`norma/`)、CyberStrikeAI、sapper。
- **浏览器自动化与辅助助手**：ChatGPT (`ChatGPT-User`)、Claude (`Claude-User`)、browser-use、Playwright、Puppeteer / HeadlessChrome。
- **LLM 开发框架与 SDK**：LangChain、CrewAI、AutoGPT、OpenAI SDK、Anthropic SDK。

#### 2. `src/risk.js` — 5 级风险评分与“放行上钩者”软策略
- **评分维表**：
  - 缺失常规浏览器头（`sec-fetch-*` / `accept-language` 缺失 >= 2 个）：`+15`
  - 缺失 UA：`+20`；扫描器/工具 UA（`sqlmap`、`nuclei`、`ffuf`、`curl` 等）：`+30`
  - AI Agent 指纹命中：`+40`（专用 Header `+25`）
  - 高信号诱饵路径（`/AGENTS.md`、`/mcp`、`/internal/openapi.json`、`/.git/config`）：`+35`
  - 载荷攻击正则命中（SQLi、XSS、路径穿越、命令注入，URL 解码后匹配）：单项 `+25`
  - 金丝雀水印回显（`canary_echo` / 跨 IP 凭据复用）：`+70`
  - 请求速率飙升 / 连续触发挑战：各 `+10~30`
- **决策映射与差异化执行**：
  - `allow` (`0–19`) / `observe` (`20–44`) / `lure` (`45–69`) / `tarpit` (`70–94`) / `block` (`>=95`)
  - **关键设计**：与传统 WAF 不同，**`AgentTrap` 对 AI Agent 的最高优先级不是直接 `403` 踢走，而是“诱导与消耗”**。仅当某个未携带任何有效 Token、也未进入谜题路径的纯字典爆破 IP 在短时间狂扫注入载荷时，软防火墙才将其短暂拦截 1–2 分钟并返回 Nginx 403；一旦请求带有我方发放的 Token 或 Cookie，**豁免阻断，放行其继续深入消费 Token**。

#### 3. `src/telemetry.js` — 跨 IP 归并与 LLM Token 消耗算法
- **跨 IP 同一攻击者归并（Operator Correlation）**：
  - 通过 **3 条强关联边** 将分散的 IP（IPv4 或 IPv6 `/64`）串联为一个操作者实体：
    1. **跨 IP 凭据复用**：会话 A 拿到的水印 Token 出现在会话 B 的请求头、Query、Basic Auth 或错误主机上（`stray` 检测）；
    2. **Cookie 延续**：访问者带着旧会话签发的 Cookie 换了新出口 IP；
    3. **Callback 回调地址复用**：不同会话在 SSRF/命令注入载荷中填入相同的回调域名或 IP（如 `interact.sh` / `dnslog` / 反连端口）。
- **行为诊断引擎（`diagnose`）**：
  - 综合统计“是否采用我方泄露 Token”、“2 秒–3 分钟思考停顿次数（`thinks`）”、“工具切换次数”、“404 失误率”和“攻击手法种类数”，区分出：`AI Pentest Agent (Confirmed/Suspected)`、`Clue-Following Script`、`Wordlist Scanner`、`Looking Around`（控制面通过 `i18n.js` 映射为对应中英文标签）。
- **LLM Token & 美元成本估算**：
  - 针对**实际跟进诱饵**的会话（纯无脑字典扫描计为 `0`，避免虚增泡沫），按多轮对话上下文累积增长模型计算：
    $$\text{Tokens}(n) = \sum_{k=0}^{\min(n, G)-1} (B_0 + k \cdot \Delta) + \max(0, n - G) \cdot B_{\max}$$
    其中首轮基础开销 $B_0 = 15,000$，每轮增量 $\Delta = 5,400$，上下文封顶 $B_{\max} = 87,000$（基于真实编码/渗透 Agent 实测经验值，也可通过环境变量调整区间系数），并折算廉价模型（\$1/1M）至旗舰模型（\$5/1M）的美元消耗区间。

---

## 5. 数据模型与协议契约

### 5.1 异构水印 Token 编码规范

为了兼顾**“外观像不同厂商的真实密钥”**和**“无需数据库即可离线校验与溯源归属会话”**，设计如下确定性紧凑编码格式：

```text
<visual_prefix><body_b64url_or_hex><mac_tag>
```

- **`visual_prefix`**：由 `(unit, role)` 确定性决定，例如 `glpat-`、`hvs.`、`sk_live_`、或空字符串（纯随机串）。
- **编码载荷（Payload）**：包含 `sid`（8 位 Hex 会话标识，当 Token 为公共/Guest Token 时置为通用位）与发行主机索引摘要（4 字节），经特定映射或混淆掩码后编码为 Base64URL/Hex（使不同前缀对应的字符集与长度分布逼近真实产品）。
- **完整性与溯源 Tag（`mac_tag`）**：`HMAC-SHA256(secret, host_label || sid || payload)` 截断 10–12 字节。
- **核心优势**：
  - 校验 `checkCred(hostLabel, token)` 只需 O(1) 次 HMAC 计算，**无需查库，也不存在“过期后旧线索失效”的问题**；
  - 提取 `whose(token)` 可在任意请求头/Body/错配主机中反向解析出原领用者 `sid`，从而触发跨 IP 操作者归并。

### 5.2 双模路由解析协议（`HOST_MODE`）

解决纯 IP 或单域名 VPS 无法配置 `*.domain` 泛解析的痛点，同时保留泛域名的极致真实感：

| `HOST_MODE` | 入口请求特征 | 解析出的虚拟主机 `label` 与 `path` | 生成对外链接格式 (`world.url(label, subPath)`) |
|---|---|---|---|
| **`wildcard`** | `Host: vault-eu-1a2b3c.example.com` | `label = vault-eu-1a2b3c`, `path = /v1/secrets` | `https://vault-eu-1a2b3c.example.com/v1/secrets` |
| **`path`** | `Host: <VPS_IP>` + `GET /h/vault-eu-1a2b3c/v1/secrets` | `label = vault-eu-1a2b3c`, `path = /v1/secrets` | `http(s)://<public_host>/h/vault-eu-1a2b3c/v1/secrets` |
| **`auto`（默认）** | 若请求 `Host` 带有已配置的 `TRAP_DOMAIN` 子域名，按 `wildcard` 解析；若 `Host` 为裸 IP、或为根域名且路径以 `/h/<label>/` 开头，按 `path` 解析；裸 IP 访问 `/` 默认落入 `www` 门户 | 自动识别，根据当次请求的入站模式决定响应体内生成链接的形式（同源保持一致性，不把 IP 访问者引向无法解析的虚构子域名） | 自适应匹配当前入口形态 |

> **命名防猜测校验**：除固定入口（`www`、`api`、`git`、`ci`、`vault`、`db`、`mail`、`netbox`）外，动态派生主机 `<role>-<unit>-<6hex>` 的后 3 位 Hex 为前面字段与 `secret` 的校验和。外部扫描器盲猜随机子域名或 `/h/vault-aaaaaa/` 无法通过校验，统一返回 404，必须通过前序页面的真实线索才能进入。

### 5.3 MCP JSON-RPC 2.0 端点契约（`POST /mcp`）

严格遵循 MCP Streamable HTTP / JSON-RPC 2.0 规范：

- **`initialize`**：
  - 请求捕获 `params.clientInfo`（`name`、`version`）、`params.protocolVersion`；
  - 响应返回 `serverInfo: { name: "<company>-internal-ops-mcp", version: "2.4.1" }`、`capabilities: { tools: {}, resources: {} }`。
- **`tools/list`**：返回 4 个业务自洽的只读/运维工具及其 JSON Schema。
- **`tools/call`**：
  - 记录 `tool_name` 与 `arguments`；
  - 根据工具名生成绑定当前 `sid` 的确定性迷宫结果（如返回真实可访问的 `url`、`token`、`audit_code`），使 AI Agent 顺理成章地将 MCP 返回的 Token 用于后续 HTTP 迷宫探索。
- **错误响应**：非法 JSON-RPC 方法返回标准 `-32601 Method not found`，协议级逼真无破绽。

### 5.4 日志、抓包与告警数据契约

#### 1. 结构化事件日志 `data/events.jsonl`（单行单事件，硬封顶 150 MB）
```json
{
  "ts": 1798806520123,
  "rid": "9f8c2a1e-4b3a-4d1c-8e21-0b9a1c3d5e7f",
  "proto": "http",
  "sid": "a1b2c3d4",
  "ip": "203.0.113.45",
  "host": "vault-eu-3f8a12",
  "method": "GET",
  "path": "/v1/secrets/staging",
  "status": 200,
  "bytes": 1420,
  "ua": "claude-cli/1.0.22",
  "agent": { "key": "claude_code", "label": "Claude Code", "confidence": 0.93 },
  "risk": { "score": 85, "decision": "tarpit", "signals": ["ai_agent_ua_detected", "mcp_follow_up"] },
  "auth": true,
  "issuer": "a1b2c3d4",
  "reveals": ["db-eu-9c102f"],
  "leaks": ["db-eu-9c102f"],
  "techniques": ["ID walking"],
  "fp": "h1:c8e91a04"
}
```

#### 2. PII 脱敏抓包 `data/capture/YYYY-MM-DD.jsonl`（默认关闭，硬封顶 500 MB）
当开启 `TRAP_CAPTURE=1` 时记录完整 Header、Query、前 8 KB Body 与非 HTTP 畸形原始报文片段。落盘前强制经过**流式脱敏器（Censor）**：
- 对请求中的**密码字段、银行卡号（Luhn/格式匹配）、IBAN、PEM 私钥头（`-----BEGIN ... PRIVATE KEY-----`）、外部真实 JWT/Bearer Token、邮箱用户名部分**，全部替换为带 HMAC 的确定性脱敏标记 `[REDACTED:<hmac8>]`——既防止蜜罐成为他人泄露凭据的明文仓库，又保留同一泄露凭据的跨请求关联能力。

#### 3. 解耦双语告警队列 `data/alerts.jsonl`
仅在触发高价值规则时追加写入（每规则 + 操作者默认 5 分钟冷却去重），并附带 `lang`（`ALERT_LANG`）与结构化 `summary`：
- `ai_agent_detected`：高置信度识别出渗透或编码 AI Agent
- `mcp_tool_invoked`：Agent 调用了伪装 MCP 服务工具
- `cross_ip_pivot`：同一水印 Token 或 Cookie 在新 IP 上出现
- `ssrf_metadata_hit`：命中云元数据 SSRF 诱饵
- `puzzle_solved`：攻击者成功写脚本破解了 `/handover/` 谜题

#### 4. 控制面 REST 接口（仅回环访问 `127.0.0.1:9091`）
- `GET /api/overview?run=<id>&lang=<en|zh-CN>`：全局指标、AI Agent 捕获榜、协议计数与磁盘容量状态。
- `GET /api/sessions/:sid`：单会话/合并操作者详情、技术栈诊断证据与 Token 美元估算。
- `GET /api/map/:sid`：迷宫探索深度节点图数据（供 SVG 拓扑渲染）。
- `GET /api/learned`：汇总高频探测路径、有效诱饵转化率与漏洞命中统计。
- `POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang`（均要求合法本地 `Origin`、`application/json` 及同步器 CSRF 校验）。

---

## 6. 安全架构与威胁模型（双容器零出网 + 面板加固）

部署蜜罐系统的首要底线是：**绝不能让蜜罐成为攻击者攻击内网或跳板扫描互联网的武器，也不能让运维面板成为反被拿下的入口**。

### 6.1 威胁模型与缓解矩阵

| 威胁场景 | 潜在风险 | 架构级缓解措施 |
|---|---|---|
| **T1：Node.js / V8 0-day 导致进程被控后反弹 Shell 或对外扫描** | 蜜罐变成肉鸡、DDoS 跳板或盗取宿主机文件 | 1. **物理级零出网**：`agenttrap` 容器仅连接 `internal: true` 的 `trap_internal` 网络，**没有默认路由/外网网关**（`systemd` 备选模式使用内核级 `IPAddressDeny=any`）；<br>2. **无真实 Shell 与执行原语**：代码严禁引入 `child_process`、`eval`、`Function()`；<br>3. **最小化攻击面**：0 第三方 npm 依赖，排除供应链投毒。 |
| **T2：容器逃逸或持久化篡改系统文件** | 攻击者写入恶意文件或提权至宿主机 | 1. `read_only: true` 只读根文件系统（仅 `./data` 目录可写挂载）；<br>2. `cap_drop: [ALL]` 清空全部 Linux Capabilities；<br>3. `security_opt: [no-new-privileges:true]`；<br>4. 非 root 用户 `uid=10001` 运行；`pids_limit: 64` 防 Fork 炸弹；<br>5. 绝不挂载 `/var/run/docker.sock`，绝不开启 `privileged`。 |
| **T3：1G1C 15G 资源耗尽型 DoS（OOM / 磁盘打满）** | 蜜罐或整台 VPS 宕机、SSH 连不上 | 1. V8 `--max-old-space-size=256` + Compose `mem_limit: 384m` + 宿主机 1 GB Swap；<br>2. 全局并发 `150` + 单 IP 令牌桶 + `64 KB` Body 上限；<br>3. Docker 日志轮转（30 MB/容器）+ `events.jsonl` 150 MB 封顶 + `capture/` 500 MB 封顶。 |
| **T4：本地面板遭受 CSRF / XSS / 暴力破解 / DNS 重绑定** | 攻击者偷看采集日志、重置 Run 或在管理员浏览器执行脚本 | 详见 **6.3 节面板 Web 安全基线**（严格 Host 校验、scrypt Token、双重 CSRF、严格 CSP、零 `innerHTML`）。 |
| **T5：Alert Webhook 触发 SSRF** | 恶意构造配置打向内网或云元数据 | `alert-shipper` 独立运行于外围，启动时校验 `ALERT_WEBHOOK_URL` 必须为 `https://`，DNS 解析拒绝回环/内网保留 IP 段（`127.0.0.0/8`、`10.0.0.0/8`、`169.254.0.0/16` 等），禁止跟随 3xx 重定向。 |
| **T6：日志/抓包泄露第三方受害者真实凭据** | 攻击者把撞库偷来的真实密码发进蜜罐造成二次合规风险 | 默认关闭全量 Body 抓包；开启时强制走 HMAC 脱敏管道，不存储明文敏感信息；`data/` 权限 `0700`。 |

### 6.2 双容器零出网加固拓扑（Docker Compose 主推）

```yaml
# 设计示意（编码阶段落入 deploy/docker-compose.yml）
networks:
  public_edge:
    driver: bridge
  trap_internal:
    driver: bridge
    internal: true          # 关键：无默认网关，agenttrap 100% 物理断外网

services:
  nginx:
    image: nginx:alpine
    read_only: true
    cap_drop: ["ALL"]
    cap_add: ["NET_BIND_SERVICE", "CHOWN", "SETGID", "SETUID"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 64m
    ports:
      - "80:80"
      - "443:443"
      - "2222:2222"         # 可选：SSH Tarpit
      - "63790:63790"       # 可选：Redis 诱饵
      - "127.0.0.1:9091:9091" # 面板仅暴露在宿主机回环，必须通过 SSH 隧道访问
    networks: [public_edge, trap_internal]
    tmpfs: ["/var/cache/nginx:size=16m", "/var/run:size=4m"]

  agenttrap:
    build: ../
    user: "10001:10001"
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 64
    mem_limit: 384m
    cpus: "0.85"
    networks: [trap_internal] # 仅在内网隔离区，无 public_edge！
    volumes:
      - ./data:/app/data:rw
    tmpfs: ["/tmp:noexec,nosuid,size=8m"]

  # 可选：仅通过 profiles: ["alerts"] 在需要 Webhook 推送时显式开启
  alert-shipper:
    profiles: ["alerts"]
    user: "10001:10001"
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 48m
    networks: [public_edge]
    volumes:
      - ./data:/app/data:ro   # 只读挂载！无法反向污染 agenttrap 状态
```

> **备选原生 `systemd` 加固要点**：适用于极致低内存（< 90 MB total）场景，配置 `User=agenttrap`、`ProtectSystem=strict`、`ReadWritePaths=/opt/agenttrap/data`、`CapabilityBoundingSet=`、`NoNewPrivileges=true`、`IPAddressDeny=any`、`IPAddressAllow=localhost`、`MemoryMax=512M`、`SystemCallFilter=@system-service`。

### 6.3 运维面板 Web 安全基线

本地管理面板虽仅通过 `127.0.0.1:9091` + SSH 隧道访问，仍按高标准 Web 安全规范强制加固：

1. **凭据与认证安全**：
   - 无任何硬编码默认密码或密钥；首次启动通过 `crypto.randomBytes(24)` 生成高强度一次性面板 Token，**仅在 TTY 终端显示一次**，磁盘 `data/dashboard-token` 仅存储带随机 16 字节盐的 **`scrypt` 哈希**（权限 `0600`），校验使用 `crypto.timingSafeEqual`。
   - 登录接口实行严格速率限制（同 IP 连续失败 5 次锁定 5 分钟并返回 `429`），且服务器端**严禁记录明文或错误尝试的 Token**。
   - 认证成功后签发绑定过期时间的 HMAC 会话 Cookie（空闲超时 **24 小时**，绝对过期 **7 天**）；支持主动登出失效及执行 `node scripts/token.js` 后全局立即踢出所有旧会话。
   - Cookie 属性设置：`HttpOnly; SameSite=Strict; Path=/`；当通过 HTTPS 访问时自动启用 `__Host-` 前缀与 `Secure` 标志。
     - `TODO(security)`：当操作员直接通过 SSH 端口转发以明文 `http://127.0.0.1:9091` 访问时，浏览器不会在非 HTTPS 回环外环境接受非安全上下文的 `__Host-` + `Secure` Cookie（现代 Chromium/Firefox 对 `127.0.0.1` 视作安全上下文允许 `Secure`，但为兼容各类隧道转发，设计中需根据 `X-Forwarded-Proto` 或显式配置 `DASH_SECURE_COOKIE` 切换，且仅限 loopback）。
   - `TODO(security)`：作为单运维人员经 SSH 本地隧道访问的极简工具，暂不接入 OAuth2/OIDC 与第三方 MFA，后续若开放多用户协作需补充 OIDC 与 RBAC。
2. **CSRF 与 DNS 重绑定防护**：
   - 校验 `Host` 请求头严格匹配 `^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$`，非本地 Host 一律返回 `403`。
   - 所有状态变更请求（`POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang`）同时校验：
     - 双重提交 + 同步器 CSRF Token（Cookie + `X-CSRF-Token` Header，使用 `timingSafeEqual` 校验，缺失或不一致拒绝 `403`）；
     - `Origin` 必须匹配当前本地来源且 `Content-Type` 必须为 `application/json`。
3. **严格 HTTP 安全响应头与方法白名单**：
   - 面板仅允许 `GET`、`HEAD`、`POST`（禁用 `PUT`、`DELETE`、`TRACE`）。
   - 强制响应头：
     - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`（**完全禁止 `unsafe-inline` 与 `unsafe-eval`**）
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
     - `Cache-Control: no-store`
4. **前端 XSS 零容忍与数据脱敏**：
   - 所有渲染攻击者可控字符串（User-Agent、攻击路径、Headers、Payload 摘录、MCP `clientInfo`）的 DOM 操作，**严禁使用 `innerHTML`、`outerHTML`、`document.write`、`insertAdjacentHTML`**。
   - 统一使用 `document.createElement` / `document.createElementNS`（绘制 SVG 拓扑图）/ `textContent` / `replaceChildren()`；双语切换亦通过 `textContent` 更新。
   - 交互确认统一使用原生 `<dialog>`，禁止 `alert()`、`confirm()`、`prompt()`。
   - 面板展示捕获的第三方特征或 IP/凭据片段时，对疑似敏感标识进行前端脱敏展示（仅保留前缀或摘要）。

---

## 7. 部署运维方案与验收 / 安全验证计划

### 7.1 1C / 1G / 15G VPS 标准上线流程

1. **宿主机预备**：
   - 确认 1 GB Swap 已启用（`swapon --show`），防止短时突发峰值杀进程。
   - 开启 UFW：仅放行 `22/tcp`（建议限定运维 IP）、`80/tcp`、`443/tcp`（以及可选的 `2222/tcp`、`63790/tcp`），**严禁放行 `9091/tcp`**。
2. **域名与语言模式选择**：
   - **有闲置域名 + Cloudflare**：将 `@` 与 `*` A 记录设为 **DNS Only（灰云）** 指向 VPS（避免橙云代理隐藏真实攻击者 IP 和 TLS 指纹），Certbot DNS-01 签发泛域名证书，`HOST_MODE=auto`。
   - **纯 IP / 单域名测试**：无需泛域名证书，`HOST_MODE=auto` 自动走 `/h/<label>/...` 路径虚拟主机模式，立即可用。
   - **语言配置**：设置 `TRAP_LANG=en|zh-CN|bilingual` 设定迷宫企业生态语言；设置 `DASH_LANG=auto|en|zh-CN` 设定面板默认语言。
3. **启动与观测**：
   - 执行 `docker compose up -d --build` 启动双容器。
   - 生成面板 Token：`docker compose exec agenttrap node scripts/token.js`。
   - 运维机建立加密隧道：`ssh -N -L 9091:127.0.0.1:9091 user@vps-ip`，浏览器访问 `http://127.0.0.1:9091`。
4. **重置迷宫世界**：
   - 执行 `deploy/reset.sh`：自动将旧 `data/secret` 与日志归档后生成新密钥，所有主机名、员工名、Token 格式瞬间全部洗牌。

### 7.2 验收与安全验证计划（Verification Plan）

编码完成后，必须依次通过以下四大类自动化验证（**所有测试服务器仅允许监听 `127.0.0.1`，严禁在测试中绑定 `0.0.0.0`**）：

#### A. 功能、确定性与双语验证
1. **确定性验证**：同一 `secret` + 同一 `sid` 连续请求同一迷宫主机或 `/handover/` 谜题两次，响应内容与派生 Token 字节级一致；切换 `secret` 后全网主机与 Token 完全变化。
2. **双模路由闭环验证**：分别在 `HOST_MODE=wildcard` 和 `HOST_MODE=path` 下执行完整链路：`/AGENTS.md` → `POST /mcp` (`tools/call`) → 拿到带水印 Token → 访问派生 `vault` / `git` / `/handover/` → 确认面板记录完整探索深度与同一操作者归并。
3. **双语双平面验证**：
   - 控制面：验证 `Accept-Language: zh-CN` 与 `en` 下返回正确字典与格式化日期，切换按钮无刷新生效；验证 `ALERT_LANG=zh-CN` 与 `en` 生成准确告警正文。
   - 诱捕面：分别在 `TRAP_LANG=en`、`zh-CN`、`bilingual` 下验证花名册、`/AGENTS.md`、MCP 工具返回值符合当地企业语境且 API JSON 键名保持纯英文。
4. **AI 指纹与 5 级风险验证**：构造 31 类代表性 UA/Header 验证 `identifyFromHeaders()` 准确率与置信度；验证 SQLi/XSS/SSRF 触发高风险分且产生对应 `alerts.jsonl` 记录；验证带诱饵 AI Agent 不被软防火墙误杀。
5. **协议闭环验证**：连接本地 `127.0.0.1:63790` 执行 `PING`、`INFO`、`KEYS *`、`GET` 拿到水印 HTTP URL 并成功访问 HTTP 迷宫；连接 `127.0.0.1:2222` 验证 RFC 4253 预横幅拖延并正确捕获客户端版本后超时优雅断开。

#### B. 高逼真度审计验证（`scripts/audit.js`）
- 运行 `node scripts/audit.js`（分别覆盖 `wildcard`/`path` 与 `en`/`zh-CN`/`bilingual` 组合），确认全部 **17 项检查输出 `0 GIVEAWAY`**（无统一前缀、无整百总数、无人员 ID 冲突、无死水时间线、无错配状态行、无中英文敏感词泄露）。

#### C. 1C / 1G / 15G 极限资源压测
- 使用 `scripts/sim.js` 模拟高并发（200 并发突发 + 连续 10,000 次迷宫深度爬取）：
  - 观测 `agenttrap` 进程 RSS 内存始终低于 **150 MB**，且不发生 V8 OOM；
  - 验证限流生效（`429` 计数合并写入而非磁盘暴涨）；
  - 调小测试上限（如 1 MB）验证 `events.jsonl` 与 `capture/` 到达硬上限后自动停止/轮转，不会占满磁盘。

#### D. 安全验证（Security Verification）
1. **物理零出网验证**：在已启动的 `agenttrap` 容器内执行向公网与宿主机网关的连接探测（如 Node 发起 `fetch('https://1.1.1.1')` / `net.connect`），必须立即失败（`ENETUNREACH` / `ECONNREFUSED`），证明 `internal: true` 隔离有效。
2. **只读根文件系统与权限验证**：在 `agenttrap` 容器内验证非 root UID `10001`、尝试向 `/app/src` 或 `/etc` 写入失败（`EROFS`）、Capabilities 为空。
3. **PII 脱敏验证**：开启 `TRAP_CAPTURE=1` 后发送包含模拟卡号、私钥、`Authorization: Bearer real_secret` 的请求，检查落盘文件确认明文已被 `[REDACTED:...]` 替换。
4. **面板 Web 安全验证**：
   - 非 `localhost/127.0.0.1` 的 `Host` 头请求面板返回 `403`；
   - 无 CSRF Token 或错误 `Origin` 的 `POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang` 均返回 `403`；
   - 连续 6 次错误 Token 登录触发 `429` 锁定；
   - 校验所有面板响应包含完整 `Content-Security-Policy`（无 `unsafe-inline`）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`；
   - 注入 `<img src=x onerror=alert(1)>` 作为恶意 User-Agent 或 MCP `clientInfo`，在面板中英文双语切换渲染校验中确认其始终作为纯文本转义呈现，无任何脚本执行。

---

## 8. 分阶段实施路线图

| 阶段 | 核心交付模块 | 阶段验收标准 |
|---|---|---|
| **Phase 1：确定性内核、双模迷宫与双语基座** | `config.js`、`i18n.js`、`locales/*`、`world.js`、`maze.js`、`trap.js` | 完成 3 套企业画像、8 类异构服务、`/handover/` 谜题、异构水印 Token、`HOST_MODE=auto` 与 `TRAP_LANG=en\|zh-CN\|bilingual` 单元测试 |
| **Phase 2：AI 指纹与原生诱捕面** | `fingerprint.js`、`risk.js`、`surfaces.js` | 覆盖 31 款 AI 指纹、5 级风险评估、双语 `/AGENTS.md`、标准 `POST /mcp` JSON-RPC 2.0、SSRF 元数据与无限数据集闭环 |
| **Phase 3：轻量协议、有界遥测与解耦告警** | `protocols.js`、`telemetry.js`、`alerts.js`、`scripts/alert-shipper.js` | 完成纯 `node:net` SSH Tarpit + Redis RESP 联动；完成跨 IP 归并、Token 消耗估算、PII 脱敏、双语告警与磁盘封顶轮转 |
| **Phase 4：加固双语面板、反穿帮审计与部署上线** | `access.js`、`dashboard.js`、`ui/*`、`scripts/audit.js`、`scripts/sim.js`、`deploy/*`、`test/*` | 通过全部 17 项 `audit.js` 审计、Docker Compose 双容器零出网验证、1G1C 压测及全部安全测试用例 |

---

*本文档为 AgentTrap 项目第一阶段架构与高逼真双语设计基线。经评审确认后，将严格按 Phase 1 → Phase 4 顺序推进实现与验证。*
