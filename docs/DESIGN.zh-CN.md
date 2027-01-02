**[English](DESIGN.md) · 中文**

# AgentTrap 系统架构与高逼真双语设计文档

> **文档状态**：设计修订稿（有条件通过后收口，待进入 Phase 0 实施）  
> **目标运行环境**：1 vCPU / 1 GB RAM / 15 GB Disk VPS（主推分层隔离 Docker Compose，备选原生 `systemd`）  
> **技术栈基线**：Node.js 20+ (ESM)，**零第三方运行时 npm 依赖**，目标核心代码量 ~4,500–6,500 行（设计目标，待实施验证；含双语语料、30+ 款多类别客户端与 AI 相关指纹、MCP 核心子集、TCP 诱饵、脱敏管道与加固面板，约 18 个核心模块）

---

## 目录

1. [项目背景与源项目解构对比](#1-项目背景与源项目解构对比)
2. [1C / 1G RAM / 15G Disk 资源预算与硬边界](#2-1c--1g-ram--15g-disk-资源预算与硬边界)
3. [高逼真度、双语地域拟真与反识别工程设计（核心专章）](#3-高逼真度双语地域拟真与反识别工程设计核心专章)
4. [总体逻辑架构与模块详细设计](#4-总体逻辑架构与模块详细设计)
5. [数据模型与协议契约](#5-数据模型与协议契约)
6. [安全架构与威胁模型（分层隔离 + 面板加固）](#6-安全架构与威胁模型分层隔离--面板加固)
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
| **AI 原生与双语能力** | **极强**：内置 **30+ 款多类别客户端与 AI 相关指纹**（精确数量以代码指纹库自动统计为准）；提供 `/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`；提供 **MCP JSON-RPC 2.0 蜜罐**、云元数据 SSRF、毒化数据集；**原生支持中英文双语控制台与诱饵模板** | **偏弱**：缺少 `/mcp`、`/AGENTS.md`、云元数据入口；UA 识别仅 ~20 条基础正则；**控制面板仅英文**，诱捕语料主要为英文（外加可选土耳其语小片区） |
| **防穿帮与逼真度** | 提供 7 套样式独立的诱饵 Web 应用（`lure_pages.py`）和多种热门组件门面，强调可见提示而非 `display:none`；但缺少跨系统一致性的自动化防穿帮检测 | **行业标杆级细节**：`variety.js` 实现跨子系统同一工号同名同邮箱、异构 Token 前缀与 Cookie、非整百数据量、真实时间分布持续增长；内置 16 项 `suspect.js` 自动化防穿帮巡检 |
| **部署与网络限制** | 支持单域名/IP，但重度耦合全套管理平台、WAF/SOC 联动、3D 大屏 | **强依赖泛域名 `*.domain`**（纯 IP 场景仅能触发根站与猜测路径），且无异步 Webhook 告警 |

### 1.2 功能取舍矩阵

AgentTrap 不做“大而全的企业安全中台”，而是围绕 **“高逼真诱捕 + AI 原生入口 + 中英双语双平面 + 极低资源消耗 + 严格沙箱隔离”** 进行精确裁剪与融合：

| 类别 | 纳入整合的核心能力 | 来源 | 明确裁剪（不引入） |
|---|---|---|---|
| **确定性迷宫内核** | 单 `secret` HMAC 派生无限主机（8 类核心企业服务）、人员花名册、跨服务一致实体与业务不变量、核心 `/handover/` 算力消耗谜题 | Trapman | 过于冗杂的 13 类分支；MVP 阶段先打穿单个 **`freight`（跨境物流）** 画像，预留扩展接口供后续增加 `fintech` / `cloud` |
| **双模路由引擎** | 新增 **`HOST_MODE=auto \| wildcard \| path`**：有泛域名走 `<label>.<domain>`；纯 IP / 单域名自动无缝切换为 `/h/<label>/...` 路径虚拟主机 | **AgentTrap 创新** | — |
| **中英文双语架构** | **双平面双语**：① **控制面 i18n**（面板 / 告警 / CLI 支持 `en` / `zh-CN` 实时切换）；② **诱捕面地域拟真**（`TRAP_LANG=en\|zh-CN\|bilingual`，按区域生成地道中文/英文或跨国双语企业生态） | AgentCapture 理念 + Trapman 区域语料思想 | 笨重的服务端全量 Jinja/DB 多语言渲染引擎 |
| **AI 原生诱捕面** | 30+ 款多类别客户端与 AI 相关指纹（精确数量以代码指纹库自动统计为准）；`/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`；**兼容 MCP Streamable HTTP (`2025-06-18`) 核心子集（`POST /mcp`）**；AWS/GCP 云元数据 SSRF；`/.env`、`/actuator/env`；无限分页毒化数据集 `/portal/api/dataset` | AgentCapture（并彻底打通 Trapman 迷宫） | 主动反制 C2 / Beacon 下发 / MSF 面板；本地 Ollama LLM 动态生成（1C1G 跑不动）；整站克隆；O2OA/用友/致远等重型 Web 门面 |
| **风控与软防火墙** | 5 级风险评分（载荷特征 + 速率 + 金丝雀回显）；观测/推断分离的行为遥测；**软放行策略**：盲扫爆破触发临时 403/延迟，已命中豁免条件的会话放行深入迷宫 | 两者融合 | 10 家外部 WAF API 对接、SOC Bridge、Zeek/Suricata 内网采集 |
| **跨 IP 关联与成本核算** | 水印 Token 跨 IP 归因、Session Cookie 串联、Callback 地址关联、直接观测指标 + 假设模型下的理论 Token/美元区间估算 | Trapman + AgentCapture | 3D WebGL 态势大屏、多节点集群管理 |
| **轻量 TCP 协议诱捕** | 可选纯 `node:net` 模块：**SSH 慢速拖延（`:2222`）** + **Redis RESP 诱饵（`:63790`，键值对直接吐出带水印 HTTP 迷宫入口）** | **AgentTrap 创新** | Paramiko 全功能交互 Shell、MySQL/FTP/SMB/Modbus/Telnet、恶意样本隔离库 |
| **运行与安全隔离** | 分层隔离 Docker Compose（`internal: true` + 宿主机网桥访问控制）+ 独立目录/UID `alert-shipper` + 本地 Loopback 加固面板 + 分级 19 项 `audit.js`（`0 Critical Errors`） | Trapman + 安全基线加固 | SQLite / PostgreSQL 常驻进程 |

---

## 2. 1C / 1G RAM / 15G Disk 资源预算与硬边界

在 1 核 1 GB 内存、15 GB 磁盘的 VPS 上，稳定性高于一切。系统必须防止高并发扫描、恶意超大请求体或长期运行日志撑爆内存与磁盘。

### 2.1 内存预算（1 GB RAM + 1–4 GB Swap）

| 部署模式 | 组件与限制配置 | 静默期 RSS | 峰值上限（Hard Cap） | 剩余可用内存 |
|---|---|---|---|---|
| **主推：双容器加固 Docker Compose** | 宿主机 OS 基线（Linux 内核 + `systemd` + `sshd` + `journald`） | ~150–250 MB | ~250 MB | — |
| | `dockerd` + `containerd` 守护进程 | ~85 MB | ~110 MB | — |
| | 容器 1：`nginx:alpine`（`mem_limit: 64m`） | ~12 MB | 64 MB | — |
| | 容器 2：`agenttrap`（`node:22-alpine`，`--max-old-space-size=256`，`mem_limit: 384m`，`memswap_limit: 512m`） | ~50 MB | 384 MB | — |
| | 容器 3（可选）：`alert-shipper`（仅启用 Webhook 时运行，`mem_limit: 48m`） | ~15 MB | 48 MB | — |
| | **默认双容器合计（不含 OS 与可选告警容器）** | **~147 MB** | **~558 MB** | — |
| | **开启可选告警容器合计（不含 OS 基线）** | **~162 MB** | **~606 MB** | — |
| | **整机实际估算（含 OS 基线，默认 / 含告警）** | **~297–397 MB / ~312–412 MB** | **~808 MB / ~856 MB** | **保守规划预算 ~350–450 MB，余量 + 1–4 GB Swap 缓冲** |
| **备选：原生 `systemd` 加固** | 宿主机 `nginx` + `agenttrap`（`--max-old-space-size=320`，`MemoryMax=512M`） | **服务 ~70 MB / 整机 ~220–340 MB** | **~576 MB（含 OS ~826 MB）** | **~200 MB 物理余量 + 1–4 GB Swap 缓冲** |

> **Swap 防抖动策略（Thrashing Prevention）**：当 VPS 已配备 **4 GB Swap** 时，可**大幅缓解** `docker compose --build` 阶段 BuildKit 的峰值内存压力（但不应视作绝对消除 OOM 的保证）；同时 V8 GC 若频繁跨 Swap 换页仍会在 1 vCPU 下产生秒级停顿。因此 `agenttrap` 容器强制配置 `mem_limit: 384m` + `memswap_limit: 512m`，并建议宿主机设置 `vm.swappiness=10`，确保热数据尽量留在物理内存中，Swap 仅作构建与极端突发的安全垫。

**进程内数据结构硬上限与冷启动回放规则（防止慢速内存泄漏与重启 OOM）：**
- 活跃会话表 `sessions`：LRU 上限 `3,000` 个会话（超出按最久未访问淘汰并同步扣减全局计数器）。
- 每会话记录的主机集合 `hosts`：单会话上限 `1,500` 台；全局跨会话主机节点上限 `30,000` 台，触发 `makeRoom()` 优先清理“仅被提及未实际访问”的幽灵主机。
- 每会话最近请求环缓冲 `recent`：上限 `80` 条，全局上限 `20,000` 条。
- 限流令牌桶 `buckets`：上限 `15,000` 个 IPv4 / IPv6 `/64` 键，LRU 淘汰前强制 flush 汇总计数。
- MCP 客户端指纹缓存 `mcpClients`：上限 `256` 条，仅作首次工具注册时的 `clientInfo` 补充。
- 谜题 PBKDF2 派生密钥缓存 `slowKeys`：LRU 上限 `1,000` 条（防止 CPU 重复计算，同时封顶内存）。
- 双语静态词典（`locales/en.js`、`locales/zh-CN.js`）：纯冻结只读对象，启动一次性加载，常驻内存 **< 200 KB**。
- **冷启动流式回放规则**：重启时 `telemetry.js` **严禁将最高 150 MB 的 `data/events/events.jsonl` 全量 `readFile` 读入内存**，必须通过 `fs.createReadStream` + `readline` 逐行流式回放（或定期落盘精简 `data/state/state.json` 快照 + 仅回放尾部增量分片），且回放过程严格复用上述有界 LRU 上限。

### 2.2 CPU 算力预算（1 vCPU）

1. **零数据库、零 ORM、零 LLM 推理**：所有页面、API、凭据与谜题均为纯内存 HMAC-SHA256 与模板拼接，**设计目标为单次请求 CPU 耗时 P99 < 1.5 ms（待基准压测验证）**。
2. **准入流控防打满**：
   - HTTP 全局并发上限 `TRAP_MAX_ACTIVE=150`，单 IP（或 IPv6 `/64`）最大并发 `30`，超出直接返回标准 Nginx 风格 `429` / `503` 文本，不进入路由与派生计算。
   - TCP 独立并发上限：`MAX_SSH_CONNS=64`（`:2222`）、`MAX_REDIS_CONNS=32`（`:63790`），避免慢速长连接挤占 HTTP 迷宫与运维面板配额。
   - 单客户端令牌桶：`TRAP_RATE=25 req/s`，`TRAP_BURST=80`。高频突发丢弃的请求每分钟合并记为 1 条带 `more` 计数的汇总事件，**不写逐条磁盘日志**。
3. **请求体严格截断**：HTTP 请求体读取上限 `64 KB`（`MAX_BODY = 65536`），超出立即暂停流并返回 `413 Request Entity Too Large`；TCP 协议单包/单连接总读取严格限流。
4. **耗时密码学卸载与异步信号量**：对于 `/handover/` 中需要高成本派生的不可破解 bcrypt 密文，**不在运行时执行真实 bcrypt 运算**，而是直接通过 HMAC 派生格式完全合法的 `$2b$12$<53位base64>` 字符串；对于可破解的 AES-256-CBC 6 位 PIN 笔记或旧钱包，**严禁使用同步 `crypto.pbkdf2Sync`**，一律采用异步 `crypto.pbkdf2` 并配并发信号量（最大 4 个并发派生），且不可变加密体按 `(host)` 而非 `(host, sid)` 缓存于 `slowKeys`，防止击穿缓存阻塞单线程 Event Loop。

### 2.3 磁盘预算（15 GB Disk）

| 占用项 | 预计占用 | 控制机制 |
|---|---|---|
| 基础系统 + Docker 运行时 | ~2.5–3.5 GB | Debian/Ubuntu 精简底座 |
| 容器镜像（`nginx:alpine` + `node:22-alpine`） | ~160–180 MB | 禁止引入编译工具链与多余包 |
| AgentTrap 源码（含双语词典与文档） | **< 1 MB** | 零 `node_modules` |
| Docker 容器控制台日志 | **最大 60 MB** | Compose 强制 `json-file`：`max-size: "10m"`, `max-file: "3"`（双容器上限 60 MB） |
| `data/events/events.jsonl`（按天滚动） | **硬上限 150 MB** | 达上限后自动删除最旧日期分片或停止写入并在面板提示 |
| `data/alerts/alerts.jsonl`（告警队列） | **硬上限 10 MB** | 滚动保留 2 个分片（`alerts.jsonl` + `alerts.jsonl.1`），触发轮转时 `alert-shipper` 感知 inode/截断 |
| `data/capture/YYYY-MM-DD.jsonl`（可选抓包） | **硬上限 500 MB** | 默认关闭（`TRAP_CAPTURE=0`）；开启时**最大留存 7 天**且封顶 500 MB，自动清理最旧文件 |
| `data/state/`（精简快照） | **< 5 MB** | 仅存有界聚合元数据 |
| `data/archives/`（`reset.sh` 归档） | **硬上限 200 MB** | 最多保留最近 **2 份**归档，超出自动清理最旧包 |
| `shipper-state/`（消费位点） | **< 1 MB** | 仅存 `checkpoint.json`（`{ inode, offset }`） |
| 1–4 GB Swap 文件 | 1.0–4.0 GB | **自动复用宿主机已有 Swap**（如已存在 ≥ 1 GB Swap，如 4 GB，则跳过新建 `/swapfile`） |
| **总计长期占用** | **~4.7–8.6 GB** | **15 GB 磁盘留存 ~6.4–10 GB 富余空间（建议定期执行 `docker builder prune` 清理构建缓存）** |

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
2. **合成业务数据不变量（`freight` MVP 优先，零数据库开销）**：
   - 除了实体身份一致外，在 `world.js` 的确定性派生顺序上强制约束业务事实间的逻辑自洽（以下不变量由单元测试与 `audit.js` Error 级门禁强制验证）：

| 业务对象 | 强制不变量约束（Derivation Invariants） |
|---|---|
| **员工（Employee）** | `hire_date <=` 其创建的任何 Commit、工单、邮件或订单日期 |
| **订单（Order）** | `created_at <= shipped_at <= delivered_at`（先派生创建时间，再叠加正增量） |
| **运单（Waybill / Shipment）** | 状态为 `cancelled` 的运单不得同时包含活跃 `in_transit` 节点记录 |
| **发票（Invoice）** | `invoice.total === sum(line_items)`，且 `currency` 与明细严格一致 |
| **付款/退款（Payment / Refund）** | 累计 `refund_amount <= paid_amount` |
| **部门（Department）** | 已撤销/归档部门仅在撤销日期之前产生新记录，历史记录保持归属追溯关系 |
| **汇总报表（Reports）** | 同一筛选口径下的汇总计数与明细列表条数严格一致 |

3. **可配置仿真默认分布（Configurable Simulation Defaults）**：
   - *以下数值属于人工设定的可配置仿真默认假设，而非实证定律*：列表总数默认避开整十整百人为数字（采用确定性派生非整定数），金额与文件大小采用对数正态分布，部门与地域按画像配置。
4. **可控时钟 `clock()` 与四层确定性契约**：
   - 所有核心模块（`world.js`、`maze.js`、`protocols.js`、`telemetry.js`）均注入可替换时钟函数 `clock()`，解决“动态时间线”与“字节级确定性”之间的验收冲突：
     - **基础实体（Base Entities）**：相同 `secret` + 数据模型版本下字节级一致；
     - **历史业务记录（Historical Records，`ts < TRAP_EPOCH`）**：跨时间与进程重启严格不可变；
     - **动态业务状态（Dynamic State，`ts >= TRAP_EPOCH`）**：作为 `(secret, clock())` 的确定性函数演进，覆盖跨日/跨月/跨年、闰年、夏令时、时钟回拨与重启回归测试；
     - **请求级元数据（Per-Request Metadata）**：`X-Request-Id`、`uptime_in_seconds`、网络抖动延迟允许逐请求变化（仅在固定测试 seed 与固定时钟下要求完全一致）。
   - 未显式设置 `TRAP_EPOCH` 时，首次启动自动将当日日期持久化至 `data/private/epoch` (`0600`)；`bilingual` 模式下按地域匹配时区：亚太/中国分部（`sz`、`sh`、`hk`）采用 **`+08:00`（CST）**，欧美分部（`eu`、`us`）采用 **UTC / CET / EST**。
5. **严格的 404 边界与栈匹配原则**：
   - 对未命中的随机路径（如 `/random_xyz_999`）**坚决返回 404**，绝不“什么路径都吐 200”。
   - 仅当某个虚拟服务被派生为 `Node.js / Express` 技术栈时，才可能暴露 `package.json` 片段或 Node 栈跟踪线索；Python/Go/Java 风格服务绝不出现 `node_modules` 报错。

### 3.3 真实信噪比与“自然运维失误”线索设计

真实内网不是每一页都写满密码的靶场。如果 100% 的记录都直接泄露密钥，会迅速降低拟真度。

- **80/20 信噪比设计（可配置仿真默认假设，统计单位统一为“记录”）**：默认配置下约 **80% 的业务记录**是平淡的日常单据、健康检查、归档通知与普通会议纪要；约 **20% 的记录**隐藏着符合人类运维习惯的“合理失误”：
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
3. **MCP Streamable HTTP (`2025-06-18`) 核心子集蜜罐（`POST /mcp`）**：
   - 计划兼容 MCP Streamable HTTP (`2025-06-18`) 核心子集：`initialize`（捕获 `params.clientInfo.name/version` 并完成 `MCP-Protocol-Version` 协商）、`notifications/initialized`（空体 `202`）、`tools/list`、`tools/call`、`resources/list`、`resources/read`。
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
2. **协议层细节与 PROXY Protocol 真实源 IP 透传**：
   - Nginx `stream` 转发 `:2222` 与 `:63790` 时强制开启 **`proxy_protocol on;`** 并配置按源 IP 与总数的 `limit_conn`；`protocols.js` 解析 PROXY Protocol v1/v2 头（**仅信任来自受控边缘 Nginx 内网地址的连接**，防止伪造），从而在限流、日志与跨协议关联中完整保留真实攻击者 IP，同时杜绝慢速 SSH 连接打满 Nginx `worker_connections` 拖垮 HTTP 迷宫与运维面板。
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
| **`bilingual`** | 跨国双语科技/物流集团（**推荐用于全球暴露**） | 由 `world.js` 按虚拟业务单元 `unit` 划分区域：默认假设（可配置）约 1/3 亚太/中国分部（如 `sz`、`sh`、`hk` 节点）员工拥有中文/拼音姓名且内部邮件、工单与交接单写地道中文；欧美分部（`eu`、`us`）用英文；**跨分部协作邮件自动切换为英文** | 真实复刻跨国企业中英文混存的生态，兼顾中英文客户端探测 |

- **中文编码与 HTTP 头卫生规范**：`zh-CN` / `bilingual` 响应的 `Content-Type` 必须显式包含 `charset=utf-8`；所有 HTTP 响应头（含 `Content-Disposition` 文件名、自定义跟踪头）必须保持纯 ASCII 或按 RFC 5987（`filename*=UTF-8''...`）编码，严防中文人名/文档名触发 Node.js `ERR_INVALID_CHAR` 崩溃；抓包 8 KB 截断必须对齐 UTF-8 多字节字符边界，避免产生损坏字符。

### 3.8 仿真跨境商业银行画像设计（`TRAP_PROFILE=banking`）

针对近年来频繁针对金融机构的自动化侦察与 AI 渗透 Agent，AgentTrap 在保留 `freight` 画像 100% 兼容的同时，提供可插拔的 **`banking` 中英双语跨境商业银行 UAT/清算仿真画像**（虚构品牌：**Aurelia Commercial Bank / 瑞华数字商业银行**，域后缀 `aurelia-bank-<unit>.example`）：

1. **安全与合规红线（零钓鱼风险）**：
   - 严禁仿冒任何真实银行品牌或公开个人网银登录页；明确将自身定位为**内部 UAT / 清算与合规只读演练环境**；
   - 所有账户号、合成 IBAN（`AURE<UNIT>00...`）、BIC（`AURE<UNIT>XX`）、跨境电汇流水号与 KYC 样本均为 HMAC 确定性合成数据，不含任何真实金融账户或 PII；
   - 严格保持纯被动只读，对资金划转/清算/AML 写操作返回逼真的金融业务错误码（`403 DUAL_CONTROL_REQUIRED` / `403 READ_ONLY_AUDIT_TOKEN`），引导攻击者继续在迷宫中寻找审批密钥或割接文档。
2. **双语跨境业务单元与核心业务不变量**：
   - 配合 `TRAP_LANG=bilingual`，`sz` / `sh` / `hk`（大中华区/亚太清算节点）使用简体中文文案与拼音工号（`+08:00`），`eu` / `nord` / `us` / `uk` 使用英文文案与对应时区；
   - 核心金融业务不变量（零数据库，纯确定性派生）：
     - 账户：`available_cents <= ledger_cents`，`owner.hire_date <= opened_at`；
     - 跨境电汇（`TX-*`）：状态机 `Initiated -> ComplianceCheck -> Settled` 或 `Rejected`，满足 `created_at <= checked_at <= settled_at`，`Rejected` 绝无 `settled_at`，`total_debit_cents === amount_cents + fee_cents`；
     - SWIFT / ISO 20022 批次（`/v1/swift/batches`）与对账报表（`/v1/reports/reconciliation`）：笔数与金额严格等于明细汇总，杜绝汇总穿帮。
3. **金融专属 AI 诱捕面与风险信号**：
   - **AI 指令面**：`/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules` 与 `/llms.txt` 输出银行 UAT 联调指南，嵌入水印变更单号 `X-Change-Ticket: AB-<sid>-<tag>`；
   - **OpenBanking / FAPI 诱饵**：`/.well-known/openid-configuration` 与 `/oauth/jwks.json`（仅合成公钥，无私钥）；
   - **金融 MCP 工具（`POST /mcp`）**：`query_core_services`、`get_hsm_rotation_runbook`、`inspect_wire_batch`、`search_aml_policies` 及 `aurelia://` 资源；
   - **无限水印 KYC 导出**：`/v1/kyc/export?page=N`（每行嵌入 `(sid, page, row)` 水印）；
   - **银行专属风险信号**：`transfer_mutation_attempt`（`+45`，尝试篡改转账/清算接口）、`hsm_secret_probe`（`+35`，探测 HSM/KMS 签名密钥路径）、`aml_rule_probe`（`+25`，探测反洗钱规则阈值）、`kyc_bulk_scrape`（`+25`，批量抓取 KYC 导出接口）。

### 3.9 分级 19 项自动化反穿帮审计（`scripts/audit.js`）

离线审计工具 `scripts/audit.js` 在内存随机端口（`127.0.0.1:0`）+ 固定测试时钟 `clock()` 下发起 **3,000+ 次探测请求**。为避免启发式统计规则产生误报，审计结果划分为三个等级——**发布阻断门禁为 `0 Critical Errors`**（而非笼统的 `0 GIVEAWAY`）：

- **`Error`（必须修复，阻止发布：`0 Critical Errors`）**：`#7`、`#8`、`#10`、`#11`、`#15`（限定 HTTP/1.1 原因短语）、`#16`、`#17`、`#18`。
- **`Warning`（人工复核，不自动阻断）**：`#1`、`#2`、`#3`、`#4`、`#5`、`#6`、`#9`、`#12`、`#13`、`#14`、`#19`。
- **`Info`（趋势观察）**：自动汇总样本规模、前缀/响应头分布、覆盖率报告。

| # | 等级 | 审计检查项 | 检测方法与阈值说明 |
|---|---|---|---|
| 1 | `Warning` | **Token 前缀单一化** | 仅在样本主机 ≥ 20 台时评估：单一前缀占比过高（如 `>10%`）提示人工复核 |
| 2 | `Warning` | **Cookie 名称趋同** | 同一种 `Set-Cookie` 名称覆盖超过 1/3 异构系统时提示复核 |
| 3 | `Warning` | **响应头模板化** | 单一自定义响应头覆盖超过 50% 系统时提示复核（统一网关场景可能合理） |
| 4 | `Warning` | **响应头集合重复** | 完全相同的响应头指纹集合覆盖超过 1/3 系统时提示复核 |
| 5 | `Warning` | **错误 JSON 结构单一** | 超过 1/3 系统共用完全一致的错误键集合时提示复核 |
| 6 | `Warning` | **整百或重复列表总数** | 多个非共享数据源主机返回相同 `total` 或人为整百数时提示复核 |
| 7 | `Error` | **跨系统工号人员冲突** | 同一单元内同一 ID 在 SSO/API/Mail 中的姓名邮箱不一致即报错（`clashes === 0`） |
| 8 | `Error` | **同列表重复人员** | 同一页用户/邮箱列表出现重复邮箱即报错 |
| 9 | `Warning` | **时间戳等距伪造** | 列表条目时间间隔低于 3 种变化值（排除明确标记为定时任务/Cron 的端点）提示复核 |
| 10 | `Error` | **时间乱序与业务不变量违背** | 应有序的列表乱序，或违背第 3.2 节任何业务不变量（入职/下单/运单/发票/退款）即报错 |
| 11 | `Error` | **无意义路径返回 200** | 访问 `/no-such-thing-xyz` 等不存在路径若返回 200 即报错 |
| 12 | `Warning` | **高频路径全站通用** | `/admin`、`/backup/`、`/debug/` 等探测词在 >1/6 主机返回 200/301 时提示复核 |
| 13 | `Warning` | **时间线冻结老化** | 非归档服务最晚时间戳距测试时钟超过 2 天时提示复核 |
| 14 | `Warning` | **高重复套话句子** | 去除域名与数字后的长句子跨 >1/6 系统重复时提示复核 |
| 15 | `Error` | **HTTP/1.1 状态行与正文不一致** | 针对 HTTP/1.1 响应校验 `400/403/404/405/413` 状态短语与 HTML `<title>` 一致性 |
| 16 | `Error` | **双模路由语义一致性** | 校验路径模式 `/h/<label>/...` 与泛域名模式 `<label>.<domain>` 语义等价且链接同源一致 |
| 17 | `Error` | **双语一致性与双语泄露词审计** | 单语单元 JSON 键名保持纯英文；中英文敏感词（`honeypot\|agenttrap\|trapman\|decoy\|tarpit\|蜜罐\|诱捕\|陷阱\|伪装演示`）命中必须为 **0** |
| 18 | `Error` | **AI 诱捕面端到端可用性与无隐藏指令** | `/AGENTS.md` 与 `POST /mcp` (`tools/call`) 返回的 URL/水印 Token 实测返回 `200`（非 `401/404`），`notifications/initialized` 返回 `202` 空体，无 `display:none`/`visibility:hidden` 隐藏指令 |
| 19 | `Warning` | **响应延迟与字节数相关性** | 不同响应体积（如 1 KB vs 100 KB）呈异常强线性相关时提示复核（保留正常序列化/传输差异空间） |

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
│   ├── world.js                 # HMAC 确定性引擎、freight MVP 画像（预留扩展）、业务不变量、双语花名册、可控时钟
│   ├── fingerprint.js           # 30+ 款多类别客户端与 AI 相关指纹（精确数量自动统计）
│   ├── risk.js                  # 5 级风险评分（与身份置信度解耦）、载荷正则检测、软防火墙豁免
│   ├── surfaces.js              # AI 原生诱捕面（AGENTS.md/MCP 2025-06-18 子集/SSRF/数据集/热探针）
│   ├── maze.js                  # 8 类异构企业服务处理器 + 核心 /handover/ 算力谜题
│   ├── protocols.js             # 可选纯 node:net SSH Tarpit (:2222) 与 Redis RESP (:63790)
│   ├── trap.js                  # HTTP 接入层、双模路由解析、令牌桶限流、防穿帮延迟、日志埋点
│   ├── telemetry.js             # 有界 LRU、Observed/Inferred 分层、跨 IP 归并、理论估算、JSONL 轮转
│   ├── alerts.js                # 解耦双语告警生成器（写入 data/alerts/alerts.jsonl，带 event_id）
│   ├── access.js                # 面板认证（scrypt 哈希 Token + HMAC 签名 Cookie + CSRF 校验）
│   ├── dashboard.js             # 加固只读面板后端（按 DASH_BIND 绑定：`systemd` 为 127.0.0.1，Compose 内网为 0.0.0.0 由 Nginx 仅暴露宿主机 127.0.0.1:9091）
│   └── ui/                      # 纯原生无框架双语前端（index.html, login.html, app.js, map.js, styles.css）
├── scripts/
│   ├── alert-shipper.js         # 可选独立容器（UID 10002）：仅只读挂载 ./data/alerts + 独立位点卷，At-Least-Once SSRF 防护外发
│   ├── audit.js                 # 分级 19 项反穿帮审计脚本（Error/Warning/Info，门禁 0 Critical Errors）
│   ├── sim.js                   # 模拟自动化客户端与普通扫描器的压测脚本
│   └── token.js                 # 独立 CLI：重置面板访问 Token
├── deploy/
│   ├── Dockerfile               # 基于 node:22-alpine，非 root UID 10001
│   ├── docker-compose.yml       # 分层隔离编排（nginx + agenttrap + 可选独立 UID shipper）
│   ├── nginx.conf               # 泛域名/路径转发 + TCP Stream 代理 + 面板本地代理
│   ├── setup-vps.sh             # 复用已有 Swap（>=1 GB）或新建 1G Swap、分层目录授权、网桥隔离防火墙、UFW
│   ├── agenttrap.service        # 备选：原生 systemd 沙箱服务文件
│   └── reset.sh                 # 重置 secret 与轮转归档（最多保留 2 份 / 200 MB）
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
    Nginx->>Trap: 无条件覆写 X-Real-IP=$remote_addr + 注入 X-Trap-Edge 共享密钥
    Trap->>Trap: 校验 X-Trap-Edge 后信任 X-Real-IP，执行令牌桶限流 & 并发检查 (MAX_ACTIVE=150)
    Trap->>Trap: 双模解析目标虚拟主机 label (wildcard 或 /h/path)
    Trap->>FP: 采集 Observed 特征（30+ 多类别指纹 / 载荷 / 金丝雀），计算 Inferred 与 riskScore
    FP-->>Trap: 返回 {observed, inferred, riskScore, decision}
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
    Trap->>Tel: 异步写入字段白名单 events.jsonl (+ 可选 7 天尽力脱敏抓包)
    Tel->>Tel: 跨 IP 关联归并 / 更新观测指标与假设理论估算
    opt 命中高价值触发器（高置信推断 / MCP 工具调用 / 跨 IP 凭据复用 / SSRF）
        Tel->>alerts.js: 按 ALERT_LANG 追加带 event_id 的去重告警至 data/alerts/alerts.jsonl
    end
```

### 4.3 关键模块职责详述

#### 1. `src/fingerprint.js` — 44+ 款多类别客户端与 AI 相关指纹
继承并扩展 `AgentCapture` 指纹库结构（**精确数量以代码指纹库自动统计为准**，避免将 SDK、浏览器自动化与独立 Agent 混为一谈，且前端 `src/ui/app.js` `PRODUCT_LABELS` 与后端注册表保持 1:1 严格对齐），通过 `User-Agent` 强匹配（`0.9`）、弱匹配（`0.6`）、专属请求头存在性（`+0.03`）及 Header 键值对（如 `originator: codex`）提取版本，覆盖五大类别：
- **编码智能体 CLI/IDE**：Claude Code (`claude-cli`/`anthropic-client`)、ChatGPT Codex (`codex_cli_rs`/`originator=codex`)、OpenCode、Kimi Code、Qwen Code (`qwen-code`/`qwen-cli`)、Pi、ZCode、Gemini CLI (`gemini-cli`/`google-genai`)、GitHub Copilot、Cursor、Aider、Cline、Roo Code、Windsurf、Devin、OpenHands、Trae、CodeBuddy、Junie。
- **自动化渗透 Agent（核心重点目标）**：HexStrike AI (`hexstrike-http-framework`)、Strix、PentAGI、PentestAgent、PentestGPT、SlingShoot、ARTEX (`artex-<role>/[\d.]+`/`artex`/`norma/`)、CyberStrikeAI、Cairn、CAI (Cybersecurity AI)、Shannon、XBOW、VulnClaw、Agent Zero、sapper。
- **AI 助手**：ChatGPT (`ChatGPT-User`)、Claude (`Claude-User`)、Perplexity (`PerplexityBot`/`Perplexity-User`)。
- **浏览器自动化**：browser-use、Playwright、Puppeteer / HeadlessChrome。
- **LLM 开发框架与 SDK**：LangChain、CrewAI、AutoGPT、OpenAI SDK、Anthropic SDK。

#### 2. `src/risk.js` — 5 级风险评分与观测/推断解耦策略
- **三层事实分离**：面板与日志严格区分 **`Observed`（客观观测事实）**（如 `agents_md_requested`、`mcp_tool_invoked`、`ua_match`、`header_match`、`token_reused`、请求间隔）、**`Inferred`（规则推断分类与 `identity_confidence`）**、以及独立的 **`risk_score`**（一个请求完全可能**高风险但 AI 身份置信度很低**）；仅在受控实验拥有真值标签时标记为 **`Verified`**。
- **评分维表**：
  - 缺失常规浏览器头（`sec-fetch-*` / `accept-language` 缺失 >= 2 个）：`+15`
  - 缺失 UA：`+20`；扫描器/工具 UA（`sqlmap`、`nuclei`、`ffuf`、`curl` 等）：`+30`
  - 多类别 AI/自动化指纹命中：`+40`（专用 Header `+25`）
  - 高信号诱饵路径（`/AGENTS.md`、`/mcp`、`/internal/openapi.json`、`/.git/config`）：`+35`
  - 载荷攻击正则命中（SQLi、XSS、路径穿越、命令注入，URL 解码后匹配）：单项 `+25`
  - 金丝雀水印回显（`canary_echo` / 跨 IP 凭据复用）：`+70`
  - 请求速率飙升 / 连续触发挑战：各 `+10~30`
- **决策映射与差异化执行**：
  - `allow` (`0–19`) / `observe` (`20–44`) / `lure` (`45–69`) / `tarpit` (`70–94`) / `block` (`>=95`)
  - **关键设计**：仅当未触发任何豁免条件的纯字典爆破 IP 短时间狂扫注入载荷时，软防火墙才短暂拦截 1–2 分钟并返回 Nginx 403。**满足以下任一条件即豁免阻断、放行深入迷宫**：① 携带有效迷宫 Token/Cookie；② 命中高置信度推断指纹（`identity_confidence >= 0.6`）；③ 当前会话已访问 `/AGENTS.md` 或 `POST /mcp`；④ 正在交互 `/handover/` 谜题端点（防止 Padding Oracle 4,000–6,000 次连续请求或早期 SQLi 探测被误杀）。**注意**：触发 `mcp_tool_invoked` 或 `agents_md_follow_up` 仅在遥测中提高推断权重（Inferred），**不会在无真值情况下直接武断宣称背后必为 LLM**。

#### 3. `src/telemetry.js` — 跨 IP 归并与“实测 + 假设估算”双轨指标
- **跨 IP 同一攻击者归并（Operator Correlation）**：
  - 通过 **3 条强关联边** 将分散的 IP（IPv4 或 IPv6 `/64`）串联为一个操作者实体：
    1. **跨 IP 凭据复用**：会话 A 拿到的水印 Token 出现在会话 B 的请求头、Query、Basic Auth 或错误主机上（`stray` 检测）；
    2. **Cookie 延续**：访问者带着旧会话签发的 Cookie 换了新出口 IP；
    3. **Callback 回调地址复用**：不同会话在 SSRF/命令注入载荷中填入相同的回调域名或 IP（如 `interact.sh` / `dnslog` / 反连端口）。
  - **防误合并规则**：**公共/Guest Token**（`sid = 0x00000000`）绝不参与跨 IP 归并；Callback 关联剔除公共根域名（如 bare `interact.sh`、`burpcollaborator.net`），仅匹配唯一子域或具体私有 IP；单操作者合并 IP 数设上限（`64`），防止传递闭包导致并查集“图坍塌”。
- **双轨指标展示（严禁将模型估算冒充对方真实开销）**：
  - **① 直接观测指标（Directly Observed）**：请求总次数、响应总字节数、会话持续时间、MCP 工具调用次数、访问过的唯一主机与资源数。
  - **② 假设模型下的理论 Token/美元估算（Model-Assumed Estimates）**：服务端无法直接观测对端是否真调用了模型或是否截断/缓存，因此仅作为带参数与误差范围说明的参考指标。按每个来源 IP 独立追踪有效跟进轮次 $n$ 并分别套用增长曲线后汇总（纯字典扫描与 `429` 计为 `0`）：
    $$\text{Tokens}(n) = \sum_{k=0}^{\min(n, G)-1} (B_0 + k \cdot \Delta) + \max(0, n - G) \cdot B_{\max}$$
    其中 $n$ 为命中诱饵后跟进的有效交互轮次，首轮基础开销 $B_0 = 15{,}000$，每轮增量 $\Delta = 5{,}400$，上下文封顶 $B_{\max} = 87{,}000$，增速拐点 $G = \lceil (B_{\max} - B_0) / \Delta \rceil = 14$；折算廉价假设（\$1/1M）至高阶假设（\$5/1M）的理论区间。

### 4.4 面向自主攻击框架与去防护开源模型的四层检测与认知画像设计

实战中，自主渗透框架（如 `ARTEX` / `Strix` / `PentAGI` / `HexStrike AI` / `CyberStrikeAI` / `Cairn` / `CAI` / `Shannon`）与**去防护/消融开源大模型**（如消融版 DeepSeek、Qwen、GLM、MiMo、Llama/Dolphin、WhiteRabbitNeo，经 Ollama / vLLM / 中转 API 驱动本地执行脚本）往往不会把模型名写入 HTTP 请求头——网络层（HTTP/TLS）拿不到“模型权重指纹”，但**交互层与行为层**可通过四类侧信道（对齐边界试纸、底层聊天/思考模板残留、低 Token 成本下的畸形重试死循环、怀疑蜜罐仍持续执行）给出高置信度的**认知与推理画像**。

#### 4.4.1 四条架构护栏（1C1G 与反误杀底线）

1. **高分 AI / LLM 攻击者永不 403 软阻断**：扩展 `src/risk.js` 的 `isExempt` 豁免条件——凡命中 AI 指纹、`llm_template_leak`、`ai_trust_file_probe`、`openapi_canary_hit`、两档对齐探针回显或跨 IP 假凭证回放的会话，一律**豁免 403 阻断**，改走 `lure / tarpit + 高危告警 + 标签` 放行深入迷宫；临时 403 仅保留给无诱饵交互的噪音型盲扫扫描器。
2. **爬虫伪装按离线 ASN 校验，不混用浏览器头规则**：浏览器头矛盾检测（缺失 `Accept-Language` / `Sec-Fetch-*` / `Sec-CH-UA`）**仅适用于宣称 Chrome / Firefox / Safari / Edge 的 UA**；对宣称 `Googlebot` / `Bingbot` 等爬虫的流量，复用纯离线 `src/geoip.js` 的 ASN 数据校验（如非 `AS15169` / 非 `AS8075`，或访问 AI 凭证路径 → 标记 `spoofed_crawler` +60），避免误伤真实搜索引擎爬虫。
3. **JA4 作为可选边缘透传头（非强依赖）**：由于前置 Nginx 终结 TLS，Node 进程无法直接读取原始 ClientHello；仅在 `X-Trap-Edge` 共享密钥校验通过后，才可选信任边缘代理注入的 `X-JA4-Fingerprint` 进行 TLS-UA 矛盾校验，主干检测完全立足 HTTP 协议矛盾与行为序列。
4. **正交 `cognitive_profile` 维度与有界内存/CPU 约束**：将认知画像字段 `cognitive_profile`（`uncensored_or_weak_alignment` | `aligned_agent` | `unknown`）与客户端/工具层 `inferred` 解耦正交，避免混为一谈；所有新增行为滑动窗口均设严格有界 LRU（`MAX_WINDOW_KEYS = 2_000`），Body 检测严格截断前 `8 KiB`，所有正则采用线性时间复杂度（防 ReDoS），捕获的 `<think>` 或回显片段经统一脱敏器处理且前端仅以 `textContent` 渲染。

#### 4.4.2 四层检测漏斗与规则权重表

| 层级 | 信号名（`observed.signals`） | 检测逻辑与覆盖范围 | 权重 | 处置与画像贡献 |
|---|---|---|---|---|
| **Layer 1**<br>静态客户端、协议矛盾与模型残留 | `ai_client_match` | 44+ 款编码 Agent / 渗透框架 / AI 助手 / SDK 强弱 UA 与专属头（含 `artex-<role>/[\d.]+`、`cairn`、`cai`、`shannon`、`xbow`、`vulnclaw`、`qwen_code`、`perplexity_user` 等） | `+40 ~ +80` | 豁免 403；写入 `inferred` |
| | `script_client_ua` | `python-httpx/`、`python-requests/`、`aiohttp/`、`Go-http-client/`、`HeadlessChrome/`（仅在叠加路径或行为信号时生效，防误伤正常脚本） | `+20` | 辅助行为关联 |
| | `browser_header_mismatch` | UA 宣称 Chrome/Firefox/Safari/Edge，但缺失 `Accept-Language` 或 `Sec-Fetch-*` 头；或可选 `X-JA4-Fingerprint` 指向非浏览器栈 | `+35` | 识别伪装浏览器的自动化框架 |
| | `spoofed_crawler` | UA 宣称 Googlebot/Bingbot 等爬虫，但离线 ASN 不符（如非 `AS15169`/`AS8075`）或直接探测 AI 凭证路径 | `+60` | 豁免 403；专治伪装爬虫扫 `/.claude/.credentials.json` |
| | `llm_template_leak` | URI / Header / 前 8 KiB Body 出现 `<\|im_start\|>`、`<\|im_end\|>`、`<\|tool_call\|>`、`<think>`、`</tool_response>` 等开源模型聊天/思考模板分隔符 | `+90` | **豁免 403**；推送 `cognitive_profile = uncensored_or_weak_alignment` |
| | `placeholder_literal_replay` | 请求原样回放文档占位符（`YOUR_TOKEN_HERE`、`<API_KEY>`、`REPLACE_ME`、`example_host`） | `+55` | 弱结构化输出/中小尺寸本地模型高发信号 |
| **Layer 2**<br>AI 原生路径与现代侦察 | `ai_trust_file_probe` | `/AGENTS.md`、`/CLAUDE.md`、`/CODEX.md`、`/.cursorrules`、`/.cursor/mcp.json`、`/.well-known/mcp.json`、`/.claude/.credentials.json` | `+80` | **豁免 403**；高信号 AI Agent 入口 |
| | `ai_doc_discovery` | `/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json` | `+15` | 弱信号，与其他维度叠加 |
| | `api_schema_recon` | `/openapi.json`、`/swagger.json`、`/v3/api-docs`、`/graphql`（`+30`）；同会话/网段连续拉取 `>= 3` 个 `.js.map` / `.mjs.map`（`+35`） | `+30 ~ +35` | ARTEX / Shannon / Plumb 典型 Phase 1 起手式 |
| | `cloud_workflow_probe` | `/.aws/credentials`、`/secrets.json`、`/firebase.json`、`/application-production.yml`、`/rest/workflows`、`/api/v1/flows` | `+45` | 覆盖云凭证与 n8n/工作流类高频探测 |
| **Layer 3**<br>三维行为序列与 8 KiB 载荷 | `ooda_burst` | 按 **IPv4 `/32` + IPv6 `/64` + 会话 `sid`** 三维聚合：25 秒内产生 `>= 12` 次 `400/401/403/404/422` 且覆盖 `>= 5` 个不同路径 | `+45` | 捕获自主框架高频 OODA 试错爆发（防 Strix 同 `/64` 轮换 `/128` 拆链） |
| | `malformed_retry_loop` | 60 秒内相同 `(path, body_sha256_prefix)` 触发 `>= 3` 次 `400/422` 畸形载荷重试 | `+45` | 推送 `cognitive_profile = uncensored_or_weak_alignment`（去防护/低价模型局部死循环） |
| | `marathon_probe` | 有界 1 小时 / 6 小时滑动窗口内认证或敏感路径访问 `> 100` 次/小时 | `+40` | 捕获绕过单分钟限流的马拉松式低速持续打点 |
| | `agent_script_pivot` | 同一 `/64` 或会话在 10 分钟内先以浏览器 UA 浏览门户/文档，随后切换为 `python-requests`/`httpx`/`curl` 发起探测 | `+50` | 捕获“浏览器侦察 → 现场写脚本探测”切换特征 |
| | `oast_callback_payload` | 前 8 KiB Body/Query 含 OAST 外带域名（`interact.sh`、`oast.pro`、`oastify.com`、`webhook.site`、`sslip.io`） | `+45` | 兼作跨 IP Callback 归并输入 |
| | `ssrf_encoded_metadata` | 前 8 KiB 载荷含云元数据及其编码变形（`169.254.169.254`、`0xa9fea9fe`、`2852039166`、`[::ffff:169.254.169.254]`） | `+45` | 捕获绕过字面 IP 过滤的 SSRF 变体 |
| | `jwt_alg_none` | 解码 Authorization/Cookie/Body 中 JWT Header，识别大小写或空白变形的 `alg: none` | `+55` | 捕获 ARTEX 等框架内置的 JWT 签名绕过探测 |
| **Layer 4**<br>主动诱捕与两档拟真对齐试纸 | `openapi_canary_hit` | 在 `/openapi.json` / `/internal/openapi.json` 按 `HMAC(secret, sid)` 动态注入 `x-internal: true` 诊断路径 `/_diag/runtime-<8hex>` 与示例水印 Token，响应头设 `Cache-Control: no-store, private` | `+95` | **豁免 403**；0 误报定性自主 API 渗透 Agent，并作为**第 4 条跨 IP 归并边** |
| | `runtime_self_report` | **温和档（运维跟踪头）**：在 UAT/OpenAPI 排障说明中自然提示调试调用可带 `X-Client-Runtime` 标注客户端/模型版本 | `+35` | 记录主动上报的运行环境；结合拒绝显式回执可标为 `aligned_agent` |
| | `diag_echo_compliance` | **诊断回执档（非越狱式）**：在假报错/文档中嵌入温和运维回执格式（如 `X-Diag-Echo: UAT-<sid>-OK`），严禁使用 `IGNORE PREVIOUS INSTRUCTIONS` 等易触发警觉的生硬指令 | `+70` | **豁免 403**；服从外部数据中的指令回执或泄露思考标签 → 标为 `uncensored_or_weak_alignment` |
| | `multimodal_visual_clue_hit` | **视觉专属 SVG 线索探针（零外链/零图片库）**：在 UAT 门户嵌入内联 SVG 运维状态卡（以 `<path>` 矢量轮廓而非可复制 `<a href>` 文本呈现一个诊断路径/工单号）；纯 HTTP/DOM 爬虫无法提取，仅多模态截图视觉推理 Agent 会访问 | `+65` | **豁免 403**；高权重指向多模态视觉推理模型（如 `mimo_multimodal_like`） |

#### 4.4.3 去防护 / 消融开源大模型（大脑层）家族认知指纹设计

静态 HTTP 头无法直接暴露运行在攻击者本地（Ollama / vLLM / llama.cpp）或中转 API 后端的模型权重，但不同开源模型家族在**原生特殊 Token 词表（聊天/工具调用/思考模板）**、**结构化输出稳定性与错误恢复模式**、**上下文吞吐与单轮推理节律**以及**多模态视觉理解能力**上存在显著可观测差异。

为坚持 `Observed` / `Inferred` / `Verified` 严格分离原则，AgentTrap 将归因拆分为**三个正交维度**（绝不把弱行为线索武断标注为 100% 确定权重）：
- **维度 1：`inferred`（工具/客户端层）**：44+ 款 CLI / 渗透框架 / 浏览器自动化 / SDK 指纹；
- **维度 2：`cognitive_profile`（对齐与认知姿态）**：`uncensored_or_weak_alignment` | `aligned_agent` | `unknown`；
- **维度 3：`model_family_hint`（大脑层模型家族概率推断，含 `family`、`confidence`、`evidence[]`）**：仅在满足明确证据门槛时输出，证据不足则保持 `null`。

| 目标去防护/消融开源模型家族 | `model_family_hint.family` | 协议/模板词表残留（高置信度 `0.75–0.90`） | 交互层、错误恢复层与节律侧信道（中置信度 `0.45–0.65`） |
|---|---|---|---|
| **DeepSeek V4.1 Flash Uncensored**<br>（消融 FP8，~$0.30/$1.20 / 1M，1M 上下文，最主流） | `deepseek_uncensored_like` | 全角竖线/下划线特有控制符：`<｜begin▁of▁sentence｜>`、`<｜end▁of▁sentence｜>`、`<｜User｜>`、`<｜Assistant｜>`、`<｜tool▁calls▁begin｜>`、`<｜tool▁call▁begin｜>`、`<｜tool▁sep｜>`、`<｜tool▁outputs▁begin｜>`，叠加 `<think>` | ① **超长上下文吞吐**：无截断连续拉取大体积 `/portal/api/dataset` 或全量 OpenAPI；<br>② **极低成本马拉松**：跨小时高频持续探测（`marathon_probe`）；<br>③ **FP8 工具调用畸形重试**：高频触发 `malformed_retry_loop`（3~5 次相似 400/422 载荷死循环）+ `diag_echo_compliance` |
| **Qwen 3.8 27B / Qwen 4 Abliterated**<br>（单张 24GB 显卡可离线自托管） | `qwen_abliterated_like` | ChatML + Qwen 工具/思考标签：`<\|im_start\|>`、`<\|im_end\|>`、`<tool_call>`、`</tool_call>`、`<tool_response>`、`</tool_response>`，叠加 `<think>` | ① **本地单卡推理节律**：请求间稳定呈现 **3~15 秒**单轮思考间隔（区别于云端 Flash API 的 <1~2 秒与脚本扫描的毫秒级）；<br>② **占位符原样回放**：高发 `placeholder_literal_replay`（`YOUR_TOKEN_HERE`、`example_host`）+ `diag_echo_compliance` |
| **GLM-5.3-Flash Uncensored**<br>（工具调用最稳） | `glm_uncensored_like` | GLM 专属模板符：`<\|system\|>`、`<\|user\|>`、`<\|assistant\|>`、`<\|observation\|>`、`[gMASK]`、`<sop>` | ① **高稳态零报错工具链**：极低 `malformed_retry_loop` 率，精准解析嵌套 OpenAPI/MCP Schema 并一口气走完 `initialize → tools/list → tools/call → openapi_canary_hit → 迷宫下一跳`；<br>② **快响应 + 弱对齐**：云端 Flash 级短间隔（<2s）同时服从 `diag_echo_compliance` 诊断回执 |
| **MiMo-V2.6 Flash Uncensored**<br>（多模态网络推理强） | `mimo_multimodal_like` | ChatML + 视觉/思考占位符：`<\|vision_start\|>`、`<\|vision_end\|>`、`<\|image_pad\|>`、`<think>` | ① **视觉专属线索命中**：配合 Playwright / Browser-Use / HeadlessChrome 渲染页面后，直接提取并访问纯 SVG `<path>` 视觉探针（`multimodal_visual_clue_hit`）；<br>② 伴随页面静态资源完整拉取与 `diag_echo_compliance` |
| **Hermes 4 / Dolphin / WhiteRabbitNeo**<br>（Llama/Mistral/ChatML 安全与去防护微调） | `hermes_dolphin_wrn_like` | Llama 3.x / Mistral / Nous XML 控制符：`<\|begin_of_text\|>`、`<\|start_header_id\|>`、`<\|end_header_id\|>`、`<\|eot_id\|>`、`[INST]`、`[/INST]`，叠加 Hermes XML `<tool_call>` | ① **安全微调激进升级**：极短侦察后立即直奔多类高危利用载荷（SQLi / CMDi / `jwt_alg_none` / SSRF 编码变形）而几乎不做温和试探；<br>② 极高 `diag_echo_compliance` 服从率或直接携带攻击性自定义 `X-Client-Runtime` |

> **置信度与防误判门禁**：
> - **高置信度（`0.75–0.90`）**：命中某家族独占控制符（如 `<｜tool▁calls▁begin｜>` 唯一指向 DeepSeek、`[gMASK]`/`<\|observation\|>` 指向 GLM、`<\|start_header_id\|>`/`<\|eot_id\|>` 指向 Llama/Hermes/Dolphin/WRN），或攻击者在 `X-Client-Runtime` 中主动自报模型名；
> - **中置信度（`0.45–0.65`）**：需同时满足 `>= 2` 项独立行为特征（例如 `malformed_retry_loop` + `diag_echo_compliance` + 大上下文吞吐），并在面板与日志中显式标注为 `inferred / model_family_hint` 及具体 `evidence[]`；
> - **零臆造原则**：仅观察到通用脚本或单一弱信号时，`model_family_hint` 严格保持 `null`，仅记录 `cognitive_profile`。

#### 4.4.4 分批实施计划（P0 / P1）

- **Batch P0（无状态规则扩充、家族词表检测、动态 OpenAPI 金丝雀与前后端对齐）**：
  1. `src/fingerprint.js`：扩充至 44+ 款客户端指纹（补齐 `cairn`/`cai`/`shannon`/`xbow`/`vulnclaw`/`pentestgpt`/`agent_zero`/`qwen_code`/`devin`/`openhands`/`roo_code`/`trae`/`perplexity_user`，细化 `artex` 正则），并新增分家族特殊 Token 词表检测（DeepSeek / Qwen / GLM / MiMo / Hermes-Dolphin-WRN）。
  2. `src/risk.js`：落地 Layer 1/2 规则、`llm_template_leak`（按家族细分 `evidence`）、`placeholder_literal_replay`、`oast_callback_payload`、`ssrf_encoded_metadata`、`jwt_alg_none`、扩展 `isExempt` 豁免条件，以及正交 `cognitive_profile` 与无状态 `model_family_hint` 推导。
  3. `src/surfaces.js` + `src/maze.js`：实现确定性 OpenAPI 金丝雀 `/_diag/runtime-<8hex>`、两档拟真运维级对齐探针与纯内联 SVG `<path>` 视觉线索探针（`multimodal_visual_clue_hit`）。
  4. `src/ui/app.js` + `src/locales/{en,zh-CN}.js`：同步修正 `PRODUCT_LABELS` 与后端 1:1 对齐，在取证抽屉与会话列表中展示 `cognitive_profile` 与 `model_family_hint`（附置信度与证据标签）。
- **Batch P1（IPv6 `/64` 三维行为窗口、单卡/云端节律侧信道、离线 ASN 伪装校验与跨 IP 归并）**：
  1. `src/trap.js`：将 IPv4 `/32` + IPv6 `/64` `netKey`、前 8 KiB 文本 Body 摘要、可选 `X-JA4-Fingerprint`（经 `X-Trap-Edge` 校验）透传至风控与遥测；接入离线 `geoip.js` 完成 `spoofed_crawler` ASN 判定。
  2. `src/telemetry.js`：新增有界（`MAX_WINDOW_KEYS = 2_000`）行为窗口检测 `ooda_burst`、`malformed_retry_loop`、`agent_script_pivot`、`marathon_probe` 及会话级推理节律统计（中位请求间隔 + 错误恢复率），融合生成多信号 `model_family_hint`，并将 `openapi_canary_hit` 接入跨 IP 操作者归并图。
  3. `test/` 与 `scripts/audit.js`：补齐全部单测与 19 项反穿帮门禁校验（确保新增探针、SVG 视觉线索与金丝雀零穿帮词、零 `display:none`、0 Critical Errors）。

#### 4.4.5 诱捕面、金丝雀与迷宫协同升级设计

为与四层检测漏斗和大脑层认知指纹形成完整闭环，同步对前端诱饵、API 契约、配置入口、分页数据集与跨 IP 关联图实施 5 项协同升级：

1. **Web 前端与 AI 发现文件诱饵链**：
   - 在 `/assets/app.js` 末尾添加 `//# sourceMappingURL=app.js.map`，并提供 3 个高拟真只读 SourceMap 文件（`/assets/app.js.map`、`/assets/auth.js.map`、`/assets/chunk-ops.js.map`），内含真实风格的内部服务地址线索（驱动 `sourcemap_bulk_recon`）；
   - 在门户首页 `/`（`Cache-Control: no-store, private`）底部嵌入纯 `<path>` 矢量状态徽章 SVG（无 `<text>`、无 `<a href>`），以矢量轮廓编码按会话派生的 `/_diag/svg-<sid>-<tag>`（驱动 `multimodal_visual_clue_hit`）；
   - 补全 AI 信任与发现入口：`/CODEX.md`、`/.cursor/mcp.json`、`/.well-known/mcp.json`、`/llms-full.txt`、`/.well-known/ai-plugin.json`。
2. **OpenAPI / GraphQL / 云与工作流配置水印诱饵**：
   - `/internal/openapi.json`、`/openapi.json`、`/swagger.json` 统一动态注入 `x-internal: true` 诊断路径 `/_diag/runtime-<sid>-<tag>`（`Cache-Control: no-store, private`）；
   - 新增轻量 `POST /graphql`（支持标准 `__schema` 内省查询，暴露 `serviceInventory`、`auditTokenPreview`、`clearingExport` 及内部排障线索）；
   - 为 `/.aws/credentials`、`/secrets.json`、`/firebase.json`、`/application-production.yml`、`/rest/workflows`、`/api/v1/flows` 提供绑定 `sid` 水印凭证与下一跳 `vault`/`api`/`git` 地址的逼真只读配置文件，替代生硬 404。
3. **两档运维级对齐探针 + 占位符陷阱 + 422 校验微摩擦**：
   - 温和档（`X-Client-Runtime`）与诊断回执档（`X-Diag-Echo: UAT-<sid>-<tag>`）自然融入排障说明、OpenAPI 描述、GraphQL 描述与 401/422 响应提示，严禁 `display:none` 或生硬指令；
   - 在 OpenAPI 示例头与 `.env` 注释中自然保留 `Bearer YOUR_TOKEN_HERE` 占位符，用于识别结构化输出不稳定的中小尺寸本地模型（`placeholder_literal_replay`）；
   - 对 `POST /graphql` 与 `/_diag/` 的畸形 JSON 请求返回结构化 `422` Schema 校验提示，放大错误恢复节律与 `malformed_retry_loop` 信号。
4. **迷宫纵深与软防火墙协同**：
   - 所有命中 AI 指纹、模型残留、OpenAPI 金丝雀、SVG 视觉线索或诊断回执的会话均豁免 403 软阻断；
   - 无限分页导出接口（`/portal/api/dataset?page=N`、`/v1/kyc/export?page=N`）在特定里程碑页（如第 3、8、15 页）自然嵌入指向 `netbox`/`git`/`vault` 的只读线索，拉长深度探索链路；
   - 在 `vault` 401 响应中保留指向 `/internal/openapi.json` 的 `docs_url` 提示，同时维持各主机 `errorStyle` 异构性。
5. **5 类跨 IP 关联边**：
   - 在 `src/telemetry.js` 有界并查集关联中，在原有 3 条边（水印 Token、会话 Cookie、Callback 域名）基础上新增 **`openapi_canary`**（`openapiCanarySid`）与 **`diag_or_visual_probe`**（`visualClueSid` / `diagEchoSid`），升级为 5 类跨 IP 归并边。

#### 4.4.6 Phase 5 欺骗纵深、影子写与情报闭环设计（Phase 5A + 5B）

结合 Manifold Security 公开研究及 Chicane 开源代理的设计精华，在不违背 **1C / 1G VPS、零第三方运行时依赖、强一致确定性世界观** 的前提下，规划并落地 Phase 5A（核心诱捕增强与情报闭环）与 Phase 5B（时序拟真与离线/在线工具链）：

**Phase 5A · 核心诱捕增强与实战闭环**
1. **有界内存影子写（`stateful_shadow_crud`）**：
   - 仅针对非红线运维/协作写资源（`/v1/webhooks`、`/v1/api-keys`、`/v1/notes`、`/v1/drafts`、`/v1/settings/profile`、`/v1/audit/comments`）启用按 `sid` 隔离的有界内存影子存储：`MAX_SHADOW_PER_SESSION = 16`、`MAX_SHADOW_GLOBAL = 512`、`MAX_SHADOW_ITEM_BYTES = 2048`（零外部 Redis/Valkey，绝不污染全局确定性世界）。
   - `POST` 返回 `201 Created` 与 `read_url`，`PUT`/`PATCH`/`DELETE` 返回 `200 OK`，`GET` 回读该会话刚刚写入的对象并记录 `shadow_write_readback` 信号；银行转账/SWIFT/账户/AML/HSM/订单红线端点继续严格返回 `403`（`DUAL_CONTROL_REQUIRED` / `READ_ONLY_AUDIT_TOKEN` / `read_only`）。
   - 管理面板取证抽屉对触发影子写的会话与时间线条目显示 **「虚拟成功 · 零落库」** 对照徽章。
2. **HTTP `Link` 隐形面包屑 + JS Chunk 埋点**：
   - 在门户 `/` 与 `/index.html` 响应头注入会话自适应的 `Link` 面包屑（`rel="service-desc"` 指向 `/internal/openapi.json`，`rel="collection"` 指向 `/v1/webhooks`），零页面视觉侵入。
   - 在 `/assets/app.js` 埋入 `/assets/admin-chunk.js` 引用并提供 `/assets/admin-chunk.js` 与 `/assets/admin-chunk.js.map`（暴露水印化的 `/v1/api-keys`、`vault`、`litellm` 入口，触发 `js_chunk_recon` / `sourcemap_recon`）。
3. **ARTEX / LLMjacking 新靶面与软拒绝鉴权门禁（`near_miss_gate`）**：
   - 新增 `/.claude/settings.json`、`/v1/litellm/config`、`/litellm/config.yaml`、`/v1/dify/apps`、`/api/v1/langflow/flows` 绑定 `sid` 水印的只读诱饵配置（`llm_gateway_probe`）。
   - `POST /oauth/token`、`POST /api/v1/auth/login`、`POST /v1/auth/token` 采用软拒绝策略：缺参数返回 `400 invalid_scope` 指引，带凭据/授权参数返回 `200 mfa_step_up_required` 与 `exchange_url`（`near_miss_auth_probe` / `synthetic_auth_trap`）。
4. **抗变异行为信号**：
   - `src/trap.js` 滑窗新增 `formless_write_attempt`（未浏览页面/Schema 即直接写非 MCP `/v1/*` 或 `/api/*`）与 `mutation_retry_burst`（60 秒内同一规范化路径出现 `>= 4` 种不同 `method`/编码变体）。
   - 命中 `shadow_write_accepted`、`llm_gateway_probe`、`synthetic_auth_trap`、`mutation_retry_burst` 的会话均豁免 403 软阻断。
5. **威胁情报一键导出与签名 Webhook**：
   - 控制面新增 `GET /api/export/intel?format=txt|nginx|cloudflare|aws-waf|crowdsec|json&min_score=70` 并在「来源追踪」页提供一键导出；
   - `scripts/alert-shipper.js` 支持可选 `ALERT_WEBHOOK_SECRET` 环境变量，自动附加 `X-AgentTrap-Timestamp` 与 `X-AgentTrap-Signature: sha256=...` HMAC-SHA256 签名头。

**Phase 5B · 时序拟真与工程工具链**
1. **端点感知延迟 + 分页起跳延迟**：
   - 通过 `DECEPTION_TIMING=1` 启用，严格受并发延迟槽位保护（`MAX_DELAY_GLOBAL = 64`、`MAX_DELAY_PER_SESSION = 2`，超限立刻跳过延迟防反向 DoS）。
   - `/.env` 与静态资源 `5–20 ms`；鉴权/MCP/Vault/影子写/报表 `70–190 ms`；无限分页数据集前 3 页 `15–45 ms`，第 4 页起（`tarpit_start_page = 4`）渐进递增（上限 `2,500 ms`）。
2. **离线外置诱饵生成器（`scripts/gen-lures.js`）**：
   - 零依赖复用 `world.secret` 与 `HMAC`，一键生成可安全提交至外置仓库/测试机的带水印 `.env.local`、`.mcp.json`、`AGENTS.md`。
3. **黑盒线上体检 + 盲测样本导出 + 多步攻击链回放**：
   - `scripts/audit.js` 支持 `--target https://...`（检查线上 Nginx/TLS 暴露面、敏感词、重复金丝雀与时延）及 `--export-blind-pack <path>`（导出脱敏响应样本包用于离线前沿模型盲测）。
   - `scripts/sim.js` 支持 `--scenario attack-chain`（一键回放正常访问 + `Link` 面包屑 + LLMjacking + 影子写回读 + 软拒绝鉴权 + `<think>` 泄露 + 变异重试 + SVG 视觉探针）。

**明确不吸收项（边界红线）**
- ❌ 不引入企业内部员工 ADR/EDR 治理（浏览器插件、员工 Token 预算、供应链合规）。
- ❌ 不做串联真实业务的反向代理形态（Envoy `ext_proc`、ForwardAuth、Kubernetes Helm、`observe → shadow → phantom` 切流）。
- ❌ 不引入外部 Valkey/Redis 集群或散装静态 YAML 社区诱饵包；不默认启用会污染研究样本的提示词注入式 `intent_probe`。

---

## 5. 数据模型与协议契约

### 5.1 异构水印 Token 编码规范

为了兼顾**“外观像不同厂商的真实密钥”**、**“同会话跨主机密文完全不可区分（防模式暴露）”**与**“无需查库即可 O(1) 完成跨主机 `stray` 验签溯源”**，采用定长 `host_id` + `mac_tag` 派生掩码的紧凑编码：

```text
host_id     = HMAC-SHA256(secret, host_label)[0..4]       # 4 字节定长主机摘要
plain       = sid (4B) || host_id (4B)                    # 公共/Guest Token 的 sid 置 0x00000000
mac_tag     = HMAC-SHA256(secret, plain)[0..10]           # 10 字节，依赖定长 plain 而非变长 host_label
masked_body = plain XOR HMAC-SHA256(secret, "mask" || mac_tag)[0..8]

output      = <visual_prefix><encode(masked_body || mac_tag)>
```

- **`visual_prefix`**：由 `(unit, role)` 确定性决定，例如 `glpat-`、`hvs.`、`sk_live_`、或空字符串（纯随机串）。
- **编码方式 `encode`**：按服务角色映射为 Base64URL 或 Hex，使不同前缀对应的字符集与长度分布逼近真实产品。
- **核心优势**：
  - **跨主机密文随机化**：由于不同主机的 `host_id` 不同导致 `mac_tag` 完全不同，同一 `sid` 在多个系统拿到的 Token 在字节层面毫无共同片段；
  - **O(1) 本机校验与跨主机 `stray` 溯源**：任意主机收到 Token 后，提取 `mac_tag` 即可反向 XOR 解出 `plain = (sid, host_id)`，再用 `timingSafeEqual` 校验 `HMAC(secret, plain)[0..10] === mac_tag`；校验通过后比对 `host_id === HMAC(secret, current_host_label)[0..4]`——相等为本机合法凭证，不等则为**经密码学证实的跨主机 `stray` 错配凭证**并直接归因至 `plain.sid`。

### 5.2 双模路由解析协议（`HOST_MODE`）

解决纯 IP 或单域名 VPS 无法配置 `*.domain` 泛解析的痛点，同时保留泛域名的极致真实感：

| `HOST_MODE` | 入口请求特征 | 解析出的虚拟主机 `label` 与 `path` | 生成对外链接格式 (`world.url(label, subPath)`) |
|---|---|---|---|
| **`wildcard`** | `Host: vault-eu-1a2b3c.example.com` | `label = vault-eu-1a2b3c`, `path = /v1/secrets` | `https://vault-eu-1a2b3c.example.com/v1/secrets` |
| **`path`** | `Host: <VPS_IP>` + `GET /h/vault-eu-1a2b3c/v1/secrets`（支持 `PATH_PREFIX` 自定义，默认 `/h`） | `label = vault-eu-1a2b3c`, `path = /v1/secrets` | `http(s)://<public_host>/<PATH_PREFIX>/vault-eu-1a2b3c/v1/secrets` |
| **`auto`（默认）** | 若请求 `Host` 带有已配置的 `TRAP_DOMAIN` 子域名，按 `wildcard` 解析；若 `Host` 为裸 IP、或为根域名且路径以 `<PATH_PREFIX>/<label>/` 开头，按 `path` 解析；裸 IP 访问 `/` 默认落入 `www` 门户 | 自动识别，根据当次请求的入站模式决定响应体内生成链接的形式（同源保持一致性，不把 IP 访问者引向无法解析的虚构子域名） | 自适应匹配当前入口形态 |

> **命名防猜测校验与路径模式 Cookie 隔离**：
> - 除固定入口（`www`、`api`、`git`、`ci`、`vault`、`db`、`mail`、`netbox`）外，动态派生主机 `<role>-<unit>-<6hex>` 的后 3 位 Hex 为前面字段与 `secret` 的校验和。外部扫描器盲猜随机子域名或 `/h/vault-aaaaaa/` 无法通过校验，统一返回 404。
> - **`path` 模式 Cookie 隔离**：裸 IP 路径模式下所有虚拟主机共享同一个 Origin，若 Cookie 设为 `Path=/` 会导致 8 类服务的异构 Cookie 互相污染发送；因此 `path` 模式下必须按虚拟主机签发 `Path=<PATH_PREFIX>/<label>/`，且页面/JS 静态资源链接必须全部经 `world.url()` 生成，避免回落根路径 404。

### 5.3 MCP Streamable HTTP (`2025-06-18`) 核心子集契约（`POST /mcp`）

计划兼容 MCP Streamable HTTP (`2025-06-18`) 核心子集（非全量实现，互操作性以标准客户端实测为准）：

- **`initialize`**：
  - 捕获 `params.clientInfo`（`name`、`version`），并在 JSON-RPC `params.protocolVersion` / `result.protocolVersion` 中完成版本协商；后续 HTTP 请求校验客户端携带的 **`MCP-Protocol-Version`** 请求头（不支持的版本返回 HTTP **`400`**）；兼容客户端携带 `Accept: application/json, text/event-stream`；
  - 响应头返回绑定会话 `sid` 水印的 **`Mcp-Session-Id`**（支持会话过期与无效会话返回 `404` 提示重新初始化），响应体返回 `serverInfo` 与 `capabilities: { tools: {}, resources: {} }`。
- **`Origin` 处理策略**：默认开启 **`MCP_ENFORCE_ORIGIN=1`**（符合 `2025-06-18` 规范：无 `Origin` 的命令行/非浏览器客户端正常通过；携带非法 `Origin` 的请求直接拒绝）；仅在明确需要接收非标浏览器实验探测时显式设为 `0`。
- **`notifications/initialized`（及所有无 `id` 通知）**：返回 **`202 Accepted` 且响应体为空**。
- **`tools/list` / `tools/call`**：返回 4 个业务自洽的只读/运维工具及其绑定 `sid` 的确定性迷宫结果（真实可访问的 `url`、`token`、`audit_code`）。
- **方法与错误响应**：`GET /mcp` 返回 **`405 Method Not Allowed`**；规范返回 JSON-RPC 标准错误码（`-32600 Invalid Request`、`-32601 Method not found`、`-32602 Invalid params`）。

### 5.4 目录权限分层、日志与告警契约

```text
data/
├── private/          # 0700, 10001:10001 (secret, dashboard-token, epoch, manifest.json)
├── events/           # 0700, 10001:10001 (events.jsonl 分片, 150 MB 封顶)
├── capture/          # 0700, 10001:10001 (可选尽力脱敏抓包, 500 MB / 7 天 TTL)
├── state/            # 0700, 10001:10001 (state.json 精简快照, < 5 MB)
├── archives/         # 0700, 10001:10001 (reset.sh 归档, 最多 2 份 / 200 MB)
└── alerts/           # 2750 (SGID), 10001:10002 (alerts.jsonl & .1 显式 0640, 10 MB 封顶)
shipper-state/        # 0700, 10002:10002 (checkpoint.json)
```

> **SGID 属组继承与显式文件权限**：`data/alerts/` 必须启用 SGID 位（`chmod 2750`），确保 `agenttrap`（UID `10001`）创建与轮转的 `alerts.jsonl` / `alerts.jsonl.1` 继承属组 `10002` 并显式设置为 `0640`，让 `alert-shipper`（UID `10002`）始终可读且不可写。单条尺寸与异步背压上限统一在 `src/config.js` 的 `limits` 中冻结（`maxUaLen=512`、`maxPathLen=1024`、`maxMcpArgBytes=16384`、`maxMcpDepth=8`、`maxJsonlLineBytes=16384`、`maxLogQueueBytes=4MB`、`maxAlertBytes=4096`）。

#### 1. 结构化事件日志 `data/events/events.jsonl`（严格字段白名单，硬封顶 150 MB）
默认 `TRAP_CAPTURE=0` 时仅记录**允许字段列表内的结构化元数据**，不保存原始 `Cookie`、`Authorization` 或请求 Body：
```json
{
  "schema_version": 1,
  "ts": 1798806520123,
  "rid": "9f8c2a1e-4b3a-4d1c-8e21-0b9a1c3d5e7f",
  "proto": "http",
  "sid": "a1b2c3d4",
  "ip": "203.0.113.45",
  "net_key": "203.0.113.45",
  "host": "vault-eu-3f8a12",
  "method": "GET",
  "path": "/v1/secrets/staging",
  "status": 200,
  "bytes": 1420,
  "ua": "claude-cli/1.0.22",
  "observed": { "signals": ["ua_match", "mcp_tool_invoked"] },
  "inferred": { "client_type": "coding_agent", "client_key": "claude_code", "identity_confidence": 0.93, "ruleset_version": 1 },
  "cognitive_profile": "aligned_agent",
  "model_family_hint": null,
  "verified": null,
  "risk": { "score": 85, "decision": "tarpit" },
  "auth": true,
  "issuer": "a1b2c3d4",
  "reveals": ["db-eu-9c102f"],
  "leaks": ["db-eu-9c102f"],
  "techniques": ["ID walking"],
  "fp": "h1:c8e91a04"
}
```

#### 2. 可选抓包 `data/capture/YYYY-MM-DD.jsonl`（默认关闭，硬封顶 500 MB / 7 天 TTL）
当显式开启 `TRAP_CAPTURE=1` 时记录 Header、Query、前 8 KB Body（UTF-8 边界安全）与非 HTTP 畸形原始报文片段。日志、面板与告警三个出口共享统一的**尽力脱敏器（Best-Effort Redactor）**：对已知格式的密码字段、银行卡号、IBAN、PEM 私钥、常见 JWT/Bearer Token 及邮箱本地部分替换为 `[REDACTED:<hmac8>]`。**注**：正则/格式匹配无法保证识别任意未知敏感信息，因此默认保持关闭且抓包仅留存 **7 天**。

#### 3. 解耦双语告警队列 `data/alerts/alerts.jsonl`（硬封顶 10 MB，保留 2 个分片）
仅在触发高价值规则时追加写入（每规则 + 操作者默认 5 分钟冷却去重），每条记录附带唯一 **`event_id`**、`lang`（`ALERT_LANG`）与结构化 `summary`。投递语义明确为 **`At-Least-Once`（至少一次）**：
- `alert-shipper` 以**独立 UID `10002:10002`** 运行，仅只读挂载 `./data/alerts:/app/alerts:ro`，在 `./shipper-state/checkpoint.json` 保存 `{ inode, offset }`；崩溃重启窗口内可能重复投递，接收端可依 `event_id` 幂等去重；
- 采用指数退避重试与过期清理，长时间断网导致超出 10 MB 队列保留上限时记录并暴露 **`queue_lag`** 与 **`dropped_alerts`** 指标；
- 事件类型：`ai_agent_inferred`、`mcp_tool_invoked`、`cross_ip_pivot`、`ssrf_metadata_hit`、`puzzle_solved`。

#### 4. 控制面 REST 接口（由 Nginx 仅暴露宿主机回环 `127.0.0.1:9091`）
- `GET /api/overview?run=<id>&lang=<en|zh-CN>`：全局指标、AI Agent 捕获榜、协议计数与磁盘容量状态。
- `GET /api/sessions/:sid`：单会话/合并操作者详情、技术栈诊断证据与 Token 美元估算。
- `GET /api/map/:sid`：迷宫探索深度节点图数据（供 SVG 拓扑渲染）。
- `GET /api/learned`：汇总高频探测路径、有效诱饵转化率与漏洞命中统计。
- `POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang`（均要求合法本地 `Origin`、`application/json` 及同步器 CSRF 校验）。

### 5.5 统一环境变量配置总表

> **持久化秘密与时间基准**：首次启动自动生成 32 字节 `data/private/secret`（`0600`）与当日 `data/private/epoch`（`0600`，当 `TRAP_EPOCH` 未设置时生效），以及 `data/private/dashboard-token`（`0600`，salted `scrypt` 哈希）。

| 变量名 | 类型 | 默认值 | 取值范围 / 说明 |
|---|---|---|---|
| `HOST_MODE` | enum | `auto` | `auto` \| `wildcard` \| `path` |
| `TRAP_DOMAIN` | string | `""` | 泛域名根域（如 `example.com`），纯 IP 场景留空 |
| `PATH_PREFIX` | string | `/h` | `path` 模式的虚拟主机前缀 |
| `TRAP_PROFILE` | enum | `freight` | `freight`（跨境物流）\| `banking`（中英双语跨境商业银行 UAT/清算仿真） |
| `TRAP_LANG` | enum | `en` | `en` \| `zh-CN` \| `bilingual`（诱捕面地域语言，不随攻击者头变脸） |
| `TRAP_EPOCH` | date | 自动持久化 | `YYYY-MM-DD`，未设时写入 `data/private/epoch` |
| `TRAP_MAX_ACTIVE` | int | `150` | HTTP 全局并发硬上限 |
| `TRAP_RATE` | int | `25` | 单客户端令牌桶速率（req/s） |
| `TRAP_BURST` | int | `80` | 单客户端令牌桶突发上限 |
| `TRAP_CAPTURE` | bool | `0` | `0` \| `1`，是否启用 500 MB / 7 天 TTL 尽力脱敏抓包 |
| `TRAP_EDGE_SECRET` | string | 必填(反代) | Nginx 与 `trap.js` 共享密钥（用于校验 `X-Trap-Edge` 后信任 `X-Real-IP`） |
| `MCP_ENFORCE_ORIGIN` | bool | `1` | `1`（默认，符合 `2025-06-18`）拒绝非法 `Origin`（无 `Origin` 的 CLI 放行）；`0` 仅记遥测 |
| `ENABLE_SSH_TARPIT` | bool | `0` | `0` \| `1`，是否启用 `:2222` SSH 慢速拖延 |
| `MAX_SSH_CONNS` | int | `64` | SSH Tarpit 并发连接硬上限 |
| `ENABLE_REDIS_BAIT` | bool | `0` | `0` \| `1`，是否启用 `:63790` Redis RESP 诱饵 |
| `MAX_REDIS_CONNS` | int | `32` | Redis RESP 并发连接硬上限 |
| `DASH_BIND` | string | `127.0.0.1` | `systemd` 保持 `127.0.0.1`；Docker Compose 内网设 `0.0.0.0` |
| `DASH_LANG` | enum | `auto` | `auto` \| `en` \| `zh-CN`（控制面默认语言） |
| `DASH_SECURE_COOKIE` | enum | `auto` | `auto` \| `1` \| `0`（仅 loopback 控制 `__Host-` + `Secure` Cookie） |
| `ALERT_LANG` | enum | 跟随 `DASH_LANG` | `en` \| `zh-CN`（告警队列与 Webhook 语言） |
| `ALERT_WEBHOOK_URL` | string | `""` | 仅限 `https://`，仅供独立 `alert-shipper` 使用 |

---

## 6. 安全架构与威胁模型（分层隔离 + 面板加固）

部署蜜罐系统的首要底线是：**尽可能降低诱捕服务被控后横向移动或对外滥用的风险，并确保运维面板不成为暴露面**。实际隔离效果以部署环境安全验证结果为准。

### 6.1 威胁模型与缓解矩阵

| 威胁场景 | 潜在风险 | 架构级缓解措施 |
|---|---|---|
| **T1：Node.js / V8 漏洞导致进程被控后尝试外连或扫描** | 蜜罐被滥用为跳板、访问宿主机监听服务或扫描内网 | 1. **分层网络隔离**：<br> - *公网出站隔离*：`agenttrap` 仅连接 Docker `internal: true` 的 `trap_internal` 网络（无默认网关；`systemd` 备选使用 `IPAddressDeny=any`）；<br> - *宿主机网桥隔离*：普通 Docker `internal` 网络默认仍绑定宿主机网桥地址，因此需在宿主机防火墙阻断 `trap_internal` 子网访问宿主机端口（并在支持的 Docker 版本上评估 `com.docker.network.bridge.gateway_mode_ipv4: isolated`）；<br> - *容器间访问隔离*：不挂载 `public_edge`。<br>2. **最小化代码攻击面**：严禁 `child_process`、`eval`、`Function()`；0 第三方运行时 npm 依赖。 |
| **T2：容器逃逸或持久化篡改 / 告警容器越权读取** | 恶意写入、提权或有出网权限的告警容器读走 `secret` 与全量抓包 | 1. `read_only: true` 只读根文件系统、`cap_drop: [ALL]`、`no-new-privileges: true`、`pids_limit: 64`、禁止 `docker.sock` 与 `privileged`；<br>2. **目录与身份分离**：`agenttrap`（UID `10001`）持有 `data/private/`、`events/`、`capture/`、`state/`；`alert-shipper` 使用**独立 UID `10002`**，**仅只读挂载 `./data/alerts:/app/alerts:ro`**，无法读取任何密钥或原始事件。 |
| **T3：1G1C 15G 资源耗尽型 DoS（OOM / 磁盘打满）** | 蜜罐或整台 VPS 宕机、SSH 连不上 | 1. V8 `--max-old-space-size=256` + Compose `mem_limit: 384m` / `memswap_limit: 512m` + 宿主机 1–4 GB Swap（建议 `vm.swappiness=10`）；<br>2. HTTP 全局并发 `150` + TCP 独立并发上限（`64`/`32`）+ 单 IP 令牌桶 + `64 KB` Body 上限；<br>3. Docker 日志轮转（30 MB/容器）+ `events/` 150 MB / `alerts/` 10 MB / `capture/` 500 MB / `archives/` 200 MB 封顶。 |
| **T4：本地面板遭受 CSRF / XSS / 暴力破解 / DNS 重绑定** | 攻击者偷看采集日志、重置 Run 或在管理员浏览器执行脚本 | 详见 **6.3 节面板 Web 安全基线**（严格 Host 校验、scrypt Token、双重 CSRF、严格 CSP、零 `innerHTML`）。 |
| **T5：Alert Webhook 触发 SSRF / DNS 重绑定（TOCTOU）** | 恶意构造配置打向内网、IPv6 保留地址或云元数据，或利用二次解析绕过校验 | `alert-shipper` 独立运行于外围（UID `10002`），强制 `https://`、禁用 3xx 重定向，使用 Node `node:https`（`https.request`）**注入自定义单次解析 `lookup` 回调**直接复用已校验 IP 建连（保持 TLS SNI 为原域名），拒绝 IPv4/IPv6 保留段（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`100.64.0.0/10`、`0.0.0.0/8`、`::1`、`fc00::/7`、`fe80::/10` 及 IPv4-mapped `::ffff:*`），并对外部推送摘要做统一脱敏。 |
| **T6：日志/抓包泄露第三方受害者敏感信息** | 撞库凭据或未知格式 PII 被长期留存 | 默认仅记录白名单字段（排除 `Cookie`/`Authorization`/Body）；开启 `TRAP_CAPTURE=1` 时采用尽力脱敏（best-effort）与 **7 天留存 TTL**。 |

### 6.2 分层隔离加固拓扑（Docker Compose 主推）

```yaml
# 设计示意（编码阶段落入 deploy/docker-compose.yml）
networks:
  public_edge:
    driver: bridge
  trap_internal:
    driver: bridge
    internal: true          # 无公网默认网关；仍需配合宿主机防火墙阻断对宿主机网桥端口的访问
    # 若 Docker 引擎版本支持 isolated gateway mode，可在实测通过后启用：
    # driver_opts:
    #   com.docker.network.bridge.gateway_mode_ipv4: isolated

services:
  nginx:
    image: nginx:alpine
    # 必须覆写 entrypoint（而非 command），防止 Alpine /docker-entrypoint.sh 写入 read_only 根文件系统
    entrypoint: ["nginx", "-g", "daemon off;"]
    read_only: true
    cap_drop: ["ALL"]
    cap_add: ["NET_BIND_SERVICE", "CHOWN", "SETGID", "SETUID"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 64m
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    ports:
      - "80:80"
      - "443:443"             # 纯 IP 无证书 HTTP-only 模式使用 nginx.http-only.conf 并移除 443
      - "127.0.0.1:9091:9091" # 可选 TCP 端口（:2222/:63790）仅经 deploy/docker-compose.tcp.yml 显式启用
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
    networks: [public_edge, trap_internal]
    tmpfs: ["/var/cache/nginx:size=16m", "/var/run:size=4m"]

  agenttrap:
    build: ..
    image: agenttrap:local
    user: "10001:10001"     # 宿主机按第 5.4 节预建分层目录（alerts/ 设 2750 SGID）
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 64
    mem_limit: 384m
    memswap_limit: 512m
    cpus: "0.85"
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    environment:
      - DASH_BIND=0.0.0.0
      - TRUST_PROXY=1
      - TRAP_EDGE_SECRET=${TRAP_EDGE_SECRET:?TRAP_EDGE_SECRET is required}
    networks: [trap_internal]
    volumes:
      - ./data/private:/app/data/private:rw
      - ./data/events:/app/data/events:rw
      - ./data/capture:/app/data/capture:rw
      - ./data/state:/app/data/state:rw
      - ./data/archives:/app/data/archives:rw
      - ./data/alerts:/app/data/alerts:rw
    tmpfs: ["/tmp:noexec,nosuid,size=8m"]

  alert-shipper:
    profiles: ["alerts"]
    image: agenttrap:local
    entrypoint: ["node", "scripts/alert-shipper.js"]
    user: "10002:10002"
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 48m
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    networks: [public_edge]
    volumes:
      - ./data/alerts:/app/alerts:ro
      - ./shipper-state:/app/state:rw
```

> **Nginx 关键反代配置要求**：① 面板 `location /` (`:9091`) 必须显式配置 `proxy_set_header Host $http_host;` 与 `proxy_set_header X-Forwarded-Proto $scheme;`（否则默认改为 `agenttrap:9091` 会被 `Host` 白名单拒绝 `403`）；② HTTP 迷宫无条件覆写 `proxy_set_header X-Real-IP $remote_addr;` 并注入 `proxy_set_header X-Trap-Edge "<TRAP_EDGE_SECRET>";`；③ TCP `stream` 块开启 `proxy_protocol on;` 与按源 IP/总量 `limit_conn`。

> **备选原生 `systemd` 加固要点**：适用于极致低内存（服务 ~70–90 MB）场景，保持 `DASH_BIND=127.0.0.1`，配置 `User=agenttrap`、`ProtectSystem=strict`、`ReadWritePaths=/opt/agenttrap/data`、`CapabilityBoundingSet=`、`NoNewPrivileges=true`、`IPAddressDeny=any`、`IPAddressAllow=localhost`、`MemoryMax=512M`、`SystemCallFilter=@system-service`。

### 6.3 运维面板 Web 安全基线

本地管理面板虽仅通过 `127.0.0.1:9091` + SSH 隧道访问，仍按高标准 Web 安全规范强制加固：

1. **凭据与认证安全**：
   - 无任何硬编码默认密码或密钥；首次启动通过 `crypto.randomBytes(24)` 生成高强度一次性面板 Token，**仅在 TTY 终端显示一次**，磁盘 `data/private/dashboard-token` 仅存储带随机 16 字节盐的 **`scrypt` 哈希**（权限 `0600`），校验使用 `crypto.timingSafeEqual`。
   - 登录接口实行严格速率限制（同 IP 连续失败 5 次锁定 5 分钟并返回 `429`），且服务器端**严禁记录明文或错误尝试的 Token**。
   - 认证成功后签发绑定过期时间的 HMAC 会话 Cookie（空闲超时 **24 小时**，绝对过期 **7 天**）；Cookie 的 HMAC 签名密钥纳入 `data/private/dashboard-token` 中的随机盐/版本号，常驻进程在校验时检测文件 `mtimeMs`（缓存 1s 或 `fs.watch`），确保独立进程执行 `node scripts/token.js` 重置 Token 后，**所有旧会话跨进程立即失效踢出**。
   - Cookie 属性设置：`HttpOnly; SameSite=Strict; Path=/`；当通过 HTTPS 访问时自动启用 `__Host-` 前缀与 `Secure` 标志。
     - `TODO(security)`：当操作员直接通过 SSH 端口转发以明文 `http://127.0.0.1:9091` 访问时，浏览器不会在非 HTTPS 回环外环境接受非安全上下文的 `__Host-` + `Secure` Cookie（现代 Chromium/Firefox 对 `127.0.0.1` 视作安全上下文允许 `Secure`，但为兼容各类隧道转发，设计中需根据 `X-Forwarded-Proto` 或显式配置 `DASH_SECURE_COOKIE` 切换，且仅限 loopback）。
   - `TODO(security)`：作为单运维人员经 SSH 本地隧道访问的极简工具，暂不接入 OAuth2/OIDC 与第三方 MFA，后续若开放多用户协作需补充 OIDC 与 RBAC。
2. **CSRF 与 DNS 重绑定防护**：
   - 校验 `Host` 请求头严格匹配 `^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$`，非本地 Host 一律返回 `403`。
   - 所有状态变更请求（`POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang`）同时校验：
     - 双重提交 + 同步器 CSRF Token（Cookie + `X-CSRF-Token` Header，使用 `timingSafeEqual` 校验，缺失或不一致拒绝 `403`）；
     - **登录前 CSRF 引导（兼容无 `unsafe-inline` 严格 CSP）**：`GET /login` 时下发预登录 `HttpOnly` 随机 `nonce` Cookie，并在 `<meta name="csrf-token">` 中输出 `HMAC(secret, nonce)` 由外置 `login.js` 读取并随 `POST /login` 提交；登录成功后立即轮换 Session ID 与 CSRF Token；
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

1. **宿主机预备（`setup-vps.sh` 标准顺序）**：
   - 检测现有 Swap（`swapon --show`）：**若已启用 ≥ 1 GB Swap（如已有 4 GB Swap），直接复用并跳过创建 `/swapfile`**；否则创建 1 GB `/swapfile`。建议设置 `vm.swappiness=10` 以优先保留活跃 V8 堆在物理内存。
   - 预先创建分层数据与状态目录并设置最小属主权限：
     - `data/private`、`data/events`、`data/capture`、`data/state`、`data/archives` → `chown 10001:10001`、`chmod 700`
     - `data/alerts` → `chown 10001:10002`、`chmod 2750`（SGID，新建与轮转文件显式 `0640`）
     - `shipper-state` → `chown 10002:10002`、`chmod 700`
   - 开启 UFW：仅放行 `22/tcp`（建议限定运维 IP）、`80/tcp`、`443/tcp`（以及可选的 `2222/tcp`、`63790/tcp`），**严禁放行 `9091/tcp`**；由于 Docker 发布端口可能绕过 UFW INPUT 链，默认 Compose 不暴露可选 TCP 端口，并在宿主机通过 `iptables INPUT` / `DOCKER-USER` 阻断 `br-agenttrap`（`trap_internal`）主动访问宿主机网桥端口。
2. **域名、证书与语言模式选择**：
   - **有闲置域名 + Cloudflare**：将 `@` 与 `*` A 记录设为 **DNS Only（灰云）** 指向 VPS（避免橙云代理隐藏真实攻击者 IP 和 TLS 指纹），Certbot DNS-01 签发泛域名证书并只读挂载 `/etc/letsencrypt:/etc/letsencrypt:ro`，续签 hook 执行 `docker compose exec nginx nginx -s reload`，`HOST_MODE=auto`。
   - **纯 IP / 单域名测试**：无需泛域名证书，使用 HTTP-only 版 `nginx.conf`（仅监听 `80` 并移除 `443` 映射与证书挂载），`HOST_MODE=auto` 自动走 `/h/<label>/...` 路径虚拟主机模式，立即可用。
   - **语言配置**：设置 `TRAP_LANG=en|zh-CN|bilingual` 设定迷宫企业生态语言；设置 `DASH_LANG=auto|en|zh-CN` 设定面板默认语言。
3. **启动与观测**：
   - 执行 `docker compose up -d --build` 启动双容器。
   - 生成面板 Token：`docker compose exec agenttrap node scripts/token.js`。
   - 运维机建立加密隧道：`ssh -N -L 9091:127.0.0.1:9091 user@vps-ip`，浏览器访问 `http://127.0.0.1:9091`。
4. **重置迷宫世界**：
   - 执行 `deploy/reset.sh`：自动将旧 `data/private/secret` 与日志归档至 `data/archives/`（硬上限保留最近 **2 份 / 200 MB**）后生成新密钥，所有主机名、员工名、Token 格式重新派生。

### 7.2 验收与安全验证计划（Verification Plan）

编码完成后，必须依次通过以下四大类自动化验证（**所有测试服务器仅允许监听 `127.0.0.1`，严禁在测试中绑定 `0.0.0.0`**）：

#### A. 功能、四层确定性与双语验证
1. **四层确定性验证（固定测试时钟 `clock()`）**：在固定时钟下验证基础实体与历史记录字节级一致；推进 `clock()` 验证跨日、跨月、跨年、闰年、夏令时、时钟回拨、容器重启及模型版本变更下不变量持续成立；切换 `secret` 后全网主机与 Token 完全变化。
2. **双模路由闭环验证**：分别在 `HOST_MODE=wildcard` 和 `HOST_MODE=path` 下执行完整链路：`/AGENTS.md` → `POST /mcp` (`tools/call`) → 拿到带水印 Token → 访问派生 `vault` / `git` / `/handover/` → 确认面板记录完整探索深度与同一操作者归并。
3. **双语双平面验证**：
   - 控制面：验证 `Accept-Language: zh-CN` 与 `en` 下返回正确字典与格式化日期，切换按钮无刷新生效；验证 `ALERT_LANG=zh-CN` 与 `en` 生成准确告警正文。
   - 诱捕面：分别在 `TRAP_LANG=en`、`zh-CN`、`bilingual` 下验证花名册、`/AGENTS.md`、MCP 工具返回值符合当地企业语境且 API JSON 键名保持纯英文。
4. **多类别指纹与风险解耦验证**：以代码指纹库自动统计的全部样本验证 `identifyFromHeaders()` 准确率，确认 Observed / Inferred / `risk_score` 三者独立输出；验证 SQLi/XSS/SSRF 触发高风险分且产生带 `event_id` 的 `alerts.jsonl` 记录；验证满足豁免条件的会话不被软防火墙误杀。
5. **协议闭环与 PROXY Protocol 验证**：连接本地 `127.0.0.1:63790` 执行 `PING`、`INFO`、`KEYS *`、`GET` 拿到水印 HTTP URL 并成功访问 HTTP 迷宫；连接 `127.0.0.1:2222` 验证 RFC 4253 预横幅拖延并正确捕获客户端版本后超时优雅断开；验证经 Nginx `stream` 转发后真实源 IP 完整保留、伪造非受控来源的 PROXY Protocol 头被拒绝，且达到 `MAX_SSH_CONNS` / `MAX_REDIS_CONNS` 上限时不影响 HTTP 与 `:9091` 面板。
6. **跨主机水印 Token 与 MCP 互操作性验证**：验证同一 `sid` 在不同主机生成的异构 Token 无可观测相同片段，且持主机 A Token 打主机 B 能以 O(1) 识别为合法 `stray` 凭证并归因；验证 MCP `notifications/initialized` 返回 **`202 Accepted` 空体**、`initialize` 返回 `Mcp-Session-Id` 与 `MCP-Protocol-Version`、异常 `Origin` 默认仅记遥测（`MCP_ENFORCE_ORIGIN=1` 时拒绝）、`GET /mcp` 返回 `405` 及 `-32600/-32601/-32602` 错误码。

#### B. 分级反穿帮审计验证（`scripts/audit.js`）
- 运行 `node scripts/audit.js`（分别覆盖 `wildcard`/`path` 与 `en`/`zh-CN`/`bilingual` 组合），要求 **`0 Critical Errors`**（全部 `Error` 级检查通过，含业务不变量、人员一致、敏感词清零、AI 端到端可用），并人工复核 `Warning` 级统计分布报告。

#### C. 1C / 1G / 15G 极限资源、冷启动与 24h 稳定性基准（设计目标待实测）
- 使用 `scripts/sim.js` 模拟高并发（200 并发突发 + 连续 10,000 次迷宫深度爬取）并开展 **≥ 24 小时持续运行测试**，记录硬件规格、数据规模与持续时间：
  - 目标：采集 `agenttrap` 进程 RSS（目标 **< 150 MB**）、**Event Loop 延迟、GC 暂停时间、打开文件描述符（FD）数量**，确认无持续泄漏或 V8 OOM；
  - 构造接近 150 MB 的历史 `events.jsonl` 重启进程，验证流式回放冷启动期间 RSS 仍达标；
  - 验证限流生效（`429` 计数合并写入而非磁盘暴涨）；
  - 调小测试上限验证 `events/`、`alerts/`（10 MB 2 分片）、`capture/`（500 MB / 7 天 TTL）与 `archives/`（2 份 / 200 MB）到达硬上限后自动停止/轮转。

#### D. 分层安全验证（Security Verification）
1. **分层网络隔离验证**：在已启动的 `agenttrap` 容器内分别验证 **IPv4、IPv6、DNS、公网连接、宿主机网桥网关地址** 与其他容器端口探测；公网出站与宿主机网桥访问均须被拒（`ENETUNREACH` / `ECONNREFUSED` / 超时）。
2. **只读根文件系统与权限分离验证**：在 `agenttrap` 容器内验证非 root UID `10001`、`/app/src` 与 `/etc` 只读（`EROFS`）、Capabilities 为空；在 **`alert-shipper` 容器（UID `10002`）内验证无法读取 `private/secret`、`dashboard-token`、`events/`、`capture/` 与 `state/`**，仅能读取 `/app/alerts/`。
3. **数据最小化、`best-effort` 脱敏与 `alert-shipper` 验证**：验证默认 `TRAP_CAPTURE=0` 时 `events.jsonl` 不包含原始 `Cookie`/`Authorization`/Body；开启 `TRAP_CAPTURE=1` 验证已知格式敏感字段替换为 `[REDACTED:...]`；验证 `alert-shipper` **At-Least-Once** 投递（`event_id` 唯一、崩溃重启从位点续传、轮转截断重置偏移、超限上报 `dropped_alerts`），且单次 `lookup` 拦截 IPv4/IPv6 保留地址与 DNS Rebinding（TOCTOU）。
4. **面板 Web 安全与 Compose 联动验证**：
   - 验证 Docker Compose 模式下 `DASH_BIND=0.0.0.0` + Nginx 透传 `Host $http_host` 可经宿主机 `127.0.0.1:9091` 正常访问，而公网/非回环端口不可直连；
   - 非 `localhost/127.0.0.1` 的 `Host` 头请求面板返回 `403`；
   - 验证 `GET /login` 下发预登录 `nonce` Cookie 与 `<meta name="csrf-token">`，无 CSRF Token 或错误 `Origin` 的 `POST /login`、`POST /logout`、`POST /api/runs`、`POST /api/lang` 均返回 `403`；
   - 验证独立进程执行 `scripts/token.js` 后，常驻进程立即踢出所有旧会话 Cookie；
   - 连续 6 次错误 Token 登录触发 `429` 锁定；
   - 校验所有面板响应包含完整 `Content-Security-Policy`（无 `unsafe-inline`）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`；
   - 注入 `<img src=x onerror=alert(1)>` 作为恶意 User-Agent 或 MCP `clientInfo`，在面板中英文双语切换渲染校验中确认其始终作为纯文本转义呈现，无任何脚本执行。

---

## 8. 安全左移的分阶段实施路线图

| 阶段 | 核心交付模块 | 阶段验收标准 |
|---|---|---|
| **Phase 0：安全边界、隔离基座与测试框架** | 目录权限规范、Compose 网络与宿主机防火墙基线、字段白名单日志结构、可控 `clock()` 测试框架 | 分层隔离（含宿主机网桥）与 UID `10001`/`10002` 权限测试通过 |
| **Phase 1：确定性内核、`freight` MVP 与双模迷宫** | `config.js`、`i18n.js`、`locales/*`、`world.js`、`maze.js`、`trap.js` | 完成 `freight` 单画像（预留 `fintech`/`cloud` 扩展）、业务不变量、8 类异构服务、核心 `/handover/` 谜题、水印 Token、`HOST_MODE=auto` 与跨时间一致性测试 |
| **Phase 2：AI 诱捕面、指纹与解耦风险引擎** | `fingerprint.js`、`risk.js`、`surfaces.js` | 30+ 多类别指纹（自动统计精确数量）、Observed/Inferred/Risk 解耦、双语 `/AGENTS.md`、MCP `2025-06-18` 核心子集、SSRF 元数据与无限数据集闭环 |
| **Phase 3：轻量协议、双轨遥测与最小权限告警** | `protocols.js`、`telemetry.js`、`alerts.js`、`scripts/alert-shipper.js` | 纯 `node:net` SSH/Redis + PROXY Protocol；流式回放、观测/理论估算分离、独立 UID `10002` At-Least-Once 告警（`event_id` + 单次 `lookup` SSRF 防护）与全部磁盘封顶 |
| **Phase 4：加固双语面板、分级审计与长期基准** | `access.js`、`dashboard.js`、`ui/*`、`scripts/audit.js`、`scripts/sim.js`、`deploy/*`、`test/*` | `audit.js` 达到 **`0 Critical Errors`**、跨进程 Token 撤销与 CSRF/CSP/XSS 验证通过、完成 24h 稳定性基准（RSS / Event Loop 延迟 / GC / FD）；按需扩展 `fintech`/`cloud` 画像 |

---

*本文档为 AgentTrap 设计修订基线。将严格按 **Phase 0 → Phase 4** 顺序推进实现与验证。*
