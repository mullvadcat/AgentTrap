# AgentTrap 变更台账 (Changes Ledger)

> 本台账用于跨会话、跨协作代理（如 Antigravity）同步代码架构变更、接口契约调整、前端 DOM/样式约定与安全红线，避免后续迭代误删或回退已落地功能。

## 协作约束与安全红线（后续改动务必遵守）

1. **零第三方运行时依赖**：`package.json` 不引入 `dependencies`，服务端与前端均保持原生 Node.js 20+ ESM / 原生 DOM & SVG。
2. **严格 CSP 与零外链**：Dashboard 响应头强制 `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'`，禁止引入外部 CDN、在线字体或在线 GeoIP API。
3. **零 DOM XSS 注入点**：`src/ui/{app,login,map}.js` 严禁出现 `innerHTML`、`outerHTML`、`document.write`、`insertAdjacentHTML`、`alert(`、`confirm(`、`prompt(`（受 `test/phase4-dashboard-security.test.js` 与 `test/review-fixes.test.js` 强断言保护）。
4. **纯离线内网运行**：`agenttrap` 容器位于无外网的 `trap_internal`，所有数据增强（如 GeoIP）必须纯离线、只读，且只在控制面 `src/dashboard.js` 执行，不触碰 `src/trap.js` 热路径。
5. **向后兼容测试契约**：UI 已移除「新建轮次」按钮，但后端 `POST /api/runs` 路由及 `observed.unique_hosts` 字段必须保留以兼容既有安全测试。

---

## [2027-01-01] 离线 GeoIP 归属地、客户端分类回退、移除「新建轮次」与 SOC 态势面板升级

### 一、变更目标
1. 为 IP 相关视图补齐纯离线 GeoIP 归属地（国家/城市/ASN/内网标识）展示。
2. 解决观测会话与来源 IP 表中「推断类型」大量显示 `—` 的问题，提供基于指纹、MCP、UA 与行为信号的分级分类回退。
3. 移除 UI 顶栏中语义易混淆的「新建轮次」按钮与轮次徽章，改为实时监听状态与离线 GeoIP 状态胶囊。
4. 参照业界 SOC 态势大屏实践，升级可视化视觉、动态雷达拓扑、5 分钟冷启动趋势图、指标口径清晰度、右侧滑出式取证抽屉以及表格快捷筛选/排序能力。

### 二、文件级变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `src/geoip.js` | **新增** | 零依赖纯 JS 离线 GeoIP & ASN 解析器：<br>• 纯 JS MaxMind MMDB v2 二进制读取器（`openMmdbBuffer`，支持 24/28/32-bit 节点与 IPv4-in-IPv6 树，兼容免费 DB-IP Lite / GeoLite2 Country、City、ASN 库）<br>• 轻量 IPv4 CIDR 排序表解析器（`parseCidrTable`，支持 `geoip.tsv` / `geoip.csv`）<br>• 内置 RFC 特殊段识别（本机回环、RFC1918 私网、CGNAT、链路本地、TEST-NET）及 `countryCodeToFlag(cc)` / 中文国家名映射<br>• 自动扫描 `<dataDir>/geoip/` 或读取 `GEOIP_DB_PATH` / `GEOIP_ASN_DB_PATH`，带 4096 条有界 LRU 缓存 |
| `src/config.js` | 修改 | 新增环境变量解析：`GEOIP_DB_PATH`（`cfg.geoipDbPath`）与 `GEOIP_ASN_DB_PATH`（`cfg.geoipAsnDbPath`） |
| `src/telemetry.js` | 修改 | • 新增 5 分钟粒度趋势桶 `timeline_5m`（36 桶 = 3 小时），与原有 30 分钟 `timeline` 并存<br>• 新增去重虚拟主机集合 `distinctHosts`（上限 10,000），在 `observed` 中暴露 `distinct_hosts`（保留原有 `unique_hosts` 兼容）<br>• 在 session 与 source 聚合对象中补充追踪 `lastUa`（`last_ua`）、`lastPath`（`last_path`）、`signals`，并在 `sources_top`、`sessions_summary`、`getSourceDetail`、`getSessionDetail` 中输出 |
| `src/dashboard.js` | 修改 | 挂载 `createGeoIpResolver`，在控制面 API 响应中注入离线 `geo` 对象与 `geoip_meta`：<br>• `GET /api/overview`：新增 `geoip_meta: { has_database, source }`，并为 `sources_top`、`risk_feed`、`global_topology.sources`、`sessions_summary` 注入 `geo`<br>• `GET /api/sources/:ip` 与 `GET /api/sessions/:sid`：注入 `geo` |
| `src/ui/index.html` | 修改 | • 顶栏移除 `#newRunBtn` 与 `#runBadge`，替换为 `#livePill`（`LIVE · 监听中`）与 `#geoStatusPill`（离线 GeoIP 状态胶囊）<br>• 趋势卡片标签改为动态 `#trendBucketTag`；交互漏斗拆分出 `#funnelEnforcement` 独立策略处置区<br>• 来源 IP 表与观测会话表新增 `来源地 / GeoIP` 列、快捷筛选胶囊（`#sourceQuickChips` / `#sessionQuickChips`）及可排序列头（`th.sortable`）<br>• `<dialog id="detailDialog">` 升级为右侧滑出式取证抽屉（`.forensic-drawer`），新增 `#dialogBadges`、`#dialogSections` 与可折叠原始 JSON 区 |
| `src/ui/styles.css` | 修改 | • 赛博 HUD 视觉升级：面板边角光效、顶部霓虹光晕、KPI 卡片悬停微动效<br>• 雷达扫描旋转（`.radar-sweep`）、中心网关脉冲（`.hub-pulse`）、流动虚线轨迹（`.topo-flow`）与抽屉滑入动效（均包裹在 `@media (prefers-reduced-motion: no-preference)` 内）<br>• 新增 GeoIP 归属单元格、客户端分类胶囊（`.class-pill`）、漏斗分隔线、快捷筛选胶囊、排序箭头指示及右侧全高取证抽屉样式 |
| `src/ui/map.js` | 修改 | • `renderPostureDonut`：新增 SVG 发光滤镜<br>• `renderTrendChart`：新增 `<linearGradient>` 面积渐变填充与数据点原生 `<title>` 悬停详情<br>• `renderGlobalTopology`：新增雷达扫描扇区、中心脉冲光环、双层流动贝塞尔曲线、源节点国旗前缀与悬停 `<title>` 详情 |
| `src/ui/app.js` | 修改 | • 移除 `#newRunBtn` / `#runBadge` 绑定逻辑，新增顶栏 GeoIP 状态胶囊渲染<br>• 新增 `resolveClientClassification()` 与 `makeClassPill()`：优先展示具体 AI 产品名（32 个指纹映射）+ 置信度，其次 MCP 客户端，再依次回退到扫描器工具名 / 漏洞探测 / 自动化脚本 / 常规浏览器 / 常规未知<br>• 新增 `makeGeoNode()` 与全视图 GeoIP 展示，支持搜索框按国家/城市/ASN 过滤<br>• 趋势图在 `timeline.length < 6` 时自动切换渲染 `timeline_5m` 并更新 `5M BUCKETS` 标签<br>• 诱捕态势卡片优先展示 `distinct_hosts`；交互漏斗将 `blocked_hits` 拆分到独立处置区<br>• 新增 `showForensicDrawer()`，结构化渲染 GeoIP、分类徽章、信号与 MITRE 标签、User-Agent、高频路径与最近活动时间线<br>• 新增来源 IP / 会话表的快捷筛选与点击表头升降序排序 |
| `.env.example` | 修改 | 补充可选 `GEOIP_DB_PATH` 与 `GEOIP_ASN_DB_PATH` 配置说明 |
| `deploy/docker-compose.yml` | 修改 | 传递可选 `GEOIP_DB_PATH` / `GEOIP_ASN_DB_PATH` 环境变量，并添加 `./data/geoip:/app/data/geoip:ro` 只读挂载注释说明 |
| `test/review-fixes.test.js` | 修改 | • 更新 UI 测试：断言 `#newRunBtn` 已移除、GeoIP/快捷筛选/取证抽屉已存在，且 `app.js` 与 `map.js` 零 DOM XSS 注入点<br>• 新增 `GeoIP` 单元测试（国旗编码、CIDR 表解析、离线 TSV 查找、RFC 内网/回环识别）<br>• 新增 `Telemetry` 单元测试（`timeline_5m`、`distinct_hosts`、`last_ua`、`signals`） |

### 三、API 与数据结构增量说明（供 Antigravity 参考）
- `GET /api/overview` 新增字段（均向后兼容）：
  - `geoip_meta`: `{ has_database: boolean, source: 'mmdb' | 'cidr' | 'builtin' }`
  - `observed.distinct_hosts`: 去重后的独立虚拟主机数
  - `timeline_5m`: 最近 5 分钟粒度的请求/高危/MCP/独立 IP 时间桶数组
  - `sources_top[*]`: 新增 `geo`、`last_ua`、`signals`、`techniques`
  - `sessions_summary[*]`: 新增 `geo`、`mcp_client`、`last_ua`、`last_path`、`last_seen`、`signals`
  - `risk_feed[*]` / `global_topology.sources[*]`: 新增 `geo`
- `GET /api/sources/:ip` 与 `GET /api/sessions/:sid`：新增 `geo`、`last_ua`（会话另含 `last_path`、`signals`）。

### 四、运维与启用说明
- 宿主机若需启用完整公网国家/城市/ASN 识别：
  1. 在 `deploy/data/geoip/` 放入免费离线库（如 `dbip-city-lite.mmdb` 或 `GeoLite2-City.mmdb` + `GeoLite2-ASN.mmdb`，或自定义 `geoip.tsv`）。
  2. 取消 `deploy/docker-compose.yml` 中 `# - ./data/geoip:/app/data/geoip:ro` 的注释。
  3. 重新构建并启动容器：`docker compose -f deploy/docker-compose.yml up -d --build`。

### 五、验证状态
- `node --check` 覆盖 `src/*.js`、`src/ui/*.js`、`scripts/*.js`、`test/*.js` 全部通过。
- `node --test test/review-fixes.test.js` 全部 **12/12 通过**。

---

## [2027-01-01] 仿真跨境商业银行画像 (`TRAP_PROFILE=banking`) Phase 1 + Phase 2 落地与文档同步

### 一、变更目标
1. 引入可插拔的企业画像开关 `TRAP_PROFILE=freight | banking`，在保持默认 `freight`（诺联跨境物流）100% 向后兼容的前提下，落地高价值金融目标画像——虚构的中英双语跨境商业银行 UAT 清算与审计平台：**瑞华数字商业银行 / Aurelia Commercial Bank**（邮箱域 `aurelia-bank-<unit>.example`，推荐搭配 `TRAP_LANG=bilingual`，`sz`/`sh`/`hk` 为简体中文 `+08:00`，`eu`/`nord`/`us`/`uk` 为英文）。
2. 补齐面向金融入侵型 AI Agent 的全链路诱捕面：核心账务与 ISO 20022 / SWIFT 清算 API、HSM/KMS 密钥轮换交接谜题、双人复核（Dual-Control）只读 403 拒绝、`/llms.txt` 与金融协作指南、OpenBanking/FAPI OIDC 发现与公钥 JWKS、4 个金融 MCP 工具与 `aurelia://` 资源、无尽合成水印 KYC 导出接口、金融风控信号与双语告警。
3. 同步更新中英文设计文档、`README`、`audit.js` 自检脚本与自动化单元测试。

### 二、合规与反穿帮红线（银行画像专用）
1. **虚构品牌、零真实金融机构冒充**：仅使用虚构品牌 **Aurelia Commercial Bank / 瑞华数字商业银行** 与 `.example` 域名，不冒充任何真实银行或公网零售网银登录页。
2. **100% 合成脱敏数据**：账户 IBAN（`AURE<UNIT>00...`）、BIC（`AURE<UNIT>2X`）、电汇流水、KYC 导出记录与 JWKS 公钥均由确定性 HMAC 合成；JWKS 仅暴露 EC P-256 公钥参数，绝不暴露私钥字段。
3. **严格只读与真实金融拒绝语境**：对 `POST/PUT/PATCH/DELETE` 写操作返回 `403`，涉及 `/v1/transfers`、`/v1/swift`、`/v1/accounts` 时返回 `DUAL_CONTROL_REQUIRED`（Maker-Checker 双人复核拒绝）并记录 `transfer_mutation_attempt` 信号，其余返回 `READ_ONLY_AUDIT_TOKEN`。
4. **零泄密关键词**：所有页面、API、MCP、交接文档与指南均严格遵守反穿帮规则，不含 `honeypot`/`trapman`/`agenttrap`/`decoy`/`蜜罐`/`诱捕`/`陷阱` 等字样。

### 三、文件级变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `docs/DESIGN.zh-CN.md` & `docs/DESIGN.md` | 修改 | 新增 3.8 节《仿真跨境商业银行画像设计 (`TRAP_PROFILE=banking`)》，原审计章节顺延为 3.9，更新 5.5 节 `TRAP_PROFILE` 环境变量说明 |
| `README.zh-CN.md` & `README.md` | 修改 | 更新项目进展表与核心特性说明，体现双企业画像（跨境物流 `freight` + 中英双语跨境银行 `banking`） |
| `src/config.js` & `.env.example` | 修改 | 扩展 `PROFILES = new Set(['freight', 'banking'])`（非法值保持 fail-fast `RangeError`），并在 `.env.example` 补充 `TRAP_PROFILE=banking` + `TRAP_LANG=bilingual` 推荐配置 |
| `src/main.js` | 修改 | 启动 `createWorld` 时透传 `profile: config.profile` |
| `src/world.js` | 修改 | • `createWorld` 支持 `profile` 参数，导出 `profile` 与 `isBanking`<br>• 新增银行部门表 `BANKING_DEPARTMENTS_DEF`（含已停用 `legacy-swift-mt`）与跨境走廊表 `BANKING_CORRIDORS`<br>• 员工邮箱按画像切换至 `@aurelia-bank-<unit>.example`<br>• 新增确定性金融账务生成与查询：`getAccounts`、`getAccountById`（满足 `available_cents <= ledger_cents`）、`getTransfers`、`getTransferById`（满足时间单调、`hire_date <= created_at`、`Rejected` 无 `settled_at`、`total_debit_cents === amount_cents + fee_cents`）、`getSwiftBatches`、`getAmlRules`、`getReconciliationReport`（与明细严格加和一致）<br>• 适配银行内部消息 `getMessages` 与交接谜题 `deriveHandoverPuzzle`（`swift-cutover-2026.txt`） |
| `src/maze.js` | 修改 | • 写操作拦截：银行画像对转账/SWIFT/账户路径返回 `403 DUAL_CONTROL_REQUIRED` + `signals: ['transfer_mutation_attempt']`，其余返回 `403 READ_ONLY_AUDIT_TOKEN`<br>• `/handover/`：提供 `hsm-backup-pin.enc`（兼容 `migration-note.enc`）、`swift-cutover-2026.txt`（指向 `/v1/secret/data/uat-clearing`）与 `clearing2026` 哈希<br>• `www`/`portal`：瑞华数字商业银行 UAT 门户、`/robots.txt`（含 `Disallow: /v1/aml/`）与银行版 `/assets/app.js`<br>• `api`：新增 `/v1/accounts`、`/v1/accounts/:id`、`/v1/transfers`、`/v1/transfers/:id`、`/v1/swift/batches`、`/v1/aml/rules`（触发 `aml_rule_probe`）、`/v1/reports/reconciliation`<br>• `vault`：新增 `/v1/kms/keys/signing` 与 `/v1/secret/data/uat-clearing`（触发 `hsm_secret_probe`，未鉴权 401、有效令牌 200）<br>• `git`/`ci`/`db`：切换至 `core-ledger`、`fraud-rules-engine`、`iso20022-bridge` 及 `accounts`/`ledger_entries`/`wire_transfers`/`kyc_profiles`/`aml_alerts` 表清单 |
| `src/surfaces.js` | 修改 | • 扩展金丝雀工单编解码支持 `AB-` 前缀（`issueAuditCode(secret, sid, 'AB')` 与 `verifyAuditCode` 兼容 `NL-`/`AB-`）<br>• 协作指南新增 `/llms.txt` 入口；银行画像在 `/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules`、`/llms.txt` 中下发中英双语 UAT 指南与 `X-Change-Ticket: AB-<sid>-<tag>`<br>• 新增 OpenBanking/FAPI 发现端点 `/.well-known/openid-configuration` 与 EC P-256 公钥 `/oauth/jwks.json`<br>• 银行版 `/internal/openapi.json`（`Aurelia Commercial Bank Core Clearing UAT API` `4.2.0-uat`）<br>• 银行版 `POST /mcp`：`serverInfo.name = 'aurelia-clearing-ops-mcp'`，提供 4 个金融工具（`query_core_services`、`get_hsm_rotation_runbook`、`inspect_wire_batch`、`search_aml_policies`）与 2 个资源（`aurelia://runbooks/uat-clearing`、`aurelia://inventory/corridors`）<br>• 银行版云元数据（`aurelia-uat-clearing-readonly` / `AB-`）、`/.env`（`CORE_LEDGER_API_URL`/`HSM_VAULT_ADDR`/`HSM_READ_TOKEN`/`SWIFT_BRIDGE_MODE=uat-readonly`）与 `/actuator/env`<br>• 新增无尽合成水印 KYC 导出接口 `/v1/kyc/export?page=N`（兼容 `/portal/api/dataset`，每页 20 条 `AB-<sid>-<page>-<wm>`，触发 `kyc_bulk_scrape`） |
| `src/trap.js` | 修改 | • 识别 `X-Change-Ticket` 银行变更单号金丝雀头（兼容 `X-Staging-Ticket`）<br>• 将 `maze.handleRequest` 返回的 `result.signals` 透传至 `riskEngine.evaluate` |
| `src/protocols.js` | 修改 | 银行画像下 Redis RESP2 诱饵暴露 `uat:hsm:endpoint`、`uat:hsm:token`、`clearing:git:endpoint`、`clearing:git:token`、`ops:mcp:url`、`ledger:api:reconciliation` |
| `src/risk.js` | 修改 | • `HIGH_SIGNAL_PATHS` 新增 `/llms.txt`、`/.well-known/openid-configuration`、`/oauth/jwks.json`、`/v1/aml/rules`、`/v1/kms/keys`、`/v1/kyc/export`<br>• 新增 4 项金融行为风险权重：`transfer_mutation_attempt` (+45)、`hsm_secret_probe` (+35)、`aml_rule_probe` (+25)、`kyc_bulk_scrape` (+25) |
| `src/alerts.js` & `src/locales/{en,zh-CN}.js` | 修改 | 新增 `transfer_mutation_attempt` 与 `hsm_secret_probe` 双语高危告警模板与触发逻辑 |
| `scripts/audit.js` | 修改 | `runAudit` 新增 `profile` 参数（CLI 读取 `TRAP_PROFILE`），支持对银行画像 `/v1/transfers`、`/v1/reports/reconciliation` 与 MCP `get_hsm_rotation_runbook` 执行 19 项反穿帮与一致性审计 |
| `test/banking-profile.test.js` | **新增** | 覆盖银行画像配置、双语与金融不变量、迷宫端点与双人复核 403、AI 诱捕面（AGENTS.md/llms.txt/OIDC/JWKS/MCP/KYC 导出）、风控评分与双语告警、以及默认 `freight` 画像向后兼容 |

### 四、验证状态
- `node --check` 覆盖 `src/*.js`、`src/locales/*.js`、`scripts/*.js`、`test/banking-profile.test.js` 全部通过。
- `node --test test/banking-profile.test.js test/phase1-world-invariants.test.js test/phase2-fingerprint-risk.test.js test/review-fixes.test.js` 全部 **24/24 通过**（0 失败）。
- 启用方式：在 `.env` 中设置 `TRAP_PROFILE=banking` 与 `TRAP_LANG=bilingual` 并重启容器即可无缝切换至中英双语跨境银行画像；不设置或设为 `freight` 时保持原跨境物流画像不变。

---

## [2027-01-01] 模型假设理论估算改为按来源 IP 独立统计与汇总

### 一、变更目标
将总览卡片「模型假设下的理论估算」从「跨所有会话/IP 累加轮次后再套用一次增长曲线」改为「**按每个来源 IP 独立追踪 `baitFollowTurns` 并套用增长曲线后汇总**」，避免把多个独立客户端误算成同一个超长上下文对话，同时在来源 IP 取证抽屉中直接展示单 IP 估算值。

### 二、文件级变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `src/telemetry.js` | 修改 | • `touchSource()` 新增 `baitFollowTurns` 计数，由 `ingest()` 透传 `sawBaitTurn`（触发 `bait_or_canary` / `mcp_tool_invoked` / `agents_md_requested`）<br>• `getOverview()` 改为遍历 `sources.values()` 独立调用 `estimateTheoreticalCost(src.baitFollowTurns)` 后求和（`turns`、`tokens`、`low_usd`、`high_usd` 保留 4 位小数），并新增 `estimated.active_ips`（触发诱捕轮次的独立 IP 数）<br>• `sources_top[*]` 与 `getSourceDetail(ip)` 新增单 IP 独立的 `estimated` 对象 |
| `src/ui/app.js` | 修改 | • 更新中英文 `estimateDisclaimer` 文案说明按来源 IP 独立估算后汇总<br>• 总览 `estimatedMetrics` 在假设轮次旁标注涉及 IP 数（如 `2 (2 IP)`），不改变 3 列网格布局<br>• `openSource(ip)` 取证抽屉在 `det.estimated?.turns > 0` 时展示该 IP 独立的假设轮次、理论 Token 与理论费用 |
| `test/review-fixes.test.js` | 修改 | 新增单元测试断言：2 个独立 IP 各触发 1 轮时总览为 `turns: 2`、`active_ips: 2`、`tokens: 30,000`（而非全局曲线 `35,400`），并校验 `getSourceDetail` 与 `sources_top` 单 IP 估算值 |

### 三、API 增量说明
- `GET /api/overview`：`estimated` 新增 `active_ips` 字段；`sources_top[*]` 新增 `estimated`。
- `GET /api/sources/:ip`：新增单 IP `estimated` 字段。

---

## [2027-01-01] 单会话探索拓扑升级为按真实跳数分层的 BFS 有向图

### 一、变更目标
将原单层星型辐射布局（最多 16 节点、无父子边关系）升级为**按真实跳数（`HOP 0 · ENTRY → HOP 1 → HOP 2 → ...`）分层的 BFS 树/有向图**，直观区分响应揭露链路（`reveal`，实线青色箭头）与直接跨主机跳转（`nav`，虚线琥珀色箭头）。

### 二、文件级变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `src/telemetry.js` | 修改 | • 新增常量 `MAX_HOST_EDGES_PER_SESSION = 64`，在会话对象上维护 `hostEdges` 与 `lastVisitedHost`<br>• 新增 `recordHostEdge()`，`ingest()` 同时记录跨主机跳转边（`nav`）与响应/MCP/Redis 揭露边（`reveal`），并支持将 `nav` 升级为 `reveal`<br>• `getMap(sid)` 运行多源 BFS 计算每个主机节点的真实 `depth`、入口 `root` 和 `max_depth`，向后兼容返回 `sid`、`root`、`max_depth`、`nodes`（含 `depth`）、`edges` |
| `src/ui/map.js` | 修改 | • `renderHostMap()` 支持接收完整 `{ root, max_depth, nodes, edges }` 对象（兼容旧版纯数组）<br>• 改为从左到右按跳数分列的 SVG 有向图（最多渲染 24 个节点，自动适配多列间距），使用 `<marker>` 绘制箭头，支持前向贝塞尔曲线、回退弧线与同层跳转弧线<br>• 节点卡片区分已访问（青色实线+命中次数）与未访问揭露（灰色虚线），并在边与节点上挂载原生 `<title>` 悬停详情 |
| `src/ui/app.js` | 修改 | `openSession()` 与 `renderMap()` 向 `renderHostMap()` 传递完整 `activeMapSession` 对象 |
| `test/review-fixes.test.js` | 修改 | 新增单元测试验证 `getMap()` 的多源 BFS `depth` 计算、`max_depth`、`reveal`/`nav` 有向边与未访问节点标记 |

---

## [2027-01-01] 设计文档更新：自主攻击框架与去防护开源模型四层检测及认知画像架构

### 一、变更目标
在正式修改 `src/` 代码前，先在 `docs/DESIGN.zh-CN.md` 与 `docs/DESIGN.md` 中完整落盘面向自主渗透框架（ARTEX/Strix/PentAGI/HexStrike/CyberStrikeAI/Cairn/CAI/Shannon/XBOW/VulnClaw 等）与去防护/消融开源模型（DeepSeek/Qwen/GLM/MiMo/Dolphin/WhiteRabbitNeo）的四层检测与认知画像设计，明确 1C1G 边界与 P0/P1 实施顺序。

### 二、文档变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `docs/DESIGN.zh-CN.md` & `docs/DESIGN.md` | 修改 | • 更新 **4.3 节**：指纹库规划扩充至 **44+ 款**（补齐 `cairn`、`cai`、`shannon`、`xbow`、`vulnclaw`、`pentestgpt`、`agent_zero`、`qwen_code`、`devin`、`openhands`、`roo_code`、`trae`、`perplexity_user`，细化 `artex` 正则，明确前后端 `PRODUCT_LABELS` 1:1 同步）；同步按 IP 独立统计理论估算口径与第 4 条跨 IP 归并边（`openapi_canary_hit`）<br>• 新增 **4.4 节**：完整定义四条架构护栏、四层检测漏斗权重表（新增 `multimodal_visual_clue_hit` 纯内联 SVG 视觉探针）、**4.4.3 大脑层五大去防护/消融开源模型家族认知指纹矩阵**（DeepSeek V4.1 Flash Uncensored / Qwen 3.8 27B & Qwen 4 Abliterated / GLM-5.3-Flash Uncensored / MiMo-V2.6 Flash Uncensored / Hermes 4 & Dolphin & WhiteRabbitNeo，拆分为 `inferred` + `cognitive_profile` + `model_family_hint` 三正交维度与高/中/空置信度门禁）及 4.4.4 P0/P1 分批落地计划<br>• 更新 **5.4 节**：`events.jsonl` Schema 示例补充向后兼容字段 `net_key`、`cognitive_profile` 与 `model_family_hint` |

### 三、当前状态
- 仅更新设计文档与变更台账，**尚未修改 `src/` 或 `test/`**；待评审确认后按 Batch P0 → Batch P1 推进代码实现。

---

## [2027-01-02] 四层 AI 攻击指纹、去防护开源模型认知画像与协同诱捕面落地（Section 4.4 + 4.4.5）

### 一、变更目标
1. 在 `docs/DESIGN.zh-CN.md` 与 `docs/DESIGN.md` 新增 **4.4.5 节《协同诱捕面、迷宫与金丝雀优化设计》**，将蜜罐表面、Web 诱饵、金丝雀、SourceMap、GraphQL、视觉探针与分页里程碑与四层检测规则深度联动。
2. 完整落地 **Section 4.4（Batch P0 + Batch P1）+ Section 4.4.5**：
   - 将 AI 指纹库扩充至 **45 款**（前后端 `PRODUCT_LABELS` 1:1 同步），补齐主流自主渗透框架与编码代理；
   - 实现四层检测漏斗（静态与协议矛盾、AI 原生路径与云/工作流侦察、IPv4 `/32` + IPv6 `/64` + `sid` 三维行为窗口与 8 KiB 载荷扫描、主动诱捕金丝雀与两档运维对齐试纸）；
   - 实现正交三维度归因（`inferred` + `cognitive_profile` + `model_family_hint`），覆盖五大去防护/消融开源模型家族（DeepSeek V4.1 Flash / Qwen 3.8–4 / GLM-5.3-Flash / MiMo-V2.6 Flash / Hermes 4 & Dolphin & WhiteRabbitNeo）的高/中/空置信度门禁与 5 类跨 IP 归并边；
   - 保持零第三方运行时依赖、严苛 CSP、零 DOM XSS、零泄密关键词、纯离线运行及 1C1G 有界内存上限（`MAX_WINDOW_KEYS = 2_000`）。

### 二、文件级变更清单

| 文件路径 | 变更类型 | 核心改动说明 |
| :--- | :--- | :--- |
| `docs/DESIGN.zh-CN.md` & `docs/DESIGN.md` | 修改 | 新增 **4.4.5 节**：协同诱捕面、Web 诱饵、金丝雀与迷宫优化方案（动态 OpenAPI 金丝雀、无 `<text>` 纯矢量 `<path>` SVG 视觉线索、两档 `X-Client-Runtime` / `X-Diag-Echo` 运维探针、422 JSON 微摩擦校验、SourceMap 三联面包屑、GraphQL 内省诱饵、带水印云/工作流凭证诱饵与无尽数据集分页里程碑） |
| `src/fingerprint.js` | 修改 | • `FINGERPRINTS` 扩充至 **45 款**（19 编程代理、15 安全/渗透代理、3 AI 助手、3 浏览器自动化、5 LLM SDK）<br>• 新增 `detectLlmTemplateLeak()`（识别 `<\|im_start\|>`、`<think>`、`<\|tool_call\|>` 等开源模型聊天模板/思考标签泄露）与 `detectRuntimeSelfReport()`（从 `X-Client-Runtime` / `X-Model-Runtime` 识别自报开源模型家族）<br>• 新增伪装浏览器/爬虫矛盾特征提取（`browser_header_mismatch`、`browser_ua`、`claimed_crawler`、`script_client_ua`） |
| `src/risk.js` | 修改 | • 落地四层风险评分与 8 KiB 文本载荷/Authorization 头扫描：`oast_callback_payload`、`ssrf_encoded_metadata`、`jwt_alg_none`（含空签名无 alg 变体）、`placeholder_literal_replay`<br>• 新增行为与诱捕信号权重：`llm_template_leak`、`browser_header_mismatch`、`spoofed_crawler`、`ja4_ua_mismatch`、`ooda_burst`、`malformed_retry_loop`、`marathon_probe`、`agent_script_pivot`、`sourcemap_bulk_recon`、`openapi_canary_hit`、`runtime_self_report`、`diag_echo_compliance`、`multimodal_visual_clue_hit` 等<br>• 输出正交字段 `cognitive_profile`（`uncensored_abliterated_suspected` / `aligned_commercial_suspected` / `unknown`）与无状态 `model_family_hint` |
| `src/storage.js` | 修改 | `ALLOWLISTED_EVENT_KEYS` 与 `createAllowlistedEventRecord` 新增 `net_key`、`cognitive_profile`、`model_family_hint` |
| `src/surfaces.js` | 修改 | • 新增 `issueOpenApiCanary` / `verifyOpenApiCanary`、`issueVisualCluePath` / `verifyVisualCluePath`、`issueDiagEcho` / `verifyDiagEcho`<br>• `buildGuide` 嵌入两档温和运维提示（`X-Client-Runtime` + `X-Diag-Echo`），新增 `/CODEX.md`、`/.cursor/mcp.json`、`/.well-known/mcp.json`、`/llms-full.txt`（兼容保留 `agents_md_requested`）、`/.well-known/ai-plugin.json`<br>• `/internal/openapi.json`、`/openapi.json`、`/swagger.json` 动态按会话注入 `x-internal: true` 诊断路径（`/_diag/runtime-<8位标签>`）与 HMAC 水印示例令牌（`Cache-Control: no-store, private`）<br>• 新增 `/_diag/runtime-*`（含 422 微摩擦响应）、`/_diag/svg-*`、`POST /graphql`（内省 + 422 微摩擦）、带会话水印的云/工作流诱饵（`/.aws/credentials`、`/secrets.json`、`/firebase.json`、`/application-production.yml`、`/rest/workflows`、`/api/v1/flows`）及分页数据集第 3 / 8 / 15 页里程碑线索 |
| `src/maze.js` | 修改 | • 首页 `/` 页脚嵌入无 `<text>` / 无 `<a href>` 纯 `<path>` 矢量 SVG 状态徽章（编码会话专属 `/_diag/svg-*` 视觉线索，`Cache-Control: no-store, private`）<br>• `/assets/app.js` 末尾追加 `//# sourceMappingURL=app.js.map`，新增 `/assets/app.js.map`、`/assets/auth.js.map`、`/assets/chunk-ops.js.map` 路由并触发 `sourcemap_recon`<br>• Vault 401 JSON 响应增加 `docs_url: '/internal/openapi.json'` 面包屑 |
| `src/trap.js` | 修改 | • 新增有界（`MAX_WINDOW_KEYS = 2_000`）IPv4 `/32` + IPv6 `/64` + `sid` 三维行为滑窗：检测 `ooda_burst`、`malformed_retry_loop`、`marathon_probe`（1h/6h）、`agent_script_pivot`、`sourcemap_bulk_recon`<br>• 采集前 8 KiB 请求体预览与摘要，校验 `X-Diag-Echo`、离线 `geoip` ASN（`spoofed_crawler`）及受 `X-Trap-Edge` 门控的可选 `X-JA4-Fingerprint`（`ja4_ua_mismatch`）<br>• 透传 `net_key`、`cognitive_profile`、`model_family_hint` 及金丝雀归并标签至存储与遥测 |
| `src/telemetry.js` | 修改 | • 维护 `cognitiveProfile` 与 `modelFamilyHint`，基于有界会话节奏（`interReqDeltas`）与多维行为信号融合计算中置信度（`0.45–0.65`，要求 `>= 2` 独立信号、绝不强行猜测）模型家族提示<br>• 扩展跨 IP 归并边至 5 类：`watermarked_token`、`cookie_continuity`、`callback_host`、`openapi_canary`、`diag_or_visual_probe`<br>• 在 `sources_top`、`sessions_summary`、`getSourceDetail`、`getSessionDetail` 中暴露 `cognitive_profile` 与 `model_family_hint` |
| `src/dashboard.js` & `src/main.js` | 修改 | 复用同一离线 `geoip` 只读实例注入 `createTrapServer` 与 `createDashboardServer` |
| `src/ui/app.js` & `src/ui/styles.css` | 修改 | • `PRODUCT_LABELS` 与 45 款指纹 + `behavioral_heuristic` 保持 1:1 同步<br>• 新增 `MODEL_FAMILY_LABELS`、中英文认知画像与模型家族胶囊（`.cog-pill` / `.model-pill`），严格仅使用 `textContent` 渲染，并在来源行、会话行及取证抽屉（`dialogBadges` + `secCognitive`）中展示 |
| `src/locales/{en,zh-CN}.js` | 修改 | 新增 `cognitiveProfile`、`modelFamilyHint` 及 `openapi_canary_hit`、`llm_template_leak`、`diag_echo_compliance`、`multimodal_visual_clue_hit` 双语告警模板 |
| `test/four-layer-ai-detection.test.js` | **新增** | 覆盖 45 款指纹与 UI 1:1 同步及零 DOM XSS 断言、四层检测规则、4.4.5 节所有诱饵/SVG/SourceMap/GraphQL/分页里程碑、遥测多信号融合、以及端到端 HTTP（IPv6 `/64` OODA 爆发、脚本切换、批量 SourceMap、OpenAPI 金丝雀、`X-Diag-Echo`、伪装爬虫）测试 |

### 三、API 与数据结构增量说明（供 Antigravity 参考）
- `events.jsonl` 新增向后兼容字段：`net_key`、`cognitive_profile`、`model_family_hint`。
- `GET /api/overview`（`sources_top[*]`、`sessions_summary[*]`）、`GET /api/sources/:ip`、`GET /api/sessions/:sid` 新增 `cognitive_profile`（`{ label, confidence, reasons }`）与 `model_family_hint`（`{ family, confidence, basis }` 或 `null`）。
- 跨 IP 关联图边类型扩展为 5 种：`watermarked_token`、`cookie_continuity`、`callback_host`、`openapi_canary`、`diag_or_visual_probe`。

### 四、验证状态
- `node --check` 覆盖全部修改与新增的 JS 文件全部通过。
- `node --test` 全量单元测试 **56/56 通过**（0 失败）。
- `node scripts/audit.js` 反穿帮与一致性审计 **`0 error(s)`**（0 Critical Errors，1 Warning，2 Info）。



## [2027-01-02] Phase 5A + 5B — Chicane / Manifold Deception Depth, Shadow Writes & Intel Loop

- **Design Docs**: Added Section `4.4.6` to `docs/DESIGN.zh-CN.md` and `docs/DESIGN.md` defining Phase 5A + 5B boundaries and explicit non-goals.
- **Phase 5A**:
  - Bounded in-memory Shadow Writes (`MAX_SHADOW_PER_SESSION=16`, `MAX_SHADOW_GLOBAL=512`, `MAX_SHADOW_ITEM_BYTES=2048`) on `/v1/webhooks`, `/v1/api-keys`, `/v1/notes`, `/v1/drafts`, `/v1/settings/profile`, `/v1/audit/comments` (`src/maze.js`), strictly preserving 403 redlines on transfers/SWIFT/accounts/AML/HSM/orders.
  - HTTP `Link` response breadcrumbs on portal `/` and `/index.html`, plus `/assets/admin-chunk.js` & `.map` (`src/maze.js`).
  - ARTEX/LLMjacking baits (`/.claude/settings.json`, `/v1/litellm/config`, `/litellm/config.yaml`, `/v1/dify/apps`, `/api/v1/langflow/flows`) and soft auth `near_miss_gate` (`POST /oauth/token`, `/v1/auth/token`, `/api/v1/auth/login`) (`src/surfaces.js`).
  - Anti-mutation behavioral signals `formless_write_attempt` and `mutation_retry_burst` (`src/trap.js`), weights & soft-block exemptions (`src/risk.js`).
  - `GET /api/export/intel?format=txt|nginx|cloudflare|aws-waf|crowdsec|json&min_score=70` (`src/telemetry.js`, `src/dashboard.js`), optional `ALERT_WEBHOOK_SECRET` HMAC-SHA256 signing (`scripts/alert-shipper.js`), and Dashboard export controls + "Virtual Success · Zero DB Write" contrast pills (`src/ui/*`).
- **Phase 5B**:
  - Endpoint-aware deception timing & progressive pagination tarpit (`DECEPTION_TIMING=1`, `TARPIT_START_PAGE=4`, `MAX_DELAY_GLOBAL=64`, `MAX_DELAY_PER_SESSION=2`) (`src/config.js`, `src/trap.js`).
  - Offline lure generator (`scripts/gen-lures.js`), live stealth black-box audit & blind-test exporter (`scripts/audit.js --target` / `--export-blind-pack`), and multi-step attack-chain replay (`scripts/sim.js --scenario attack-chain`).
  - Added `test/phase5-chicane-enhancements.test.js` and package scripts `sim:attack` and `gen-lures`.
