**[English](README.md) · 中文**

# AgentTrap

> **当前状态：Phase 0–4 核心功能已实现并通过本地自动化测试（待 VPS 24 小时稳定性与公网分层隔离实测）**

**AgentTrap** 是一个面向 **1 vCPU / 1 GB RAM / 15 GB Disk** 轻量级 VPS 的**低交互网络欺骗防御与自动化访问行为研究项目**。

项目计划通过**确定性合成数据、隔离式服务仿真、结构化行为遥测及中英双语管理界面**，帮助安全研究人员在受控环境中分析自动化客户端与 AI Agent 的交互行为。运行时不引入第三方 npm 依赖，无需外部数据库或在线大模型服务。

设计融合了 [AgentCapture](https://github.com/Tcotl/AgentCapture) 的 **AI 原生诱捕面、多类别客户端与 AI 相关指纹、5 级风险评分及中英双语控制台理念**，以及 [Trapman](https://github.com/colombo-77/trapman) 的 **确定性 HMAC 企业迷宫、跨 IP 凭据关联、资源硬上限与自动化反穿帮审计**，并采用 **双容器隔离 Docker Compose**（含宿主机网桥访问控制与独立告警容器）作为主推部署形态。

完整设计方案请查阅：👉 **[中文系统设计文档 (docs/DESIGN.zh-CN.md)](docs/DESIGN.zh-CN.md)** · **[English Design Doc (docs/DESIGN.md)](docs/DESIGN.md)**

---

## 功能实现进度

| 能力模块 | 设计 | 实现 | 验证 |
|---|---|---|---|
| **安全边界、目录分层与固定时钟测试框架（Phase 0）** | ✅ | ✅ | ✅ |
| **确定性内核、`freight` 与 `banking`（中英双语跨境银行）双画像及双模路由（Phase 1）** | ✅ | ✅ | ✅ |
| **中英双语双平面架构（控制面 + 诱捕面地域拟真）** | ✅ | ✅ | ✅ |
| **MCP Streamable HTTP (`2025-06-18`) 核心子集兼容** | ✅ | ✅ | ✅ |
| **观测/推断分离的行为遥测与风险评估（Phase 2）** | ✅ | ✅ | ✅ |
| **网络隔离、独立 UID 告警与 SSRF 防护（Phase 0 / 3）** | ✅ | ✅ | ✅ |
| **1 GB VPS 适配、流式回放与 24 小时稳定性验证（Phase 4）** | ✅ | ✅ | 🟡（本地测试/压测通过，待 VPS 24h 实测） |

---

## 核心定位与设计目标对比

| 维度 | AgentCapture（汲取优点） | Trapman（汲取基石） | **AgentTrap（设计目标）** |
|---|---|---|---|
| **运行底座** | Python / FastAPI / ORM（约 7 万行，需 2–4 GB 内存） | 纯 Node.js 20+ ESM，0 依赖（约 6,000 行，1 GB 可跑） | **纯 Node.js 20+ ESM，0 第三方运行时 npm 依赖** |
| **迷宫引擎** | 静态热应用门面 + 可选本地 LLM | 单个 `secret` 实时派生 4.8 万+ 虚拟主机与算力谜题 | **确定性可插拔企业迷宫（支持 `freight` 跨境物流与 `banking` 中英双语跨境商业银行 UAT/清算画像 + 业务不变量 + `/handover/` 谜题）**，0 DB / 0 LLM |
| **双模路由** | 单域名路径路由 | 强依赖泛域名 `*.domain` | **`HOST_MODE=auto\|path\|wildcard`**（纯 IP 自动走 `/h/<label>/...`） |
| **中英双语架构** | 支持中英文控制台与模板 | 仅英文界面，诱捕语料以英文为主 | **双平面双语**：控制面（面板/告警/CLI）支持 `en` / `zh-CN` 实时切换；诱捕面支持 `TRAP_LANG=en\|zh-CN\|bilingual` |
| **AI 原生诱捕** | `/AGENTS.md`、`POST /mcp`、云元数据 SSRF、毒化数据集、多类指纹 | 缺少 MCP / 指令文件 / 云元数据入口 | **集成 AI 诱捕面并打通迷宫**（30+ 款多类别客户端与 AI 相关指纹，精确数量以代码指纹库统计为准） |
| **轻量协议诱捕** | 重型多协议（Paramiko SSH/MySQL/SMB/Modbus 等） | 纯 HTTP | **可选轻量纯 `node:net` 诱捕**：SSH 慢速拖延（`:2222`）+ Redis RESP 引流（`:63790`） |
| **审计与真实性** | 5 级风险评分、可见自然运维提示 | 异构 Token/Cookie/头、跨系统人名一致、16 项自检 | **业务数据不变量 + 分级 19 项审计（Error / Warning / Info，门禁：`0 Critical Errors`）** |
| **安全隔离** | 应用层沙箱 | systemd 内核级禁出网 | **分层隔离 Docker Compose**（`internal: true` + 宿主机网桥防火墙控制 + 独立目录/UID 告警容器）+ systemd 备选 |

---

## 系统拓扑（分层隔离 Docker Compose 设计）

```mermaid
flowchart LR
    Attacker(["外部扫描器 / 自动化客户端"]) -->|":80 / :443 / :2222 / :63790"| Nginx
    Operator(["运维人员"]) -->|"SSH 隧道 127.0.0.1:9091 (EN/中文)"| Nginx

    subgraph DockerHost["1C / 1G / 15G VPS (Docker Compose)"]
        Nginx["容器 1: nginx:alpine<br/>TLS 终止 · PROXY Protocol 流转发 · Loopback 面板代理<br/>read_only · mem_limit: 64m"]
        Trap["容器 2: agenttrap (UID 10001, node:22-alpine)<br/>HTTP/MCP 迷宫 · 指纹/遥测 · 轻量 SSH/Redis<br/>trap_internal (无公网路由 + 宿主机防访问规则) · mem_limit: 384m"]
        Shipper["可选容器 3: alert-shipper (UID 10002)<br/>仅只读挂载 ./data/alerts + 独立位点卷<br/>At-least-once · SSRF 防护外发双语 Webhook"]

        Nginx -->|"仅走 trap_internal"| Trap
        Trap -.->|"写入 ./data/alerts/alerts.jsonl"| Shipper
    end
```

---

## 1C / 1G RAM / 15G Disk 资源预算（设计规划，待实测）

| 部署模式 | 组件内存拆分 | 内存预算规划 | 磁盘预算规划 | 安全隔离设计 |
|---|---|---|---|---|
| **Docker Compose 加固版（主推）** | 默认双容器：`dockerd/containerd` (~85 MB) + `nginx:alpine` (~12 MB) + `agenttrap` (~50 MB，上限 `384m`/`memswap_limit: 512m`) = **~147 MB**（可选 `alert-shipper` +15 MB → **~162 MB**）；计入 OS 基线 (~150–250 MB) 后为 **~297–397 MB**（含告警 **~312–412 MB**） | **容器 ~147 MB（含告警 ~162 MB）**<br/>整机保守规划 **~350–450 MB**（复用已有 4 GB 或新建 1 GB Swap 缓冲） | 镜像 ~160 MB + 代码 < 1 MB + 日志/状态/归档封顶（events 150 + capture 500 + alerts 10 + Docker 日志 60 + state/archives ≈ 206 MB）+ 1–4 GB Swap ≈ **~4.7–8.6 GB** | **高**（只读根文件系统 + 内部网络 + 宿主机网桥访问控制 + 目录/UID 最小权限；以部署实测为准） |
| **原生 `systemd` 加固版（备选）** | `nginx` (~15 MB) + `agenttrap` (~55 MB，上限 512 MB) | **服务 ~70 MB / 整机 ~220–340 MB** | 代码 < 1 MB + 数据/归档/状态封顶 ≈ **< 1.1 GB**（不含 Swap） | **高**（`IPAddressDeny=any` + `ProtectSystem=strict` + 清空特权） |

---

## 文档导航

- **[docs/DESIGN.zh-CN.md](docs/DESIGN.zh-CN.md)**（中文） · **[docs/DESIGN.md](docs/DESIGN.md)**（English）— 完整系统设计文档，涵盖：
  1. 源项目架构解构与功能取舍矩阵
  2. 1C / 1G / 15G 资源硬边界与设计目标说明
  3. **真实性工程设计（合成业务数据不变量、4 层确定性契约、双语地域拟真、分级 19 项审计）**
  4. 模块划分与观测/推断分离的遥测设计
  5. 水印 Token 编码、双模路由、MCP (`2025-06-18`) 核心子集、数据契约与环境变量总表
  6. 分层隔离威胁模型（独立 UID 告警容器、At-Least-Once 投递）与面板 Web 安全基线
  7. VPS 部署规范、安全验证计划与 **Phase 0 → Phase 4** 安全左移路线图

---

## 已知限制（Known Limitations）

- 当前已完成 **Phase 0–4 全部核心代码与本地自动化验证**（安全基座、确定性 `freight` 核心、AI/MCP `2025-06-18` 子集、SSH/Redis 诱饵、流式遥测、独立 UID `10002` 告警、加固双语管理面板与分级 19 项审计）；**VPS 上 24 小时持续稳定性与公网分层隔离实测尚未执行**。
- AI 身份识别属于启发式推断，不代表经过标注验证的真实身份概率。
- 无法直接观测客户端真实调用的 LLM 模型与费用；理论估算仅作参考区间。
- 有界告警队列（10 MB）与异步日志写队列在持续超限时可能发生丢弃（通过 `dropped_alerts` / `dropped` 计数暴露）。
- 合成业务数据尚未经真实企业数据分布验证；实际资源消耗取决于宿主机与访问负载。

## 安全与合规声明

AgentTrap 仅用于授权安全研究、防御态势感知、攻防演练与自动化访问行为分析。项目设计为纯被动低交互欺骗环境，不包含真实操作系统 Shell、不内置真实业务凭据、不主动对外发起扫描或反制连接。默认仅保存字段白名单内的结构化事件；可选抓包模式（`TRAP_CAPTURE=1`）采用尽力脱敏（best-effort redaction）与 7 天留存上限，无法保证识别任意未知格式的敏感信息。请务必部署于与生产网络完全隔离的独立 VPS 上，并遵守当地数据合规与隐私日志留存规定。

## 参考项目与致谢

- [Tcotl/AgentCapture](https://github.com/Tcotl/AgentCapture)
- [colombo-77/trapman](https://github.com/colombo-77/trapman)

## 许可证

基于 [Apache License 2.0](LICENSE) 开源。
