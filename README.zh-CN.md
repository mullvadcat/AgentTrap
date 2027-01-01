**[English](README.md) · 中文**

# AgentTrap

> **当前状态：架构与高逼真双语系统设计阶段（Design & Architecture Phase — 编码实施将在设计评审通过后启动）**

**AgentTrap** 是一款专为 **1 vCPU / 1 GB RAM / 15 GB Disk** 轻量级 VPS 打造的**零第三方依赖、高逼真中英双语 AI Agent 欺骗防御与确定性无限迷宫（Tarpit）系统**。

它融合了 [AgentCapture](https://github.com/Tcotl/AgentCapture) 的 **AI 原生诱捕面、31 款 AI Agent 产品级指纹识别、5 级风险评分、中英双语界面与告警**，以及 [Trapman](https://github.com/colombo-77/trapman) 的 **确定性 HMAC 无限企业迷宫、跨 IP 凭据归因、资源硬上限控制与防穿帮反检测审计**，并采用 **双容器零出网加固 Docker Compose** 为主推部署形态。

完整设计方案请查阅：👉 **[中文系统设计文档 (docs/DESIGN.zh-CN.md)](docs/DESIGN.zh-CN.md)** · **[English Design Doc (docs/DESIGN.md)](docs/DESIGN.md)**

---

## 核心定位与双语整合优势

| 维度 | AgentCapture（汲取优点） | Trapman（汲取基石） | **AgentTrap（整合形态）** |
|---|---|---|---|
| **运行底座** | Python / FastAPI / ORM（约 7 万行，需 2–4 GB 内存） | 纯 Node.js 20+ ESM，0 依赖（约 6,000 行，1 GB 可跑） | **纯 Node.js 20+ ESM，0 第三方 npm 依赖（约 2,800–3,800 行）** |
| **迷宫引擎** | 静态热应用门面 + 可选本地 LLM | 单个 `secret` 实时派生 4.8 万+ 虚拟主机与算力谜题 | **确定性企业迷宫（8 类异构服务 + `/handover/` 谜题）**，0 DB / 0 LLM 开销 |
| **双模路由** | 单域名路径路由 | 强依赖泛域名 `*.domain` | **`HOST_MODE=auto\|path\|wildcard`**（纯 IP 自动走 `/h/<label>/...`） |
| **中英双语架构** | 支持中英文控制台与模板 | 仅英文界面，诱捕语料以英文为主 | **双平面双语**：控制面（面板/告警/CLI）支持 `en` / `zh-CN` 实时切换；诱捕面支持 `TRAP_LANG=en\|zh-CN\|bilingual` 地域拟真 |
| **AI 原生诱捕** | `/AGENTS.md`、`POST /mcp`、云元数据 SSRF、毒化数据集、31 款 AI 指纹 | 缺少 MCP / 指令文件 / 云元数据入口 | **全量继承 AI 诱捕面并打通迷宫**（MCP 工具直接吐出可进入的迷宫 URL 与水印 Token） |
| **轻量协议诱捕** | 重型多协议（Paramiko SSH/MySQL/SMB/Modbus 等） | 纯 HTTP | **可选超轻量纯 `node:net` 诱捕**：SSH 慢速拖延（`:2222`）+ Redis RESP 引流（`:63790`） |
| **反检测逼真度** | 5 级风险评分、可见自然运维提示 | 异构 Token/Cookie/头、跨系统人名一致、16 项自检 | **8 大反穿帮工程支柱 + 17 项自动化审计门禁（`audit.js`）** |
| **安全隔离** | 应用层沙箱 | systemd 内核级禁出网 | **主推双容器零出网 Docker Compose**（`internal: true` 物理断外网）+ systemd 备选 |

---

## 系统拓扑（双容器零出网加固架构）

```mermaid
flowchart LR
    Attacker(["外部扫描器 / AI 攻击 Agent"]) -->|":80 / :443 / :2222 / :63790"| Nginx
    Operator(["运维人员"]) -->|"SSH 隧道 127.0.0.1:9091 (EN/中文)"| Nginx

    subgraph DockerHost["1C / 1G / 15G VPS (Docker Compose)"]
        Nginx["容器 1: nginx:alpine<br/>TLS 终止 · Stream 转发 · Loopback 面板代理<br/>read_only · mem_limit: 64m"]
        Trap["容器 2: agenttrap (node:22-alpine)<br/>HTTP/MCP 迷宫 · AI 指纹 · 轻量 SSH/Redis<br/>internal: true (100% 物理零出网) · mem_limit: 384m"]
        Shipper["可选容器 3: alert-shipper<br/>只读挂载 alerts.jsonl · SSRF 防护外发双语 Webhook"]

        Nginx -->|"仅走 trap_internal (无默认网关)"| Trap
        Trap -.->|"写入只读挂载卷 ./data/alerts.jsonl"| Shipper
    end
```

---

## 1C / 1G RAM / 15G Disk 资源预算

| 部署模式 | 组件内存拆分 | 总内存基准 | 磁盘预算 | 安全隔离等级 |
|---|---|---|---|---|
| **Docker Compose 加固版（主推）** | `dockerd` (~90 MB) + `nginx:alpine` (~15 MB) + `agenttrap` (~55 MB，上限 384 MB) | **~160–220 MB**（配 1 GB Swap 稳健运行） | 镜像 ~160 MB + 代码 < 700 KB + 日志封顶 650 MB ≈ **< 1.5 GB** | **极高**（独立 Rootfs/PID + `internal: true` 物理零出网 + `cap_drop: ALL`） |
| **原生 `systemd` 加固版（备选）** | `nginx` (~15 MB) + `agenttrap` (~55 MB，上限 512 MB) | **~70–90 MB** | 代码 < 700 KB + 日志封顶 650 MB ≈ **< 800 MB** | **高**（`IPAddressDeny=any` + `ProtectSystem=strict` + 清空特权） |

---

## 文档导航

- **[docs/DESIGN.zh-CN.md](docs/DESIGN.zh-CN.md)**（中文） · **[docs/DESIGN.md](docs/DESIGN.md)**（English）— 完整系统设计文档，涵盖：
  1. 源项目架构解构与功能取舍矩阵
  2. 1C / 1G / 15G 资源硬边界与容量控制
  3. **高逼真度、双语地域拟真与反识别工程设计（8 大支柱与 17 项审计门禁）**
  4. 模块划分与核心交互流程
  5. 水印 Token 编码、双模路由、MCP JSON-RPC 与 JSONL 数据契约
  6. 双容器零出网威胁模型与仪表盘 Web 安全基线
  7. VPS 部署规范、安全验证计划与分阶段开发路线图

---

## 安全与合规声明

AgentTrap 仅用于授权安全研究、防御态势感知、攻防演练与自动化攻击行为分析。系统设计为纯被动低交互欺骗环境，不包含真实操作系统 Shell、不存储真实业务敏感数据、不主动对外发起扫描或反制连接。请务必部署于与生产网络完全隔离的独立 VPS 上，并遵守当地数据合规与隐私日志留存规定。

## 许可证

基于 [Apache License 2.0](LICENSE) 开源。
