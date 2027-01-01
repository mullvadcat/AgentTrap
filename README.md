**English · [中文](README.zh-CN.md)**

# AgentTrap

> **Current Status: Architecture & Bilingual System Design Phase (implementation begins after design review)**

**AgentTrap** is a **zero-dependency, high-realism, bilingual (EN / ZH) AI-agent deception maze and deterministic tarpit** engineered specifically for **1 vCPU / 1 GB RAM / 15 GB Disk** VPS deployments.

It merges the **AI-native deception surfaces, 31 AI-agent product fingerprints, 5-tier risk scoring, and bilingual operator UX** of [AgentCapture](https://github.com/Tcotl/AgentCapture) with the **deterministic HMAC endless corporate labyrinth, cross-IP credential correlation, strict resource caps, and automated anti-tell auditing** of [Trapman](https://github.com/colombo-77/trapman)—running inside a **hardened two-container zero-egress Docker Compose** topology.

Read the full architecture & specification: 👉 **[English System Design (docs/DESIGN.md)](docs/DESIGN.md)** · **[中文系统设计文档 (docs/DESIGN.zh-CN.md)](docs/DESIGN.zh-CN.md)**

---

## Positioning & Comparison

| Dimension | AgentCapture (Strengths Adopted) | Trapman (Core Foundation) | **AgentTrap (Unified Design)** |
|---|---|---|---|
| **Runtime Stack** | Python / FastAPI / ORM (~70k LoC, 2–4 GB RAM) | Pure Node.js 20+ ESM, 0 deps (~6k LoC, runs in 1 GB) | **Pure Node.js 20+ ESM, 0 runtime npm deps (~2,800–3,800 LoC)** |
| **Maze Engine** | Static hot-app facades + optional local LLM | Single `secret` derives 48k+ virtual hosts & crypto puzzles | **Deterministic corporate maze (8 heterogeneous roles + `/handover/` puzzles)**, 0 DB / 0 LLM |
| **Dual-Mode Routing** | Single-host path routing | Requires wildcard DNS `*.domain` | **`HOST_MODE=auto\|path\|wildcard`** (auto-routes via `/h/<label>/...` on bare IPs) |
| **Bilingual Design** | Bilingual EN/ZH console & bait templates | English-only dashboard; English-centric trap copy | **Dual-plane bilingual**: Control plane (`en`/`zh-CN`) + Trap regional realism (`TRAP_LANG=en\|zh-CN\|bilingual`) |
| **AI-Native Surfaces** | `/AGENTS.md`, `POST /mcp`, metadata SSRF, poisoned dataset, 31 AI signatures | No MCP / instruction files / metadata SSRF | **Full AI bait suite wired directly into the deterministic maze** (MCP tools issue live maze URLs & watermarked tokens) |
| **Protocol Tarpits** | Heavy multi-protocol (Paramiko SSH/MySQL/SMB/Modbus) | HTTP only | **Opt-in pure `node:net` tarpits**: SSH slow-banner (`:2222`) + Redis RESP (`:63790`) cross-protocol pivot |
| **Anti-Tell Realism** | 5-tier risk scoring, visible staging notices | Heterogeneous tokens/cookies/headers, consistent rosters, 16 checks | **8 anti-tell engineering pillars + 17-check automated audit gate (`audit.js`)** |
| **Security Isolation** | Application sandbox | Native `systemd` zero-egress | **Hardened two-container zero-egress Docker Compose** (`internal: true`) + `systemd` option |

---

## System Topology (Two-Container Zero-Egress Architecture)

```mermaid
flowchart LR
    Attacker(["Scanners / AI Attack Agents"]) -->|":80 / :443 / :2222 / :63790"| Nginx
    Operator(["Operator"]) -->|"SSH Tunnel 127.0.0.1:9091 (EN/ZH)"| Nginx

    subgraph DockerHost["1C / 1G / 15G VPS (Docker Compose)"]
        Nginx["Container 1: nginx:alpine<br/>TLS Termination · Stream Proxy · Loopback UI Proxy<br/>read_only · mem_limit: 64m"]
        Trap["Container 2: agenttrap (node:22-alpine)<br/>HTTP/MCP Maze · AI Fingerprints · Light SSH/Redis<br/>internal: true (100% Zero Egress) · mem_limit: 384m"]
        Shipper["Optional Container 3: alert-shipper<br/>Read-only alerts.jsonl · SSRF-safe Bilingual Webhook"]

        Nginx -->|"trap_internal only (no default gateway)"| Trap
        Trap -.->|"writes ./data/alerts.jsonl (RO mount)"| Shipper
    end
```

---

## 1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget

| Mode | Memory Breakdown | Baseline RAM | Disk Footprint | Isolation Level |
|---|---|---|---|---|
| **Hardened Docker Compose (Primary)** | `dockerd` (~90 MB) + `nginx:alpine` (~15 MB) + `agenttrap` (~55 MB, cap 384 MB) | **~160–220 MB** (smooth with 1 GB Swap) | Images ~160 MB + code < 700 KB + capped logs 650 MB ≈ **< 1.5 GB** | **Maximum** (separate rootfs/PID + `internal: true` zero egress + `cap_drop: ALL`) |
| **Hardened Native `systemd` (Alternative)** | `nginx` (~15 MB) + `agenttrap` (~55 MB, cap 512 MB) | **~70–90 MB** | Code < 700 KB + capped logs 650 MB ≈ **< 800 MB** | **High** (`IPAddressDeny=any` + `ProtectSystem=strict` + zero capabilities) |

---

## Documentation Map

- **[docs/DESIGN.md](docs/DESIGN.md)** (English) · **[docs/DESIGN.zh-CN.md](docs/DESIGN.zh-CN.md)** (中文) — Full engineering design covering:
  1. Source project deconstruction & feature take/merge/drop matrix
  2. 1C / 1G / 15G hard memory, CPU, and disk boundaries
  3. **High-realism anti-detection & bilingual regional engineering (8 pillars + 17 audit checks)**
  4. Module architecture & request lifecycle
  5. Heterogeneous token codec, dual-mode routing, MCP JSON-RPC & JSONL schemas
  6. Two-container zero-egress threat model & dashboard Web security baseline
  7. VPS deployment runbook, security verification plan & phased roadmap

---

## Security & Compliance Notice

AgentTrap is intended strictly for authorized security research, defensive situational awareness, red/blue exercises, and automated attack telemetry. It is a passive, low-interaction deception system with no OS shell, no real business secrets, and no outbound scanning or counter-attack capabilities. Always deploy on a dedicated VPS isolated from production networks, and follow applicable data retention and privacy laws.

## License

Licensed under the [Apache License 2.0](LICENSE).
