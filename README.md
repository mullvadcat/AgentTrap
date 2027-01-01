**English · [中文](README.zh-CN.md)**

# AgentTrap

> **Current Status: Phases 0–4 core implementation complete and locally verified (live 24h VPS soak & host-level isolation verification pending)**

**AgentTrap** is a **low-interaction network deception and automated-client behavior research project** designed for lightweight **1 vCPU / 1 GB RAM / 15 GB Disk** VPS environments.

It plans to combine deterministic synthetic data, isolated service simulation, structured behavioral telemetry, and a bilingual (EN / ZH) operator console—helping security researchers analyze automated clients and AI-agent interactions in controlled environments, with **zero third-party runtime npm dependencies**, no database daemon, and no live LLM dependency.

The design adapts ideas from [AgentCapture](https://github.com/Tcotl/AgentCapture) (AI-native bait surfaces, multi-category client/AI fingerprinting, 5-tier risk scoring, bilingual UX) and [Trapman](https://github.com/colombo-77/trapman) (deterministic HMAC corporate maze, cross-IP credential correlation, strict resource caps, automated anti-tell auditing) inside a **layered-isolation Docker Compose** topology with a least-privilege alerting sidecar.

Read the full architecture & specification: 👉 **[English System Design (docs/DESIGN.md)](docs/DESIGN.md)** · **[中文系统设计文档 (docs/DESIGN.zh-CN.md)](docs/DESIGN.zh-CN.md)**

---

## Implementation Progress

| Capability | Design | Implementation | Verification |
|---|---|---|---|
| **Security Boundaries, Directory Split & Fixed-Clock Test Harness (Phase 0)** | ✅ | ✅ | ✅ |
| **Deterministic Core, `freight` & Bilingual Cross-Border `banking` Profiles & Dual-Mode Routing (Phase 1)** | ✅ | ✅ | ✅ |
| **Dual-Plane Bilingual Support (Control Plane + Trap Regional Realism)** | ✅ | ✅ | ✅ |
| **MCP Streamable HTTP (`2025-06-18`) Core Subset** | ✅ | ✅ | ✅ |
| **Observed/Inferred Telemetry & Risk Engine (Phase 2)** | ✅ | ✅ | ✅ |
| **Network Isolation, Separate-UID Alerter & SSRF Guard (Phase 0 / 3)** | ✅ | ✅ | ✅ |
| **1 GB VPS Fit, Streaming Replay & 24h Soak Benchmarks (Phase 4)** | ✅ | ✅ | 🟡 (local suite passed; live 24h VPS soak pending) |

---

## Positioning & Design Target Comparison

| Dimension | AgentCapture (Strengths Adopted) | Trapman (Core Foundation) | **AgentTrap (Design Targets)** |
|---|---|---|---|
| **Runtime Stack** | Python / FastAPI / ORM (~70k LoC, 2–4 GB RAM) | Pure Node.js 20+ ESM, 0 deps (~6k LoC, runs in 1 GB) | **Pure Node.js 20+ ESM, 0 runtime npm dependencies** |
| **Maze Engine** | Static hot-app facades + optional local LLM | Single `secret` derives 48k+ virtual hosts & crypto puzzles | **Deterministic pluggable corporate maze (`freight` + bilingual cross-border `banking` UAT/clearing profiles + invariants + `/handover/` puzzles)**, 0 DB / 0 LLM |
| **Dual-Mode Routing** | Single-host path routing | Requires wildcard DNS `*.domain` | **`HOST_MODE=auto\|path\|wildcard`** (auto-routes via `/h/<label>/...` on bare IPs) |
| **Bilingual Design** | Bilingual EN/ZH console & bait templates | English-only dashboard; English-centric trap copy | **Dual-plane bilingual**: Control plane (`en`/`zh-CN`) + Trap regional realism (`TRAP_LANG=en\|zh-CN\|bilingual`) |
| **AI-Native Surfaces** | `/AGENTS.md`, `POST /mcp`, metadata SSRF, poisoned dataset, multi-category fingerprints | No MCP / instruction files / metadata SSRF | **AI bait suite wired into the maze** (30+ multi-category client & AI-related fingerprints; exact count auto-derived from registry) |
| **Protocol Tarpits** | Heavy multi-protocol (Paramiko SSH/MySQL/SMB/Modbus) | HTTP only | **Opt-in pure `node:net` tarpits**: SSH slow-banner (`:2222`) + Redis RESP (`:63790`) cross-protocol pivot |
| **Audit & Realism** | 5-tier risk scoring, visible staging notices | Heterogeneous tokens/cookies/headers, consistent rosters, 16 checks | **Business data invariants + tiered 19-check audit (`Error / Warning / Info`, gate: `0 Critical Errors`)** |
| **Security Isolation** | Application sandbox | Native `systemd` zero-egress | **Layered Docker Compose isolation** (`internal: true` + host-bridge firewall controls + separate-UID alerts sidecar) + `systemd` option |

---

## System Topology (Layered-Isolation Docker Compose Design)

```mermaid
flowchart LR
    Attacker(["Scanners / Automated Clients"]) -->|":80 / :443 / :2222 / :63790"| Nginx
    Operator(["Operator"]) -->|"SSH Tunnel 127.0.0.1:9091 (EN/ZH)"| Nginx

    subgraph DockerHost["1C / 1G / 15G VPS (Docker Compose)"]
        Nginx["Container 1: nginx:alpine<br/>TLS Termination · PROXY Protocol Stream · Loopback UI Proxy<br/>read_only · mem_limit: 64m"]
        Trap["Container 2: agenttrap (UID 10001, node:22-alpine)<br/>HTTP/MCP Maze · Fingerprints/Telemetry · Light SSH/Redis<br/>trap_internal (no default route + host-bridge firewall) · mem_limit: 384m"]
        Shipper["Optional Container 3: alert-shipper (UID 10002)<br/>RO mount ./data/alerts only + State Checkpoint<br/>At-least-once · SSRF-safe Bilingual Webhook"]

        Nginx -->|"trap_internal only"| Trap
        Trap -.->|"writes ./data/alerts/alerts.jsonl"| Shipper
    end
```

---

## 1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget (Planning Targets)

| Mode | Memory Breakdown | RAM Planning Budget | Disk Planning Budget | Isolation Design |
|---|---|---|---|---|
| **Hardened Docker Compose (Primary)** | Default 2-container: `dockerd/containerd` (~85 MB) + `nginx:alpine` (~12 MB) + `agenttrap` (~50 MB, cap `384m`/`memswap_limit: 512m`) = **~147 MB** (optional `alert-shipper` +15 MB → **~162 MB**); incl. OS baseline (~150–250 MB): **~297–397 MB** (**~312–412 MB** w/ alerts) | **~147 MB stack (~162 MB w/ alerts)**<br/>Conservative host budget **~350–450 MB** (reuses 4 GB or 1 GB Swap) | Images ~160 MB + code < 1 MB + capped data/logs/archives (events 150 + capture 500 + alerts 10 + Docker logs 60 + state/archives ≈ 206 MB) + 1–4 GB Swap ≈ **~4.7–8.6 GB** | **High** (read-only rootfs + internal bridge + host-bridge firewall + separate dir/UID; verified per host) |
| **Hardened Native `systemd` (Alternative)** | `nginx` (~15 MB) + `agenttrap` (~55 MB, cap 512 MB) | **~70 MB stack / ~220–340 MB host** | Code < 1 MB + capped data/archives/state ≈ **< 1.1 GB** (excl. Swap) | **High** (`IPAddressDeny=any` + `ProtectSystem=strict` + zero capabilities) |

---

## Documentation Map

- **[docs/DESIGN.md](docs/DESIGN.md)** (English) · **[docs/DESIGN.zh-CN.md](docs/DESIGN.zh-CN.md)** (中文) — Full engineering design covering:
  1. Source project deconstruction & feature take/merge/drop matrix
  2. 1C / 1G / 15G resource targets, hard caps & arithmetic
  3. **Realism engineering (synthetic business invariants, 4-tier determinism, bilingual realism, tiered 19-check audit)**
  4. Module architecture & Observed/Inferred telemetry separation
  5. Watermarked token codec, dual-mode routing, MCP (`2025-06-18`) subset, storage contracts & env-var reference
  6. Layered-isolation threat model (separate-UID alerter, At-Least-Once delivery) & dashboard Web security baseline
  7. VPS deployment runbook, verification plan & **Phase 0 → Phase 4** security-first roadmap

---

## Known Limitations

- **Phases 0–4** core implementation and local automated tests are complete (security baseline, `freight` maze core, AI/MCP `2025-06-18` subset, SSH/Redis tarpits, streaming telemetry, UID `10002` alerter, hardened bilingual dashboard UI, and tiered 19-check `audit.js`); live 24h VPS soak and host-level network isolation verification remain pending deployment.
- Client/AI classification is heuristic inference, not validated ground-truth identity probability.
- Actual client LLM usage and billing cannot be directly observed; theoretical token/USD figures are model-assumed ranges only.
- Bounded alert queues (10 MB) and async log queues may drop records under sustained overload (surfaced via `dropped_alerts` / `dropped` counters).
- Synthetic corporate data has not been calibrated against real enterprise datasets; real resource consumption depends on host environment and traffic load.

## Security & Compliance Notice

AgentTrap is intended strictly for authorized security research, defensive situational awareness, red/blue exercises, and automated-client behavior analysis. It is designed as a passive, low-interaction deception system with no OS shell, no built-in real business credentials, and no outbound scanning or counter-attack capabilities. By default, only allowlisted structured event fields are stored; opt-in raw capture (`TRAP_CAPTURE=1`) uses best-effort redaction with a 7-day TTL and cannot guarantee detection of arbitrary unknown sensitive data formats. Always deploy on a dedicated VPS isolated from production networks, and follow applicable data retention and privacy laws.

## References & Acknowledgments

- [Tcotl/AgentCapture](https://github.com/Tcotl/AgentCapture)
- [colombo-77/trapman](https://github.com/colombo-77/trapman)

## License

Licensed under the [Apache License 2.0](LICENSE).
