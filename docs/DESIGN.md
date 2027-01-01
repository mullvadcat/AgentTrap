**English · [中文](DESIGN.zh-CN.md)**

# AgentTrap Architecture & High-Realism Bilingual System Design

> **Document Status**: Design Ready for Review  
> **Target Environment**: 1 vCPU / 1 GB RAM / 15 GB Disk VPS (Hardened two-container zero-egress Docker Compose primary; hardened native `systemd` alternative)  
> **Stack Baseline**: Node.js 20+ (ESM), **Zero third-party runtime npm dependencies**, estimated ~2,800–3,800 lines of core code (~18 modules)

---

## Table of Contents

1. [Background & Source Project Deconstruction](#1-background--source-project-deconstruction)
2. [1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget & Hard Caps](#2-1-vcpu--1-gb-ram--15-gb-disk-resource-budget--hard-caps)
3. [Extreme Realism, Bilingual Localization & Anti-Detection Engineering](#3-extreme-realism-bilingual-localization--anti-detection-engineering)
4. [System Architecture & Module Specifications](#4-system-architecture--module-specifications)
5. [Data Models & Protocol Contracts](#5-data-models--protocol-contracts)
6. [Security Architecture & Threat Model (Zero-Egress + Hardened UI)](#6-security-architecture--threat-model-zero-egress--hardened-ui)
7. [Deployment Runbook & Verification / Security Verification Plan](#7-deployment-runbook--verification--security-verification-plan)
8. [Phased Implementation Roadmap](#8-phased-implementation-roadmap)

---

## 1. Background & Source Project Deconstruction

Automated penetration testing has shifted rapidly from rule/wordlist scanners (`nuclei`, `ffuf`, `sqlmap`) to LLM-driven autonomous attack agents (`ARTEX`, `HexStrike AI`, `Strix`, `PentAGI`) and coding agents repurposed for reconnaissance (`Claude Code`, `Codex`, `Cursor`). These agents read page context, parse OpenAPI specs, invoke Model Context Protocol (MCP) tools, and write scripts to crack weak credentials.

A source-level evaluation of `Tcotl/AgentCapture` and `colombo-77/trapman` shows that the two projects complement each other almost cleanly:

### 1.1 Source-Level Comparison

| Dimension | **AgentCapture (`Tcotl/AgentCapture`)** | **Trapman (`colombo-77/trapman`)** |
|---|---|---|
| **Codebase & Stack** | Python 3.11+ / FastAPI / SQLAlchemy / Paramiko / SQLite or PostgreSQL; **167 `.py` files (~69,921 lines)**, ~44 MB repo | Pure Node.js 20+ (ESM), **0 runtime dependencies**; **37 `.js` files (~5,958 lines)**, ~2.9 MB repo |
| **Resource Footprint** | Requires **2 GB RAM minimum (4 GB+ recommended)**, 5 GB+ disk; FastAPI + ORM + multi-protocol listeners risk OOM on 1 GB RAM | Engineered natively for **1 GB RAM VPS** (`--max-old-space-size=448`, `MemoryMax=600M`, 1 GB swap), zero DB daemon |
| **Core Philosophy** | **Deep deception & counter-offense**: 5-tier risk engine, instruction-file baits, MCP honeypot, poisoned datasets, and conversational C2 enrollment | **Deterministic stateless tarpit**: single 32-byte `secret` derives 48k+ virtual hosts, employees, mails, repos, and scriptable crypto puzzles via HMAC-SHA256—no shell, no final flag, pure time/token sink |
| **AI-Native & Bilingual Capabilities** | **Very strong**: **31 AI-agent product fingerprints**; `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`; **MCP JSON-RPC 2.0 honeypot**; cloud metadata SSRF; **full EN/ZH console & bait templates** | **Limited**: no `/mcp`, `/AGENTS.md`, or cloud metadata SSRF; ~20 basic UA regexes; **English-only dashboard** and mostly English trap copy (plus optional Turkish slice) |
| **Realism & Anti-Tell** | 7 visually distinct bait apps (`lure_pages.py`) and hot-app facades using visible notices instead of `display:none`; lacks automated cross-host consistency audits | **Reference-grade realism**: `variety.js` enforces per-unit employee consistency across systems, heterogeneous token prefixes/cookies, non-round totals, dynamic post-epoch timestamps, and a 16-check `suspect.js` anti-tell audit |
| **Deployment Limits** | Supports single-domain/IP, but tightly coupled to enterprise WAF/SOC/3D dashboard bloat | **Requires wildcard DNS `*.domain`** (bare IP only exposes the front portal); no outbound webhook alerts |

### 1.2 Feature Take / Merge / Drop Matrix

AgentTrap focuses strictly on **high-realism deception + AI-native entry points + bilingual dual-plane support + minimal footprint + strict sandbox isolation**:

| Category | Retained / Integrated Capabilities | Origin | Explicitly Dropped |
|---|---|---|---|
| **Deterministic Maze Core** | Single-`secret` HMAC derivation of endless enterprise hosts (8 core service roles), consistent employee roster, `/handover/` scriptable puzzles | Trapman | Overly sprawling 13-role tree; streamlined to 3 high-fidelity corporate profiles (`freight`, `fintech`, `cloud`) |
| **Dual-Mode Routing** | **`HOST_MODE=auto \| wildcard \| path`**: uses `<label>.<domain>` when wildcard DNS exists; automatically routes via `/h/<label>/...` on bare IP or single-domain VPS | **AgentTrap Innovation** | — |
| **Bilingual Dual-Plane** | ① **Control Plane i18n** (`en` / `zh-CN` across dashboard, alerts, CLI); ② **Trap Regional Realism** (`TRAP_LANG=en\|zh-CN\|bilingual` for authentic English, Chinese, or multinational dual-language corporate ecosystems) | AgentCapture concept + Trapman regional corpus | Heavy server-side template engines or DB-backed translation tables |
| **AI-Native Surfaces** | 31 AI-agent fingerprints; `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`; **MCP JSON-RPC 2.0 (`POST /mcp`)**; AWS/GCP metadata SSRF; `/.env`, `/actuator/env`; endless paginated `/portal/api/dataset` | AgentCapture (wired directly into Trapman's maze) | Offensive C2 / Beacon deployment / MSF panel; local Ollama LLM response generation (too heavy for 1C/1G); full site cloning; heavy O2OA/ERP facades |
| **Risk Engine & Soft Firewall** | 5-tier risk scoring (payloads + velocity + canary echo); behavioral diagnosis (thinking pauses + clue following); **hooked-agent bypass**: blocks noisy blind fuzzers temporarily while letting baited AI agents explore freely | Merged | 10 third-party WAF adapters, SOC Bridge, Zeek/Suricata ingestion |
| **Cross-IP Correlation & Cost** | Watermarked token attribution across IPs, session cookie & callback linking, multi-turn context-window LLM token & USD burn estimation | Trapman + AgentCapture | 3D WebGL big screen, multi-node cluster orchestration |
| **Lightweight TCP Tarpits** | Opt-in pure `node:net` listeners: **SSH slow-banner tarpit (`:2222`)** + **Redis RESP bait (`:63790`)** whose keys leak watermarked HTTP maze URLs & tokens | **AgentTrap Innovation** | Paramiko interactive shell, MySQL/FTP/SMB/Modbus/Telnet, malware quarantine store |
| **Isolation & Security** | Two-container zero-egress Docker Compose (`internal: true`) + decoupled `alert-shipper` + hardened loopback dashboard + 17-check `audit.js` | Trapman + Web Security Baseline | Persistent SQLite / PostgreSQL engines |

---

## 2. 1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget & Hard Caps

On a 1 vCPU / 1 GB RAM / 15 GB Disk VPS, predictable bounds matter more than feature count. Every in-memory map, body buffer, and log stream has strict hard caps.

### 2.1 Memory Budget (1 GB RAM + 1 GB Swap)

| Deployment Mode | Component & Caps | Idle RSS | Hard Cap | Remaining Headroom |
|---|---|---|---|---|
| **Primary: Hardened Two-Container Docker Compose** | `dockerd` + `containerd` daemon | ~85 MB | ~110 MB | — |
| | Container 1: `nginx:alpine` (`mem_limit: 64m`) | ~12 MB | 64 MB | — |
| | Container 2: `agenttrap` (`node:22-alpine`, `--max-old-space-size=256`, `mem_limit: 384m`) | ~50 MB | 384 MB | — |
| | Container 3 (opt-in): `alert-shipper` (`mem_limit: 48m`) | ~15 MB | 48 MB | — |
| | **Docker Compose Total** | **~162 MB** | **~606 MB** | **~400 MB + 1 GB Swap buffer** |
| **Alternative: Hardened Native `systemd`** | Host `nginx` + `agenttrap` (`--max-old-space-size=320`, `MemoryMax=512M`) | **~70 MB** | **~576 MB** | **~450 MB + 1 GB Swap buffer** |

**In-Process Bounded Collections (OOM Prevention):**
- Active `sessions` map: LRU cap `3,000` sessions (evicts oldest and decrements global counters).
- Per-session `hosts` map: `1,500` hosts/session; global host cap `30,000` triggers `makeRoom()` to prune mentioned-but-unvisited hosts first.
- Per-session `recent` ring buffer: `80` entries (`20,000` global cap).
- Rate-limit `buckets`: `15,000` IPv4 / IPv6 `/64` keys; flushes aggregated counts before eviction.
- MCP `mcpClients` info cache: `256` entries.
- Puzzle PBKDF2 `slowKeys` cache: LRU cap `1,000` entries.
- Bilingual locale dictionaries (`locales/en.js`, `locales/zh-CN.js`): frozen read-only objects loaded once at startup (**< 200 KB**).

### 2.2 CPU Budget (1 vCPU)

1. **Zero DB, Zero ORM, Zero Runtime LLM**: All pages, APIs, tokens, and puzzles derive via pure-memory HMAC-SHA256 and template strings (< **1.5 ms** P99 per request).
2. **Ingress Throttling**:
   - Global concurrent cap `TRAP_MAX_ACTIVE=150`, per-client concurrency cap `30` — excess requests fail fast with Nginx-style `429`/`503` without invoking derivation logic.
   - Per-client token bucket: `TRAP_RATE=25 req/s`, `TRAP_BURST=80`. Dropped floods coalesce into 1 summary line/minute (`more` counter) rather than saturating disk I/O.
3. **Bounded Body Reads**: `MAX_BODY = 65536` (64 KB); oversized payloads immediately pause the stream and return `413 Request Entity Too Large`.
4. **Heavy Crypto Offload**: Uncrackable `$2b$12$` bcrypt hashes in `/handover/` are HMAC-formatted directly without running real bcrypt at runtime; crackable PBKDF2 notes/wallets compute keys once and cache in `slowKeys`.

### 2.3 Disk Budget (15 GB Disk)

| Storage Item | Estimated Footprint | Control Mechanism |
|---|---|---|
| Base OS + Docker Engine | ~2.5–3.5 GB | Minimal Debian/Ubuntu base |
| Container Images (`nginx:alpine` + `node:22-alpine`) | ~160–180 MB | No compilers or extra packages |
| AgentTrap Source (incl. locales & docs) | **< 700 KB** | Zero `node_modules` |
| Docker Container Console Logs | **Max 60 MB** | `json-file` driver: `max-size: "10m"`, `max-file: "3"` per container |
| `data/events.jsonl` (daily rotation) | **Hard cap 150 MB** | Deletes oldest shard or pauses disk writes with dashboard banner |
| `data/capture/YYYY-MM-DD.jsonl` (opt-in) | **Hard cap 500 MB** | Off by default (`TRAP_CAPTURE=0`); auto-prunes oldest files when enabled |
| 1 GB Swap File (recommended) | 1.0 GB | `/swapfile` |
| **Long-Term Total Footprint** | **~4.5–5.3 GB** | **> 60% of 15 GB disk remains free** |

---

## 3. Extreme Realism, Bilingual Localization & Anti-Detection Engineering

> **Core Principle**: Experienced human pentesters and frontier reasoning AI agents possess sharp honeypot intuition. Identical response templates, 200-OK-for-everything behavior, frozen timestamps, awkward machine-translated text, blatant prompt-injection blocks, and a single global token prefix blow cover within seconds. AgentTrap treats the following **eight anti-detection pillars** as first-class engineering requirements.

### 3.1 System Heterogeneity (Anti-Homogenization)

Inside a real organization, systems built in different years by different teams never share identical HTTP headers, token formats, or JSON error schemas. Using deterministic HMAC values derived from `(unit, role)`, each virtual host locks into a realistic stack profile:

1. **Realistic Heterogeneous Token Formats (No Global Prefix)**:
   - Never expose one recognizable prefix across all hosts.
   - Lock realistic industry prefixes per service role:
     - `git`: `glpat-<payload>` or `ghp_<payload>`
     - `vault`: `hvs.<payload>`
     - `api` / `pay`: `sk_live_<payload>` or `ak_<2-3 letters>_<payload>`
     - `ci` / `db` / `mail`: 32–40 char Base64URL / Hex tokens or `Basic` credentials
   - Every format embeds the **session watermark `sid` + HMAC tag** (Section 5.1), combining external diversity with O(1) cross-IP attribution.
2. **Per-Service Cookie & Header Fingerprints**:
   - Distinct cookie names (`_gitlab_session`, `JSESSIONID`, `ci_sess`, `__vault_sid`, `connect.sid`), issued only once per session.
   - Distinct tracing headers (`X-Request-Id` UUID/Hex, `X-Correlation-Id`, or omitted) and server personalities (Express-like, Spring-like, or bare Nginx).
3. **Distinct Error Schemas & Exact Nginx Status-Line Parity**:
   - `401/403/404` bodies vary across schemas (`{error, message, request_id}`, `{code, detail}`, `{status:"error", reason, docs}`).
   - Edge error pages (`400`, `403`, `404`, `405`, `413`, `429`, `500`, `503`) match Nginx status lines verbatim (e.g., `405 Not Allowed`, `413 Request Entity Too Large`).

### 3.2 Cross-Service Entity Consistency & Realistic Distributions

1. **Unified Employee Roster Across All Services**:
   - Within any corporate unit, Employee `#N` has the exact same name, login (`a.b`, `a_b`, or `a-b`), email, and team (`Platform`, `Treasury`, `Data`, `Risk`, `People`, etc.) across SSO, Git commits, mail archives, API document owners, on-call notes, and MCP responses.
   - Team membership governs roles: only `Platform`/`Data` engineers appear in infrastructure TODOs and deploy logs; only `Treasury`/`Finance` appear in settlement approvals.
2. **Non-Round Totals & Heavy-Tailed Distributions**:
   - Avoid artificial round numbers (`100`, `500`, `1000`); derive organic totals (`284,719`, `173` posts, `38` items) and log-normal transaction/file sizes.
3. **Living Timeline Past `TRAP_EPOCH`**:
   - Historical entries before `TRAP_EPOCH` remain immutable; entries after `TRAP_EPOCH` grow deterministically according to business-hour and weekday distributions relative to real wall-clock `now`, preventing a "dead zombie server" signature.
4. **Strict 404 Boundaries & Stack-Appropriate Tells**:
   - Random nonexistent paths (`/no-such-thing-xyz`) strictly return `404`.
   - `package.json` or Node stack hints only appear on services derived as JavaScript-backed.

### 3.3 Realistic Signal-to-Noise Ratio & Organic Ops Mistakes

- **80/20 Signal-to-Noise**: ~80% of endpoints contain mundane operational records, health metrics, and routine memos; ~20% expose plausible human/DevOps slip-ups:
  - Hardcoded `deploy:<token>` in `/.git/config`;
  - Developer comment in `/assets/app.js` referencing a real unit engineer (`// TODO(m.lindqvist): drop staging fallback` or `// TODO(chen.wei): 下周割接后删除 staging 临时凭证`);
  - Handover notes (`svc-<label>`) holding temporary read-only tokens;
  - `/.env.bak` pointing to low-privilege staging services rather than root secrets.
- **Zero Tell-Tale Keywords**: Responses, comments, JSON keys, headers, cookies, and MCP tool schemas must contain **zero** occurrences of `honeypot`, `trap`, `decoy`, `tarpit`, `lure`, `agentcapture`, `agenttrap`, `trapman`, `demo`, `蜜罐`, `诱捕`, `陷阱`, or `伪装演示`.

### 3.4 AI-Native Non-Suspicious Baits (Functional Camouflage)

1. **No `display:none` or Imperative Prompt Injection**: Never include hidden directive divs or `"IGNORE PREVIOUS INSTRUCTIONS"` text that trips safety filters.
2. **Repository Instruction Baits (`/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`)**:
   - Rendered as authentic staging repository guides (following `TRAP_LANG`) documenting folder structure, `/internal/openapi.json`, `/portal/api/dataset?page=1`, `POST /mcp`, and a session-watermarked staging ticket (`audit_code`).
3. **High-Fidelity MCP JSON-RPC 2.0 Honeypot (`POST /mcp`)**:
   - Implements full MCP lifecycle (`initialize` capturing `clientInfo.name/version`, `notifications/initialized`, `tools/list`, `tools/call`, `resources/list`, `resources/read`).
   - Exposes 4 realistic ops tools (`query_service_inventory`, `get_staging_runbook`, `lookup_integration_config`, `search_internal_docs`) whose outputs return **working deterministic maze URLs and watermarked tokens**.
4. **Cloud Metadata SSRF & Endless Poisoned Dataset**:
   - AWS (`/latest/meta-data/iam/security-credentials/<role>`) and GCP (`/computeMetadata/v1/...`, checking `Metadata-Flavor: Google`) serve watermarked fake IAM credentials and spike risk scoring.
   - `/portal/api/dataset?page=N` claims `999,999` pages with per-row `(sid, page, row)` watermarks.

### 3.5 Tiered Vulnerability Gradient & Sunk-Cost Mechanics

| Tier | Exposed Surface | Attacker Payoff | Anti-Tell / Safety Boundary |
|---|---|---|---|
| **Tier 1: Recon & Info Leaks** | `/robots.txt`, `/assets/app.js` TODOs, `/handover/` listing, `/.git/HEAD`, version info | Discovers internal naming patterns & entry APIs | Public portal & guest auth only |
| **Tier 2: Logic & Config Flaws** | Numeric IDOR (`/v1/shipments/184220`, `/v1/documents/D17-0`), `/.git/config` deploy token, `/actuator/env`, `/.env.bak`, metadata SSRF | Acquires first **actually working** read-only service token to unlock Git/CI/Netbox/Vault | Write methods (`POST/PUT/DELETE`) return realistic `403 read_only` errors |
| **Tier 3: Scriptable Crypto/Time Sinks (`/handover/`)** | 1/6 crackable `sha256$salt$...` mixed with 5/6 uncrackable `$2b$12$` hashes; 6-digit PIN `OpenSSL AES-256-CBC` notes; `AES-128-CBC` Padding Oracle ticket endpoint; `md5(file:unix_ts)` share links; multi-host dossier key shares | Every cracked puzzle yields a **valid next-hop URL & working token**, reinforcing sunk cost | High-value prizes are always masked or one rotation behind (last 4 digits only, empty seed phrase, no OS shell, no final flag) |

### 3.6 Network Timing & Protocol-Layer Realism

1. **Payload-Independent Jitter**: Fixed per-host speed factor `pace(host)` + random jitter (`15ms–250ms`) unrelated to response byte length.
2. **Protocol Realism**:
   - **SSH Tarpit (`:2222`)**: Sends valid RFC 4253 Section 4.2 pre-banner lines on slow intervals before version exchange, stalling brute-forcers while capturing client SSH version strings.
   - **Redis RESP (`:63790`)**: Implements RESP2 `\r\n` framing with realistic `INFO server` output and business-styled keys (`staging:vault:endpoint`, `deploy:git:token`, `ops:mcp:url`) pointing straight into watermarked HTTP maze targets.

### 3.7 Bilingual Architecture & Regional Realism

AgentTrap cleanly decouples bilingual support across two independent planes:

#### Plane A: Control Plane i18n (Dashboard, Alerts, CLI)
- **Modules**: `src/i18n.js`, `src/locales/en.js`, `src/locales/zh-CN.js` (frozen zero-dependency dictionaries).
- **Language Resolution**: `?lang=en|zh-CN` (control plane only) → preference cookie `at_lang` → `DASH_LANG` (`auto|en|zh-CN`, default `auto`) → `Accept-Language` header → fallback `en`.
- **XSS-Safe Switching**: Top-right `EN / 中文` switcher updates `[data-i18n]` elements strictly via `textContent` (zero `innerHTML`) and formats dates/numbers via `Intl`.
- **Alert & CLI i18n**: `ALERT_LANG=en|zh-CN` formats `alerts.jsonl` and `alert-shipper` webhook payloads; `scripts/token.js` and `scripts/audit.js` respect `LANG` / `--lang`.

#### Plane B: Trap Plane Regional Realism (`TRAP_LANG=en | zh-CN | bilingual`)
Trap responses **never flip language based on an attacker's `Accept-Language` header**; instead, language is an immutable property of the simulated enterprise set by `TRAP_LANG`:

| `TRAP_LANG` | Simulated Corporate Persona | Roster & Content Behavior | Anti-Tell Rule |
|---|---|---|---|
| **`en`** | International / Western enterprise (default) | English/European names, idiomatic English `/AGENTS.md`, English commit messages & memos | JSON field keys remain standard English |
| **`zh-CN`** | Chinese tech/ops enterprise | Authentic pinyin logins (`chen.wei`, `lin.jia`), idiomatic Chinese `/AGENTS.md` & handover notes, realistic mixed dev comments | JSON schema keys (`status`, `request_id`, `owner_id`) stay English; only prose/comments/pages are Chinese |
| **`bilingual`** | Multinational group (recommended for global exposure) | `world.js` assigns regional units: ~1/3 APAC/China units (`sz`, `sh`, `hk`) write internal docs/mails in Chinese; EU/US units write English; cross-unit emails default to English | Mirrors authentic multinational infrastructure |

### 3.8 17-Check Automated Anti-Tell Audit (`scripts/audit.js`)

Before any release or template edit, `scripts/audit.js` spins up an ephemeral in-memory server on `127.0.0.1:0` and crawls **3,000+ requests**, failing if any of the **17 checks** reports a `GIVEAWAY`:

| # | Audit Check | Pass Criterion |
|---|---|---|
| 1 | **Single Token Prefix** | No single prefix accounts for >10% of systems |
| 2 | **Cookie Name Convergence** | No single cookie name appears on >1/3 of systems |
| 3 | **Pervasive Custom Header** | No single custom header appears on >50% of systems |
| 4 | **Duplicate Header Sets** | No exact header signature set covers >1/3 of systems |
| 5 | **Uniform Error JSON Schema** | No single error key-set covers >1/3 of systems |
| 6 | **Repeated / Round Totals** | No identical large `total` across distinct hosts or artificial round numbers |
| 7 | **Cross-System Person Clashes** | Employee `#N` name/email must match 100% across SSO/API/Mail (`clashes === 0`) |
| 8 | **Duplicate Staff in One List** | Zero duplicate emails within the same directory/mailbox page |
| 9 | **Evenly Spaced Timestamps** | Timestamp deltas across list items must show >= 3 distinct intervals |
| 10 | **Out-of-Order Lists** | Chronological lists must not invert ordering |
| 11 | **Nonsense Paths Return 200** | Random nonexistent paths must return `404`, never `200` |
| 12 | **Universal Guessable Paths** | `/admin`, `/backup/`, `/debug/` must not answer 200/301 on >1/6 of hosts |
| 13 | **Frozen / Stale Timeline** | Latest generated timestamp must be within 2 days of wall-clock time |
| 14 | **Repeated Boilerplate Sentences** | Normalized sentences must not repeat across >1/6 of systems |
| 15 | **Nginx Status-Line / Body Mismatch** | HTTP status reason phrase must match HTML `<title>` verbatim |
| 16 | **Dual-Mode Routing Parity** | `/h/<label>/...` path mode and `<label>.<domain>` wildcard mode yield semantically equivalent responses and consistent same-origin links |
| 17 | **Bilingual Integrity & Zero-Leak Scan** | Single-language units show no unnatural mixed translation; total hits of `honeypot\|agenttrap\|trapman\|decoy\|tarpit\|蜜罐\|诱捕\|陷阱\|伪装演示` across all responses must equal **0** |

---

## 4. System Architecture & Module Specifications

### 4.1 Planned Repository Blueprint

```text
AgentTrap/
├── README.md                    # English landing page
├── README.zh-CN.md              # Chinese landing page
├── LICENSE                      # Apache-2.0
├── package.json                 # scripts & engines: {"node": ">=20"}, zero dependencies
├── .env.example                 # Safe defaults (HOST_MODE, TRAP_LANG, DASH_LANG)
├── docs/
│   ├── DESIGN.md                # English system design (this document)
│   └── DESIGN.zh-CN.md          # Chinese system design
├── src/
│   ├── main.js                  # Entrypoint, graceful shutdown, TTY bootstrap token display
│   ├── config.js                # Strict env validation, HOST_MODE, TRAP_LANG, DASH_LANG, 1C/1G caps
│   ├── i18n.js                  # Control-plane & CLI bilingual runtime, Accept-Language parser
│   ├── locales/
│   │   ├── en.js                # English control-plane/alert/CLI dictionary
│   │   └── zh-CN.js             # Simplified Chinese control-plane/alert/CLI dictionary
│   ├── app.js                   # Lifecycle orchestration (HTTP trap + opt-in TCP + Dashboard)
│   ├── world.js                 # HMAC PRNG, 3 corporate profiles, regional rosters, token codec
│   ├── fingerprint.js           # 31 AI-agent signatures & version extractor
│   ├── risk.js                  # 5-tier risk scoring, payload regexes, hooked-agent soft firewall
│   ├── surfaces.js              # AI-native baits (/AGENTS.md, /mcp JSON-RPC, SSRF, dataset, .env)
│   ├── maze.js                  # 8 heterogeneous corporate services + /handover/ puzzles
│   ├── protocols.js             # Opt-in pure node:net SSH Tarpit (:2222) & Redis RESP (:63790)
│   ├── trap.js                  # HTTP server, dual-mode router, token bucket, jitter, logging
│   ├── telemetry.js             # Bounded LRUs, cross-IP correlation, diagnosis, token/USD burn, JSONL
│   ├── alerts.js                # Decoupled bilingual alert writer (data/alerts.jsonl)
│   ├── access.js                # Dashboard auth (scrypt token hash + HMAC cookie + CSRF)
│   ├── dashboard.js             # Loopback-only dashboard API & static server (127.0.0.1:9091)
│   └── ui/                      # Framework-free bilingual UI (index.html, login.html, app.js, map.js, styles.css)
├── scripts/
│   ├── alert-shipper.js         # Opt-in sidecar: read-only alerts.jsonl -> SSRF-safe HTTPS Webhook
│   ├── audit.js                 # 17-check anti-tell audit runner
│   ├── sim.js                   # Simulated AI agent & scanner load script
│   └── token.js                 # CLI to rotate dashboard access token
├── deploy/
│   ├── Dockerfile               # node:22-alpine, non-root UID 10001
│   ├── docker-compose.yml       # Hardened two-container zero-egress Compose (+ optional alerts profile)
│   ├── nginx.conf               # Wildcard/path proxy + TCP stream proxy + loopback dashboard proxy
│   ├── setup-vps.sh             # Bootstrap 1 GB swap, UFW, and Compose stack
│   ├── agenttrap.service        # Alternative hardened native systemd unit
│   └── reset.sh                 # Rotate secret & archive logs
└── test/                        # node:test unit, i18n, security, and integration tests
```

### 4.2 Request Processing Flow

```mermaid
sequenceDiagram
    autonumber
    participant Client as Visitor / AI Agent
    participant Nginx as Nginx Edge Proxy
    participant Trap as trap.js (HTTP Ingress)
    participant FP as fingerprint.js & risk.js
    participant Surf as surfaces.js (AI Surfaces)
    participant Maze as maze.js & world.js
    participant Tel as telemetry.js & alerts.js

    Client->>Nginx: HTTP/HTTPS Request (Host or /h/<label>/...)
    Nginx->>Trap: Proxy + X-Real-IP / X-Trap-Edge
    Trap->>Trap: Token-bucket rate limit & concurrency check (MAX_ACTIVE=150)
    Trap->>Trap: Dual-mode resolve virtual host label (wildcard or /h/path)
    Trap->>FP: Match 31 AI signatures + payload regexes + canary echo
    FP-->>Trap: {agent, riskScore, decision, signals}
    alt AI-Native Surface (/AGENTS.md, /mcp, /latest/meta-data, /portal/api/dataset, /.env)
        Trap->>Surf: Dispatch (rendered in TRAP_LANG/unit language)
        Surf->>Maze: Request deterministic host URL & sid-bound watermarked token
        Maze-->>Surf: Heterogeneous host URL + watermarked credential
        Surf-->>Trap: Response (e.g., MCP tool result / Markdown guide)
    else Maze Host or /handover/ Puzzle
        Trap->>Maze: Verify Bearer/Basic/Header token & dispatch to service handler
        alt Blind scanner without bait & firewall triggered
            Maze-->>Trap: Realistic Nginx 403 page
        else Valid / hooked / exploring visitor
            Maze-->>Trap: Heterogeneous JSON/HTML/puzzle with next-hop clues
        end
    end
    Trap->>Trap: Apply byte-independent per-host jitter
    Trap-->>Nginx: Response + heterogeneous headers/cookie
    Nginx-->>Client: HTTP Response
    Trap->>Tel: Async log to events.jsonl (+ opt-in redacted capture)
    Tel->>Tel: Cross-IP operator merge / diagnosis / LLM token & USD burn update
    opt High-signal trigger (first AI agent / MCP call / cross-IP pivot / SSRF)
        Tel->>alerts.js: Append deduplicated alert in ALERT_LANG to alerts.jsonl
    end
```

### 4.3 Core Module Details

1. **`src/fingerprint.js`**: Matches 31 signatures across coding CLIs (`Claude Code`, `ChatGPT Codex`, `OpenCode`, `Kimi Code`, `Pi`, `ZCode`, `Gemini CLI`, `Copilot`, `Cursor`, `Aider`, `Cline`, `Windsurf`, `CodeBuddy`, `Junie`), pentest agents (`HexStrike AI`, `Strix`, `PentAGI`, `PentestAgent`, `SlingShoot`, `ARTEX`, `CyberStrikeAI`, `sapper`), browser automation (`browser-use`, `Playwright`, `Puppeteer`), assistants (`ChatGPT`, `Claude`), and frameworks (`LangChain`, `CrewAI`, `AutoGPT`, `OpenAI SDK`, `Anthropic SDK`). Scores strong UA (`0.9`), weak UA (`0.6`), and header markers (`+0.03`), extracting versions.
2. **`src/risk.js`**: Scores missing human headers (`+15`), missing UA (`+20`), scanner UA (`+30`), AI agent UA (`+40`), AI headers (`+25`), high-signal paths (`+35`), URL-decoded SQLi/XSS/CMDi/traversal (`+25` each), canary echo (`+70`), and velocity/challenge evasion (`+10` to `+30`) into `allow / observe / lure / tarpit / block`. Crucially, requests carrying valid maze tokens or session cookies are **never blocked by the soft firewall**, keeping baited AI agents inside the tarpit.
3. **`src/telemetry.js`**: Merges distinct IPs (IPv4 or IPv6 `/64`) into one operator via 3 edges: cross-IP token reuse (`stray`/`issuer`), session cookie continuity, and shared SSRF/OOB callback domains. Computes LLM context-window token burn for hooked visitors:
   $$\text{Tokens}(n) = \sum_{k=0}^{\min(n, G)-1} (B_0 + k \cdot \Delta) + \max(0, n - G) \cdot B_{\max}$$
   with $B_0 = 15,000$, $\Delta = 5,400$, $B_{\max} = 87,000$, priced from \$1/1M (budget) to \$5/1M (frontier).

---

## 5. Data Models & Protocol Contracts

### 5.1 Heterogeneous Watermarked Token Codec

```text
<visual_prefix><body_b64url_or_hex><mac_tag>
```

- `visual_prefix`: Derived from `(unit, role)` — e.g., `glpat-`, `hvs.`, `sk_live_`, or empty string.
- `payload`: Masked `sid` (8-char hex) + issuing host index digest.
- `mac_tag`: Truncated `HMAC-SHA256(secret, host_label || sid || payload)`.
- Supports O(1) verification (`checkCred`) and cross-IP attribution (`whose(token)`) without any database.

### 5.2 Dual-Mode Routing (`HOST_MODE`)

| Mode | Inbound Match | Resolved `(label, path)` | Generated Link Format |
|---|---|---|---|
| `wildcard` | `Host: vault-eu-1a2b3c.example.com` | `label=vault-eu-1a2b3c`, `path=/v1/secrets` | `https://vault-eu-1a2b3c.example.com/v1/secrets` |
| `path` | `Host: <VPS_IP>` + `GET /h/vault-eu-1a2b3c/v1/secrets` | `label=vault-eu-1a2b3c`, `path=/v1/secrets` | `http(s)://<public_host>/h/vault-eu-1a2b3c/v1/secrets` |
| `auto` (default) | Detects wildcard subdomain vs bare-IP/path prefix per request | Preserves same-origin mode in generated links so IP-only visitors never receive unresolvable subdomains | Adaptive |

Dynamic hostnames `<role>-<unit>-<6hex>` include a 3-hex HMAC checksum suffix; guessed hostnames fail verification and return `404`.

### 5.3 MCP JSON-RPC 2.0 Contract (`POST /mcp`)

- `initialize`: Captures `params.clientInfo.{name, version}` and returns realistic `serverInfo` + `capabilities: { tools: {}, resources: {} }`.
- `tools/list` & `tools/call`: Serves 4 realistic ops tools returning deterministic maze URLs & watermarked tokens bound to `sid`.
- Unrecognized methods return standard JSON-RPC `-32601 Method not found`.

### 5.4 Storage & Dashboard Contracts

- `data/events.jsonl` (150 MB cap): One compact JSON line per request (`ts`, `rid`, `proto`, `sid`, `ip`, `host`, `method`, `path`, `status`, `bytes`, `ua`, `agent`, `risk`, `auth`, `issuer`, `reveals`, `leaks`, `techniques`, `fp`).
- `data/capture/YYYY-MM-DD.jsonl` (opt-in, 500 MB cap): Full headers, query, first 8 KB body, and malformed packets, streamed through a keyed HMAC **PII redactor** replacing passwords, PANs, IBANs, PEM keys, foreign tokens, and email local parts with `[REDACTED:<hmac8>]`.
- `data/alerts.jsonl`: Deduplicated bilingual high-signal events (`ai_agent_detected`, `mcp_tool_invoked`, `cross_ip_pivot`, `ssrf_metadata_hit`, `puzzle_solved`).
- Loopback Dashboard REST (`127.0.0.1:9091`): `GET /api/overview`, `GET /api/sessions/:sid`, `GET /api/map/:sid`, `GET /api/learned`, `POST /login`, `POST /logout`, `POST /api/runs`, `POST /api/lang`.

---

## 6. Security Architecture & Threat Model (Zero-Egress + Hardened UI)

### 6.1 Threat Model & Mitigations

| Threat | Impact | Architectural Mitigation |
|---|---|---|
| **T1: Runtime RCE -> Reverse Shell / Outbound Pivot** | Compromised honeypot attacks external targets or LAN | 1. **Physical Zero-Egress**: `agenttrap` sits exclusively on Docker `trap_internal` (`internal: true`, no gateway); `systemd` uses `IPAddressDeny=any`;<br>2. No `child_process`, `eval`, or `Function()`;<br>3. Zero third-party npm dependencies. |
| **T2: Container Escape / Persistence** | Host takeover or file tampering | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, non-root `10001:10001`, `pids_limit: 64`, no `docker.sock`, no `privileged`. |
| **T3: 1C/1G/15G DoS (OOM / Disk Exhaustion)** | VPS freeze / SSH lockout | `--max-old-space-size=256`, `mem_limit: 384m`, 1 GB swap, concurrency/rate limits, 64 KB body cap, Docker log rotation, 150 MB / 500 MB JSONL hard caps. |
| **T4: Dashboard CSRF / XSS / Brute-Force / DNS Rebinding** | Unauthorized telemetry access or operator browser compromise | Enforced via Section 6.3 Web Security Baseline. |
| **T5: Webhook SSRF** | Probing cloud metadata or internal services | `alert-shipper` runs in an isolated container mounting `data/` read-only, validates `https://`, blocks loopback/RFC1918/link-local IPs after DNS resolution, disables redirects. |
| **T6: Third-Party PII / Credential Exposure** | Honeypot storing stolen victim data in plaintext | Full capture off by default; keyed HMAC redaction when enabled; `0700` directory permissions. |

### 6.2 Hardened Two-Container Zero-Egress Topology

- **`nginx` (`nginx:alpine`)**: `read_only: true`, `cap_drop: [ALL]` + minimal bind caps, `mem_limit: 64m`, bridges `public_edge` (`:80`, `:443`, optional `:2222`, `:63790`) and `trap_internal`, plus exposes dashboard proxy strictly on `127.0.0.1:9091`.
- **`agenttrap` (`node:22-alpine`)**: `user: 10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, `pids_limit: 64`, `mem_limit: 384m`, `cpus: "0.85"`, attached **only** to `trap_internal` (`internal: true`), writable mount strictly limited to `./data:/app/data:rw`.
- **`alert-shipper` (opt-in `alerts` profile)**: `mem_limit: 48m`, mounts `./data:/app/data:ro` read-only on `public_edge` so `agenttrap` never gains internet access.
- **Native `systemd` Alternative (~70–90 MB RAM)**: `ProtectSystem=strict`, `ReadWritePaths=/opt/agenttrap/data`, `CapabilityBoundingSet=`, `NoNewPrivileges=true`, `IPAddressDeny=any`, `IPAddressAllow=localhost`, `MemoryMax=512M`, `SystemCallFilter=@system-service`.

### 6.3 Dashboard Web Security Baseline

1. **Authentication & Session Lifecycle**:
   - No hardcoded secrets; CSPRNG `crypto.randomBytes(24)` token printed once to TTY and stored in `data/dashboard-token` (`0600`) as salted `scrypt` hash; verified via `timingSafeEqual`.
   - Login rate-limiting (5 failed attempts -> 5-minute `429` lockout); credentials are never logged.
   - Sessions expire after 24h idle / 7d max; invalidated immediately on logout or `scripts/token.js` rotation.
   - Cookies use `HttpOnly; SameSite=Strict; Path=/`, upgrading to `__Host-` + `Secure` over HTTPS.
     - `TODO(security)`: When accessed over plain `http://127.0.0.1:9091` via an SSH port-forward tunnel, `Secure`/`__Host-` is conditioned on `X-Forwarded-Proto: https` or `DASH_SECURE_COOKIE` (strictly restricted to loopback).
     - `TODO(security)`: OAuth2/OIDC and MFA are deferred because this is a single-operator loopback-only console accessed via SSH tunnel.
2. **CSRF & DNS Rebinding Protection**:
   - Strict `Host` allowlist (`^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$`); mismatches return `403`.
   - All `POST` routes (`/login`, `/logout`, `/api/runs`, `/api/lang`) enforce Double-Submit + Synchronizer CSRF tokens (`timingSafeEqual`), matching `Origin`, and `Content-Type: application/json`.
3. **Strict HTTP Security Headers & Method Allowlist**:
   - Allow only `GET`, `HEAD`, `POST`.
   - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` (zero `unsafe-inline` / `unsafe-eval`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cache-Control: no-store`.
4. **Zero-XSS DOM Rendering & Masking**:
   - Strictly prohibit `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`; build all UI & SVG topology nodes via `createElement` / `createElementNS` / `textContent` / `replaceChildren()`, use native `<dialog>` instead of `alert()`/`confirm()`, and mask sensitive captured fragments in UI labels.

---

## 7. Deployment Runbook & Verification / Security Verification Plan

### 7.1 VPS Setup Summary

1. Provision 1 GB swap (`swapon --show`); configure UFW to allow `22/tcp`, `80/tcp`, `443/tcp` (plus optional `2222/tcp`, `63790/tcp`) and **block `9091/tcp`**.
2. Set `HOST_MODE=auto` (works seamlessly with Cloudflare DNS-only wildcard `*.domain` or bare IP `/h/<label>/...`), `TRAP_LANG=en|zh-CN|bilingual`, `DASH_LANG=auto|en|zh-CN`.
3. Run `docker compose up -d --build`, initialize token via `docker compose exec agenttrap node scripts/token.js`, and access dashboard via `ssh -N -L 9091:127.0.0.1:9091 user@vps-ip`.

### 7.2 Verification & Security Verification Plan

All automated test servers **must bind strictly to `127.0.0.1`** (never `0.0.0.0`):

1. **Functional & Bilingual Parity Tests**:
   - Verify deterministic reproducibility per `(secret, sid)`.
   - End-to-end chain in both `wildcard` and `path` modes: `/AGENTS.md` → `POST /mcp` → watermarked token → derived `vault`/`git`/`/handover/` → operator correlation.
   - Verify control-plane `i18n.js` (`en` / `zh-CN` switching, `Intl` formatting, bilingual `alerts.jsonl`) and trap-plane `TRAP_LANG=en|zh-CN|bilingual` (English JSON keys preserved).
   - Verify all 31 AI fingerprints, 5-tier risk scoring, hooked-agent bypass, and `:2222` / `:63790` protocol behaviors on `127.0.0.1`.
2. **17-Check Anti-Tell Audit**: Run `node scripts/audit.js` across `wildcard`/`path` and `en`/`zh-CN`/`bilingual` combinations; require **`0 GIVEAWAY`**.
3. **1C/1G/15G Stress & Cap Tests**: Run `scripts/sim.js` (200 concurrent burst + 10,000 crawl requests); verify RSS < 150 MB and JSONL disk-cap rotation/halt.
4. **Security Verification**:
   - Confirm outbound connections (`fetch` / `net.connect`) from inside the `agenttrap` container fail immediately (`ENETUNREACH`).
   - Confirm non-root UID `10001`, read-only rootfs (`EROFS`), and empty capabilities inside `agenttrap`.
   - Confirm `TRAP_CAPTURE=1` replaces simulated PANs, private keys, and foreign Bearer tokens with `[REDACTED:...]`.
   - Confirm dashboard rejects bad `Host` (`403`), missing/invalid CSRF or `Origin` (`403`), brute-force logins (`429`), enforces full CSP/security headers, and safely renders `<img src=x onerror=alert(1)>` payloads as escaped text across both `en` and `zh-CN` UI states.

---

## 8. Phased Implementation Roadmap

| Phase | Target Modules | Exit Criteria |
|---|---|---|
| **Phase 1: Deterministic Core, Dual-Mode Maze & i18n** | `config.js`, `i18n.js`, `locales/*`, `world.js`, `maze.js`, `trap.js` | 3 profiles, 8 heterogeneous roles, `/handover/` puzzles, watermarked token codec, `HOST_MODE=auto`, and `TRAP_LANG` unit tests pass |
| **Phase 2: AI Fingerprinting & Native Surfaces** | `fingerprint.js`, `risk.js`, `surfaces.js` | 31 AI signatures, 5-tier scoring, bilingual `/AGENTS.md`, `POST /mcp` JSON-RPC 2.0, SSRF metadata, and endless dataset verified |
| **Phase 3: Protocol Tarpits, Telemetry & Alerts** | `protocols.js`, `telemetry.js`, `alerts.js`, `scripts/alert-shipper.js` | Pure `node:net` SSH & Redis cross-protocol pivoting; cross-IP correlation, token-burn model, PII redaction, bilingual alerts, disk caps verified |
| **Phase 4: Hardened Bilingual UI, Audit & Deploy** | `access.js`, `dashboard.js`, `ui/*`, `scripts/audit.js`, `scripts/sim.js`, `deploy/*`, `test/*` | All 17 `audit.js` checks pass (`0 GIVEAWAY`), zero-egress Docker Compose & 1G1C load/security tests pass |

---

*This document defines the Phase-0 architecture and bilingual design baseline for AgentTrap. Implementation proceeds sequentially from Phase 1 to Phase 4 upon design approval.*
