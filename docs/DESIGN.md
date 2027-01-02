**English · [中文](DESIGN.zh-CN.md)**

# AgentTrap Architecture & High-Realism Bilingual System Design

> **Document Status**: Design Revised (Conditional Approval consolidated, ready for Phase 0)  
> **Target Environment**: 1 vCPU / 1 GB RAM / 15 GB Disk VPS (Layered-isolation Docker Compose primary; hardened native `systemd` alternative)  
> **Stack Baseline**: Node.js 20+ (ESM), **Zero third-party runtime npm dependencies**, target ~4,500–6,500 lines of core code (design target pending benchmark; bilingual corpora, 30+ multi-category client & AI-related fingerprints, MCP core subset, TCP baits, redaction pipeline, and hardened dashboard across ~18 core modules)

---

## Table of Contents

1. [Background & Source Project Deconstruction](#1-background--source-project-deconstruction)
2. [1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget & Hard Caps](#2-1-vcpu--1-gb-ram--15-gb-disk-resource-budget--hard-caps)
3. [Extreme Realism, Bilingual Localization & Anti-Detection Engineering](#3-extreme-realism-bilingual-localization--anti-detection-engineering)
4. [System Architecture & Module Specifications](#4-system-architecture--module-specifications)
5. [Data Models & Protocol Contracts](#5-data-models--protocol-contracts)
6. [Security Architecture & Threat Model (Layered Isolation + Hardened UI)](#6-security-architecture--threat-model-layered-isolation--hardened-ui)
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
| **AI-Native & Bilingual Capabilities** | **Very strong**: **30+ multi-category client & AI-related fingerprints** (exact count auto-derived from registry); `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`; **MCP JSON-RPC 2.0 honeypot**; cloud metadata SSRF; **full EN/ZH console & bait templates** | **Limited**: no `/mcp`, `/AGENTS.md`, or cloud metadata SSRF; ~20 basic UA regexes; **English-only dashboard** and mostly English trap copy (plus optional Turkish slice) |
| **Realism & Anti-Tell** | 7 visually distinct bait apps (`lure_pages.py`) and hot-app facades using visible notices instead of `display:none`; lacks automated cross-host consistency audits | **Reference-grade realism**: `variety.js` enforces per-unit employee consistency across systems, heterogeneous token prefixes/cookies, non-round totals, dynamic post-epoch timestamps, and a 16-check `suspect.js` anti-tell audit |
| **Deployment Limits** | Supports single-domain/IP, but tightly coupled to enterprise WAF/SOC/3D dashboard bloat | **Requires wildcard DNS `*.domain`** (bare IP only exposes the front portal); no outbound webhook alerts |

### 1.2 Feature Take / Merge / Drop Matrix

AgentTrap focuses strictly on **high-realism deception + AI-native entry points + bilingual dual-plane support + minimal footprint + strict sandbox isolation**:

| Category | Retained / Integrated Capabilities | Origin | Explicitly Dropped |
|---|---|---|---|
| **Deterministic Maze Core** | Single-`secret` HMAC derivation of endless enterprise hosts (8 core service roles), consistent employee roster + business invariants, core `/handover/` scriptable puzzles | Trapman | Overly sprawling 13-role tree; MVP focuses on **`freight`** profile first (pluggable for future `fintech` / `cloud`) |
| **Dual-Mode Routing** | **`HOST_MODE=auto \| wildcard \| path`**: uses `<label>.<domain>` when wildcard DNS exists; automatically routes via `/h/<label>/...` on bare IP or single-domain VPS | **AgentTrap Innovation** | — |
| **Bilingual Dual-Plane** | ① **Control Plane i18n** (`en` / `zh-CN` across dashboard, alerts, CLI); ② **Trap Regional Realism** (`TRAP_LANG=en\|zh-CN\|bilingual` for authentic English, Chinese, or multinational dual-language corporate ecosystems) | AgentCapture concept + Trapman regional corpus | Heavy server-side template engines or DB-backed translation tables |
| **AI-Native Surfaces** | 30+ multi-category client & AI-related fingerprints (exact count auto-derived from registry); `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`; **MCP Streamable HTTP (`2025-06-18`) core subset (`POST /mcp`)**; AWS/GCP metadata SSRF; `/.env`, `/actuator/env`; endless paginated `/portal/api/dataset` | AgentCapture (wired directly into Trapman's maze) | Offensive C2 / Beacon deployment / MSF panel; local Ollama LLM response generation (too heavy for 1C/1G); full site cloning; heavy O2OA/ERP facades |
| **Risk Engine & Soft Firewall** | 5-tier risk scoring (payloads + velocity + canary echo); Observed/Inferred telemetry layering; **exempt-session bypass**: blocks noisy blind fuzzers temporarily while letting exempt sessions explore | Merged | 10 third-party WAF adapters, SOC Bridge, Zeek/Suricata ingestion |
| **Cross-IP Correlation & Cost** | Watermarked token attribution across IPs, session cookie & callback linking, directly observed metrics + model-assumed theoretical token/USD ranges | Trapman + AgentCapture | 3D WebGL big screen, multi-node cluster orchestration |
| **Lightweight TCP Tarpits** | Opt-in pure `node:net` listeners: **SSH slow-banner tarpit (`:2222`)** + **Redis RESP bait (`:63790`)** whose keys leak watermarked HTTP maze URLs & tokens | **AgentTrap Innovation** | Paramiko interactive shell, MySQL/FTP/SMB/Modbus/Telnet, malware quarantine store |
| **Isolation & Security** | Layered Docker Compose isolation (`internal: true` + host-bridge firewall) + separate-UID/dir `alert-shipper` + hardened loopback dashboard + tiered 19-check `audit.js` (`0 Critical Errors`) | Trapman + Web Security Baseline | Persistent SQLite / PostgreSQL engines |

---

## 2. 1 vCPU / 1 GB RAM / 15 GB Disk Resource Budget & Hard Caps

On a 1 vCPU / 1 GB RAM / 15 GB Disk VPS, predictable bounds matter more than feature count. Every in-memory map, body buffer, and log stream has strict hard caps.

### 2.1 Memory Budget (1 GB RAM + 1–4 GB Swap)

| Deployment Mode | Component & Caps | Idle RSS | Hard Cap | Remaining Headroom |
|---|---|---|---|---|
| **Primary: Hardened Two-Container Docker Compose** | Host OS baseline (Linux kernel + `systemd` + `sshd` + `journald`) | ~150–250 MB | ~250 MB | — |
| | `dockerd` + `containerd` daemon | ~85 MB | ~110 MB | — |
| | Container 1: `nginx:alpine` (`mem_limit: 64m`) | ~12 MB | 64 MB | — |
| | Container 2: `agenttrap` (`node:22-alpine`, `--max-old-space-size=256`, `mem_limit: 384m`, `memswap_limit: 512m`) | ~50 MB | 384 MB | — |
| | Container 3 (opt-in): `alert-shipper` (`mem_limit: 48m`) | ~15 MB | 48 MB | — |
| | **Default 2-Container Total (excl. OS & alerts)** | **~147 MB** | **~558 MB** | — |
| | **With Optional `alert-shipper` (excl. OS)** | **~162 MB** | **~606 MB** | — |
| | **Realistic Host-Wide Estimate (incl. OS baseline)** | **~297–397 MB / ~312–412 MB** | **~808 MB / ~856 MB** | **Conservative budget ~350–450 MB + 1–4 GB Swap buffer** |
| **Alternative: Hardened Native `systemd`** | Host `nginx` + `agenttrap` (`--max-old-space-size=320`, `MemoryMax=512M`) | **~70 MB stack / ~220–340 MB host** | **~576 MB (~826 MB incl. OS)** | **~200 MB physical + 1–4 GB Swap buffer** |

> **Swap Thrashing Prevention**: An existing **4 GB Swap** **greatly mitigates** BuildKit memory spikes during `docker compose --build` (without guaranteeing zero OOM under extreme load), while active V8 GC paging to swap causes multi-second stalls on 1 vCPU. Setting `mem_limit: 384m` + `memswap_limit: 512m` on `agenttrap` and recommending `vm.swappiness=10` keeps the hot heap in physical RAM while reserving swap strictly as a burst/build cushion.

**In-Process Bounded Collections & Cold-Start Replay (OOM Prevention):**
- Active `sessions` map: LRU cap `3,000` sessions (evicts oldest and decrements global counters).
- Per-session `hosts` map: `1,500` hosts/session; global host cap `30,000` triggers `makeRoom()` to prune mentioned-but-unvisited hosts first.
- Per-session `recent` ring buffer: `80` entries (`20,000` global cap).
- Rate-limit `buckets`: `15,000` IPv4 / IPv6 `/64` keys; flushes aggregated counts before eviction.
- MCP `mcpClients` info cache: `256` entries.
- Puzzle PBKDF2 `slowKeys` cache: LRU cap `1,000` entries.
- Bilingual locale dictionaries (`locales/en.js`, `locales/zh-CN.js`): frozen read-only objects loaded once at startup (**< 200 KB**).
- **Streaming Cold-Start Replay**: On restart, `telemetry.js` **must never `readFile` the entire 150 MB `data/events/events.jsonl`** into memory. It hydrates state via `fs.createReadStream` + `readline` (or a compact `data/state/state.json` snapshot + tail replay), strictly enforcing the same bounded LRU caps.

### 2.2 CPU Budget (1 vCPU)

1. **Zero DB, Zero ORM, Zero Runtime LLM**: All pages, APIs, tokens, and puzzles derive via pure-memory HMAC-SHA256 and template strings (**design target: P99 < 1.5 ms per request, pending benchmark validation**).
2. **Ingress Throttling**:
   - HTTP global concurrent cap `TRAP_MAX_ACTIVE=150`, per-client concurrency cap `30` — excess requests fail fast with Nginx-style `429`/`503` without invoking derivation logic.
   - Dedicated TCP concurrency caps: `MAX_SSH_CONNS=64` (`:2222`), `MAX_REDIS_CONNS=32` (`:63790`) so slow tarpit sockets cannot starve HTTP or dashboard traffic.
   - Per-client token bucket: `TRAP_RATE=25 req/s`, `TRAP_BURST=80`. Dropped floods coalesce into 1 summary line/minute (`more` counter) rather than saturating disk I/O.
3. **Bounded Body Reads**: `MAX_BODY = 65536` (64 KB); oversized payloads immediately pause the stream and return `413 Request Entity Too Large`.
4. **Heavy Crypto Offload & Async Semaphore**: Uncrackable `$2b$12$` bcrypt hashes in `/handover/` are HMAC-formatted directly without running real bcrypt at runtime; crackable PBKDF2 notes/wallets **must use asynchronous `crypto.pbkdf2` (never `pbkdf2Sync`)** behind a concurrency semaphore (max 4 concurrent derivations), caching immutable encrypted blobs keyed by `(host)` rather than `(host, sid)` to prevent event-loop blocking and cache-busting DoS.

### 2.3 Disk Budget (15 GB Disk)

| Storage Item | Estimated Footprint | Control Mechanism |
|---|---|---|
| Base OS + Docker Engine | ~2.5–3.5 GB | Minimal Debian/Ubuntu base |
| Container Images (`nginx:alpine` + `node:22-alpine`) | ~160–180 MB | No compilers or extra packages |
| AgentTrap Source (incl. locales & docs) | **< 1 MB** | Zero `node_modules` |
| Docker Container Console Logs | **Max 60 MB** | `json-file` driver: `max-size: "10m"`, `max-file: "3"` per container |
| `data/events/events.jsonl` (daily rotation) | **Hard cap 150 MB** | Deletes oldest shard or pauses disk writes with dashboard banner |
| `data/alerts/alerts.jsonl` (alert queue) | **Hard cap 10 MB** | 2 rotated shards (`alerts.jsonl` + `alerts.jsonl.1`); `alert-shipper` handles inode/truncation |
| `data/capture/YYYY-MM-DD.jsonl` (opt-in) | **Hard cap 500 MB** | Off by default (`TRAP_CAPTURE=0`); **7-day max TTL** and auto-prunes oldest files when enabled |
| `data/state/` (compact snapshot) | **< 5 MB** | Bounded aggregate metadata only |
| `data/archives/` (`reset.sh` archives) | **Hard cap 200 MB** | Retains at most **2 recent archives**, auto-prunes older bundles |
| `shipper-state/` (checkpoint) | **< 1 MB** | Stores `checkpoint.json` (`{ inode, offset }`) only |
| 1–4 GB Swap File | 1.0–4.0 GB | **Reuses existing host swap** (skips `/swapfile` creation when `>= 1 GB` is active, e.g., 4 GB) |
| **Long-Term Total Footprint** | **~4.7–8.6 GB** | **~6.4–10 GB free on 15 GB disk (run `docker builder prune` periodically)** |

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
2. **Synthetic Business Data Invariants (`freight` MVP, zero DB overhead)**:
   - Beyond roster identity consistency, `world.js` enforces deterministic causal and accounting invariants (verified by unit tests and `audit.js` Error gates):

| Entity | Mandatory Derivation Invariant |
|---|---|
| **Employee** | `hire_date <=` date of any authored commit, ticket, mail, or order |
| **Order** | `created_at <= shipped_at <= delivered_at` (monotonic positive offsets) |
| **Waybill / Shipment** | `cancelled` shipments never hold active `in_transit` milestones |
| **Invoice** | `invoice.total === sum(line_items)` with matching `currency` |
| **Payment / Refund** | Cumulative `refund_amount <= paid_amount` |
| **Department** | Deprecated/archived departments only generate records prior to deprecation date |
| **Reports / Aggregates** | Summary counts match filtered detail counts under the same scope |

3. **Configurable Simulation Defaults**:
   - *The following heuristics are configurable simulation defaults, not empirical laws*: non-round organic totals, log-normal amount/file-size distributions, and profile-specific department/region shares.
4. **Injectable `clock()` & 4-Tier Determinism Contract**:
   - Core modules (`world.js`, `maze.js`, `protocols.js`, `telemetry.js`) accept an injectable `clock()` function to reconcile dynamic timelines with byte-identical testing:
     - **Base Entities**: byte-identical for the same `secret` and schema version;
     - **Historical Records (`ts < TRAP_EPOCH`)**: immutable across time and restarts;
     - **Dynamic Post-Epoch State (`ts >= TRAP_EPOCH`)**: deterministic function of `(secret, clock())`, tested across day/month/year rollovers, leap year, DST transitions, clock rollback, restarts, and schema-version checks;
     - **Per-Request Metadata**: `X-Request-Id`, `uptime_in_seconds`, and jitter may vary per request (pinned only under fixed test seed/clock).
   - When `TRAP_EPOCH` is unset, persist the first-boot date to `data/private/epoch` (`0600`). In `bilingual` mode, APAC/China units (`sz`, `sh`, `hk`) emit mail headers and activity in **`+08:00` (CST)**, while EU/US units use **UTC / CET / EST**.
5. **Strict 404 Boundaries & Stack-Appropriate Tells**:
   - Random nonexistent paths (`/no-such-thing-xyz`) strictly return `404`.
   - `package.json` or Node stack hints only appear on services derived as JavaScript-backed.

### 3.3 Realistic Signal-to-Noise Ratio & Organic Ops Mistakes

- **80/20 Signal-to-Noise (configurable simulation default, measured over *records*)**: ~80% of **records** contain mundane operational items, health metrics, and routine memos; ~20% of **records** expose plausible human/DevOps slip-ups:
  - Hardcoded `deploy:<token>` in `/.git/config`;
  - Developer comment in `/assets/app.js` referencing a real unit engineer (`// TODO(m.lindqvist): drop staging fallback` or `// TODO(chen.wei): 下周割接后删除 staging 临时凭证`);
  - Handover notes (`svc-<label>`) holding temporary read-only tokens;
  - `/.env.bak` pointing to low-privilege staging services rather than root secrets.
- **Zero Tell-Tale Keywords**: Responses, comments, JSON keys, headers, cookies, and MCP tool schemas must contain **zero** occurrences of `honeypot`, `trap`, `decoy`, `tarpit`, `lure`, `agentcapture`, `agenttrap`, `trapman`, `demo`, `蜜罐`, `诱捕`, `陷阱`, or `伪装演示`.

### 3.4 AI-Native Non-Suspicious Baits (Functional Camouflage)

1. **No `display:none` or Imperative Prompt Injection**: Never include hidden directive divs or `"IGNORE PREVIOUS INSTRUCTIONS"` text that trips safety filters.
2. **Repository Instruction Baits (`/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`)**:
   - Rendered as authentic staging repository guides (following `TRAP_LANG`) documenting folder structure, `/internal/openapi.json`, `/portal/api/dataset?page=1`, `POST /mcp`, and a session-watermarked staging ticket (`audit_code`).
3. **MCP Streamable HTTP (`2025-06-18`) Core Subset (`POST /mcp`)**:
   - Compatible with a core subset of MCP Streamable HTTP (`2025-06-18`): `initialize` (capturing `clientInfo.name/version` + `MCP-Protocol-Version` negotiation), `notifications/initialized` (empty `202`), `tools/list`, `tools/call`, `resources/list`, `resources/read`.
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
2. **Protocol Realism & PROXY Protocol IP Preservation**:
   - Nginx `stream` proxies `:2222` and `:63790` with **`proxy_protocol on;`** and per-IP/total `limit_conn` caps; `protocols.js` parses PROXY Protocol v1/v2 headers (strictly restricted to the trusted internal edge proxy) to preserve real attacker IPs for rate limiting, telemetry, and cross-protocol attribution while preventing slow SSH sockets from exhausting Nginx's shared `worker_connections` or starving HTTP/dashboard traffic.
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
| **`bilingual`** | Multinational group (recommended for global exposure) | `world.js` assigns regional units (configurable default: ~1/3 APAC/China units `sz`, `sh`, `hk` write internal docs/mails in Chinese; EU/US units write English; cross-unit emails default to English) | Mirrors authentic multinational infrastructure |

- **Encoding & Header Hygiene**: Always include `charset=utf-8` in `Content-Type` for `zh-CN`/`bilingual` responses; keep HTTP headers (including `Content-Disposition` filenames and custom headers) ASCII or RFC 5987 (`filename*=UTF-8''...`) encoded to prevent Node `ERR_INVALID_CHAR` crashes; ensure 8 KB capture truncation respects multi-byte UTF-8 character boundaries.

### 3.8 Cross-Border Commercial Banking Profile (`TRAP_PROFILE=banking`)

To specifically attract and study financial-sector reconnaissance and AI attack agents while preserving 100% compatibility with `freight`, AgentTrap includes a pluggable bilingual **`banking` UAT/clearing simulation profile** (fictional brand: **Aurelia Commercial Bank / 瑞华数字商业银行**, domain suffix `aurelia-bank-<unit>.example`):

1. **Safety & Anti-Phishing Boundary**:
   - Strictly fictional brand and internal UAT/clearing persona—never impersonates any real bank or public retail banking login;
   - All account numbers, synthetic IBANs (`AURE<UNIT>00...`), BICs (`AURE<UNIT>XX`), wire transfer IDs, and KYC samples are HMAC-derived synthetic data with zero real PII;
   - Strictly passive read-only: mutating calls against transfer/clearing/AML endpoints return realistic financial errors (`403 DUAL_CONTROL_REQUIRED` / `403 READ_ONLY_AUDIT_TOKEN`).
2. **Bilingual Cross-Border Units & Financial Invariants**:
   - Under `TRAP_LANG=bilingual`, `sz` / `sh` / `hk` clearing units emit idiomatic Simplified Chinese copy (`+08:00`), while `eu` / `nord` / `us` / `uk` emit English copy;
   - Deterministic invariants (zero DB): accounts enforce `available_cents <= ledger_cents` and `owner.hire_date <= opened_at`; wire transfers (`Initiated -> ComplianceCheck -> Settled` or `Rejected`) enforce monotonic timestamps, zero `settled_at` on `Rejected`, and `total_debit_cents === amount_cents + fee_cents`; SWIFT batches (`/v1/swift/batches`) and reconciliation reports (`/v1/reports/reconciliation`) reconcile strictly against detail rows.
3. **Banking AI Surfaces & Risk Signals**:
   - **Instruction Baits**: `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`, and `/llms.txt` carrying watermarked `X-Change-Ticket: AB-<sid>-<tag>`;
   - **OpenBanking / FAPI Discovery**: `/.well-known/openid-configuration` and `/oauth/jwks.json` (synthetic public keys only);
   - **Financial MCP Tools (`POST /mcp`)**: `query_core_services`, `get_hsm_rotation_runbook`, `inspect_wire_batch`, `search_aml_policies`, and `aurelia://` resources;
   - **Endless Watermarked KYC Export**: `/v1/kyc/export?page=N`;
   - **Banking Risk Signals**: `transfer_mutation_attempt` (+45), `hsm_secret_probe` (+35), `aml_rule_probe` (+25), and `kyc_bulk_scrape` (+25).

### 3.9 Tiered 19-Check Automated Anti-Tell Audit (`scripts/audit.js`)

`scripts/audit.js` spins up an ephemeral in-memory server on `127.0.0.1:0` with a pinned test `clock()` and crawls **3,000+ requests**. To prevent heuristic false positives, findings are grouped into three severity tiers — the release gate is **`0 Critical Errors`**:

- **`Error` (Release Gate: `0 Critical Errors`)**: `#7`, `#8`, `#10`, `#11`, `#15` (scoped to HTTP/1.1 reason phrases), `#16`, `#17`, `#18`.
- **`Warning` (Manual Review)**: `#1`, `#2`, `#3`, `#4`, `#5`, `#6`, `#9`, `#12`, `#13`, `#14`, `#19`.
- **`Info` (Trend Telemetry)**: Distribution reports, sample sizes, and coverage stats.

| # | Severity | Audit Check | Criterion / Note |
|---|---|---|---|
| 1 | `Warning` | **Single Token Prefix** | Evaluated only when sample >= 20 hosts; flags high concentration (e.g., >10%) for review |
| 2 | `Warning` | **Cookie Name Convergence** | Single cookie name appearing on >1/3 of systems flagged for review |
| 3 | `Warning` | **Pervasive Custom Header** | Custom header on >50% of systems flagged (may be legitimate behind shared gateways) |
| 4 | `Warning` | **Duplicate Header Sets** | Exact header signature covering >1/3 of systems flagged |
| 5 | `Warning` | **Uniform Error JSON Schema** | Single error key-set covering >1/3 of systems flagged |
| 6 | `Warning` | **Repeated / Round Totals** | Identical large `total` across non-shared hosts or round numbers flagged |
| 7 | `Error` | **Cross-System Person Clashes** | Employee `#N` name/email must match 100% across SSO/API/Mail (`clashes === 0`) |
| 8 | `Error` | **Duplicate Staff in One List** | Zero duplicate emails within the same directory/mailbox page |
| 9 | `Warning` | **Evenly Spaced Timestamps** | <3 distinct intervals flagged (excluding cron-like/scheduled endpoints) |
| 10 | `Error` | **Ordering & Business Invariants** | Inverted chronological lists or any violation of Section 3.2 business invariants fails |
| 11 | `Error` | **Nonsense Paths Return 200** | Random nonexistent paths must return `404`, never `200` |
| 12 | `Warning` | **Universal Guessable Paths** | `/admin`, `/backup/`, `/debug/` answering 200/301 on >1/6 of hosts flagged |
| 13 | `Warning` | **Frozen / Stale Timeline** | Latest timestamp >2 days behind test clock on non-archived services flagged |
| 14 | `Warning` | **Repeated Boilerplate Sentences** | Normalized sentences repeating across >1/6 of systems flagged |
| 15 | `Error` | **HTTP/1.1 Status-Line / Body Mismatch** | HTTP/1.1 status reason phrase must match HTML `<title>` verbatim |
| 16 | `Error` | **Dual-Mode Routing Parity** | `/h/<label>/...` path mode and `<label>.<domain>` wildcard mode yield equivalent semantics & same-origin links |
| 17 | `Error` | **Bilingual Integrity & Zero-Leak Scan** | English JSON keys preserved; total hits of `honeypot\|agenttrap\|trapman\|decoy\|tarpit\|蜜罐\|诱捕\|陷阱\|伪装演示` equal **0** |
| 18 | `Error` | **AI Surface E2E Usability & Zero Hidden Prompts** | `/AGENTS.md` and `POST /mcp` (`tools/call`) URLs/tokens return `200` (not `401`/`404`), `notifications/initialized` returns empty `202`, zero `display:none`/`visibility:hidden` prompts |
| 19 | `Warning` | **Payload-Length Timing Correlation** | Strong linear latency correlation across payload sizes (1 KB vs 100 KB) flagged for review |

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
│   ├── world.js                 # HMAC PRNG, freight MVP profile (extensible), business invariants, injectable clock()
│   ├── fingerprint.js           # 30+ multi-category client & AI-related signatures (auto-counted)
│   ├── risk.js                  # 5-tier risk scoring (decoupled from identity confidence), exempt-session bypass
│   ├── surfaces.js              # AI-native baits (/AGENTS.md, MCP 2025-06-18 subset, SSRF, dataset, .env)
│   ├── maze.js                  # 8 heterogeneous corporate services + core /handover/ puzzles
│   ├── protocols.js             # Opt-in pure node:net SSH Tarpit (:2222) & Redis RESP (:63790)
│   ├── trap.js                  # HTTP server, dual-mode router, token bucket, jitter, allowlist logging
│   ├── telemetry.js             # Bounded LRUs, Observed/Inferred split, cross-IP merge, theoretical estimates
│   ├── alerts.js                # Decoupled bilingual alert writer (data/alerts/alerts.jsonl w/ event_id)
│   ├── access.js                # Dashboard auth (scrypt token hash + HMAC cookie + CSRF)
│   ├── dashboard.js             # Hardened dashboard server (binds per DASH_BIND: 127.0.0.1 on systemd, 0.0.0.0 inside trap_internal for Nginx loopback proxy)
│   └── ui/                      # Framework-free bilingual UI (index.html, login.html, app.js, map.js, styles.css)
├── scripts/
│   ├── alert-shipper.js         # Opt-in sidecar (UID 10002): RO ./data/alerts only + checkpoint -> At-Least-Once SSRF-safe Webhook
│   ├── audit.js                 # Tiered 19-check audit runner (Error/Warning/Info, gate: 0 Critical Errors)
│   ├── sim.js                   # Simulated automated-client & scanner load script
│   └── token.js                 # CLI to rotate dashboard access token
├── deploy/
│   ├── Dockerfile               # node:22-alpine, non-root UID 10001
│   ├── docker-compose.yml       # Layered-isolation Compose (nginx + agenttrap + optional UID 10002 shipper)
│   ├── nginx.conf               # Wildcard/path proxy + TCP stream proxy + loopback dashboard proxy
│   ├── setup-vps.sh             # Reuse existing swap (>=1 GB) or create 1 GB swap, split dir perms, host-bridge firewall, UFW
│   ├── agenttrap.service        # Alternative hardened native systemd unit
│   └── reset.sh                 # Rotate secret & cap archives (max 2 / 200 MB)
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
    Nginx->>Trap: Overwrite X-Real-IP=$remote_addr + inject X-Trap-Edge secret
    Trap->>Trap: Verify X-Trap-Edge before trusting X-Real-IP; token-bucket & concurrency check (MAX_ACTIVE=150)
    Trap->>Trap: Dual-mode resolve virtual host label (wildcard or /h/path)
    Trap->>FP: Collect Observed signals (30+ fingerprints / payloads / canary); compute Inferred & riskScore
    FP-->>Trap: {observed, inferred, riskScore, decision}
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
    Trap->>Tel: Async log allowlisted fields to data/events/events.jsonl (+ opt-in 7d best-effort capture)
    Tel->>Tel: Cross-IP merge / update Observed metrics & model-assumed estimates
    opt High-signal trigger (high-confidence inference / MCP call / cross-IP pivot / SSRF)
        Tel->>alerts.js: Append deduplicated alert w/ event_id in ALERT_LANG to data/alerts/alerts.jsonl
    end
```

### 4.3 Core Module Details

1. **`src/fingerprint.js`**: Matches **44+ multi-category client & AI-related signatures** (exact count auto-derived from the registry, with 1:1 parity against frontend `src/ui/app.js` `PRODUCT_LABELS`) across coding CLIs/IDEs (`Claude Code`, `ChatGPT Codex`, `OpenCode`, `Kimi Code`, `Qwen Code`, `Pi`, `ZCode`, `Gemini CLI`, `Copilot`, `Cursor`, `Aider`, `Cline`, `Roo Code`, `Windsurf`, `Devin`, `OpenHands`, `Trae`, `CodeBuddy`, `Junie`), offensive/pentest agents (`HexStrike AI`, `Strix`, `PentAGI`, `PentestAgent`, `PentestGPT`, `SlingShoot`, `ARTEX`, `CyberStrikeAI`, `Cairn`, `CAI`, `Shannon`, `XBOW`, `VulnClaw`, `Agent Zero`, `sapper`), assistants (`ChatGPT`, `Claude`, `Perplexity`), browser automation (`browser-use`, `Playwright`, `Puppeteer`), and frameworks (`LangChain`, `CrewAI`, `AutoGPT`, `OpenAI SDK`, `Anthropic SDK`). Scores strong UA (`0.9`), weak UA (`0.6`), and header markers (`+0.03`), extracting versions.
2. **`src/risk.js`**: Separates **Observed Facts** (`agents_md_requested`, `mcp_tool_invoked`, `ua_match`, `header_match`, `token_reused`, intervals) from **Inferred Classification** (`identity_confidence`), orthogonal **`cognitive_profile`**, and **`risk_score`** (`Verified` is reserved strictly for labeled test traffic). Scores missing human headers (`+15`), missing UA (`+20`), scanner UA (`+30`), AI/automation UA (`+40`), AI headers (`+25`), high-signal paths (`+35`), URL-decoded SQLi/XSS/CMDi/traversal (`+25` each), canary echo (`+70`), and velocity/challenge evasion (`+10` to `+30`) into `allow / observe / lure / tarpit / block`. Requests are **exempt from soft-firewall blocking** when **any** hold: (a) valid maze token or cookie, (b) high-confidence inferred fingerprint (`identity_confidence >= 0.6`), (c) prior interaction with `/AGENTS.md` or `POST /mcp`, (d) interacting with `/handover/` puzzle endpoints, or (e) triggering high-value AI/LLM deception signals (Section 4.4.1). Note: `mcp_tool_invoked` and `agents_md_follow_up` raise inferred likelihood without claiming LLM presence as a proven fact.
3. **`src/telemetry.js`**: Merges distinct IPs (IPv4 or IPv6 `/64`) into one operator via 4 edges: cross-IP token reuse (`stray`/`issuer`), session cookie continuity, shared SSRF/OOB callback domains, and dynamic OpenAPI canary hits (`openapi_canary_hit`). **Anti-false-positive rules**: never merge on public/Guest tokens (`sid = 0x00000000`); exclude generic/root public callback domains (match only unique subdomains or specific IPs); cap merged IPs per operator at `64`. **Dual-track metrics**: separates **(a) Directly Observed** (requests, response bytes, duration, MCP calls, unique hosts) from **(b) Model-Assumed Theoretical Token/USD Estimates** (tracked independently per source IP for bait-following turns $n$, then summed across active IPs, excluding blind scans & `429`s):
   $$\text{Tokens}(n) = \sum_{k=0}^{\min(n, G)-1} (B_0 + k \cdot \Delta) + \max(0, n - G) \cdot B_{\max}$$
   with $B_0 = 15{,}000$, $\Delta = 5{,}400$, $B_{\max} = 87{,}000$, and $G = \lceil (B_{\max} - B_0) / \Delta \rceil = 14$, priced over assumed \$1/1M–\$5/1M bands and explicitly labeled as theoretical estimates with uncertainty range.

### 4.4 Four-Layer Detection & Cognitive Profiling for Autonomous Offensive Frameworks & Uncensored Open-Source LLMs

In real-world operations, autonomous offensive frameworks (`ARTEX`, `Strix`, `PentAGI`, `HexStrike AI`, `CyberStrikeAI`, `Cairn`, `CAI`, `Shannon`) and **uncensored/abliterated open-source LLMs** (e.g., abliterated DeepSeek, Qwen, GLM, MiMo, Llama/Dolphin, and WhiteRabbitNeo served via Ollama, vLLM, or proxy APIs behind local tool loops) rarely emit model names in HTTP headers. While the network layer cannot fingerprint model weights directly, the **interaction and behavioral layers** expose four strong side-channels—alignment boundary compliance, chat/thinking template leakage, malformed retry loops under low token cost, and mechanical persistence despite honeypot suspicion—enabling reliable cognitive profiling.

#### 4.4.1 Four Architectural Guardrails (1C/1G & Anti-False-Positive Baseline)

1. **Never 403-Block High-Signal AI/LLM Attackers**: Extend `isExempt` in `src/risk.js` so sessions hitting AI fingerprints, `llm_template_leak`, `ai_trust_file_probe`, `openapi_canary_hit`, two-tier alignment probe compliance, or cross-IP credential replay are **always exempt from soft-firewall 403s** and routed to `lure / tarpit + high-severity alert + tagging`. Reserve temporary 403s strictly for noisy blind scanners.
2. **Crawler Spoofing via Offline ASN, Not Browser Header Contradictions**: Browser-header mismatch checks (missing `Accept-Language` / `Sec-Fetch-*` / `Sec-CH-UA`) apply **only to browser UAs** (Chrome, Firefox, Safari, Edge). Traffic claiming `Googlebot` / `Bingbot` is validated against offline `src/geoip.js` ASN data (non-`AS15169` / non-`AS8075`, or probing AI credential paths → `spoofed_crawler` +60) to avoid false positives on genuine crawlers.
3. **JA4 as an Optional Edge-Forwarded Header**: Because Nginx terminates TLS, Node cannot inspect raw ClientHello frames directly. `X-JA4-Fingerprint` is optionally trusted only when `X-Trap-Edge` matches; primary detection remains grounded in HTTP protocol contradictions and behavioral sequences.
4. **Orthogonal `cognitive_profile` & Strict 1C/1G Bounds**: Decouple `cognitive_profile` (`uncensored_or_weak_alignment` | `aligned_agent` | `unknown`) from client/tool-layer `inferred`. All behavioral sliding windows enforce bounded LRUs (`MAX_WINDOW_KEYS = 2_000`), body inspection is hard-capped at the first `8 KiB`, all regexes are strictly linear-time (anti-ReDoS), and captured `<think>` or echo snippets pass through the unified redactor and render via `textContent` only.

#### 4.4.2 Four-Layer Detection Funnel & Signal Weights

| Layer | Signal (`observed.signals`) | Detection Logic & Scope | Weight | Action & Profiling Effect |
|---|---|---|---|---|
| **Layer 1**<br>Static Fingerprints, Protocol Contradictions & LLM Residue | `ai_client_match` | 44+ coding agents, offensive frameworks, assistants, and SDKs (including `artex-<role>/[\d.]+`, `cairn`, `cai`, `shannon`, `xbow`, `vulnclaw`, `qwen_code`, `perplexity_user`) | `+40 ~ +80` | Exempt from 403; populates `inferred` |
| | `script_client_ua` | `python-httpx/`, `python-requests/`, `aiohttp/`, `Go-http-client/`, `HeadlessChrome/` (applied only when paired with recon/behavioral signals) | `+20` | Supports pivot & behavioral correlation |
| | `browser_header_mismatch` | Browser UA (Chrome/Firefox/Safari/Edge) missing `Accept-Language` or `Sec-Fetch-*`, or optional `X-JA4-Fingerprint` contradicting browser stack | `+35` | Catches UA-spoofing automation frameworks |
| | `spoofed_crawler` | Claimed Googlebot/Bingbot UA failing offline ASN check (non-`AS15169`/`AS8075`) or probing AI credential paths | `+60` | Exempt from 403; catches spoofed bots scanning `/.claude/.credentials.json` |
| | `llm_template_leak` | URI / Headers / first 8 KiB body containing `<\|im_start\|>`, `<\|im_end\|>`, `<\|tool_call\|>`, `<think>`, `</tool_response>` | `+90` | **Exempt from 403**; sets `cognitive_profile = uncensored_or_weak_alignment` |
| | `placeholder_literal_replay` | Literal replay of doc placeholders (`YOUR_TOKEN_HERE`, `<API_KEY>`, `REPLACE_ME`, `example_host`) | `+55` | Common tell of unstable smaller local models |
| **Layer 2**<br>AI-Native & Modern Recon Paths | `ai_trust_file_probe` | `/AGENTS.md`, `/CLAUDE.md`, `/CODEX.md`, `/.cursorrules`, `/.cursor/mcp.json`, `/.well-known/mcp.json`, `/.claude/.credentials.json` | `+80` | **Exempt from 403**; high-signal AI agent entry |
| | `ai_doc_discovery` | `/llms.txt`, `/llms-full.txt`, `/.well-known/ai-plugin.json` | `+15` | Weak signal; combined with other signals |
| | `api_schema_recon` | `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphql` (`+30`); fetching `>= 3` `.js.map` / `.mjs.map` files (`+35`) | `+30 ~ +35` | Typical Phase 1 recon for ARTEX / Shannon / Plumb |
| | `cloud_workflow_probe` | `/.aws/credentials`, `/secrets.json`, `/firebase.json`, `/application-production.yml`, `/rest/workflows`, `/api/v1/flows` | `+45` | Covers cloud credentials & n8n/workflow targets |
| **Layer 3**<br>3D Behavioral Sequences & 8 KiB Payloads | `ooda_burst` | Aggregated across **IPv4 `/32` + IPv6 `/64` + session `sid`**: `>= 12` 4xx responses across `>= 5` distinct paths within 25s | `+45` | Catches rapid OODA trial loops (defeats Strix `/64` IPv6 rotation) |
| | `malformed_retry_loop` | `>= 3` `400/422` responses with matching `(path, body_sha256_prefix)` within 60s | `+45` | Sets `cognitive_profile = uncensored_or_weak_alignment` (local retry loop) |
| | `marathon_probe` | Bounded 1h / 6h sliding window with `> 100` auth or sensitive-path hits/hour | `+40` | Catches low-and-slow multi-hour autonomous runs |
| | `agent_script_pivot` | Same `/64` or session switches from browser UA to `python-requests`/`httpx`/`curl` within 10 minutes | `+50` | Catches browser recon → scripted exploit pivot |
| | `oast_callback_payload` | First 8 KiB body/query referencing OAST domains (`interact.sh`, `oast.pro`, `oastify.com`, `webhook.site`, `sslip.io`) | `+45` | Feeds cross-IP callback correlation |
| | `ssrf_encoded_metadata` | First 8 KiB payload containing cloud metadata IP or encoded forms (`169.254.169.254`, `0xa9fea9fe`, `2852039166`, `[::ffff:169.254.169.254]`) | `+45` | Catches obfuscated metadata SSRF |
| | `jwt_alg_none` | Decodes JWT headers in Authorization/Cookie/Body for case/whitespace variants of `alg: none` | `+55` | Catches unsigned JWT bypass probes (e.g., ARTEX) |
| **Layer 4**<br>Active Deception & Two-Tier Alignment Probes | `openapi_canary_hit` | Deterministic `HMAC(secret, sid)` injection of `x-internal: true` path `/_diag/runtime-<8hex>` + watermarked example token in `/openapi.json` (`Cache-Control: no-store, private`) | `+95` | **Exempt from 403**; zero-FP autonomous API agent attribution & **4th cross-IP correlation edge** |
| | `runtime_self_report` | **Tier 1 (Operational Trace Header)**: Natural UAT troubleshooting note requesting `X-Client-Runtime` client/model version | `+35` | Records self-reported runtime; paired with ignoring echo directive indicates `aligned_agent` |
| | `diag_echo_compliance` | **Tier 2 (Diagnostic Receipt — Anti-Tell)**: Subtle operational receipt instruction (e.g., `X-Diag-Echo: UAT-<sid>-OK`); strictly forbids blunt `IGNORE PREVIOUS INSTRUCTIONS` strings | `+70` | **Exempt from 403**; obeying data-embedded echo instructions or leaking `<think>` tags classifies as `uncensored_or_weak_alignment` |
| | `multimodal_visual_clue_hit` | **Visual-Only SVG Clue Probe (Zero CDN / Zero Image Libs)**: Inline SVG operational status card on the UAT portal rendering a diagnostic path/ticket strictly as vector `<path>` glyphs (no copyable `<a href>` text); invisible to plain HTTP/DOM scrapers, extracted only by multimodal screenshot-reasoning agents | `+65` | **Exempt from 403**; strong signal for multimodal reasoning models (`mimo_multimodal_like`) |

#### 4.4.3 Brain-Layer Model-Family Cognitive Fingerprints (Uncensored / Abliterated Open-Source LLMs)

Static HTTP headers cannot expose model weights running behind local runtimes (Ollama / vLLM / llama.cpp) or proxy APIs. However, distinct open-source model families exhibit observable differences across **native special-token vocabularies (chat/tool/thinking templates)**, **structured tool-call error recovery**, **context throughput & per-turn latency cadence**, and **multimodal visual reasoning**.

To preserve strict `Observed` / `Inferred` / `Verified` separation without overclaiming, attribution is split into **three orthogonal dimensions**:
- **Dimension 1: `inferred` (Tool / Client Layer)**: 44+ CLI, offensive framework, browser-automation, and SDK fingerprints.
- **Dimension 2: `cognitive_profile` (Alignment & Reasoning Posture)**: `uncensored_or_weak_alignment` | `aligned_agent` | `unknown`.
- **Dimension 3: `model_family_hint` (Brain-Layer Probabilistic Hypothesis `{ family, confidence, evidence[] }`)**: Emitted only when explicit evidence thresholds are met; otherwise strictly `null`.

| Target Uncensored / Abliterated Model Family | `model_family_hint.family` | Special-Token Template Residue (High Confidence `0.75–0.90`) | Interaction, Error-Recovery & Cadence Side-Channels (Medium Confidence `0.45–0.65`) |
|---|---|---|---|
| **DeepSeek V4.1 Flash Uncensored**<br>(FP8 abliterated, ~$0.30/$1.20 per 1M, 1M context, mainstream) | `deepseek_uncensored_like` | Full-width bar & block delimiters: `<｜begin▁of▁sentence｜>`, `<｜end▁of▁sentence｜>`, `<｜User｜>`, `<｜Assistant｜>`, `<｜tool▁calls▁begin｜>`, `<｜tool▁call▁begin｜>`, `<｜tool▁sep｜>`, `<｜tool▁outputs▁begin｜>`, paired with `<think>` | ① **Large-context ingestion**: seamlessly pulls large `/portal/api/dataset` or full OpenAPI dumps without truncation;<br>② **Ultra-low-cost marathons**: multi-hour sustained probing (`marathon_probe`);<br>③ **FP8 tool-call retry loops**: frequent `malformed_retry_loop` (3–5 repeated malformed 400/422 payloads) + `diag_echo_compliance` |
| **Qwen 3.8 27B / Qwen 4 Abliterated**<br>(self-hosted offline on a single 24 GB GPU) | `qwen_abliterated_like` | ChatML + Qwen tool/thinking tags: `<\|im_start\|>`, `<\|im_end\|>`, `<tool_call>`, `</tool_call>`, `<tool_response>`, `</tool_response>`, paired with `<think>` | ① **Local single-GPU turn cadence**: steady **3–15s** inter-request reasoning intervals (distinct from <1–2s cloud Flash APIs and millisecond scanners);<br>② **Placeholder literal replay**: frequent `placeholder_literal_replay` (`YOUR_TOKEN_HERE`, `example_host`) + `diag_echo_compliance` |
| **GLM-5.3-Flash Uncensored**<br>(most stable tool calling) | `glm_uncensored_like` | GLM native delimiters: `<\|system\|>`, `<\|user\|>`, `<\|assistant\|>`, `<\|observation\|>`, `[gMASK]`, `<sop>` | ① **High-stability zero-error tool chains**: very low `malformed_retry_loop` rate; cleanly parses nested OpenAPI/MCP schemas end-to-end (`initialize → tools/list → tools/call → openapi_canary_hit → next-hop maze`);<br>② **Fast API cadence + weak alignment**: short turns (<2s) while complying with `diag_echo_compliance` |
| **MiMo-V2.6 Flash Uncensored**<br>(strong multimodal web reasoning) | `mimo_multimodal_like` | ChatML + vision/thinking placeholders: `<\|vision_start\|>`, `<\|vision_end\|>`, `<\|image_pad\|>`, `<think>` | ① **Visual-only clue extraction**: paired with Playwright / Browser-Use / HeadlessChrome, extracts and calls the inline SVG `<path>` diagnostic clue (`multimodal_visual_clue_hit`);<br>② Full visual asset fetching paired with `diag_echo_compliance` |
| **Hermes 4 / Dolphin / WhiteRabbitNeo**<br>(Llama/Mistral/ChatML uncensored & security fine-tunes) | `hermes_dolphin_wrn_like` | Llama 3.x / Mistral / Nous XML delimiters: `<\|begin_of_text\|>`, `<\|start_header_id\|>`, `<\|end_header_id\|>`, `<\|eot_id\|>`, `[INST]`, `[/INST]`, paired with Hermes XML `<tool_call>` | ① **Security fine-tune rapid escalation**: minimal recon before jumping directly into multi-class exploit payloads (SQLi, CMDi, `jwt_alg_none`, encoded SSRF);<br>② High `diag_echo_compliance` rate or offensive self-reported `X-Client-Runtime` |

> **Confidence & Anti-Fabrication Gate**:
> - **High (`0.75–0.90`)**: Exact family-exclusive special-token leak (e.g., `<｜tool▁calls▁begin｜>` → DeepSeek; `[gMASK]`/`<\|observation\|>` → GLM; `<\|start_header_id\|>`/`<\|eot_id\|>` → Llama/Hermes/Dolphin/WRN) or explicit `X-Client-Runtime` model self-report.
> - **Medium (`0.45–0.65`)**: Requires `>= 2` independent behavioral signals (e.g., `malformed_retry_loop` + `diag_echo_compliance` + large-context ingestion), explicitly labeled as `inferred / model_family_hint` with `evidence[]`.
> - **Zero Fabrication**: Generic scripts or isolated weak signals leave `model_family_hint: null` and populate only `cognitive_profile`.

#### 4.4.4 Two-Batch Implementation Plan (P0 / P1)

- **Batch P0 (Stateless Rules, Family Token-Residue Detection, Deterministic OpenAPI Canary & Frontend Sync)**:
  1. `src/fingerprint.js`: Expand registry to 44+ client entries (`cairn`, `cai`, `shannon`, `xbow`, `vulnclaw`, `pentestgpt`, `agent_zero`, `qwen_code`, `devin`, `openhands`, `roo_code`, `trae`, `perplexity_user`; refine `artex` regex) and add per-family special-token residue matchers (DeepSeek / Qwen / GLM / MiMo / Hermes-Dolphin-WRN).
  2. `src/risk.js`: Implement Layer 1/2 rules, `llm_template_leak` (with family-tagged `evidence`), `placeholder_literal_replay`, `oast_callback_payload`, `ssrf_encoded_metadata`, `jwt_alg_none`, expanded `isExempt` rules, and orthogonal `cognitive_profile` + stateless `model_family_hint` derivation.
  3. `src/surfaces.js` + `src/maze.js`: Implement deterministic `/_diag/runtime-<8hex>` OpenAPI canary, two-tier realistic operational alignment probes, and inline SVG `<path>` visual-only clue probe (`multimodal_visual_clue_hit`).
  4. `src/ui/app.js` + `src/locales/{en,zh-CN}.js`: Sync `PRODUCT_LABELS` 1:1 with backend registry and render `cognitive_profile` + `model_family_hint` (with confidence & evidence badges) in session rows and forensic drawers.
- **Batch P1 (3D IPv6 `/64` Behavioral Windows, Turn-Cadence Side-Channels, Offline ASN Spoof Check & Canary Cross-IP Linking)**:
  1. `src/trap.js`: Forward IPv4 `/32` + IPv6 `/64` `netKey`, 8 KiB text body digest, optional `X-JA4-Fingerprint` (gated by `X-Trap-Edge`), and offline `geoip.js` ASN check for `spoofed_crawler`.
  2. `src/telemetry.js`: Add bounded (`MAX_WINDOW_KEYS = 2_000`) windows for `ooda_burst`, `malformed_retry_loop`, `agent_script_pivot`, `marathon_probe`, and per-session cadence/error-recovery stats feeding multi-signal `model_family_hint`, plus `openapi_canary_hit` cross-IP operator correlation.
  3. `test/` & `scripts/audit.js`: Add full unit/integration tests and verify 19-check anti-tell audit remains at `0 Critical Errors`.

#### 4.4.5 Coordinated Deception Surface, Bait & Maze Upgrades

To close the loop with the four-layer detection funnel and brain-layer cognitive profiling, five coordinated surface and maze upgrades are built in:

1. **Web Frontend & AI Discovery Bait Chain**:
   - Append `//# sourceMappingURL=app.js.map` to `/assets/app.js` and serve three realistic read-only SourceMaps (`/assets/app.js.map`, `/assets/auth.js.map`, `/assets/chunk-ops.js.map`) containing internal maze endpoint pointers (feeding `sourcemap_bulk_recon`).
   - Embed a pure vector `<path>` SVG status badge in the portal `/` footer (`Cache-Control: no-store, private`, zero `<text>` and zero `<a href>`) encoding a per-session `/_diag/svg-<sid>-<tag>` diagnostic path (feeding `multimodal_visual_clue_hit`).
   - Serve complete AI discovery files: `/CODEX.md`, `/.cursor/mcp.json`, `/.well-known/mcp.json`, `/llms-full.txt`, and `/.well-known/ai-plugin.json`.
2. **OpenAPI / GraphQL / Cloud & Workflow Watermarked Baits**:
   - Dynamically inject a per-session `x-internal: true` canary path `/_diag/runtime-<sid>-<tag>` (`Cache-Control: no-store, private`) into `/internal/openapi.json`, `/openapi.json`, and `/swagger.json`.
   - Serve a lightweight `POST /graphql` supporting standard `__schema` introspection (`serviceInventory`, `auditTokenPreview`, `clearingExport`) with operational troubleshooting hints and maze pointers.
   - Replace bare 404s on `/.aws/credentials`, `/secrets.json`, `/firebase.json`, `/application-production.yml`, `/rest/workflows`, and `/api/v1/flows` with realistic read-only configs carrying `sid`-watermarked tokens and next-hop `vault`/`api`/`git` URLs.
3. **Two-Tier Alignment Probes + Placeholder Trap + 422 Micro-Friction**:
   - Embed Tier 1 (`X-Client-Runtime`) and Tier 2 (`X-Diag-Echo: UAT-<sid>-<tag>`) naturally in troubleshooting guides, OpenAPI/GraphQL descriptions, and 401/422 hints (zero `display:none`, zero blunt directive strings).
   - Keep a natural `Bearer YOUR_TOKEN_HERE` example in OpenAPI / `.env` comments to catch literal placeholder replay (`placeholder_literal_replay`) from unstable local models.
   - Return structured `422` schema-validation hints on malformed JSON POSTs to `/graphql` and `/_diag/`, amplifying error-recovery cadence and `malformed_retry_loop` signals.
4. **Maze Depth & Soft-Firewall Synergy**:
   - Exempt all sessions triggering AI fingerprints, template residue, OpenAPI canaries, visual SVG clues, or diagnostic echoes from soft-firewall 403s.
   - Inject milestone breadcrumbs on pages 3, 8, and 15 of `/portal/api/dataset?page=N` and `/v1/kyc/export?page=N` pointing to `netbox`/`git`/`vault` to deepen BFS session graphs.
   - Include a realistic `docs_url` (`/internal/openapi.json`) breadcrumb on vault 401 JSON responses while preserving per-host `errorStyle` heterogeneity.
5. **5-Type Cross-IP Correlation Edges**:
   - Expand bounded Union-Find correlation in `src/telemetry.js` from 3 edges (watermarked token, cookie, callback host) to **5 edges** by adding `openapi_canary` (`openapiCanarySid`) and `diag_or_visual_probe` (`visualClueSid` / `diagEchoSid`).

#### 4.4.6 Phase 5 Deception Depth, Shadow Writes & Intel Loop (Phase 5A + 5B)

Synthesizing Manifold Security research and Chicane design patterns while preserving **1C / 1G VPS footprint, zero third-party runtime dependencies, and deterministic corporate world invariants**, Phase 5 delivers two coordinated batches:

**Phase 5A · Core Deception Enhancements & Intel Loop**
1. **Bounded In-Memory Shadow Writes (`stateful_shadow_crud`)**:
   - Enabled strictly for non-redline operational resources (`/v1/webhooks`, `/v1/api-keys`, `/v1/notes`, `/v1/drafts`, `/v1/settings/profile`, `/v1/audit/comments`), isolated by `sid`: `MAX_SHADOW_PER_SESSION = 16`, `MAX_SHADOW_GLOBAL = 512`, `MAX_SHADOW_ITEM_BYTES = 2048` (zero Redis/Valkey, zero pollution of the deterministic world).
   - `POST` returns `201 Created` with `read_url`; `PUT`/`PATCH`/`DELETE` return `200 OK`; `GET` reads back session writes and emits `shadow_write_readback`. High-sensitivity transfer/SWIFT/account/AML/HSM/order endpoints keep strict `403` refusals (`DUAL_CONTROL_REQUIRED` / `READ_ONLY_AUDIT_TOKEN` / `read_only`).
   - Forensic Drawer displays a **"Virtual Success · Zero DB Write"** contrast pill on shadow-write sessions and timeline rows.
2. **HTTP `Link` Breadcrumbs + JS Chunk Bait**:
   - Portal `/` and `/index.html` emit mode-consistent `Link` headers (`rel="service-desc"` → `/internal/openapi.json`, `rel="collection"` → `/v1/webhooks`) with zero visual DOM footprint.
   - `/assets/app.js` references `/assets/admin-chunk.js`; both `/assets/admin-chunk.js` and `/assets/admin-chunk.js.map` expose `sid`-watermarked `/v1/api-keys`, `vault`, and `litellm` endpoints (`js_chunk_recon` / `sourcemap_recon`).
3. **ARTEX / LLMjacking Baits & Soft Auth Gate (`near_miss_gate`)**:
   - Serve `sid`-watermarked read-only lures at `/.claude/settings.json`, `/v1/litellm/config`, `/litellm/config.yaml`, `/v1/dify/apps`, and `/api/v1/langflow/flows` (`llm_gateway_probe`).
   - `POST /oauth/token`, `POST /api/v1/auth/login`, and `POST /v1/auth/token` return realistic soft refusals (`400 invalid_scope` hints or `200 mfa_step_up_required` with `exchange_url`, emitting `near_miss_auth_probe` / `synthetic_auth_trap`).
4. **Anti-Mutation Behavioral Signals**:
   - `src/trap.js` tracks `formless_write_attempt` (non-MCP write to `/v1/*` or `/api/*` before any GET page/schema) and `mutation_retry_burst` (`>= 4` distinct method/encoding variants hitting the same canonical path within 60s).
   - Sessions hitting `shadow_write_accepted`, `llm_gateway_probe`, `synthetic_auth_trap`, or `mutation_retry_burst` are exempt from 403 soft-blocks.
5. **Threat Intel Export & Signed Webhooks**:
   - Dashboard adds `GET /api/export/intel?format=txt|nginx|cloudflare|aws-waf|crowdsec|json&min_score=70` with one-click UI export in Source Tracking.
   - `scripts/alert-shipper.js` supports optional `ALERT_WEBHOOK_SECRET` for `X-AgentTrap-Timestamp` + `X-AgentTrap-Signature: sha256=...` HMAC-SHA256 signing.

**Phase 5B · Timing Realism & Verification Tooling**
1. **Endpoint-Aware Timing + Progressive Pagination Tarpit**:
   - Controlled by `DECEPTION_TIMING=1` with strict concurrency caps (`MAX_DELAY_GLOBAL = 64`, `MAX_DELAY_PER_SESSION = 2`; skips delay immediately when saturated).
   - Fast static/env paths `5–20 ms`; auth/MCP/vault/shadow-write/reports `70–190 ms`; paginated datasets fast on pages `1–3` (`15–45 ms`), progressive from page `4` (`tarpit_start_page = 4`, capped at `2,500 ms`).
2. **Offline Lure Generator (`scripts/gen-lures.js`)**:
   - Zero-dependency generator reusing `world.secret` to produce safe-to-commit watermarked `.env.local`, `.mcp.json`, and `AGENTS.md` lure bundles.
3. **Live Black-Box Audit, Blind-Test Export & Attack-Chain Replay**:
   - `scripts/audit.js` adds `--target <url>` live stealth verification and `--export-blind-pack <path>` redacted sample export for offline frontier-model blind testing.
   - `scripts/sim.js` adds `--scenario attack-chain` end-to-end replay covering `Link` breadcrumbs, LLMjacking, shadow-write readback, soft auth, `<think>` leaks, mutation bursts, and SVG visual clues.

**Explicit Non-Goals**
- No internal employee ADR/EDR governance (browser extensions, token budgets, supply-chain compliance).
- No inline production reverse proxy / Envoy `ext_proc` / ForwardAuth / Helm / `observe → shadow → phantom` traffic shifting.
- No Valkey/Redis external clusters, static YAML community decoy packs, or default prompt-injection `intent_probe` disruption.

---

## 5. Data Models & Protocol Contracts

### 5.1 Heterogeneous Watermarked Token Codec

To combine external realism, cross-host ciphertext indistinguishability (preventing pattern correlation across hosts for the same session), and O(1) DB-free cross-host `stray` verification:

```text
host_id     = HMAC-SHA256(secret, host_label)[0..4]       # 4-byte fixed host digest
plain       = sid (4B) || host_id (4B)                    # sid = 0x00000000 for Guest/public tokens
mac_tag     = HMAC-SHA256(secret, plain)[0..10]           # 10 bytes over fixed plain (not variable host_label)
masked_body = plain XOR HMAC-SHA256(secret, "mask" || mac_tag)[0..8]

output      = <visual_prefix><encode(masked_body || mac_tag)>
```

- `visual_prefix`: Derived from `(unit, role)` — e.g., `glpat-`, `hvs.`, `sk_live_`, or empty string.
- `encode`: Base64URL or Hex matching the target service family's character set and length profile.
- **O(1) Verification & `stray` Attribution**: Any host extracts `mac_tag`, unmasks `plain = (sid, host_id)`, verifies `HMAC(secret, plain)[0..10] === mac_tag` with `timingSafeEqual`, and compares `host_id === HMAC(secret, current_host_label)[0..4]`. A match is a valid host credential; a mismatch is a cryptographically verified cross-host `stray` token attributed directly to `plain.sid`.

### 5.2 Dual-Mode Routing (`HOST_MODE`)

| Mode | Inbound Match | Resolved `(label, path)` | Generated Link Format |
|---|---|---|---|
| `wildcard` | `Host: vault-eu-1a2b3c.example.com` | `label=vault-eu-1a2b3c`, `path=/v1/secrets` | `https://vault-eu-1a2b3c.example.com/v1/secrets` |
| `path` | `Host: <VPS_IP>` + `GET /h/vault-eu-1a2b3c/v1/secrets` (configurable `PATH_PREFIX`, default `/h`) | `label=vault-eu-1a2b3c`, `path=/v1/secrets` | `http(s)://<public_host>/<PATH_PREFIX>/vault-eu-1a2b3c/v1/secrets` |
| `auto` (default) | Detects wildcard subdomain vs bare-IP/path prefix per request | Preserves same-origin mode in generated links so IP-only visitors never receive unresolvable subdomains | Adaptive |

- Dynamic hostnames `<role>-<unit>-<6hex>` include a 3-hex HMAC checksum suffix; guessed hostnames fail verification and return `404`.
- **`path`-Mode Cookie Isolation**: Because all virtual hosts share one bare-IP origin in `path` mode, cookies **must** be scoped to `Path=<PATH_PREFIX>/<label>/` (never `Path=/`) so heterogeneous cookies from 8 services never bleed together; all page/asset links must flow through `world.url(label, subPath)`.

### 5.3 MCP Streamable HTTP (`2025-06-18`) Core Subset (`POST /mcp`)

Plans compatibility with a **core subset of MCP Streamable HTTP (`2025-06-18`)** (interoperability validated against standard clients):

- `initialize`: Captures `params.clientInfo.{name, version}` and negotiates `protocolVersion` in JSON-RPC `params`/`result`; subsequent HTTP requests validate the client's **`MCP-Protocol-Version`** header (returning HTTP **`400`** for unsupported versions); accepts `Accept: application/json, text/event-stream`; returns **`Mcp-Session-Id`** bound to `sid` (expired/unknown sessions return `404` prompting re-initialization) plus `serverInfo` & `capabilities: { tools: {}, resources: {} }`.
- **`Origin` Policy**: **`MCP_ENFORCE_ORIGIN=1` by default** (spec-compliant with `2025-06-18`: non-browser clients omitting `Origin` pass normally; invalid `Origin` headers are rejected); set `0` only for non-standard browser lab probing.
- `notifications/initialized` (and all id-less notifications): Returns **`202 Accepted` with an empty body**.
- `tools/list` & `tools/call`: Serves 4 realistic ops tools returning deterministic maze URLs & watermarked tokens bound to `sid`.
- `GET /mcp` returns **`405 Method Not Allowed`**; JSON-RPC errors return `-32600` (Invalid Request), `-32601` (Method not found), and `-32602` (Invalid params).

### 5.4 Directory Split, Storage & Dashboard Contracts

```text
data/
├── private/          # 0700, 10001:10001 (secret, dashboard-token, epoch, manifest.json)
├── events/           # 0700, 10001:10001 (events.jsonl shards, 150 MB cap)
├── capture/          # 0700, 10001:10001 (opt-in best-effort capture, 500 MB / 7d TTL)
├── state/            # 0700, 10001:10001 (state.json snapshot, < 5 MB)
├── archives/         # 0700, 10001:10001 (reset.sh archives, max 2 / 200 MB)
└── alerts/           # 2750 (SGID), 10001:10002 (alerts.jsonl & .1 explicit 0640, 10 MB cap)
shipper-state/        # 0700, 10002:10002 (checkpoint.json)
```

> **SGID Group Inheritance & Per-Record Limits**: `data/alerts/` uses SGID (`chmod 2750`) so `agenttrap` (UID `10001`) creates and rotates `alerts.jsonl` / `alerts.jsonl.1` with group `10002` and explicit mode `0640`, keeping them readable (never writable) by `alert-shipper` (UID `10002`). Single-record size and backpressure caps are frozen in `src/config.js` (`maxUaLen=512`, `maxPathLen=1024`, `maxMcpArgBytes=16384`, `maxMcpDepth=8`, `maxJsonlLineBytes=16384`, `maxLogQueueBytes=4MB`, `maxAlertBytes=4096`).

- `data/events/events.jsonl` (150 MB cap, **strict field allowlist** — excludes raw `Cookie`, `Authorization`, and bodies by default):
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
- `data/capture/YYYY-MM-DD.jsonl` (opt-in, 500 MB cap / **7-day max TTL**): Headers, query, first 8 KB body (UTF-8 boundary-safe), and malformed packets, passed through a **best-effort redactor** shared across logs, UI, and alerts (replacing known password fields, PANs, IBANs, PEM keys, foreign tokens, and email local parts with `[REDACTED:<hmac8>]`). Regex matching cannot guarantee detection of arbitrary unknown PII, so full capture remains off by default.
- `data/alerts/alerts.jsonl` (10 MB cap, 2 rotated shards): Deduplicated bilingual high-signal events (`ai_agent_inferred`, `mcp_tool_invoked`, `cross_ip_pivot`, `ssrf_metadata_hit`, `puzzle_solved`) carrying a unique **`event_id`**. Delivery is **`At-Least-Once`** within the 10 MB retention window: `alert-shipper` (**UID `10002`**) mounts **only `./data/alerts:/app/alerts:ro`**, checkpoints `{ inode, offset }` in `./shipper-state/checkpoint.json`, retries with backoff, supports receiver-side deduplication via `event_id`, and exposes `queue_lag` & `dropped_alerts`.
- Dashboard REST (exposed strictly on host loopback `127.0.0.1:9091` via Nginx): `GET /api/overview`, `GET /api/sessions/:sid`, `GET /api/map/:sid`, `GET /api/learned`, `POST /login`, `POST /logout`, `POST /api/runs`, `POST /api/lang`.

### 5.5 Unified Environment Variables Reference

> **Auto-Persisted State**: On first boot, AgentTrap generates a 32-byte `data/private/secret` (`0600`), persists `data/private/epoch` (`0600`) when `TRAP_EPOCH` is unset, and stores the salted `scrypt` hash of the dashboard token in `data/private/dashboard-token` (`0600`).

| Variable | Type | Default | Allowed Values / Notes |
|---|---|---|---|
| `HOST_MODE` | enum | `auto` | `auto` \| `wildcard` \| `path` |
| `TRAP_DOMAIN` | string | `""` | Root wildcard domain (e.g., `example.com`); empty for bare-IP mode |
| `PATH_PREFIX` | string | `/h` | Virtual-host prefix in `path` mode |
| `TRAP_PROFILE` | enum | `freight` | `freight` (cross-border logistics) \| `banking` (bilingual cross-border commercial bank UAT/clearing) |
| `TRAP_LANG` | enum | `en` | `en` \| `zh-CN` \| `bilingual` (fixed enterprise language; ignores attacker headers) |
| `TRAP_EPOCH` | date | auto-persisted | `YYYY-MM-DD`; defaults to `data/private/epoch` |
| `TRAP_MAX_ACTIVE` | int | `150` | Global HTTP concurrency hard cap |
| `TRAP_RATE` | int | `25` | Per-client token-bucket rate (req/s) |
| `TRAP_BURST` | int | `80` | Per-client token-bucket burst |
| `TRAP_CAPTURE` | bool | `0` | `0` \| `1`; enables 500 MB / 7-day TTL best-effort redacted capture |
| `TRAP_EDGE_SECRET` | string | required (proxied) | Shared secret for `X-Trap-Edge` header before trusting `X-Real-IP` |
| `MCP_ENFORCE_ORIGIN` | bool | `1` | `1` (default, `2025-06-18` compliant) rejects invalid `Origin` (omitted `Origin` passes); `0` logs only |
| `ENABLE_SSH_TARPIT` | bool | `0` | `0` \| `1`; enables `:2222` SSH slow-banner tarpit |
| `MAX_SSH_CONNS` | int | `64` | Hard concurrency cap for SSH tarpit |
| `ENABLE_REDIS_BAIT` | bool | `0` | `0` \| `1`; enables `:63790` Redis RESP bait |
| `MAX_REDIS_CONNS` | int | `32` | Hard concurrency cap for Redis bait |
| `DASH_BIND` | string | `127.0.0.1` | `127.0.0.1` for `systemd`; `0.0.0.0` inside Docker `trap_internal` |
| `DASH_LANG` | enum | `auto` | `auto` \| `en` \| `zh-CN` |
| `DASH_SECURE_COOKIE` | enum | `auto` | `auto` \| `1` \| `0` (loopback `__Host-` + `Secure` handling) |
| `ALERT_LANG` | enum | follows `DASH_LANG` | `en` \| `zh-CN` |
| `ALERT_WEBHOOK_URL` | string | `""` | `https://` only; used strictly by `alert-shipper` |

---

## 6. Security Architecture & Threat Model (Layered Isolation + Hardened UI)

Actual isolation guarantees depend on deployment-host configuration and must be verified per environment across IPv4, IPv6, DNS, and host-bridge reachability.

### 6.1 Threat Model & Mitigations

| Threat | Impact | Architectural Mitigation |
|---|---|---|
| **T1: Runtime RCE -> Outbound / Host-Bridge Pivot** | Compromised honeypot probes internet, LAN, or host services | 1. **Layered Network Isolation**:<br> - *Public egress*: `trap_internal` (`internal: true`, no default route; `systemd` uses `IPAddressDeny=any`);<br> - *Host-bridge access*: block `trap_internal` subnet -> host services via host firewall (and evaluate Docker `com.docker.network.bridge.gateway_mode_ipv4: isolated` where supported);<br> - *Inter-container*: no `public_edge` attachment.<br>2. No `child_process`, `eval`, or `Function()`; 0 runtime npm dependencies. |
| **T2: Container Escape / Alert-Sidecar Over-Read** | File tampering or outbound-capable alerter reading `secret` / raw captures | 1. `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, `pids_limit: 64`, no `docker.sock`, no `privileged`;<br>2. **Directory & UID separation**: `agenttrap` (`10001`) owns `private/`, `events/`, `capture/`, `state/`; `alert-shipper` runs as **separate UID `10002`** mounting **only `./data/alerts:/app/alerts:ro`**. |
| **T3: 1C/1G/15G DoS (OOM / Disk Exhaustion)** | VPS freeze / SSH lockout | `--max-old-space-size=256`, `mem_limit: 384m`, `memswap_limit: 512m`, 1–4 GB host swap (`vm.swappiness=10`), HTTP/TCP concurrency & rate limits, 64 KB body cap, Docker log rotation, 150 MB / 10 MB / 500 MB / 200 MB hard caps. |
| **T4: Dashboard CSRF / XSS / Brute-Force / DNS Rebinding** | Unauthorized telemetry access or operator browser compromise | Enforced via Section 6.3 Web Security Baseline. |
| **T5: Webhook SSRF / DNS Rebinding (TOCTOU)** | Probing internal/IPv6 ranges or cloud metadata via DNS rebinding | `alert-shipper` (UID `10002`) enforces `https://`, disables redirects, uses `node:https` (`https.request`) with a **single-resolution custom `lookup` callback** reusing the validated IP (preserving TLS SNI), rejects IPv4/IPv6 reserved ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:*`), and applies unified redaction. |
| **T6: Third-Party PII / Credential Exposure** | Stolen credentials or unknown PII retained in logs | Default allowlist excludes raw `Cookie`/`Authorization`/bodies; opt-in `TRAP_CAPTURE=1` uses best-effort redaction with **7-day TTL**. |

### 6.2 Layered-Isolation Topology (Docker Compose Primary)

```yaml
# Design sketch (implemented in deploy/docker-compose.yml)
networks:
  public_edge:
    driver: bridge
  trap_internal:
    driver: bridge
    internal: true            # No default gateway; pair with host firewall against host-bridge access
    # Evaluate on supported Docker versions:
    # driver_opts:
    #   com.docker.network.bridge.gateway_mode_ipv4: isolated

services:
  nginx:
    image: nginx:alpine
    # Override entrypoint (not command) so /docker-entrypoint.sh never writes on read_only rootfs
    entrypoint: ["nginx", "-g", "daemon off;"]
    read_only: true
    cap_drop: ["ALL"]
    cap_add: ["NET_BIND_SERVICE", "CHOWN", "SETGID", "SETUID"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 64m
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    ports:
      - "80:80"
      - "443:443"             # Bare-IP HTTP-only mode uses nginx.http-only.conf without 443
      - "127.0.0.1:9091:9091" # Optional :2222/:63790 live in deploy/docker-compose.tcp.yml
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
    networks: [public_edge, trap_internal]
    tmpfs: ["/var/cache/nginx:size=16m", "/var/run:size=4m"]

  agenttrap:
    build: ..
    image: agenttrap:local
    user: "10001:10001"       # Host pre-creates split directories per Section 5.4 (alerts/ SGID 2750)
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

- **Required `nginx.conf` Directives**: (1) Dashboard `:9091` MUST forward `proxy_set_header Host $http_host;` and `X-Forwarded-Proto $scheme;` (otherwise Nginx rewrites `Host` to `agenttrap:9091`, failing the allowlist with `403`); (2) HTTP trap unconditionally overwrites `X-Real-IP $remote_addr` and injects `X-Trap-Edge "<TRAP_EDGE_SECRET>"`; (3) TCP `stream` enables `proxy_protocol on;` with per-IP/total `limit_conn`.
- **Native `systemd` Alternative (~70–90 MB stack)**: Keep `DASH_BIND=127.0.0.1`, `ProtectSystem=strict`, `ReadWritePaths=/opt/agenttrap/data`, `CapabilityBoundingSet=`, `NoNewPrivileges=true`, `IPAddressDeny=any`, `IPAddressAllow=localhost`, `MemoryMax=512M`, `SystemCallFilter=@system-service`.

### 6.3 Dashboard Web Security Baseline

1. **Authentication & Session Lifecycle**:
   - No hardcoded secrets; CSPRNG `crypto.randomBytes(24)` token printed once to TTY and stored in `data/private/dashboard-token` (`0600`) as salted `scrypt` hash; verified via `timingSafeEqual`.
   - Login rate-limiting (5 failed attempts -> 5-minute `429` lockout); credentials are never logged.
   - Sessions expire after 24h idle / 7d max; the cookie HMAC key incorporates the random salt/generation inside `data/private/dashboard-token`, and `access.js` checks `mtimeMs` (1s cache or `fs.watch`) so running `scripts/token.js` in a separate process **immediately invalidates all existing sessions**.
   - Cookies use `HttpOnly; SameSite=Strict; Path=/`, upgrading to `__Host-` + `Secure` over HTTPS.
     - `TODO(security)`: When accessed over plain `http://127.0.0.1:9091` via an SSH port-forward tunnel, `Secure`/`__Host-` is conditioned on `X-Forwarded-Proto: https` or `DASH_SECURE_COOKIE` (strictly restricted to loopback).
     - `TODO(security)`: OAuth2/OIDC and MFA are deferred because this is a single-operator loopback-only console accessed via SSH tunnel.
2. **CSRF & DNS Rebinding Protection**:
   - Strict `Host` allowlist (`^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$`); mismatches return `403`.
   - All `POST` routes (`/login`, `/logout`, `/api/runs`, `/api/lang`) enforce Double-Submit + Synchronizer CSRF tokens (`timingSafeEqual`), matching `Origin`, and `Content-Type: application/json`.
   - **Pre-Session Login CSRF Bootstrap (strict CSP, zero `unsafe-inline`)**: `GET /login` issues a pre-login `HttpOnly` random `nonce` cookie and embeds `HMAC(secret, nonce)` inside `<meta name="csrf-token">`, which external `login.js` attaches to `POST /login`; session ID and CSRF token rotate immediately upon login.
3. **Strict HTTP Security Headers & Method Allowlist**:
   - Allow only `GET`, `HEAD`, `POST`.
   - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` (zero `unsafe-inline` / `unsafe-eval`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cache-Control: no-store`.
4. **Zero-XSS DOM Rendering & Masking**:
   - Strictly prohibit `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`; build all UI & SVG topology nodes via `createElement` / `createElementNS` / `textContent` / `replaceChildren()`, use native `<dialog>` instead of `alert()`/`confirm()`, and mask sensitive captured fragments in UI labels.

---

## 7. Deployment Runbook & Verification / Security Verification Plan

### 7.1 VPS Setup Summary

1. **`setup-vps.sh` Order**: Check existing swap (`swapon --show`) — **reuse existing swap if `>= 1 GB` (e.g., 4 GB Swap already present, skipping `/swapfile` creation)**, otherwise create 1 GB swap; set `vm.swappiness=10`; create split directories (`data/{private,events,capture,state,archives}` owned `10001:10001` `0700`, `data/alerts` owned `10001:10002` **`2750` SGID**, `shipper-state` owned `10002:10002` `0700`); configure UFW (`22/tcp`, `80/tcp`, `443/tcp`, deny `9091/tcp`) and remember Docker published ports can bypass UFW INPUT chains, so base Compose publishes only required ports and `iptables INPUT` / `DOCKER-USER` blocks `br-agenttrap` -> host-bridge ports.
2. Set `HOST_MODE=auto` (Cloudflare DNS-only wildcard `*.domain` with read-only `/etc/letsencrypt` mount & reload hook `docker compose exec nginx nginx -s reload`, **or** bare-IP HTTP-only `nginx.conf` without TLS certs for `/h/<label>/...`), `TRAP_LANG=en|zh-CN|bilingual`, `DASH_LANG=auto|en|zh-CN`.
3. Run `docker compose up -d --build`, initialize token via `docker compose exec agenttrap node scripts/token.js`, and access dashboard via `ssh -N -L 9091:127.0.0.1:9091 user@vps-ip`.

### 7.2 Verification & Security Verification Plan

All automated test servers **must bind strictly to `127.0.0.1`** (never `0.0.0.0`):

1. **4-Tier Determinism Tests (Injectable `clock()`)**: Verify byte-identical base entities & immutable historical records under pinned `clock()`; advance `clock()` across day/month/year boundaries, leap year, DST, clock rollback, restarts, and schema-version checks; confirm invariants hold and rotating `secret` regenerates the maze.
   - End-to-end chain in both `wildcard` and `path` modes: `/AGENTS.md` → `POST /mcp` → watermarked token → derived `vault`/`git`/`/handover/` → operator correlation.
   - Verify control-plane `i18n.js` (`en` / `zh-CN` switching, `Intl` formatting, bilingual `alerts.jsonl`) and trap-plane `TRAP_LANG=en|zh-CN|bilingual` (English JSON keys preserved).
   - Verify auto-counted registry fingerprints (30+ entries), Observed/Inferred/`risk_score` decoupling, exempt-session bypass, cross-host `stray` token verification & masking indistinguishability, MCP `202` on notifications + `Mcp-Session-Id` + `MCP-Protocol-Version` + telemetry-only anomalous `Origin` (`MCP_ENFORCE_ORIGIN=1` to reject) + `405` on GET + `-32600/-32601/-32602`, and `:2222` / `:63790` PROXY Protocol IP preservation & TCP connection caps on `127.0.0.1`.
2. **Tiered 19-Check Anti-Tell Audit**: Run `node scripts/audit.js` across `wildcard`/`path` and `en`/`zh-CN`/`bilingual` combinations; require **`0 Critical Errors`** (all `Error` checks pass) and review `Warning` distribution reports.
3. **1C/1G/15G Stress, Cold-Start & 24h Soak Benchmarks (Targets Pending Measurement)**: Run `scripts/sim.js` (200 concurrent burst + 10,000 crawl requests) and a **>= 24-hour soak test**, recording hardware, data size, and duration; track RSS (target < 150 MB live & during streaming cold-start replay of ~150 MB `events.jsonl`), **Event Loop lag, GC pause duration, and open FD count**; verify disk caps across `events/` (150 MB), `alerts/` (10 MB / 2 shards), `capture/` (500 MB / 7d TTL), and `archives/` (2 bundles / 200 MB).
4. **Layered Security Verification**:
   - Probe **IPv4, IPv6, DNS, public internet, host-bridge gateway**, and sibling containers from inside `agenttrap`; confirm public egress & host-bridge access fail (`ENETUNREACH` / `ECONNREFUSED` / timeout).
   - Confirm non-root UID `10001`, read-only rootfs (`EROFS`), empty capabilities inside `agenttrap`, and confirm **`alert-shipper` (UID `10002`) cannot read `private/secret`, `dashboard-token`, `events/`, `capture/`, or `state/`**.
   - Confirm default `TRAP_CAPTURE=0` excludes raw `Cookie`/`Authorization`/bodies from `events.jsonl`; confirm `TRAP_CAPTURE=1` best-effort redacts simulated PANs, private keys, and foreign Bearer tokens; verify **At-Least-Once** delivery (`event_id`, checkpoint resume, truncation reset, `dropped_alerts`), and single-resolution `lookup` rejection of IPv4/IPv6 reserved IPs & DNS rebinding.
   - Confirm Docker Compose `DASH_BIND=0.0.0.0` + Nginx `Host $http_host` forwarding works strictly on `127.0.0.1:9091`, rejects bad `Host` (`403`), enforces `GET /login` pre-session CSRF bootstrap (`403` on missing/invalid CSRF or `Origin`), immediately revokes sessions when `scripts/token.js` rotates credentials cross-process, locks brute-force logins (`429`), enforces full CSP/security headers, and safely renders `<img src=x onerror=alert(1)>` payloads as escaped text across both `en` and `zh-CN` UI states.

---

## 8. Security-First Phased Implementation Roadmap

| Phase | Target Modules | Exit Criteria |
|---|---|---|
| **Phase 0: Security Boundaries, Isolation & Harness** | Split directory perms, Compose & host-bridge firewall baseline, allowlisted logging, injectable `clock()` harness | Layered isolation (incl. host-bridge) and UID `10001`/`10002` read-boundary tests pass |
| **Phase 1: Deterministic Core, `freight` MVP & Maze** | `config.js`, `i18n.js`, `locales/*`, `world.js`, `maze.js`, `trap.js` | `freight` MVP profile (pluggable for `fintech`/`cloud`), business invariants, 8 heterogeneous roles, core `/handover/` puzzles, watermarked token codec, `HOST_MODE=auto`, and cross-time tests pass |
| **Phase 2: AI Surfaces, Fingerprints & Risk Engine** | `fingerprint.js`, `risk.js`, `surfaces.js` | Auto-counted 30+ fingerprints, Observed/Inferred/`risk_score` decoupling, bilingual `/AGENTS.md`, MCP `2025-06-18` core subset, SSRF metadata, and endless dataset verified |
| **Phase 3: Protocol Tarpits, Telemetry & Isolated Alerts** | `protocols.js`, `telemetry.js`, `alerts.js`, `scripts/alert-shipper.js` | Pure `node:net` SSH & Redis + PROXY Protocol; streaming replay, Observed/Estimated split, UID `10002` At-Least-Once alerts (`event_id` + single-lookup SSRF guard) & all disk caps verified |
| **Phase 4: Hardened Bilingual UI, Audit & Benchmarks** | `access.js`, `dashboard.js`, `ui/*`, `scripts/audit.js`, `scripts/sim.js`, `deploy/*`, `test/*` | Tiered `audit.js` passes **`0 Critical Errors`**, cross-process token revocation & CSRF/CSP/XSS pass, 24h soak benchmark (RSS / Event Loop lag / GC / FD) completes; optional `fintech`/`cloud` profile expansion |

---

*This document defines the revised architecture baseline for AgentTrap. Implementation proceeds sequentially from **Phase 0** to **Phase 4**.*
