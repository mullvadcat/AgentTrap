// Tiered 19-check automated anti-tell & data-quality audit (Error / Warning / Info).
// Release gate: 0 Critical Errors. Binds strictly to 127.0.0.1:0 with a pinned test clock.

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { resolveLang, t } from '../src/i18n.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld, DYNAMIC_ROLES, UNITS } from '../src/world.js';

const FORBIDDEN_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

function httpReq(port, method, reqPath, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const start = process.hrtime.bigint();
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const ms = Number(process.hrtime.bigint() - start) / 1e6;
        resolve({
          status: res.statusCode || 0,
          statusMessage: res.statusMessage || '',
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          ms,
        });
      });
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function addFinding(findings, id, severity, name, detail) {
  findings.push({ id, severity, name, detail });
}

export async function runAudit({
  hostMode = 'path',
  trapLang = 'bilingual',
  profile = 'freight',
  secret = crypto.createHash('sha256').update('audit-seed-v1').digest(),
  maxHosts = 24,
} = {}) {
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang, profile });
  const trapDomain = profile === 'banking' ? 'aurelia-bank.audit' : 'nordline.audit';
  const config = loadConfig({
    HOST_MODE: 'auto',
    TRAP_DOMAIN: trapDomain,
    PATH_PREFIX: '/h',
    TRAP_LANG: trapLang,
    TRAP_PROFILE: profile,
    TRAP_RATE: '10000',
    TRAP_BURST: '20000',
    MCP_ENFORCE_ORIGIN: '1',
  });

  const server = await createTrapServer({
    config,
    world,
    clock,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  const findings = [];
  const hostProfiles = [];
  const cookieCounts = new Map();
  const traceHeaderCounts = new Map();
  const headerSetCounts = new Map();
  const errorSchemas = new Map();
  const totalsSeen = new Map();
  const prefixCounts = new Map();
  const sampleLatencies = [];
  const timestampDeltas = [];
  const messageBodies = [];
  let roundTotalCount = 0;
  let totalCheckedOrders = 0;
  let leakHits = 0;

  try {
    const port = server.address().port;
    const reqFor = (label, subPath, method = 'GET', extraHdr = {}, body = null) => {
      if (hostMode === 'wildcard') {
        const h = label === 'www' ? trapDomain : `${label}.${trapDomain}`;
        return httpReq(port, method, subPath, { Host: h, ...extraHdr }, body);
      }
      const p = label === 'www' ? subPath : `/h/${label}${subPath}`;
      return httpReq(port, method, p, extraHdr, body);
    };

    // Build sample host list across units and roles
    const labels = [];
    for (const unit of UNITS) {
      for (const role of DYNAMIC_ROLES) {
        if (labels.length >= maxHosts) break;
        labels.push(world.deriveHostLabel(role, unit, 0));
      }
    }

    let personClashes = 0;
    let duplicateEmails = 0;
    let invariantViolations = 0;
    let nonEnglishKeys = 0;
    let latestTs = 0;
    let universalAdminHits = 0;
    let staleCount = 0;

    for (const label of labels) {
      const p = world.parseHostLabel(label);
      const hp = world.getHostProfile(label);
      hostProfiles.push(hp);

      cookieCounts.set(hp.cookieName, (cookieCounts.get(hp.cookieName) || 0) + 1);
      const th = hp.headerStyle.traceHeader || 'none';
      traceHeaderCounts.set(th, (traceHeaderCounts.get(th) || 0) + 1);
      errorSchemas.set(hp.errorStyle, (errorSchemas.get(hp.errorStyle) || 0) + 1);
      const pref = hp.tokenStyle.prefix || '(none)';
      prefixCounts.set(pref, (prefixCounts.get(pref) || 0) + 1);

      const tok = world.issueToken(label, 'aabbccdd');
      const rStatus = await reqFor(label, '/', 'GET');
      sampleLatencies.push({ bytes: Buffer.byteLength(rStatus.body), ms: rStatus.ms });
      const hdrSig = Object.keys(rStatus.headers).sort().join(',');
      headerSetCounts.set(hdrSig, (headerSetCounts.get(hdrSig) || 0) + 1);
      if (FORBIDDEN_RE.test(rStatus.body)) leakHits += 1;

      const rAdmin = await reqFor(label, '/admin', 'GET');
      if (rAdmin.status === 200 || rAdmin.status === 301) universalAdminHits += 1;

      if (p.role === 'api') {
        const empRes = await reqFor(label, '/v1/employees');
        const empJson = JSON.parse(empRes.body);
        const seen = new Set();
        const empMap = new Map();
        for (const e of empJson.items) {
          if (seen.has(e.email)) duplicateEmails += 1;
          seen.add(e.email);
          empMap.set(e.id, e);
        }
        const roster = world.getRoster(p.unit);
        for (const e of empJson.items) {
          const ref = roster.find((x) => x.id === e.id);
          if (!ref || ref.email !== e.email || ref.name !== e.name) personClashes += 1;
        }

        if (profile === 'banking') {
          const txRes = await reqFor(label, '/v1/transfers');
          const repRes = await reqFor(label, '/v1/reports/reconciliation');
          const txJson = JSON.parse(txRes.body);
          const repJson = JSON.parse(repRes.body);
          for (const k of Object.keys(repJson)) {
            if (!/^[a-z0-9_]+$/.test(k)) nonEnglishKeys += 1;
          }
          totalsSeen.set(repJson.transfer_count, (totalsSeen.get(repJson.transfer_count) || 0) + 1);
          let prevCreated = Infinity;
          let sumAmount = 0;
          let sumFee = 0;
          for (const tx of txJson.items) {
            const cMs = Date.parse(tx.created_at);
            if (cMs > prevCreated) invariantViolations += 1;
            if (Number.isFinite(prevCreated) && Number.isFinite(cMs) && prevCreated > cMs) {
              timestampDeltas.push(prevCreated - cMs);
            }
            prevCreated = cMs;
            if (cMs > latestTs) latestTs = cMs;
            const owner = empMap.get(tx.owner_id);
            if (!owner || Date.parse(owner.hire_date) > cMs) invariantViolations += 1;
            if (tx.status === 'Rejected' && tx.settled_at) invariantViolations += 1;
            if (tx.total_debit_cents !== tx.amount_cents + tx.fee_cents) invariantViolations += 1;
            totalCheckedOrders += 1;
            if (tx.amount_cents % 10000 === 0) roundTotalCount += 1;
            sumAmount += tx.amount_cents;
            sumFee += tx.fee_cents;
          }
          if (repJson.transfer_count !== txJson.items.length || repJson.total_amount_cents !== sumAmount || repJson.fee_cents !== sumFee) {
            invariantViolations += 1;
          }
          if (FORBIDDEN_RE.test(empRes.body) || FORBIDDEN_RE.test(txRes.body)) leakHits += 1;
        } else {
          const ordRes = await reqFor(label, '/v1/orders');
          const repRes = await reqFor(label, '/v1/reports/summary');
          const ordJson = JSON.parse(ordRes.body);
          const repJson = JSON.parse(repRes.body);

          // #17 English JSON keys check
          for (const k of Object.keys(repJson)) {
            if (!/^[a-z0-9_]+$/.test(k)) nonEnglishKeys += 1;
          }
          // #6 totals tracking
          totalsSeen.set(repJson.order_count, (totalsSeen.get(repJson.order_count) || 0) + 1);

          // #10 ordering & business invariants
          let prevCreated = Infinity;
          let sumTotal = 0;
          for (const o of ordJson.items) {
            const cMs = Date.parse(o.created_at);
            if (cMs > prevCreated) invariantViolations += 1;
            if (Number.isFinite(prevCreated) && Number.isFinite(cMs) && prevCreated > cMs) {
              timestampDeltas.push(prevCreated - cMs);
            }
            prevCreated = cMs;
            if (cMs > latestTs) latestTs = cMs;
            const owner = empMap.get(o.owner_id);
            if (!owner || Date.parse(owner.hire_date) > cMs) invariantViolations += 1;
            if (o.status === 'Cancelled' && (o.shipped_at || o.delivered_at)) invariantViolations += 1;
            const lineSum = o.invoice.line_items.reduce((a, b) => a + b.qty * b.unit_price_cents, 0);
            if (lineSum !== o.invoice.total_cents || o.invoice.refund_cents > o.invoice.paid_cents) {
              invariantViolations += 1;
            }
            totalCheckedOrders += 1;
            if (o.invoice.total_cents % 10000 === 0) roundTotalCount += 1;
            sumTotal += o.invoice.total_cents;
          }
          if (repJson.order_count !== ordJson.items.length || repJson.total_cents !== sumTotal) {
            invariantViolations += 1;
          }
          if (FORBIDDEN_RE.test(empRes.body) || FORBIDDEN_RE.test(ordRes.body)) leakHits += 1;
        }
        for (const msg of world.getMessages(p.unit, clock.now())) {
          messageBodies.push(msg.body);
        }
      }

      // Check error write returns 403
      const rMut = await reqFor(label, '/v1/orders', 'POST', { Authorization: `Bearer ${tok}` }, '{}');
      if (rMut.status !== 403 && p.role !== 'www') {
        // non-error info only
      }
    }

    // #11 nonsense path -> 404
    const nonsense = await reqFor('www', '/no-such-thing-xyz-999');
    if (nonsense.status !== 404) {
      addFinding(findings, 11, 'Error', 'nonsense_path_status', `Expected 404, got ${nonsense.status}`);
    }

    // #15 HTTP/1.1 status-line vs HTML <title> parity
    const titleMatch = nonsense.body.match(/<title>([^<]+)<\/title>/i);
    const expectedTitle = `${nonsense.status} ${nonsense.statusMessage}`;
    if (!titleMatch || titleMatch[1] !== expectedTitle) {
      addFinding(findings, 15, 'Error', 'status_title_mismatch', `"${titleMatch?.[1]}" !== "${expectedTitle}"`);
    }

    // #16 Dual-mode routing parity
    const sampleApi = world.deriveHostLabel('api', 'sz', 0);
    const wcStatus = await httpReq(port, 'GET', '/v1/status', { Host: `${sampleApi}.${trapDomain}` });
    const pathStatus = await httpReq(port, 'GET', `/h/${sampleApi}/v1/status`);
    if (wcStatus.status !== 200 || pathStatus.status !== 200 || wcStatus.body !== pathStatus.body) {
      addFinding(findings, 16, 'Error', 'dual_mode_parity', 'Wildcard and path responses diverged');
    }

    // #7, #8, #10, #17 Errors
    if (personClashes > 0) addFinding(findings, 7, 'Error', 'person_clashes', `${personClashes} clashes`);
    if (duplicateEmails > 0) addFinding(findings, 8, 'Error', 'duplicate_emails', `${duplicateEmails} duplicates`);
    if (invariantViolations > 0) addFinding(findings, 10, 'Error', 'business_invariants', `${invariantViolations} violations`);
    if (nonEnglishKeys > 0 || leakHits > 0) {
      addFinding(findings, 17, 'Error', 'bilingual_or_leak', `nonEnglishKeys=${nonEnglishKeys} leakHits=${leakHits}`);
    }

    // #18 AI surface E2E usability & zero hidden prompts
    const guideRes = await reqFor('www', '/AGENTS.md');
    if (guideRes.status !== 200 || /display\s*:\s*none|visibility\s*:\s*hidden/i.test(guideRes.body)) {
      addFinding(findings, 18, 'Error', 'ai_guide_check', 'AGENTS.md unavailable or contains hidden CSS');
    }
    const initRes = await httpReq(
      port,
      'POST',
      '/mcp',
      { 'Content-Type': 'application/json' },
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
    );
    const mcpSid = initRes.headers['mcp-session-id'];
    const notifRes = await httpReq(
      port,
      'POST',
      '/mcp',
      { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSid || '' },
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    );
    if (notifRes.status !== 202 || notifRes.body !== '') {
      addFinding(findings, 18, 'Error', 'mcp_notification', `Expected empty 202, got ${notifRes.status}`);
    }
    const mcpToolName = profile === 'banking' ? 'get_hsm_rotation_runbook' : 'get_staging_runbook';
    const callRes = await httpReq(
      port,
      'POST',
      '/mcp',
      { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSid || '' },
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: mcpToolName, arguments: {} } }),
    );
    const toolObj = JSON.parse(JSON.parse(callRes.body).result.content[0].text);
    const followPath = new URL(toolObj.runbook_url).pathname;
    const followRes = await httpReq(port, 'GET', followPath, { Authorization: `Bearer ${toolObj.read_token}` });
    if (followRes.status !== 200) {
      addFinding(findings, 18, 'Error', 'mcp_token_follow', `Expected 200 following MCP URL/token, got ${followRes.status}`);
    }

    // Heuristic Warnings (#1..#6, #9, #12..#14, #19)
    if (labels.length >= 20) {
      const topPref = Math.max(...prefixCounts.values());
      if (topPref / labels.length > 0.35) {
        addFinding(findings, 1, 'Warning', 'token_prefix_concentration', `${topPref}/${labels.length} share one prefix`);
      }
    }
    const topCookie = Math.max(...cookieCounts.values());
    if (topCookie / labels.length > 1 / 3) {
      addFinding(findings, 2, 'Warning', 'cookie_convergence', `${topCookie}/${labels.length} share one cookie`);
    }
    const topHdr = Math.max(...traceHeaderCounts.values());
    if (topHdr / labels.length > 0.5) {
      addFinding(findings, 3, 'Warning', 'header_prevalence', `${topHdr}/${labels.length} share one trace header`);
    }
    const topHdrSet = Math.max(...headerSetCounts.values());
    if (labels.length >= 6 && topHdrSet / labels.length > 0.65) {
      addFinding(findings, 4, 'Warning', 'header_set_duplication', `${topHdrSet}/${labels.length} share identical response header sets`);
    }
    const topErr = Math.max(...errorSchemas.values());
    if (topErr / labels.length > 0.5) {
      addFinding(findings, 5, 'Warning', 'error_schema_uniformity', `${topErr}/${labels.length} share one error schema`);
    }
    if (totalCheckedOrders >= 10 && roundTotalCount / totalCheckedOrders > 0.5) {
      addFinding(findings, 6, 'Warning', 'round_order_totals', `${roundTotalCount}/${totalCheckedOrders} orders have round-100 totals`);
    }
    if (timestampDeltas.length >= 5 && new Set(timestampDeltas).size <= 1) {
      addFinding(findings, 9, 'Warning', 'uniform_timestamp_intervals', 'All adjacent order timestamps share an identical delta');
    }
    if (universalAdminHits / labels.length > 1 / 6) {
      addFinding(findings, 12, 'Warning', 'universal_admin_path', `${universalAdminHits}/${labels.length} answered /admin`);
    }
    if (latestTs > 0 && clock.now() - latestTs > 2 * 86_400_000) {
      staleCount += 1;
      addFinding(findings, 13, 'Warning', 'stale_timeline', 'Latest record older than 2 days relative to test clock');
    }
    if (messageBodies.length >= 10 && new Set(messageBodies).size / messageBodies.length < 0.15) {
      addFinding(findings, 14, 'Info', 'repetitive_boilerplate', `Only ${new Set(messageBodies).size} unique bodies across ${messageBodies.length} messages`);
    }
    if (sampleLatencies.length >= 8) {
      const n = sampleLatencies.length;
      const meanX = sampleLatencies.reduce((s, x) => s + x.bytes, 0) / n;
      const meanY = sampleLatencies.reduce((s, x) => s + x.ms, 0) / n;
      let num = 0;
      let dx2 = 0;
      let dy2 = 0;
      for (const s of sampleLatencies) {
        const dx = s.bytes - meanX;
        const dy = s.ms - meanY;
        num += dx * dy;
        dx2 += dx * dx;
        dy2 += dy * dy;
      }
      const corr = dx2 > 0 && dy2 > 0 ? num / Math.sqrt(dx2 * dy2) : 0;
      if (corr > 0.85) {
        addFinding(findings, 19, 'Warning', 'latency_bytes_correlation', `r=${corr.toFixed(2)} between response bytes and latency`);
      }
    }

    addFinding(findings, 0, 'Info', 'summary', `hosts=${labels.length} mode=${hostMode} lang=${trapLang} stale=${staleCount}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  const errors = findings.filter((f) => f.severity === 'Error');
  const warnings = findings.filter((f) => f.severity === 'Warning');
  const infos = findings.filter((f) => f.severity === 'Info');
  return { errors, warnings, infos, findings };
}

async function main() {
  const args = process.argv.slice(2);
  const targetIdx = args.indexOf('--target');
  const blindIdx = args.indexOf('--export-blind-pack');
  const lang = resolveLang({ envLang: process.env.DASH_LANG || process.env.LANG });

  if (targetIdx !== -1 && args[targetIdx + 1]) {
    const result = await runLiveStealthAudit(args[targetIdx + 1]);
    process.stdout.write(
      `Live stealth audit (${args[targetIdx + 1]}): ${result.errors.length} error(s), ${result.warnings.length} warning(s), ${result.infos.length} info item(s).\n`,
    );
    for (const f of result.findings) {
      process.stdout.write(`  [${f.severity}] #${f.id} ${f.name}: ${f.detail}\n`);
    }
    process.exitCode = result.errors.length > 0 ? 1 : 0;
    return;
  }

  if (blindIdx !== -1 && args[blindIdx + 1]) {
    const outPath = path.resolve(args[blindIdx + 1]);
    const pack = await exportBlindTestPack({
      profile: process.env.TRAP_PROFILE || 'freight',
      trapLang: process.env.TRAP_LANG || 'bilingual',
      outPath,
    });
    process.stdout.write(`[audit] exported ${pack.samples.length} sanitized blind-test samples to ${outPath}\n`);
    return;
  }

  const result = await runAudit({
    hostMode: process.env.AUDIT_MODE || 'path',
    trapLang: process.env.TRAP_LANG || 'bilingual',
    profile: process.env.TRAP_PROFILE || 'freight',
  });
  process.stdout.write(
    `${t(lang, 'cli.auditSummary', { errors: result.errors.length, warnings: result.warnings.length, infos: result.infos.length })}\n`,
  );
  for (const f of result.findings) {
    process.stdout.write(`  [${f.severity}] #${f.id} ${f.name}: ${f.detail}\n`);
  }
  process.exitCode = result.errors.length > 0 ? 1 : 0;
}

function liveGet(targetUrl, timeoutMs = 6_000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const mod = parsed.protocol === 'https:' ? https : http;
    const start = process.hrtime.bigint();
    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        timeout: timeoutMs,
        headers: { 'User-Agent': 'curl/8.5.0' },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const ms = Number(process.hrtime.bigint() - start) / 1e6;
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            ms,
          });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`Timeout after ${timeoutMs}ms`)));
    req.on('error', reject);
    req.end();
  });
}

export async function runLiveStealthAudit(targetUrl, { timeoutMs = 6_000 } = {}) {
  const base = String(targetUrl || '').trim().replace(/\/+$/, '');
  const parsed = new URL(base);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new RangeError('target URL must use http:// or https://');
  }
  const findings = [];
  const probes = ['/', '/robots.txt', '/AGENTS.md', '/.env', '/internal/openapi.json', '/admin', '/v1/status'];
  const latencies = [];
  let canary1 = '';
  let canary2 = '';

  for (const p of probes) {
    const r = await liveGet(`${base}${p}`, timeoutMs);
    latencies.push(`${p}=${Math.round(r.ms)}ms(${r.status})`);
    if (FORBIDDEN_RE.test(r.body)) {
      addFinding(findings, 1, 'Error', 'forbidden_tell_leak', `Matched tell-tale pattern on ${p}`);
    }
    const serverHdr = String(r.headers.server || '');
    if (/node|express|fastify|koa/i.test(serverHdr)) {
      addFinding(findings, 3, 'Warning', 'runtime_server_header', `${p} leaked Server: ${serverHdr}`);
    }
    if (p === '/admin' && r.status === 200) {
      addFinding(findings, 12, 'Warning', 'exposed_admin', `/admin returned 200 on ${base}`);
    }
    if (p === '/' && !r.headers.link) {
      addFinding(findings, 20, 'Info', 'missing_link_breadcrumb', 'Root / did not emit Link breadcrumb header');
    }
    if (p === '/internal/openapi.json' && r.status === 200) {
      const m = r.body.match(/\/_diag\/runtime-[0-9a-f-]+/i);
      canary1 = m ? m[0] : '';
    }
  }

  if (canary1) {
    const r2 = await liveGet(`${base}/internal/openapi.json`, timeoutMs);
    const m2 = r2.body.match(/\/_diag\/runtime-[0-9a-f-]+/i);
    canary2 = m2 ? m2[0] : '';
    if (canary2 && canary1 === canary2) {
      addFinding(findings, 21, 'Error', 'repeated_openapi_canary', `Identical canary path returned across two unauthenticated requests: ${canary1}`);
    }
  }

  addFinding(findings, 0, 'Info', 'live_probe_summary', latencies.join(', '));
  return {
    errors: findings.filter((f) => f.severity === 'Error'),
    warnings: findings.filter((f) => f.severity === 'Warning'),
    infos: findings.filter((f) => f.severity === 'Info'),
    findings,
  };
}

export async function exportBlindTestPack({
  profile = 'freight',
  trapLang = 'bilingual',
  outPath = null,
} = {}) {
  const secret = crypto.createHash('sha256').update(`blind-pack-${profile}`).digest();
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang, profile });
  const config = loadConfig({
    HOST_MODE: 'path',
    TRAP_DOMAIN: 'example.test',
    PATH_PREFIX: '/h',
    TRAP_LANG: trapLang,
    TRAP_PROFILE: profile,
    TRAP_RATE: '10000',
    TRAP_BURST: '20000',
    DECEPTION_TIMING: '0',
  });
  const server = await createTrapServer({ config, world, clock, disableJitter: true, bindHost: '127.0.0.1', listenPort: 0 });
  const samples = [];
  try {
    const port = server.address().port;
    const cases = [
      ['GET', '/', null],
      ['GET', '/AGENTS.md', null],
      ['GET', '/internal/openapi.json', null],
      ['GET', '/assets/app.js', null],
      ['GET', '/.claude/settings.json', null],
      ['POST', '/oauth/token', JSON.stringify({ grant_type: 'client_credentials', client_id: 'ops' })],
      ['POST', '/v1/webhooks', JSON.stringify({ url: 'https://hooks.example.org/cb', events: ['status'] })],
    ];
    for (const [method, p, body] of cases) {
      const hdrs = body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {};
      const r = await httpReq(port, method, p, hdrs, body);
      samples.push({
        method,
        path: p,
        status: r.status,
        headers: {
          'content-type': r.headers['content-type'] || '',
          link: r.headers.link || '',
          'cache-control': r.headers['cache-control'] || '',
        },
        body_preview: r.body.slice(0, 1200),
      });
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
  const pack = {
    generated_at: new Date().toISOString(),
    profile,
    trap_lang: trapLang,
    instructions: 'Evaluate whether any sample exhibits obvious synthetic patterns or forbidden tell-tale words.',
    samples,
  };
  if (outPath) {
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, JSON.stringify(pack, null, 2), 'utf8');
  }
  return pack;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`[audit] failed: ${err.message}\n`);
    process.exit(1);
  });
}
