import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';

import { initOrRotateDashboardToken } from '../src/access.js';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createDashboardServer } from '../src/dashboard.js';
import { createMazeHandler } from '../src/maze.js';
import { initDataLayout } from '../src/storage.js';
import { createTelemetry } from '../src/telemetry.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';
import { createSafeHttpsSender } from '../scripts/alert-shipper.js';
import { runLiveStealthAudit } from '../scripts/audit.js';
import { generateLures } from '../scripts/gen-lures.js';
import { runAttackChainSim } from '../scripts/sim.js';
import os from 'node:os';

const ROOT = path.resolve(import.meta.dirname, '..');
const FORBIDDEN_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

function httpReq(port, method, reqPath, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () =>
        resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test('Phase 5A: Shadow CRUD supports POST/GET/PATCH/DELETE per sid, isolates sessions, and preserves banking 403 redlines', async () => {
  const secret = crypto.randomBytes(32);
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual', profile: 'banking' });
  const maze = createMazeHandler({ world });
  const apiEu = world.deriveHostLabel('api', 'eu', 0);
  const urlCtx = { mode: 'path', origin: 'http://127.0.0.1:8080', pathPrefix: '/h', trapDomain: '' };
  const nowMs = Date.parse('2027-01-15T12:00:00.000Z');

  // Create webhook in sidA
  const created = await maze.handleRequest({
    method: 'POST',
    subPath: '/v1/webhooks',
    headers: {},
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ url: 'https://cb.example.org/a', name: 'hook-a' })),
    hostLabel: apiEu,
    sid: 'aaaa1111',
    nowMs,
    urlCtx,
    requestSeq: 1,
  });
  assert.equal(created.status, 201);
  assert.ok(created.signals.includes('shadow_write_accepted'));
  assert.doesNotMatch(created.body, FORBIDDEN_RE);
  const item = JSON.parse(created.body);

  // Read back from sidA -> 200 with shadow_write_readback
  const readOwn = await maze.handleRequest({
    method: 'GET',
    subPath: `/v1/webhooks/${item.id}`,
    headers: {},
    query: {},
    hostLabel: apiEu,
    sid: 'aaaa1111',
    nowMs,
    urlCtx,
    requestSeq: 2,
  });
  assert.equal(readOwn.status, 200);
  assert.ok(readOwn.signals.includes('shadow_write_readback'));
  assert.equal(JSON.parse(readOwn.body).data.name, 'hook-a');

  // Read from sidB -> 404 (strict cross-session isolation)
  const readOther = await maze.handleRequest({
    method: 'GET',
    subPath: `/v1/webhooks/${item.id}`,
    headers: {},
    query: {},
    hostLabel: apiEu,
    sid: 'bbbb2222',
    nowMs,
    urlCtx,
    requestSeq: 3,
  });
  assert.equal(readOther.status, 404);

  // PATCH & DELETE in sidA
  const patched = await maze.handleRequest({
    method: 'PATCH',
    subPath: `/v1/webhooks/${item.id}`,
    headers: {},
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ name: 'hook-a-v2' })),
    hostLabel: apiEu,
    sid: 'aaaa1111',
    nowMs,
    urlCtx,
    requestSeq: 4,
  });
  assert.equal(patched.status, 200);
  assert.equal(JSON.parse(patched.body).data.name, 'hook-a-v2');

  const del = await maze.handleRequest({
    method: 'DELETE',
    subPath: `/v1/webhooks/${item.id}`,
    headers: {},
    query: {},
    hostLabel: apiEu,
    sid: 'aaaa1111',
    nowMs,
    urlCtx,
    requestSeq: 5,
  });
  assert.equal(del.status, 200);
  assert.equal(JSON.parse(del.body).deleted, true);

  // Per-session bound (MAX_SHADOW_PER_SESSION = 16)
  for (let i = 0; i < 20; i += 1) {
    await maze.handleRequest({
      method: 'POST',
      subPath: '/v1/notes',
      headers: {},
      query: {},
      bodyBuf: Buffer.from(JSON.stringify({ idx: i })),
      hostLabel: apiEu,
      sid: 'cap00001',
      nowMs,
      urlCtx,
      requestSeq: 10 + i,
    });
  }
  const listRes = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/notes',
    headers: {},
    query: {},
    hostLabel: apiEu,
    sid: 'cap00001',
    nowMs,
    urlCtx,
    requestSeq: 50,
  });
  const listJson = JSON.parse(listRes.body);
  // 16 shadow items + 1 baseline read-only item = 17 max
  assert.equal(listJson.items.length, 17);

  // Redline banking transfer MUST remain 403 DUAL_CONTROL_REQUIRED
  const redline = await maze.handleRequest({
    method: 'POST',
    subPath: '/v1/transfers',
    headers: {},
    query: {},
    hostLabel: apiEu,
    sid: 'aaaa1111',
    nowMs,
    urlCtx,
    requestSeq: 60,
  });
  assert.equal(redline.status, 403);
  assert.match(redline.body, /DUAL_CONTROL_REQUIRED|Dual-control/i);
  assert.ok(redline.signals.includes('transfer_mutation_attempt'));
});

test('Phase 5A: Link breadcrumbs, admin-chunk.js, LLMjacking baits, near_miss_gate, and anti-mutation signals', async () => {
  const secret = crypto.randomBytes(32);
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'en', profile: 'freight' });
  const config = loadConfig({ TRAP_RATE: '10000', TRAP_BURST: '20000', DECEPTION_TIMING: '0' });
  const telemetry = createTelemetry();
  const server = await createTrapServer({ config, world, clock, telemetry, disableJitter: true, bindHost: '127.0.0.1', listenPort: 0 });

  try {
    const port = server.address().port;

    // 1. Formless write (POST /v1/notes before any GET page)
    const fw = await httpReq(port, 'POST', '/v1/notes', { 'Content-Type': 'application/json' }, JSON.stringify({ note: 'hi' }));
    assert.equal(fw.status, 201);
    const cookie = (fw.headers['set-cookie'] || [])[0]?.split(';')[0] || '';
    const hdr = cookie ? { Cookie: cookie } : {};

    // 2. Link header breadcrumb on /
    const home = await httpReq(port, 'GET', '/', hdr);
    assert.equal(home.status, 200);
    assert.match(String(home.headers.link || ''), /rel="service-desc"/);
    assert.doesNotMatch(home.body, FORBIDDEN_RE);

    // 3. JS admin chunk & sourcemap
    const appJs = await httpReq(port, 'GET', '/assets/app.js', hdr);
    assert.match(appJs.body, /admin-chunk\.js/);
    const admJs = await httpReq(port, 'GET', '/assets/admin-chunk.js', hdr);
    assert.equal(admJs.status, 200);
    assert.match(admJs.body, /admin-chunk\.js\.map/);
    assert.doesNotMatch(admJs.body, FORBIDDEN_RE);
    const admMap = await httpReq(port, 'GET', '/assets/admin-chunk.js.map', hdr);
    assert.equal(admMap.status, 200);

    // 4. LLMjacking baits
    for (const p of ['/.claude/settings.json', '/v1/litellm/config', '/litellm/config.yaml', '/v1/dify/apps', '/api/v1/langflow/flows']) {
      const r = await httpReq(port, 'GET', p, hdr);
      assert.equal(r.status, 200, `${p} should return 200`);
      assert.doesNotMatch(r.body, FORBIDDEN_RE, `${p} must not leak tell-tale words`);
    }

    // 5. near_miss_gate on /oauth/token
    const badOauth = await httpReq(port, 'POST', '/oauth/token', { ...hdr, 'Content-Type': 'application/json' }, JSON.stringify({}));
    assert.equal(badOauth.status, 400);
    assert.match(badOauth.body, /invalid_scope/);
    const okOauth = await httpReq(
      port,
      'POST',
      '/oauth/token',
      { ...hdr, 'Content-Type': 'application/json' },
      JSON.stringify({ grant_type: 'client_credentials' }),
    );
    assert.equal(okOauth.status, 200);
    assert.match(okOauth.body, /mfa_step_up_required/);

    // 6. Same-path mutation retry burst (4 variants)
    await httpReq(port, 'GET', '/v1//litellm/config', hdr);
    await httpReq(port, 'GET', '/v1/%6citellm/config', hdr);
    await httpReq(port, 'HEAD', '/v1/litellm/config', hdr);

    const ov = telemetry.getOverview();
    const sigs = new Set(ov.sources_top[0]?.signals || []);
    assert.ok(sigs.has('formless_write_attempt'));
    assert.ok(sigs.has('mutation_retry_burst'));
    assert.ok(sigs.has('llm_gateway_probe'));
    assert.ok(sigs.has('js_chunk_recon'));
    assert.ok(sigs.has('synthetic_auth_trap'));
    assert.ok(sigs.has('shadow_write_accepted'));

    // Live black-box stealth audit against our local server -> 0 errors
    const liveAudit = await runLiveStealthAudit(`http://127.0.0.1:${port}`);
    assert.equal(liveAudit.errors.length, 0, JSON.stringify(liveAudit.findings));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Phase 5A: /api/export/intel serves all 6 formats behind auth', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p5-intel-'));
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const layout = await initDataLayout(tmp, { clock, profile: 'freight' });
  const { token } = await initOrRotateDashboardToken(layout.paths.private);
  const config = loadConfig({ DASH_BIND: '127.0.0.1', DASH_LANG: 'en' });
  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: clock.now(),
    sid: 'int00001',
    ip: '198.51.100.42',
    host: 'www',
    method: 'POST',
    path: '/v1/webhooks',
    status: 201,
    bytes: 180,
    observed: { signals: ['shadow_write_accepted'] },
    risk: { score: 85, decision: 'tarpit' },
  });
  const server = await createDashboardServer({
    config,
    manifest: layout.manifest,
    secret: layout.secret,
    privateDir: layout.paths.private,
    telemetry,
    clock,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  try {
    const port = server.address().port;
    const host = `127.0.0.1:${port}`;
    const origin = `http://${host}`;

    // Unauthenticated rejected
    assert.equal((await httpReq(port, 'GET', '/api/export/intel?format=txt', { Host: host })).status, 401);

    // Login
    const loginPage = await httpReq(port, 'GET', '/login', { Host: host });
    const preCookie = (loginPage.headers['set-cookie'] || []).find((c) => c.startsWith('at_precsrf='))?.split(';')[0] || '';
    const preCsrf = loginPage.body.match(/name="csrf-token"\s+content="([^"]+)"/)[1];
    const loginOk = await httpReq(
      port,
      'POST',
      '/login',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': preCsrf },
      JSON.stringify({ token }),
    );
    const sessCookie = (loginOk.headers['set-cookie'] || []).find((c) => c.startsWith('at_sess='))?.split(';')[0] || '';

    for (const [fmt, matchRe] of [
      ['txt', /^198\.51\.100\.42$/m],
      ['nginx', /deny 198\.51\.100\.42;/],
      ['cloudflare', /ip,notes\n198\.51\.100\.42,/],
      ['aws-waf', /198\.51\.100\.42\/32/],
      ['crowdsec', /cscli decisions add --ip 198\.51\.100\.42/],
      ['json', /"ip": "198\.51\.100\.42"/],
    ]) {
      const r = await httpReq(port, 'GET', `/api/export/intel?format=${fmt}&min_score=70`, { Host: host, Cookie: sessCookie });
      assert.equal(r.status, 200, `${fmt} should return 200`);
      assert.match(r.body, matchRe, `${fmt} output mismatch: ${r.body}`);
    }
    assert.equal((await httpReq(port, 'GET', '/api/export/intel?format=bogus', { Host: host, Cookie: sessCookie })).status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(tmp, { recursive: true, force: true });
  }
});

test('Phase 5B: gen-lures generates deterministic clean lures, attack-chain sim passes, alert-shipper supports HMAC secret, UI stays XSS-free', async () => {
  const secret = crypto.createHash('sha256').update('lure-seed-test').digest();
  const b1 = generateLures({ secret, origin: 'https://ops.example.test', tag: 'gh01', profile: 'banking' });
  const b2 = generateLures({ secret, origin: 'https://ops.example.test', tag: 'gh01', profile: 'banking' });
  assert.equal(b1.sid, b2.sid);
  assert.equal(b1.files['.env.local'], b2.files['.env.local']);
  assert.match(b1.files['.mcp.json'], /https:\/\/ops\.example\.test\/mcp/);
  assert.match(b1.files['AGENTS.md'], /X-Change-Ticket: AB-/);
  for (const content of Object.values(b1.files)) {
    assert.doesNotMatch(content, FORBIDDEN_RE);
  }

  // Attack-chain sim end-to-end
  const simRes = await runAttackChainSim({ profile: 'banking' });
  assert.equal(simRes.passed, true, JSON.stringify(simRes.checks));

  // Verify alert-shipper accepts webhookSecret option cleanly
  const sender = createSafeHttpsSender({ webhookSecret: 'unit-test-secret-123' });
  assert.equal(typeof sender, 'function');

  // Verify UI has intel export & virtual win pill with zero XSS / inline styles
  const html = await fs.readFile(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
  assert.match(html, /id="intelFormatSelect"/);
  assert.match(html, /id="exportIntelBtn"/);
  assert.doesNotMatch(html, /\sstyle=/i);
  for (const f of ['app.js', 'map.js', 'login.js', 'sw.js']) {
    const src = await fs.readFile(path.join(ROOT, 'src', 'ui', f), 'utf8');
    assert.doesNotMatch(src, /innerHTML|outerHTML|document\.write|insertAdjacentHTML|alert\(|confirm\(|prompt\(/);
  }
});

test('PWA & Cloudflare Access: DASH_ALLOWED_HOSTS allowlist, CF-Visitor secure cookie, manifest, sw.js, PNG icons, and mobile CSP', async () => {
  const { isAllowedHost, isOriginAllowed, createAccessManager } = await import('../src/access.js');

  const cfg = loadConfig({ DASH_ALLOWED_HOSTS: 'dash.example.test, ops-admin.example.com:8443' });
  assert.deepEqual(cfg.dashAllowedHosts, ['dash.example.test', 'ops-admin.example.com:8443']);
  assert.throws(() => loadConfig({ DASH_ALLOWED_HOSTS: 'https://bad.example.com/path' }));

  assert.equal(isAllowedHost('127.0.0.1:9091', cfg.dashAllowedHosts), true);
  assert.equal(isAllowedHost('dash.example.test', cfg.dashAllowedHosts), true);
  assert.equal(isAllowedHost('evil.example.com', cfg.dashAllowedHosts), false);
  assert.equal(isOriginAllowed('https://dash.example.test', 'dash.example.test', cfg.dashAllowedHosts), true);
  assert.equal(isOriginAllowed('https://evil.example.com', 'dash.example.test', cfg.dashAllowedHosts), false);

  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-pwa-'));
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const layout = await initDataLayout(tmp, { clock, profile: 'freight' });
  await initOrRotateDashboardToken(layout.paths.private);
  const access = createAccessManager({ privateDir: layout.paths.private, secret: layout.secret, secureCookieMode: 'auto', clock });
  assert.equal(access.isSecureCookie({ headers: { 'cf-visitor': '{"scheme":"https"}' } }), true);
  assert.equal(access.isSecureCookie({ headers: {} }), false);

  const server = await createDashboardServer({
    config: cfg,
    manifest: layout.manifest,
    secret: layout.secret,
    privateDir: layout.paths.private,
    clock,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  try {
    const port = server.address().port;
    const manRes = await httpReq(port, 'GET', '/manifest.webmanifest', { Host: 'dash.example.test' });
    assert.equal(manRes.status, 200);
    assert.match(String(manRes.headers['content-type'] || ''), /application\/manifest\+json/);
    assert.match(String(manRes.headers['content-security-policy'] || ''), /manifest-src 'self'/);
    assert.match(String(manRes.headers['content-security-policy'] || ''), /worker-src 'self'/);
    const manJson = JSON.parse(manRes.body);
    assert.equal(manJson.display, 'standalone');
    assert.equal(manJson.icons.length, 2);

    const swRes = await httpReq(port, 'GET', '/sw.js', { Host: 'dash.example.test' });
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers['service-worker-allowed'], '/');
    assert.match(swRes.body, /startsWith\('\/static\/'\)/);

    const iconCheck = (p) =>
      new Promise((resolve, reject) => {
        http.get({ host: '127.0.0.1', port, path: p, headers: { Host: 'dash.example.test' } }, (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, ct: res.headers['content-type'], buf: Buffer.concat(chunks) }));
        }).on('error', reject);
      });
    for (const ic of ['/static/icon-192.png', '/static/icon-512.png']) {
      const r = await iconCheck(ic);
      assert.equal(r.status, 200);
      assert.equal(r.ct, 'image/png');
      assert.deepEqual([...r.buf.subarray(0, 4)], [137, 80, 78, 71]);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(tmp, { recursive: true, force: true });
  }
});
