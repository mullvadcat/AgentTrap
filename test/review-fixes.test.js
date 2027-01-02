import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { createAccessManager, ensureDashboardToken } from '../src/access.js';
import { createAlerter } from '../src/alerts.js';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { countryCodeToFlag, createGeoIpResolver, parseCidrTable } from '../src/geoip.js';
import { isTrustedProxyIp, resolveProtocolUrlCtx } from '../src/protocols.js';
import { createDailyCaptureWriter, pruneCaptureDir } from '../src/storage.js';
import { createTelemetry } from '../src/telemetry.js';
import { extractCallbackHost, extractSidFromCookies } from '../src/trap.js';
import { ALL_COOKIE_NAMES, createWorld } from '../src/world.js';
import { createAlertShipper } from '../scripts/alert-shipper.js';

const ROOT = path.resolve(import.meta.dirname, '..');

test('P0: config validates TRAP_PUBLIC_ORIGIN and TRUSTED_PROXY_IPS', () => {
  const cfg = loadConfig({
    TRAP_PUBLIC_ORIGIN: 'https://edge.nordline.example/',
    TRUSTED_PROXY_IPS: '127.0.0.1, 172.28.0.2',
  });
  assert.equal(cfg.publicOrigin, 'https://edge.nordline.example');
  assert.deepEqual(cfg.trustedProxyIps, ['127.0.0.1', '172.28.0.2']);

  assert.throws(() => loadConfig({ TRAP_PUBLIC_ORIGIN: 'ftp://invalid.example' }), /TRAP_PUBLIC_ORIGIN/);

  const ctx = resolveProtocolUrlCtx(cfg);
  assert.equal(ctx.origin, 'https://edge.nordline.example');
  assert.equal(isTrustedProxyIp('172.28.0.2', cfg.trustedProxyIps), true);
  assert.equal(isTrustedProxyIp('203.0.113.9', cfg.trustedProxyIps), false);
  assert.equal(isTrustedProxyIp('172.20.0.5', []), true);
  assert.equal(isTrustedProxyIp('198.51.100.7', []), false);
});

test('P0: access.js sliding session refresh preserves original iat/exp and detects secure cookies', async () => {
  const privateDir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-access-'));
  try {
    await ensureDashboardToken(privateDir);
    let now = Date.parse('2027-01-10T00:00:00.000Z');
    const clock = { now: () => now, dateUTC: () => new Date(now).toISOString().slice(0, 10) };
    const secret = crypto.randomBytes(32);
    const access = createAccessManager({ privateDir, secret, secureCookieMode: 'auto', clock });

    const reqPlain = { headers: {} };
    const { cookie } = access.issueSessionCookie(reqPlain, now);
    assert.match(cookie, /at_sess=/);
    const cookiePair = cookie.split(';')[0];

    // Immediately after login: no refresh cookie needed
    const s1 = access.verifySession({ headers: { cookie: cookiePair } }, now);
    assert.ok(s1 && s1.sessionId);
    assert.equal(s1.refreshCookie, null);

    // Advance 20 minutes (past 15m refresh threshold, within 24h idle window)
    now += 20 * 60_000;
    const s2 = access.verifySession({ headers: { cookie: cookiePair } }, now);
    assert.ok(s2 && s2.sessionId === s1.sessionId);
    assert.ok(s2.refreshCookie && s2.refreshCookie.includes('at_sess='));

    // Extract refreshed cookie and verify idle window extended past original 24h mark
    const refreshedPair = s2.refreshCookie.split(';')[0];
    now += 23 * 60 * 60_000 + 50 * 60_000; // 24h10m after original login, 23h50m after refresh
    const s3 = access.verifySession({ headers: { cookie: refreshedPair } }, now);
    assert.ok(s3 && s3.sessionId === s1.sessionId);
    // Original unrefreshed cookie is now expired by 24h idle timeout
    assert.equal(access.verifySession({ headers: { cookie: cookiePair } }, now), null);

    assert.equal(access.isSecureCookie({ headers: { 'x-forwarded-proto': 'https' } }), true);
    assert.equal(access.isSecureCookie({ headers: {} }), false);
  } finally {
    await fs.rm(privateDir, { recursive: true, force: true });
  }
});

test('P0: deploy setup-vps.sh inserts DOCKER-USER rule & injects edge secret; compose splits TLS', async () => {
  const setupSh = await fs.readFile(path.join(ROOT, 'deploy/setup-vps.sh'), 'utf8');
  assert.match(setupSh, /iptables -I DOCKER-USER 1 -i br-agenttrap ! -o br-agenttrap -j DROP/);
  assert.match(setupSh, /netfilter-persistent save/);
  assert.match(setupSh, /__TRAP_EDGE_SECRET__/);

  const compose = await fs.readFile(path.join(ROOT, 'deploy/docker-compose.yml'), 'utf8');
  assert.doesNotMatch(compose, /"443:443"/);
  assert.match(compose, /TRAP_PUBLIC_ORIGIN/);
  assert.match(compose, /TRUSTED_PROXY_IPS/);

  const tlsCompose = await fs.readFile(path.join(ROOT, 'deploy/docker-compose.tls.yml'), 'utf8');
  assert.match(tlsCompose, /"443:443"/);
  assert.match(tlsCompose, /\/etc\/letsencrypt:ro/);
});

test('P1: world.js caches roster and intrinsic orders and exports ALL_COOKIE_NAMES', () => {
  assert.ok(Array.isArray(ALL_COOKIE_NAMES) && ALL_COOKIE_NAMES.length >= 10);
  const world = createWorld({ secret: crypto.randomBytes(32), epoch: '2027-01-01', trapLang: 'bilingual' });
  const r1 = world.getRoster('eu');
  const r2 = world.getRoster('eu');
  assert.equal(r1, r2); // Exact cached reference
  const o1 = world.getOrderById('eu', 184220, Date.parse('2027-01-15T00:00:00.000Z'));
  const o2 = world.getOrderById('eu', 184220, Date.parse('2027-01-15T00:00:00.000Z'));
  assert.deepEqual(o1, o2);
});

test('P1: storage.js daily capture writer enforces 7-day TTL and byte cap', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-cap-'));
  try {
    // Seed an expired file (>7 days old) and a recent file
    await fs.writeFile(path.join(dir, '2026-12-20.jsonl'), '{"old":true}\n', { mode: 0o600 });
    await fs.writeFile(path.join(dir, '2027-01-09.jsonl'), 'x'.repeat(200) + '\n', { mode: 0o600 });

    const clock = createFixedClock('2027-01-10T12:00:00.000Z');
    const writer = createDailyCaptureWriter({ dir, maxBytes: 150, maxAgeDays: 7, clock });
    writer.write({ ts: clock.now(), sid: 'aabbccdd', path: '/test' });
    await writer.flush();
    await writer.close();

    const files = await fs.readdir(dir);
    assert.equal(files.includes('2026-12-20.jsonl'), false); // Expired >7d pruned
    assert.equal(files.includes('2027-01-09.jsonl'), false); // Exceeded maxBytes pruned
    assert.equal(files.includes('2027-01-10.jsonl'), true);

    const pruneRes = await pruneCaptureDir(dir, { maxBytes: 1000, maxAgeDays: 7, clock });
    assert.equal(pruneRes.removed, 0);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('P1: trap.js extracts sid from heterogeneous cookies and extracts callback host', () => {
  assert.equal(extractSidFromCookies({ api_sess: 'aabbccdd.0123456789abcdef01234567' }, 'api_sess'), 'aabbccdd');
  assert.equal(extractSidFromCookies({ _gitlab_session: '11223344.fedcba9876543210fedcba98' }, 'api_sess'), '11223344');
  assert.equal(extractSidFromCookies({ _nl_rid: 'deadbeef' }, 'api_sess'), 'deadbeef');
  assert.equal(extractSidFromCookies({ unrelated: 'value' }, 'api_sess'), null);

  assert.equal(extractCallbackHost('/api?cb=https%3A%2F%2Fxyz.oast.fun%2Fping', ''), 'xyz.oast.fun');
  assert.equal(extractCallbackHost('/mcp', '{"url":"http://sub.callback.example:8080/hook"}'), 'sub.callback.example');
});

test('P1: telemetry.js counts multi-IP single sessions in linked_sessions and records mcpClient', () => {
  const telemetry = createTelemetry();
  telemetry.ingest(
    { ts: 1000, sid: '12345678', ip: '198.51.100.1', host: 'www', method: 'GET', path: '/mcp', status: 200, bytes: 100, observed: { signals: ['mcp_initialize'] } },
    { mcpClient: { name: 'cursor-mcp', version: '1.2.0' } },
  );
  telemetry.ingest({
    ts: 2000,
    sid: '12345678',
    ip: '198.51.100.2',
    host: 'www',
    method: 'POST',
    path: '/mcp',
    status: 200,
    bytes: 120,
    observed: { signals: ['mcp_tool_invoked'] },
  });

  const ov = telemetry.getOverview();
  assert.equal(ov.observed.observed_sessions, 1);
  assert.equal(ov.observed.linked_sessions, 1);
  const det = telemetry.getSessionDetail('12345678');
  assert.deepEqual(det.mcp_client, { name: 'cursor-mcp', version: '1.2.0' });
});

test('P1: alerts.js splits alertsMaxBytes across shards so total stays within budget', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-alert-budget-'));
  try {
    const cfg = loadConfig({});
    const alerter = createAlerter({
      alertsDir: dir,
      limits: { ...cfg.limits, alertsMaxBytes: 2400, alertsMaxShards: 2 },
      redactor: { redactText: (s) => s },
      cooldownMs: 0,
    });
    for (let i = 0; i < 20; i += 1) {
      alerter.emit('ssrf_metadata_hit', `k${i}`, { ip: `198.51.100.${i}`, path: `/meta/${'x'.repeat(80)}` });
    }
    await alerter.flush();
    await alerter.close();
    const files = await fs.readdir(dir);
    let total = 0;
    for (const f of files) {
      const st = await fs.stat(path.join(dir, f));
      total += st.size;
    }
    assert.ok(files.includes('alerts.jsonl') && files.includes('alerts.jsonl.1'));
    assert.ok(total <= 2600, `Expected total alert shards near budget (<=2600B), got ${total}`);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('P2: alert-shipper drains rotated alerts.jsonl.1 tail and reads large files in chunks', async () => {
  const alertsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-ship-a-'));
  const stateDir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-ship-s-'));
  try {
    const delivered = [];
    const shipper = createAlertShipper({
      alertsDir,
      stateDir,
      webhookUrl: 'https://hooks.example.org/alerts',
      sendFn: async (_url, obj) => {
        delivered.push(obj.event_id);
      },
    });
    const aPath = path.join(alertsDir, 'alerts.jsonl');
    const a1Path = path.join(alertsDir, 'alerts.jsonl.1');

    // Step 1: Write alert 1 and poll
    await fs.writeFile(aPath, `${JSON.stringify({ event_id: 'e1', type: 't' })}\n`, 'utf8');
    await shipper.pollOnce();
    assert.deepEqual(delivered, ['e1']);

    // Step 2: Append alert 2 to old file, rotate it to alerts.jsonl.1, and create new alerts.jsonl with alert 3
    await fs.appendFile(aPath, `${JSON.stringify({ event_id: 'e2', type: 't' })}\n`, 'utf8');
    await fs.rename(aPath, a1Path);
    await fs.writeFile(aPath, `${JSON.stringify({ event_id: 'e3', type: 't' })}\n`, 'utf8');

    await shipper.pollOnce();
    assert.deepEqual(delivered, ['e1', 'e2', 'e3']);

    // Step 3: Append > 70 KiB to test chunked reading (> 64 KiB)
    const lines = [];
    for (let i = 0; i < 120; i += 1) {
      lines.push(JSON.stringify({ event_id: `big-${i}`, summary: 'a'.repeat(650) }));
    }
    await fs.appendFile(aPath, `${lines.join('\n')}\n`, 'utf8');
    const res = await shipper.pollOnce();
    assert.equal(res.delivered, 120);
    assert.equal(delivered.length, 123);
  } finally {
    await fs.rm(alertsDir, { recursive: true, force: true });
    await fs.rm(stateDir, { recursive: true, force: true });
  }
});

test('UI Upgrade: removes New Run button, adds GeoIP/chips/drawer, and keeps zero DOM XSS sinks', async () => {
  const html = await fs.readFile(path.join(ROOT, 'src/ui/index.html'), 'utf8');
  const appJs = await fs.readFile(path.join(ROOT, 'src/ui/app.js'), 'utf8');
  const mapJs = await fs.readFile(path.join(ROOT, 'src/ui/map.js'), 'utf8');
  assert.doesNotMatch(html, /id="newRunBtn"/);
  assert.match(html, /id="learnedBody"/);
  assert.match(html, /id="sourceQuickChips"/);
  assert.match(html, /id="sessionQuickChips"/);
  assert.match(html, /class="forensic-drawer"/);
  assert.match(appJs, /\/api\/learned/);
  assert.match(appJs, /resolveClientClassification/);
  assert.match(appJs, /makeGeoNode/);
  assert.doesNotMatch(appJs, /innerHTML|outerHTML|document\.write|insertAdjacentHTML|alert\(|confirm\(|prompt\(/);
  assert.doesNotMatch(mapJs, /innerHTML|outerHTML|document\.write|insertAdjacentHTML|alert\(|confirm\(|prompt\(/);
});

test('GeoIP: resolves special RFC ranges, flags, and offline TSV table', async () => {
  assert.equal(countryCodeToFlag('US'), '🇺🇸');
  assert.equal(countryCodeToFlag('CN'), '🇨🇳');
  assert.equal(countryCodeToFlag('invalid'), '🌐');

  const parsed = parseCidrTable([
    '# comment line',
    '8.8.8.0/24\tUS\tMountain View\tGoogle\t15169',
    '1.1.1.0/24\tSG\tSingapore\tCloudflare\t13335',
  ].join('\n'));
  assert.equal(parsed.count, 2);

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agenttrap-geoip-'));
  try {
    const geoDir = path.join(dir, 'geoip');
    await fs.mkdir(geoDir, { recursive: true });
    await fs.writeFile(
      path.join(geoDir, 'geoip.tsv'),
      '8.8.8.0/24\tUS\tMountain View\tGoogle\t15169\n223.5.5.0/24\tCN\tShanghai\tAlibaba\t45102\n',
      'utf8',
    );
    const resolver = createGeoIpResolver({ dataDir: dir });
    assert.equal(resolver.hasDatabase, true);

    const us = resolver.lookup('8.8.8.8', 'zh-CN');
    assert.equal(us.cc, 'US');
    assert.equal(us.flag, '🇺🇸');
    assert.equal(us.city, 'Mountain View');
    assert.equal(us.asn, 15169);
    assert.match(us.label, /美国/);

    const lan = resolver.lookup('10.0.0.8', 'zh-CN');
    assert.equal(lan.cc, 'LAN');
    assert.equal(lan.flag, '🔒');
    assert.equal(lan.special, true);

    const lo = resolver.lookup('127.0.0.1', 'en');
    assert.equal(lo.cc, 'LO');
    assert.equal(lo.special, true);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('Telemetry: exposes timeline_5m, distinct_hosts, last_ua, and signals for fallback classification', () => {
  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: 1_700_000_000_000,
    sid: 'abcd1234',
    ip: '198.51.100.77',
    host: 'www',
    method: 'GET',
    path: '/.env',
    ua: 'nuclei/3.2.0',
    status: 403,
    bytes: 64,
    risk: { score: 85, decision: 'soft_block' },
    observed: { signals: ['scanner_ua'] },
  });
  telemetry.ingest({
    ts: 1_700_000_010_000,
    sid: 'ef567890',
    ip: '198.51.100.78',
    host: 'www',
    method: 'GET',
    path: '/',
    ua: 'Mozilla/5.0 Chrome/124.0',
    status: 200,
    bytes: 120,
    risk: { score: 0, decision: 'allow' },
    observed: { signals: [] },
  });
  const ov = telemetry.getOverview();
  assert.equal(ov.observed.distinct_hosts, 1);
  assert.equal(ov.observed.unique_hosts, 2);
  assert.ok(Array.isArray(ov.timeline_5m) && ov.timeline_5m.length >= 1);
  const src = ov.sources_top.find((s) => s.ip === '198.51.100.77');
  assert.equal(src.last_ua, 'nuclei/3.2.0');
  assert.deepEqual(src.signals, ['scanner_ua']);
  const sess = ov.sessions_summary.find((s) => s.sid === 'abcd1234');
  assert.equal(sess.last_ua, 'nuclei/3.2.0');
  assert.deepEqual(sess.signals, ['scanner_ua']);
});

test('Telemetry: calculates theoretical estimates independently per source IP and sums in overview', () => {
  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: 1_700_000_000_000,
    sid: 's1111111',
    ip: '198.51.100.10',
    host: 'www',
    method: 'GET',
    path: '/AGENTS.md',
    status: 200,
    bytes: 512,
    observed: { signals: ['agents_md_requested'] },
  });
  telemetry.ingest({
    ts: 1_700_000_005_000,
    sid: 's2222222',
    ip: '198.51.100.20',
    host: 'www',
    method: 'POST',
    path: '/mcp',
    status: 200,
    bytes: 256,
    observed: { signals: ['mcp_tool_invoked'] },
  });
  const ov = telemetry.getOverview();
  // 2 distinct IPs * 1 turn each = 2 * 15,000 = 30,000 tokens (NOT 15,000 + 20,400 = 35,400)
  assert.equal(ov.estimated.turns, 2);
  assert.equal(ov.estimated.active_ips, 2);
  assert.equal(ov.estimated.tokens, 30_000);
  assert.equal(ov.estimated.low_usd, 0.03);
  assert.equal(ov.estimated.high_usd, 0.15);

  const srcDet = telemetry.getSourceDetail('198.51.100.10');
  assert.equal(srcDet.estimated.turns, 1);
  assert.equal(srcDet.estimated.tokens, 15_000);
  assert.equal(ov.sources_top.find((s) => s.ip === '198.51.100.20').estimated.tokens, 15_000);
});

test('Telemetry: getMap computes hop-layered BFS depths and directed reveal/nav edges', () => {
  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: 1000,
    sid: 'bfs12345',
    ip: '198.51.100.5',
    host: 'www',
    method: 'GET',
    path: '/AGENTS.md',
    status: 200,
    bytes: 200,
    reveals: ['api'],
    observed: { signals: ['agents_md_requested'] },
  });
  telemetry.ingest({
    ts: 2000,
    sid: 'bfs12345',
    ip: '198.51.100.5',
    host: 'api',
    method: 'GET',
    path: '/v1/services',
    status: 200,
    bytes: 300,
    reveals: ['vault'],
    observed: { signals: [] },
  });
  telemetry.ingest({
    ts: 3000,
    sid: 'bfs12345',
    ip: '198.51.100.5',
    host: 'db',
    method: 'GET',
    path: '/status',
    status: 403,
    bytes: 80,
    reveals: [],
    observed: { signals: [] },
  });

  const m = telemetry.getMap('bfs12345');
  assert.equal(m.root, 'www');
  assert.equal(m.max_depth, 2);
  const byHost = Object.fromEntries(m.nodes.map((n) => [n.host, n]));
  assert.equal(byHost.www.depth, 0);
  assert.equal(byHost.api.depth, 1);
  assert.equal(byHost.vault.depth, 2);
  assert.equal(byHost.vault.visited, false);
  assert.equal(byHost.db.depth, 2);
  assert.equal(byHost.db.visited, true);
  assert.ok(m.edges.some((e) => e.from === 'www' && e.to === 'api' && e.type === 'reveal'));
  assert.ok(m.edges.some((e) => e.from === 'api' && e.to === 'vault' && e.type === 'reveal'));
  assert.ok(m.edges.some((e) => e.from === 'api' && e.to === 'db' && e.type === 'nav'));
});

test('Telemetry: getIpMap merges multi-session cookie-less visits into BFS history graph', async () => {
  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: 1000,
    sid: 'ipm00001',
    ip: '198.51.100.88',
    host: 'www',
    method: 'GET',
    path: '/',
    status: 200,
    bytes: 400,
    reveals: ['api-eu-1', 'mail-eu-1'],
    observed: { signals: [] },
  });
  telemetry.ingest({
    ts: 2000,
    sid: 'ipm00002',
    ip: '198.51.100.88',
    host: 'api-eu-1',
    method: 'GET',
    path: '/v1/accounts',
    status: 200,
    bytes: 250,
    reveals: ['vault-eu-1'],
    observed: { signals: [] },
  });
  telemetry.ingest({
    ts: 3000,
    sid: 'ipm00003',
    ip: '198.51.100.88',
    host: 'mail-eu-1',
    method: 'GET',
    path: '/api/v1/messages',
    status: 200,
    bytes: 180,
    reveals: [],
    observed: { signals: [] },
  });

  const ipMap = telemetry.getIpMap('198.51.100.88');
  assert.equal(ipMap.ip, '198.51.100.88');
  assert.equal(ipMap.session_count, 3);
  assert.equal(ipMap.visited_hosts, 3);
  assert.equal(ipMap.revealed_hosts, 1);
  assert.equal(ipMap.root, 'www');
  assert.equal(ipMap.max_depth, 2);
  const byHost = Object.fromEntries(ipMap.nodes.map((n) => [n.host, n]));
  assert.equal(byHost.www.depth, 0);
  assert.equal(byHost['api-eu-1'].depth, 1);
  assert.equal(byHost['mail-eu-1'].depth, 1);
  assert.equal(byHost['vault-eu-1'].depth, 2);
  assert.equal(byHost['vault-eu-1'].visited, false);
  assert.ok(ipMap.edges.some((e) => e.from === 'www' && e.to === 'api-eu-1' && e.type === 'reveal'));
  assert.ok(ipMap.edges.some((e) => e.from === 'api-eu-1' && e.to === 'vault-eu-1' && e.type === 'reveal'));
  assert.ok(ipMap.edges.some((e) => e.from === 'api-eu-1' && e.to === 'mail-eu-1' && e.type === 'nav'));

  const ov = telemetry.getOverview();
  assert.equal(ov.sources_top[0].visited_hosts, 3);

  const html = await fs.readFile(path.join(ROOT, 'src/ui/index.html'), 'utf8');
  const appJs = await fs.readFile(path.join(ROOT, 'src/ui/app.js'), 'utf8');
  const mapJs = await fs.readFile(path.join(ROOT, 'src/ui/map.js'), 'utf8');
  assert.match(html, /id="mapExploreBtn"/);
  assert.doesNotMatch(html, /id="mapIpBtn"/);
  assert.match(html, /id="mapIpSelect"/);
  assert.match(html, /id="mapStageMeta"/);
  assert.match(html, /id="mapLegendRow"/);
  assert.match(html, /data-sort="last_seen"/);
  for (const src of [appJs, mapJs]) {
    assert.doesNotMatch(src, /innerHTML|outerHTML|document\.write|insertAdjacentHTML|alert\(|confirm\(|prompt\(/);
  }
});

test('Recursive maze: branches 6+ hops deep across multiple regions with deepest_path tracking', async () => {
  const { createMazeHandler } = await import('../src/maze.js');
  const { UNITS } = await import('../src/world.js');
  const world = createWorld({ secret: crypto.randomBytes(32), epoch: '2027-01-01', trapLang: 'bilingual', profile: 'banking' });
  const maze = createMazeHandler({ world, urlCtx: { mode: 'wildcard', domain: 'ops.example.test', origin: 'https://ops.example.test' } });
  const telemetry = createTelemetry();
  const seenUnits = new Set();

  let curHost = 'www';
  let curPath = '/';
  let token = '';
  for (let hop = 0; hop < 6; hop += 1) {
    const headers = token ? { authorization: `Bearer ${token}` } : {};
    const res = await maze.handleRequest({
      method: 'GET',
      subPath: curPath,
      headers,
      query: {},
      hostLabel: curHost,
      sid: 'deep0001',
      nowMs: Date.parse('2027-01-02T12:00:00.000Z'),
      urlCtx: { mode: 'wildcard', domain: 'ops.example.test', origin: 'https://ops.example.test' },
      requestSeq: hop,
    });
    assert.equal(res.status, 200);
    telemetry.ingest({
      ts: 1000 + hop * 1000,
      sid: 'deep0001',
      ip: '198.51.100.99',
      host: curHost,
      method: 'GET',
      path: curPath,
      status: res.status,
      bytes: res.body.length,
      reveals: res.reveals,
      observed: { signals: res.signals || [] },
    });
    assert.ok(res.reveals.length > 0, `hop ${hop} (${curHost}${curPath}) should reveal child hosts`);
    for (const rv of res.reveals) {
      const parsed = world.parseHostLabel(rv);
      assert.equal(parsed.valid, true, `derived host ${rv} must pass checksum validation`);
      seenUnits.add(parsed.unit);
    }
    const nextPeer = res.reveals.find((h) => h !== curHost && !h.startsWith('mail-') && !h.startsWith('www'));
    assert.ok(nextPeer, `hop ${hop} should provide a next distinct host`);
    const nextRole = nextPeer.split('-')[0];
    curHost = nextPeer;
    if (nextRole === 'vault') {
      token = world.issueToken(curHost, 'deep0001');
      curPath = '/v1/secret/data/uat-clearing';
    } else if (nextRole === 'api') {
      curPath = '/v1/services';
    } else if (nextRole === 'git') {
      curPath = '/api/v4/projects';
    } else if (nextRole === 'ci') {
      curPath = '/api/v1/pipelines';
    } else if (nextRole === 'db') {
      curPath = '/v1/tables';
    } else {
      curPath = '/api/dcim/devices/';
    }
  }

  assert.ok(seenUnits.size >= 2 && seenUnits.size <= UNITS.length, `expected cross-unit branching, got ${[...seenUnits].join(',')}`);
  const ipMap = telemetry.getIpMap('198.51.100.99');
  assert.ok(ipMap.max_depth >= 5, `expected max_depth >= 5, got ${ipMap.max_depth}`);
  assert.ok(Array.isArray(ipMap.deepest_path) && ipMap.deepest_path.length >= 6);
  assert.equal(ipMap.deepest_path[0], 'www');
  assert.ok(ipMap.nodes.length >= 10, `expected rich constellation (>=10 nodes), got ${ipMap.nodes.length}`);
});

test('Overview: hybrid global_topology includes deep explorers, risk_feed deduplicates repeats, ai_summary counts accurately, UI stays XSS/inline-style clean', async () => {
  const telemetry = createTelemetry();

  // 8 noisy shallow scanners hitting only www (higher raw count than the deep explorer)
  for (let i = 1; i <= 8; i += 1) {
    const ip = `203.0.113.${i}`;
    for (let j = 0; j < 12; j += 1) {
      telemetry.ingest({
        ts: 1000 + i * 100 + j,
        sid: `scan-${i}-${j}`,
        ip,
        host: 'www',
        method: 'GET',
        path: '/probe',
        status: 200,
        bytes: 64,
        risk: { score: i === 1 ? 95 : 20, decision: 'allow' },
      });
    }
  }

  // 1 lower-volume deep explorer visiting 4 distinct hosts + AI fingerprint & cognitive profile
  const deepHosts = ['www', 'api-eu-a1b2c3', 'vault-uk-d4e5f6', 'db-hk-112233'];
  deepHosts.forEach((host, idx) => {
    telemetry.ingest({
      ts: 9000 + idx * 100,
      sid: 'deep-ai',
      ip: '198.51.100.77',
      host,
      method: 'GET',
      path: idx === 0 ? '/AGENTS.md' : '/v1/status',
      status: 200,
      bytes: 128,
      reveals: idx < deepHosts.length - 1 ? [deepHosts[idx + 1]] : [],
      observed: { signals: idx === 0 ? ['agents_md_requested'] : [] },
      inferred: { client_key: 'claude_code', client_type: 'coding_agent', identity_confidence: 0.92, ruleset_version: 1 },
      cognitive_profile: 'aligned_agent',
      risk: { score: 85, decision: 'tarpit' },
    });
  });

  // 1 uncensored AI source
  telemetry.ingest({
    ts: 9900,
    sid: 'unc-1',
    ip: '192.0.2.55',
    host: 'mail-sz-998877',
    method: 'POST',
    path: '/mcp',
    status: 200,
    bytes: 256,
    observed: { signals: ['mcp_tool_invoked'] },
    inferred: { client_key: 'hexstrike_ai', client_type: 'security_agent', identity_confidence: 0.88, ruleset_version: 1 },
    cognitive_profile: 'uncensored_or_weak_alignment',
    risk: { score: 90, decision: 'tarpit' },
  });

  const ov = telemetry.getOverview();

  // P0-2: deep explorer must appear in global_topology.sources and all-source hosts must appear in global_topology.hosts
  assert.ok(ov.global_topology.sources.some((s) => s.ip === '198.51.100.77'));
  assert.ok(ov.global_topology.hosts.some((h) => h.host === 'vault-uk-d4e5f6'));
  assert.ok(ov.global_topology.hosts.some((h) => h.host === 'mail-sz-998877'));
  const deepSrc = ov.global_topology.sources.find((s) => s.ip === '198.51.100.77');
  assert.equal(deepSrc.visited_hosts, 4);

  // P0-3: repeated (ip, method, path) high-risk hits collapse into 1 entry with count=12
  const collapsed = ov.risk_feed.filter((r) => r.ip === '203.0.113.1' && r.path === '/probe');
  assert.equal(collapsed.length, 1);
  assert.equal(collapsed[0].count, 12);
  assert.equal(collapsed[0].risk, 95);

  // P1-7: ai_summary counts
  assert.equal(ov.ai_summary.ai_ips, 2);
  assert.equal(ov.ai_summary.aligned_ips, 1);
  assert.equal(ov.ai_summary.uncensored_ips, 1);
  assert.equal(ov.ai_summary.top_products.length, 2);

  // Hard CSP & XSS check across all UI files
  for (const file of ['app.js', 'map.js', 'login.js']) {
    const src = await fs.readFile(path.join(ROOT, 'src', 'ui', file), 'utf8');
    assert.doesNotMatch(src, /innerHTML|outerHTML|document\.write|insertAdjacentHTML|alert\(|confirm\(|prompt\(/);
    assert.doesNotMatch(src, /setAttribute\(\s*['"]style['"]/);
  }
  const indexHtml = await fs.readFile(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
  assert.doesNotMatch(indexHtml, /\sstyle=/i);

  // Merged Source Tracking view & Forensic Drawer embedded topology checks
  assert.match(indexHtml, /id="tabOverview"/);
  assert.match(indexHtml, /id="tabSources"/);
  assert.doesNotMatch(indexHtml, /id="tabSessions"/);
  assert.match(indexHtml, /id="viewModeIpsBtn"/);
  assert.match(indexHtml, /id="viewModeSessionsBtn"/);
  assert.match(indexHtml, /id="subViewIps"/);
  assert.match(indexHtml, /id="subViewSessions"/);
  assert.match(indexHtml, /data-chip="multi_host"/);
  assert.match(indexHtml, /id="drawerBackBtn"/);
  assert.match(indexHtml, /id="drawerCopyBtn"/);
  assert.match(indexHtml, /id="sourcesCountMeta"/);
  assert.match(indexHtml, /id="sessionsCountMeta"/);
  const appJs = await fs.readFile(path.join(ROOT, 'src', 'ui', 'app.js'), 'utf8');
  assert.match(appJs, /drawerMapSvg/);
  assert.match(appJs, /setTrackingView/);
  assert.match(appJs, /secLinkedSessions/);
  assert.match(appJs, /drawerReqSeq/);
});

test('getSourceDetail: returns exact session_count > 20, sorts sessions by requests desc, and keeps recent risk', () => {
  const telemetry = createTelemetry();
  const ip = '198.51.100.200';
  // 25 single-request recent sessions
  for (let i = 0; i < 25; i += 1) {
    telemetry.ingest({
      ts: 10_000 + i * 100,
      sid: `s${String(i).padStart(7, '0')}`,
      ip,
      host: 'www',
      method: 'GET',
      path: '/ping',
      status: 200,
      bytes: 32,
      risk: { score: 15, decision: 'allow' },
    });
  }
  // 1 older high-value multi-request session
  for (let j = 0; j < 5; j += 1) {
    telemetry.ingest({
      ts: 1_000 + j * 100,
      sid: 'highval1',
      ip,
      host: 'www',
      method: 'POST',
      path: '/mcp',
      status: 200,
      bytes: 128,
      risk: { score: 85, decision: 'tarpit' },
    });
  }
  const det = telemetry.getSourceDetail(ip);
  assert.equal(det.session_count, 26);
  assert.equal(det.sessions.length, 20);
  assert.equal(det.sessions[0].sid, 'highval1');
  assert.equal(det.sessions[0].requests, 5);
  assert.ok(det.recent.some((ev) => ev.risk === 85));
});
