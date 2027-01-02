import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { initOrRotateDashboardToken } from '../src/access.js';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createDashboardServer } from '../src/dashboard.js';
import { initDataLayout } from '../src/storage.js';
import { createTelemetry } from '../src/telemetry.js';

function rawReq(port, method, reqPath, headers = {}, body = null) {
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

function cookiePair(setCookieHeaders, prefix) {
  const arr = Array.isArray(setCookieHeaders) ? setCookieHeaders : setCookieHeaders ? [setCookieHeaders] : [];
  for (const c of arr) {
    const kv = c.split(';')[0];
    if (kv.startsWith(`${prefix}=`)) return kv;
  }
  return '';
}

test('dashboard enforces Host, method, CSP, pre-session CSRF, lockout, XSS safety, and cross-process rotation', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p4-dash-'));
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const layout = await initDataLayout(tmp, { clock, profile: 'freight' });
  const { token: initialToken } = await initOrRotateDashboardToken(layout.paths.private);
  const config = loadConfig({ DASH_BIND: '127.0.0.1', DASH_LANG: 'auto' });

  const telemetry = createTelemetry();
  telemetry.ingest({
    ts: clock.now(),
    proto: 'http',
    sid: 'a1b2c3d4',
    ip: '203.0.113.9',
    host: 'www',
    method: 'GET',
    path: '/AGENTS.md',
    status: 200,
    bytes: 512,
    ua: '<img src=x onerror=alert(1)>',
    observed: { signals: ['agents_md_requested'] },
    inferred: { client_type: 'automation_or_agent', identity_confidence: 0.72, ruleset_version: 1 },
    risk: { score: 75, decision: 'tarpit' },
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

    // 1. Bad Host rejected (DNS rebinding guard)
    const badHost = await rawReq(port, 'GET', '/', { Host: 'evil.example' });
    assert.equal(badHost.status, 403);

    // 2. Disallowed method rejected
    const putRes = await rawReq(port, 'PUT', '/api/overview', { Host: host });
    assert.equal(putRes.status, 405);

    // 3. Unauthenticated API -> 401
    const unauth = await rawReq(port, 'GET', '/api/overview', { Host: host });
    assert.equal(unauth.status, 401);

    // 4. GET /login issues pre-login CSRF cookie + meta tag + strict CSP (no unsafe-inline/eval)
    const loginPage = await rawReq(port, 'GET', '/login', { Host: host });
    assert.equal(loginPage.status, 200);
    const csp = String(loginPage.headers['content-security-policy'] || '');
    assert.ok(csp.includes("script-src 'self'"));
    assert.equal(csp.includes('unsafe-inline'), false);
    assert.equal(csp.includes('unsafe-eval'), false);
    assert.equal(loginPage.headers['x-frame-options'], 'DENY');
    assert.equal(loginPage.headers['x-content-type-options'], 'nosniff');
    assert.equal(loginPage.headers['cache-control'], 'no-store');
    const preCookie = cookiePair(loginPage.headers['set-cookie'], 'at_precsrf');
    const preCsrfMatch = loginPage.body.match(/name="csrf-token"\s+content="([^"]+)"/);
    assert.ok(preCookie && preCsrfMatch);
    const preCsrf = preCsrfMatch[1];

    // 5. Missing CSRF or bad Origin rejected on POST /login
    const badOrigin = await rawReq(
      port,
      'POST',
      '/login',
      { Host: host, Origin: 'http://evil.example', 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': preCsrf },
      JSON.stringify({ token: initialToken }),
    );
    assert.equal(badOrigin.status, 403);

    const badCsrf = await rawReq(
      port,
      'POST',
      '/login',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': 'wrong' },
      JSON.stringify({ token: initialToken }),
    );
    assert.equal(badCsrf.status, 403);

    // 6. Brute-force lockout: 5 failures -> 6th returns 429
    for (let i = 0; i < 5; i += 1) {
      const fail = await rawReq(
        port,
        'POST',
        '/login',
        { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': preCsrf },
        JSON.stringify({ token: 'bad-token' }),
      );
      assert.equal(fail.status, 401);
    }
    const locked = await rawReq(
      port,
      'POST',
      '/login',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': preCsrf },
      JSON.stringify({ token: initialToken }),
    );
    assert.equal(locked.status, 429);

    // Advance clock past 5-minute lockout
    clock.advance(6 * 60_000);

    // 7. Valid login + authenticated API calls + language switch + run creation
    const loginOk = await rawReq(
      port,
      'POST',
      '/login',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: preCookie, 'X-CSRF-Token': preCsrf },
      JSON.stringify({ token: initialToken }),
    );
    assert.equal(loginOk.status, 200);
    const sessCookie = cookiePair(loginOk.headers['set-cookie'], 'at_sess');
    const sessCsrf = JSON.parse(loginOk.body).csrf;
    assert.ok(sessCookie && sessCsrf);

    const ov = await rawReq(port, 'GET', '/api/overview', { Host: host, Cookie: sessCookie });
    assert.equal(ov.status, 200);
    const ovJson = JSON.parse(ov.body);
    assert.equal(ovJson.observed.total_requests, 1);
    assert.equal(ovJson.observed.unique_ips, 1);
    assert.equal(ovJson.observed.high_risk_hits, 1);
    assert.ok(Array.isArray(ovJson.sources_top) && ovJson.sources_top[0].ip === '203.0.113.9');
    assert.ok(Array.isArray(ovJson.timeline) && ovJson.timeline.length >= 1);
    assert.ok(ovJson.funnel && ovJson.funnel.recon_requests === 1 && ovJson.funnel.ai_surface_hits === 1);
    assert.ok(Array.isArray(ovJson.risk_feed) && ovJson.risk_feed.length === 1);
    assert.ok(ovJson.global_topology && Array.isArray(ovJson.global_topology.sources));
    assert.ok(ovJson.runtime && typeof ovJson.runtime.rss_mb === 'number');

    const srcUnauth = await rawReq(port, 'GET', '/api/sources/203.0.113.9', { Host: host });
    assert.equal(srcUnauth.status, 401);
    const srcOk = await rawReq(port, 'GET', '/api/sources/203.0.113.9', { Host: host, Cookie: sessCookie });
    assert.equal(srcOk.status, 200);
    const srcJson = JSON.parse(srcOk.body);
    assert.equal(srcJson.ip, '203.0.113.9');
    assert.equal(srcJson.requests, 1);
    assert.equal(srcJson.max_risk, 75);
    const srcMissing = await rawReq(port, 'GET', '/api/sources/198.51.100.254', { Host: host, Cookie: sessCookie });
    assert.equal(srcMissing.status, 404);
    const srcBad = await rawReq(port, 'GET', '/api/sources/bad!ip', { Host: host, Cookie: sessCookie });
    assert.equal(srcBad.status, 400);

    const det = await rawReq(port, 'GET', '/api/sessions/a1b2c3d4', { Host: host, Cookie: sessCookie });
    assert.equal(det.status, 200);
    const mapRes = await rawReq(port, 'GET', '/api/map/a1b2c3d4', { Host: host, Cookie: sessCookie });
    assert.equal(mapRes.status, 200);
    const mapJson = JSON.parse(mapRes.body);
    assert.deepEqual(mapJson.ips, ['203.0.113.9']);
    assert.ok(mapJson.geo && typeof mapJson.geo === 'object');

    const ipMapUnauth = await rawReq(port, 'GET', '/api/map/ip/203.0.113.9', { Host: host });
    assert.equal(ipMapUnauth.status, 401);
    const ipMapOk = await rawReq(port, 'GET', '/api/map/ip/203.0.113.9', { Host: host, Cookie: sessCookie });
    assert.equal(ipMapOk.status, 200);
    const ipMapJson = JSON.parse(ipMapOk.body);
    assert.equal(ipMapJson.ip, '203.0.113.9');
    assert.equal(ipMapJson.session_count, 1);
    assert.equal(ipMapJson.visited_hosts, 1);
    assert.ok(ipMapJson.geo && typeof ipMapJson.geo === 'object');
    const ipMapMissing = await rawReq(port, 'GET', '/api/map/ip/198.51.100.254', { Host: host, Cookie: sessCookie });
    assert.equal(ipMapMissing.status, 404);
    const ipMapBad = await rawReq(port, 'GET', '/api/map/ip/bad!ip', { Host: host, Cookie: sessCookie });
    assert.equal(ipMapBad.status, 400);
    const learned = await rawReq(port, 'GET', '/api/learned', { Host: host, Cookie: sessCookie });
    assert.equal(learned.status, 200);

    const langRes = await rawReq(
      port,
      'POST',
      '/api/lang',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: sessCookie, 'X-CSRF-Token': sessCsrf },
      JSON.stringify({ lang: 'zh-CN' }),
    );
    assert.equal(langRes.status, 200);

    const runRes = await rawReq(
      port,
      'POST',
      '/api/runs',
      { Host: host, Origin: origin, 'Content-Type': 'application/json', Cookie: sessCookie, 'X-CSRF-Token': sessCsrf },
      '{}',
    );
    assert.equal(runRes.status, 200);
    assert.equal(JSON.parse(runRes.body).run_id, 2);

    // 8. Cross-process token rotation immediately revokes active session
    await new Promise((r) => setTimeout(r, 15)); // Ensure mtimeMs advances
    await initOrRotateDashboardToken(layout.paths.private);
    const afterRotate = await rawReq(port, 'GET', '/api/overview', { Host: host, Cookie: sessCookie });
    assert.equal(afterRotate.status, 401);

    // 9. Static Zero-XSS scan on all UI JS files
    const uiDir = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../src/ui');
    for (const file of ['app.js', 'login.js', 'map.js']) {
      const src = await fsp.readFile(path.join(uiDir, file), 'utf8');
      for (const sink of ['innerHTML', 'outerHTML', 'document.write', 'insertAdjacentHTML', 'alert(', 'confirm(', 'prompt(']) {
        assert.equal(src.includes(sink), false, `forbidden DOM sink "${sink}" found in ${file}`);
      }
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});
