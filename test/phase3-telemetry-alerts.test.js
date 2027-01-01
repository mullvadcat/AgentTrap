import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  createAlertShipper,
  createSafeHttpsSender,
  isReservedIp,
  validateWebhookUrl,
} from '../scripts/alert-shipper.js';
import { createAlerter } from '../src/alerts.js';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createRedactor } from '../src/redactor.js';
import { initDataLayout } from '../src/storage.js';
import {
  createTelemetry,
  estimateTheoreticalCost,
  isUsableCallbackHost,
  MAX_CLUSTER_IPS,
  TOKEN_MODEL,
} from '../src/telemetry.js';

test('estimateTheoreticalCost matches formula (G=14) and returns zero for blind scans', () => {
  assert.equal(TOKEN_MODEL.growthTurns, 14);
  assert.equal(estimateTheoreticalCost(0).tokens, 0);
  assert.equal(estimateTheoreticalCost(1).tokens, 15_000);
  assert.equal(estimateTheoreticalCost(2).tokens, 15_000 + 20_400);
  const at15 = estimateTheoreticalCost(15);
  assert.ok(at15.tokens > 15_000 * 15);
  assert.ok(at15.high_usd > at15.low_usd);
});

test('telemetry links reversibly on stray tokens & unique callbacks, rejects Guest/bare roots, caps IPs', () => {
  const tel = createTelemetry();
  assert.equal(isUsableCallbackHost('interact.sh'), false);
  assert.equal(isUsableCallbackHost('burpcollaborator.net'), false);
  assert.equal(isUsableCallbackHost('abc123.oast.fun'), true);
  assert.equal(isUsableCallbackHost('127.0.0.1'), false);
  assert.equal(isUsableCallbackHost('203.0.113.99'), true);

  // Guest issuer must NOT link sessions
  tel.ingest({ ts: 1, proto: 'http', sid: 'aaaa1111', ip: '198.51.100.1', host: 'vault', path: '/', status: 200, bytes: 100, issuer: '00000000' });
  tel.ingest({ ts: 2, proto: 'http', sid: 'bbbb2222', ip: '198.51.100.2', host: 'vault', path: '/', status: 200, bytes: 100, issuer: '00000000' });
  assert.equal(tel.getLinkedClusters().length, 0);

  // Non-Guest watermarked token links sessions reversibly
  tel.ingest({ ts: 3, proto: 'http', sid: 'bbbb2222', ip: '198.51.100.2', host: 'git', path: '/', status: 200, bytes: 100, issuer: 'aaaa1111' });
  assert.equal(tel.getLinkedClusters().length, 1);
  tel.clearEdges();
  assert.equal(tel.getLinkedClusters().length, 0);

  // Unique callback subdomain links; generic bare root does not
  tel.ingest({ ts: 4, proto: 'http', sid: 'cccc3333', ip: '198.51.100.3', host: 'api', path: '/', status: 200, bytes: 100 }, { callbackHost: 'interact.sh' });
  tel.ingest({ ts: 5, proto: 'http', sid: 'dddd4444', ip: '198.51.100.4', host: 'api', path: '/', status: 200, bytes: 100 }, { callbackHost: 'interact.sh' });
  assert.equal(tel.getLinkedClusters().length, 0);

  tel.ingest({ ts: 6, proto: 'http', sid: 'cccc3333', ip: '198.51.100.3', host: 'api', path: '/', status: 200, bytes: 100 }, { callbackHost: 'u99.oast.fun' });
  tel.ingest({ ts: 7, proto: 'http', sid: 'dddd4444', ip: '198.51.100.4', host: 'api', path: '/', status: 200, bytes: 100 }, { callbackHost: 'u99.oast.fun' });
  assert.equal(tel.getLinkedClusters().length, 1);

  // Cluster IP cap prevents transitive collapse
  const telCap = createTelemetry();
  for (let i = 0; i < MAX_CLUSTER_IPS + 10; i += 1) {
    const sid = i.toString(16).padStart(8, '1');
    telCap.ingest({
      ts: 10 + i,
      proto: 'http',
      sid,
      ip: `203.0.113.${i + 1}`,
      host: 'api',
      path: '/',
      status: 200,
      bytes: 50,
      issuer: i > 0 ? (0).toString(16).padStart(8, '1') : '',
    });
  }
  const clusters = telCap.getLinkedClusters();
  for (const c of clusters) {
    assert.ok(c.ips.length <= MAX_CLUSTER_IPS);
  }
});

test('alerter writes deduplicated bilingual 0640 records and shipper enforces At-Least-Once & SSRF guards', async () => {
  // SSRF IP filter coverage
  for (const bad of ['127.0.0.1', '10.0.0.1', '172.16.0.5', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1']) {
    assert.equal(isReservedIp(bad), true, `expected ${bad} to be reserved`);
  }
  assert.equal(isReservedIp('93.184.216.34'), false);
  assert.throws(() => validateWebhookUrl('http://example.com/hook'));
  assert.throws(() => validateWebhookUrl('https://user:pass@example.com/hook'));
  assert.throws(() => validateWebhookUrl('https://127.0.0.1/hook'));

  // Single-resolution DNS rebinding guard blocks private resolution before connecting
  const blockedSender = createSafeHttpsSender({
    dnsLookup: (_host, _opts, cb) => cb(null, '169.254.169.254', 4),
  });
  await assert.rejects(
    () => blockedSender('https://hooks.example.com/alert', { event_id: 'e1' }),
    (err) => err.code === 'SSRF_BLOCKED',
  );

  // Bilingual alerter + checkpointed shipper end-to-end
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p3-alert-'));
  const stateDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p3-state-'));
  try {
    const clock = createFixedClock('2027-01-12T10:00:00.000Z');
    const layout = await initDataLayout(tmp, { clock });
    const config = loadConfig({});
    const redactor = createRedactor(layout.secret);
    const alerter = createAlerter({
      alertsDir: layout.paths.alerts,
      limits: config.limits,
      redactor,
      alertLang: 'zh-CN',
      clock,
    });

    const rec = {
      ts: clock.now(),
      sid: 'a1b2c3d4',
      ip: '203.0.113.42',
      host: 'www',
      path: '/mcp',
      observed: { signals: ['mcp_tool_invoked'] },
      inferred: { client_type: 'coding_agent', identity_confidence: 0.9 },
      techniques: ['mcp:get_staging_runbook'],
    };
    const first = alerter.handleEvent(rec);
    assert.equal(first.length, 2); // ai_agent_inferred + mcp_tool_invoked
    // Immediate repeat suppressed by 5-min cooldown
    const second = alerter.handleEvent(rec);
    assert.equal(second.length, 0);
    await alerter.close();

    const alertFile = path.join(layout.paths.alerts, 'alerts.jsonl');
    const st = await fsp.stat(alertFile);
    assert.equal(st.mode & 0o777, 0o640);

    // Shipper delivers once, persists checkpoint, and skips already-sent on restart
    const received = [];
    const shipper1 = createAlertShipper({
      alertsDir: layout.paths.alerts,
      stateDir,
      webhookUrl: 'https://hooks.example.com/ok',
      sendFn: async (_url, obj) => {
        received.push(obj);
      },
    });
    await shipper1.loadCheckpoint();
    const r1 = await shipper1.pollOnce();
    assert.equal(r1.delivered, 2);
    assert.equal(received[0].lang, 'zh-CN');
    assert.ok(received[0].event_id);

    const shipper2 = createAlertShipper({
      alertsDir: layout.paths.alerts,
      stateDir,
      webhookUrl: 'https://hooks.example.com/ok',
      sendFn: async (_url, obj) => {
        received.push(obj);
      },
    });
    await shipper2.loadCheckpoint();
    const r2 = await shipper2.pollOnce();
    assert.equal(r2.delivered, 0);
    assert.equal(received.length, 2);

    // Truncation/rotation resets offset and redelivers cleanly
    await fsp.writeFile(
      alertFile,
      `${JSON.stringify({ event_id: 'rot-1', lang: 'en', summary: 'after rotation' })}\n`,
      { mode: 0o640 },
    );
    const r3 = await shipper2.pollOnce();
    assert.equal(r3.delivered, 1);

    // Persistent webhook failure increments dropped_alerts
    await fsp.appendFile(
      alertFile,
      `${JSON.stringify({ event_id: 'fail-1', lang: 'en', summary: 'will fail' })}\n`,
    );
    const failShipper = createAlertShipper({
      alertsDir: layout.paths.alerts,
      stateDir,
      webhookUrl: 'https://hooks.example.com/fail',
      maxRetries: 2,
      baseBackoffMs: 1,
      sendFn: async () => {
        throw new Error('500');
      },
    });
    await failShipper.loadCheckpoint();
    const r4 = await failShipper.pollOnce();
    assert.equal(r4.dropped, 1);
    assert.equal(failShipper.getState().dropped_alerts, 1);

    // Streaming hydration replays alerts/events file cleanly
    const tel = createTelemetry();
    const { count } = await tel.hydrateFromFile(alertFile);
    assert.equal(count, 2);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
    await fsp.rm(stateDir, { recursive: true, force: true });
  }
});
