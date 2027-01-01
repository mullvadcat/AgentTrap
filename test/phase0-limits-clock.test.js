import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { clampPostEpochMs, createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createDashboardServer } from '../src/main.js';
import {
  createAllowlistedEventRecord,
  createBoundedJsonlWriter,
  initDataLayout,
  streamJsonl,
} from '../src/storage.js';

test('fixed clock handles day/month/year, leap year, +08:00 offset, and rollback clamping', () => {
  const clock = createFixedClock('2028-02-28T20:00:00.000Z');
  assert.equal(clock.dateUTC(), '2028-02-28');
  assert.equal(clock.dateInOffset(480), '2028-02-29'); // CST leap day rollover

  clock.advance(24 * 3600 * 1000);
  assert.equal(clock.dateUTC(), '2028-02-29');
  assert.equal(clock.dateInOffset(480), '2028-03-01');

  clock.set('2028-12-31T23:00:00.000Z');
  assert.equal(clock.dateInOffset(480), '2029-01-01');

  const epochMs = Date.parse('2027-01-01T00:00:00.000Z');
  assert.equal(clampPostEpochMs(epochMs - 5000, epochMs), 0);
  assert.equal(clampPostEpochMs(epochMs + 5000, epochMs), 5000);
});

test('config validates enums, defaults MCP_ENFORCE_ORIGIN=true, and fails closed on TRUST_PROXY', () => {
  const cfg = loadConfig({});
  assert.equal(cfg.profile, 'freight');
  assert.equal(cfg.mcpEnforceOrigin, true);
  assert.equal(cfg.dashBind, '127.0.0.1');
  assert.throws(() => loadConfig({ TRUST_PROXY: '1' }));
  assert.throws(() => loadConfig({ TRUST_PROXY: '1', TRAP_EDGE_SECRET: 'short' }));
  assert.throws(() => loadConfig({ HOST_MODE: 'invalid' }));
  assert.throws(() => loadConfig({ PATH_PREFIX: '../bad' }));
  assert.throws(() => loadConfig({ ALERT_WEBHOOK_URL: 'http://example.com/hook' }));

  const proxied = loadConfig({ TRUST_PROXY: '1', TRAP_EDGE_SECRET: '0123456789abcdef0123456789abcdef' });
  assert.equal(proxied.trustProxy, true);
});

test('bounded writer enforces backpressure queue cap and streamJsonl replays cleanly', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p0-stream-'));
  try {
    const clock = createFixedClock('2027-01-01T00:00:00.000Z');
    const layout = await initDataLayout(tmp, { clock });
    const config = loadConfig({});

    // Backpressure test with tiny maxQueueBytes
    const tinyWriter = createBoundedJsonlWriter({
      dir: layout.paths.events,
      filename: 'events.jsonl',
      maxBytes: 1024 * 1024,
      maxShards: 2,
      fileMode: 0o600,
      maxQueueBytes: 700,
      maxLineBytes: config.limits.maxJsonlLineBytes,
    });

    let accepted = 0;
    for (let i = 0; i < 10; i += 1) {
      const rec = createAllowlistedEventRecord(
        { ts: clock.now() + i, rid: `r-${i}`, path: `/item/${i}`, ua: 'x'.repeat(120) },
        config.limits,
      );
      if (tinyWriter.write(rec)) accepted += 1;
    }
    await tinyWriter.close();
    const stats = tinyWriter.getStats();
    assert.ok(accepted >= 1);
    assert.ok(stats.dropped >= 1, 'writer must drop records when queue cap is exceeded');

    // Replay with streamJsonl
    const replayed = [];
    const { count, skipped } = await streamJsonl(
      path.join(layout.paths.events, 'events.jsonl'),
      (item) => replayed.push(item),
    );
    assert.equal(skipped, 0);
    assert.equal(count, stats.written);
    assert.equal(replayed.length, stats.written);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('initDataLayout persists manifest and epoch across restarts', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p0-persist-'));
  try {
    const c1 = createFixedClock('2027-01-01T00:00:00.000Z');
    const first = await initDataLayout(tmp, { clock: c1, profile: 'freight' });

    const c2 = createFixedClock('2027-02-15T00:00:00.000Z');
    const second = await initDataLayout(tmp, { clock: c2, profile: 'freight' });

    assert.equal(second.epoch, '2027-01-01');
    assert.deepEqual(second.secret, first.secret);
    assert.deepEqual(second.manifest, first.manifest);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('health server binds strictly to 127.0.0.1 and exposes no secrets', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p0-http-'));
  const clock = createFixedClock('2027-01-01T00:00:00.000Z');
  const { paths, manifest, secret } = await initDataLayout(tmp, { clock, profile: 'freight' });
  const config = loadConfig({ DASH_BIND: '127.0.0.1', DASH_PORT: '1' });
  // Override port to ephemeral 0 for safe parallel test execution
  const server = await createDashboardServer({
    config: { ...config, dashPort: 0 },
    manifest,
    secret,
    privateDir: paths.private,
    clock,
    phase: 0,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });
  try {
    const addr = server.address();
    assert.equal(addr.address, '127.0.0.1');
    const res = await fetch(`http://127.0.0.1:${addr.port}/healthz`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const text = await res.text();
    assert.equal(text.includes(secret.toString('hex')), false);
    const json = JSON.parse(text);
    assert.equal(json.status, 'ok');
    assert.equal(json.phase, 0);
    assert.equal(json.epoch, '2027-01-01');

    const bad = await fetch(`http://127.0.0.1:${addr.port}/healthz`, { method: 'PUT' });
    assert.equal(bad.status, 405);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('deployment manifests enforce P0 isolation, entrypoint, SGID, and minimal ports', async () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
  const compose = await fsp.readFile(path.join(root, 'deploy/docker-compose.yml'), 'utf8');
  const tcpOverride = await fsp.readFile(path.join(root, 'deploy/docker-compose.tcp.yml'), 'utf8');
  const setupSh = await fsp.readFile(path.join(root, 'deploy/setup-vps.sh'), 'utf8');

  assert.match(compose, /entrypoint:\s*\["nginx",\s*"-g",\s*"daemon off;"\]/);
  assert.doesNotMatch(compose, /"2222:2222"/, 'base compose must not expose SSH tarpit port');
  assert.doesNotMatch(compose, /"63790:63790"/, 'base compose must not expose Redis bait port');
  assert.match(compose, /TRAP_EDGE_SECRET=\$\{TRAP_EDGE_SECRET:\?/);
  assert.match(compose, /image:\s*agenttrap:local/);
  assert.match(compose, /user:\s*"10002:10002"/);
  assert.match(compose, /\.\/data\/alerts:\/app\/alerts:ro/);
  assert.doesNotMatch(compose, /\.\/data:\/app\/data:ro/);
  assert.match(compose, /max-size:\s*"10m"/);
  assert.match(compose, /healthcheck:/);

  assert.match(tcpOverride, /"2222:2222"/);
  assert.match(tcpOverride, /"63790:63790"/);

  assert.match(setupSh, /chmod 2750 "\$\{DATA_ROOT\}\/alerts"/);
  assert.match(setupSh, /EXISTING_SWAP_MB.*1024/s);
  assert.match(setupSh, /br-agenttrap/);
  assert.match(setupSh, /DOCKER-USER/);
});
