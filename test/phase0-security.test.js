import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createRedactor, encodeRfc5987, luhnValid, sanitizeHeaderValue, truncateUtf8 } from '../src/redactor.js';
import {
  createAlertRecord,
  createAllowlistedEventRecord,
  createBoundedJsonlWriter,
  initDataLayout,
  resolveWithin,
} from '../src/storage.js';

test('resolveWithin prevents traversal, null bytes, and partial-prefix bypasses', () => {
  const base = path.resolve('/tmp/agenttrap-sandbox');
  assert.equal(resolveWithin(base, 'events', 'events.jsonl'), path.join(base, 'events', 'events.jsonl'));
  assert.throws(() => resolveWithin(base, '..', 'agenttrap-sandbox-evil', 'x'));
  assert.throws(() => resolveWithin(base, '../etc/passwd'));
  assert.throws(() => resolveWithin(base, 'events\0.jsonl'));
  assert.throws(() => resolveWithin(base, '/etc/hosts'));
});

test('initDataLayout creates split dirs, secret, epoch, manifest with strict modes', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p0-sec-'));
  try {
    const clock = createFixedClock('2027-01-01T12:00:00.000Z');
    const layout = await initDataLayout(tmp, { clock, profile: 'freight' });

    for (const key of ['private', 'events', 'capture', 'state', 'archives']) {
      const st = await fsp.stat(layout.paths[key]);
      assert.equal(st.mode & 0o777, 0o700, `${key} should be 0700`);
    }

    const alertsSt = await fsp.stat(layout.paths.alerts);
    const alertsMode = alertsSt.mode & 0o7777;
    assert.ok(
      alertsMode === 0o2750 || alertsMode === 0o750,
      `alerts dir should be 2750 (or 0750 if OS denies SGID), got ${alertsMode.toString(8)}`,
    );

    assert.equal(layout.secret.length, 32);
    assert.equal(layout.epoch, '2027-01-01');
    assert.equal(layout.manifest.schema_version, 1);
    assert.equal(layout.manifest.world_version, 1);
    assert.equal(layout.manifest.profile, 'freight');
    assert.equal(layout.manifest.telemetry_version, 1);
    assert.equal(layout.manifest.ruleset_version, 1);

    for (const name of ['secret', 'epoch', 'manifest.json']) {
      const st = await fsp.stat(path.join(layout.paths.private, name));
      assert.equal(st.mode & 0o777, 0o600, `private/${name} should be 0600`);
    }
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('alerts writer enforces 0640 mode on initial file and rotated shard', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'agenttrap-p0-alerts-'));
  try {
    const clock = createFixedClock('2027-01-01T12:00:00.000Z');
    const layout = await initDataLayout(tmp, { clock });
    const config = loadConfig({});
    const redactor = createRedactor(layout.secret);

    const writer = createBoundedJsonlWriter({
      dir: layout.paths.alerts,
      filename: 'alerts.jsonl',
      maxBytes: 220,
      maxShards: 2,
      fileMode: 0o640,
      maxQueueBytes: 64 * 1024,
      maxLineBytes: config.limits.maxAlertBytes,
    });

    for (let i = 0; i < 4; i += 1) {
      const alert = createAlertRecord(
        {
          type: 'mcp_tool_invoked',
          lang: 'en',
          summary: `event ${i} Bearer super_secret_token_value_${i}`,
        },
        { clock, limits: config.limits, redactor },
      );
      assert.equal(writer.write(alert), true);
    }
    await writer.close();

    const active = path.join(layout.paths.alerts, 'alerts.jsonl');
    const rotated = path.join(layout.paths.alerts, 'alerts.jsonl.1');
    const activeSt = await fsp.stat(active);
    const rotatedSt = await fsp.stat(rotated);

    assert.equal(activeSt.mode & 0o777, 0o640, 'alerts.jsonl must be 0640 (group readable, not writable)');
    assert.equal(rotatedSt.mode & 0o777, 0o640, 'alerts.jsonl.1 must be 0640 (group readable, not writable)');
    const content = await fsp.readFile(active, 'utf8');
    assert.ok(!content.includes('super_secret_token_value_'), 'alert summary must redact bearer tokens');
    assert.ok(content.includes('[REDACTED:'), 'alert summary must contain redacted marker');
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('createAllowlistedEventRecord drops sensitive raw fields and emits layered schema', () => {
  const config = loadConfig({});
  const rec = createAllowlistedEventRecord(
    {
      ts: 1798806520123,
      rid: 'rid-1',
      proto: 'http',
      sid: 'a1b2c3d4',
      ip: '203.0.113.45',
      host: 'vault-eu-1a2b3c',
      method: 'GET',
      path: '/v1/secrets',
      status: 200,
      bytes: 1200,
      ua: 'test-client/1.0',
      observed: { signals: ['ua_match', 'mcp_tool_invoked'] },
      inferred: { client_type: 'coding_agent', client_key: 'claude_code', identity_confidence: 0.9344 },
      verified: null,
      risk: { score: 85, decision: 'tarpit' },
      cookie: 'session=secret',
      authorization: 'Bearer topsecret',
      password: 'hunter2',
      body: 'raw body',
      headers: { cookie: 'x' },
    },
    config.limits,
  );

  assert.equal(rec.schema_version, 1);
  assert.deepEqual(rec.observed, { signals: ['ua_match', 'mcp_tool_invoked'] });
  assert.equal(rec.inferred.ruleset_version, 1);
  assert.equal(rec.inferred.identity_confidence, 0.934);
  assert.equal(rec.verified, null);
  assert.deepEqual(rec.risk, { score: 85, decision: 'tarpit' });
  for (const forbidden of ['cookie', 'authorization', 'password', 'body', 'headers']) {
    assert.equal(Object.hasOwn(rec, forbidden), false, `must not include ${forbidden}`);
  }
});

test('redactor masks PEM, JWT, Bearer, Basic, Luhn PAN, IBAN, kv secrets, and email local parts', () => {
  const redactor = createRedactor(Buffer.alloc(32, 0xab));
  assert.equal(luhnValid('4532015112830366'), true);
  assert.equal(luhnValid('4532015112830367'), false);

  const sample = [
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
    'Authorization: Bearer abcdef1234567890',
    'Authorization: Basic dXNlcjpwYXNzMTIz',
    'token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    'card=4532 0151 1283 0366',
    'iban=DE89370400440532013000',
    'password=SuperSecretValue99',
    'user=alice.chen@example.com',
  ].join('\n');

  const out = redactor.redactText(sample);
  for (const leak of [
    'MIIEowIBAAKCAQEA',
    'abcdef1234567890',
    'dXNlcjpwYXNzMTIz',
    'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    '4532 0151 1283 0366',
    'DE89370400440532013000',
    'SuperSecretValue99',
    'alice.chen@example.com',
  ]) {
    assert.equal(out.includes(leak), false, `expected secret to be redacted: ${leak}`);
  }
  assert.ok(out.includes('@example.com'), 'email domain should remain for correlation');
});

test('truncateUtf8 and header sanitizers preserve UTF-8 validity and prevent CRLF/ERR_INVALID_CHAR', () => {
  const zh = '中文测试字符串😀结束';
  for (let b = 0; b <= Buffer.byteLength(zh, 'utf8'); b += 1) {
    const sliced = truncateUtf8(zh, b);
    assert.ok(Buffer.byteLength(sliced, 'utf8') <= b);
    assert.equal(sliced.includes('\uFFFD'), false);
  }
  assert.equal(sanitizeHeaderValue('ok\r\nInjected: 1中文'), 'okInjected: 1');
  assert.equal(encodeRfc5987("交接'说明.txt"), '%E4%BA%A4%E6%8E%A5%27%E8%AF%B4%E6%98%8E.txt');
});
