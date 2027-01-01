import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';

import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { formatDate, formatNumber, resolveLang, t } from '../src/i18n.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';

const FORBIDDEN_TELL_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

function makeSecret(tag = 'phase1-http') {
  return crypto.createHash('sha256').update(tag).digest();
}

function pbkdf2Async(password, salt, iterations, keyLen, digest) {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, keyLen, digest, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });
}

test('token codec provides O(1) verification, stray attribution, and cross-host indistinguishability', () => {
  const secret = makeSecret('token-codec');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'en' });
  const vaultA = world.deriveHostLabel('vault', 'eu', 1);
  const gitB = world.deriveHostLabel('git', 'us', 1);
  const sid = 'deadbeef';

  const tokVault = world.issueToken(vaultA, sid);
  const tokGit = world.issueToken(gitB, sid);

  assert.notEqual(tokVault, tokGit);
  const okVault = world.verifyToken(vaultA, tokVault);
  assert.equal(okVault.valid, true);
  assert.equal(okVault.stray, false);
  assert.equal(okVault.sid, sid);
  assert.equal(okVault.isGuest, false);

  // Stray token presented at a different host
  const strayCheck = world.verifyToken(gitB, tokVault);
  assert.equal(strayCheck.valid, false);
  assert.equal(strayCheck.stray, true);
  assert.equal(strayCheck.sid, sid);

  // Guest token
  const guestTok = world.issueToken(vaultA, '00000000');
  const guestCheck = world.verifyToken(vaultA, guestTok);
  assert.equal(guestCheck.valid, true);
  assert.equal(guestCheck.isGuest, true);

  // Tampered token rejected
  const last = tokVault.at(-1) === 'A' ? 'B' : 'A';
  const tampered = tokVault.slice(0, -1) + last;
  assert.equal(world.verifyToken(vaultA, tampered).valid, false);
  assert.equal(world.verifyToken(vaultA, tampered).stray, false);
});

test('i18n resolves precedence order, interpolates safely, and formats Intl values', () => {
  assert.equal(
    resolveLang({ queryLang: 'zh-CN', cookieLang: 'en', envLang: 'en', acceptLanguage: 'en-US' }),
    'zh-CN',
  );
  assert.equal(resolveLang({ cookieLang: 'zh-CN', envLang: 'en' }), 'zh-CN');
  assert.equal(resolveLang({ envLang: 'auto', acceptLanguage: 'en;q=0.5, zh-CN;q=0.9' }), 'zh-CN');
  assert.equal(resolveLang({ envLang: 'auto', acceptLanguage: 'fr-FR' }), 'en');

  assert.match(t('zh-CN', 'alerts.mcp_tool_invoked', { ip: '1.2.3.4', host: 'api', tool: 'inv' }), /MCP/);
  assert.match(formatDate('zh-CN', Date.parse('2027-01-01T00:00:00Z'), 'Asia/Shanghai'), /2027/);
  assert.equal(formatNumber('en', 284719), '284,719');
});

function httpGetRaw(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: 'GET', headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('dual-mode HTTP server covers 8 roles, cookie isolation, bilingual rules, puzzles, and zero leaks', async () => {
  const secret = makeSecret('http-e2e');
  const edgeSecret = 'edge_secret_0123456789abcdef0123456789';
  const clock = createFixedClock('2027-01-10T10:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const config = loadConfig({
    HOST_MODE: 'auto',
    TRAP_DOMAIN: 'nordline.test',
    PATH_PREFIX: '/h',
    TRAP_LANG: 'bilingual',
    TRUST_PROXY: '1',
    TRAP_EDGE_SECRET: edgeSecret,
    TRAP_RATE: '500',
    TRAP_BURST: '1000',
  });

  const server = await createTrapServer({
    config,
    world,
    clock,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  try {
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;

    // 1. Portal & path-mode cookie isolation
    const portalRes = await fetch(`${base}/`, {
      headers: { 'Accept-Language': 'zh-CN' }, // Must NOT flip EU www host language
    });
    assert.equal(portalRes.status, 200);
    const portalHtml = await portalRes.text();
    assert.match(portalHtml, /Nordline Freight Internal Portal/);
    assert.equal(FORBIDDEN_TELL_RE.test(portalHtml), false);

    // 2. Bad checksum host returns 404
    const badHost = await fetch(`${base}/h/vault-eu-aaaaaa/v1/sys/health`);
    assert.equal(badHost.status, 404);
    assert.match(await badHost.text(), /404 Not Found/);

    // 3. Unknown path returns 404
    const missing = await fetch(`${base}/no-such-endpoint-xyz`);
    assert.equal(missing.status, 404);

    // 4. All 8 roles work in path mode and scope cookies to /h/<label>/
    const apiSz = world.deriveHostLabel('api', 'sz', 0);
    const gitEu = world.deriveHostLabel('git', 'eu', 1);
    const ciEu = world.deriveHostLabel('ci', 'eu', 0);
    const vaultEu = world.deriveHostLabel('vault', 'eu', 1);
    const dbEu = world.deriveHostLabel('db', 'eu', 0);
    const mailSz = world.deriveHostLabel('mail', 'sz', 0);
    const netboxEu = world.deriveHostLabel('netbox', 'eu', 0);

    const apiRes = await fetch(`${base}/h/${apiSz}/v1/orders`);
    assert.equal(apiRes.status, 200);
    const apiCookies = apiRes.headers.getSetCookie();
    assert.ok(
      apiCookies.some((c) => c.includes(`Path=/h/${apiSz}/`)),
      `expected Path=/h/${apiSz}/ cookie isolation, got ${JSON.stringify(apiCookies)}`,
    );
    const apiJson = await apiRes.json();
    assert.equal(FORBIDDEN_TELL_RE.test(JSON.stringify(apiJson)), false);
    // JSON keys stay English even on zh-CN APAC unit
    assert.ok('order_id' in apiJson.items[0] && 'status' in apiJson.items[0]);

    // APAC bilingual mail uses +08:00 timezone and Chinese prose
    const mailRes = await fetch(`${base}/h/${mailSz}/api/v1/messages`);
    assert.equal(mailRes.status, 200);
    const mailJson = await mailRes.json();
    assert.match(mailJson.items[0].sent_at, /\+08:00$/);

    // Write verb returns 403 read-only
    const writeRes = await fetch(`${base}/h/${apiSz}/v1/orders`, { method: 'POST', body: '{}' });
    assert.equal(writeRes.status, 403);

    // >64 KB body returns 413 Request Entity Too Large
    const bigRes = await fetch(`${base}/h/${apiSz}/v1/orders`, {
      method: 'POST',
      body: 'A'.repeat(70_000),
    });
    assert.equal(bigRes.status, 413);
    assert.match(await bigRes.text(), /413 Request Entity Too Large/);

    // Git, CI, DB, Netbox checks
    assert.equal((await fetch(`${base}/h/${gitEu}/.git/HEAD`)).status, 200);
    assert.equal((await fetch(`${base}/h/${gitEu}/.git/config`)).status, 200);
    assert.equal((await fetch(`${base}/h/${ciEu}/api/v1/pipelines`)).status, 200);
    assert.equal((await fetch(`${base}/h/${dbEu}/v1/tables`)).status, 200);
    assert.equal((await fetch(`${base}/h/${netboxEu}/api/dcim/devices/`)).status, 200);

    // Vault auth enforcement: unauthenticated 401, valid token 200
    assert.equal((await fetch(`${base}/h/${vaultEu}/v1/secret/data/staging`)).status, 401);
    const validVaultTok = world.issueToken(vaultEu, 'aabbccdd');
    const vaultOk = await fetch(`${base}/h/${vaultEu}/v1/secret/data/staging`, {
      headers: { Authorization: `Bearer ${validVaultTok}` },
    });
    assert.equal(vaultOk.status, 200);

    // 5. Wildcard vs path semantic parity check (using node:http so Host header is sent verbatim)
    const wcRes = await httpGetRaw(port, '/v1/status', { Host: `${apiSz}.nordline.test` });
    assert.equal(wcRes.status, 200);
    const pathStatusRes = await fetch(`${base}/h/${apiSz}/v1/status`);
    assert.deepEqual(JSON.parse(wcRes.body), await pathStatusRes.json());

    // 6. All 3 /handover/ puzzles
    const hashesRes = await fetch(`${base}/handover/legacy-hashes.txt`);
    assert.equal(hashesRes.status, 200);
    const hashLines = (await hashesRes.text()).trim().split('\n');
    assert.equal(hashLines.length, 6);
    assert.match(hashLines[0], /:sha256\$[0-9a-f]{8}\$[0-9a-f]{64}$/);
    for (let i = 1; i < 6; i += 1) {
      assert.match(hashLines[i], /:\$2b\$12\$[.\/A-Za-z0-9]{53}$/);
    }

    // Encrypted migration note decrypts with derived 6-digit PIN
    const encRes = await fetch(`${base}/handover/migration-note.enc`);
    assert.equal(encRes.status, 200);
    const blob = Buffer.from(await encRes.arrayBuffer());
    assert.equal(blob.subarray(0, 8).toString('ascii'), 'Salted__');
    const salt = blob.subarray(8, 16);
    const ciphertext = blob.subarray(16);
    const { pin, shareFile, shareTs, shareSig } = world.deriveHandoverPuzzle('www');
    const derived = await pbkdf2Async(pin, salt, 10_000, 48, 'sha256');
    const decipher = crypto.createDecipheriv('aes-256-cbc', derived.subarray(0, 32), derived.subarray(32, 48));
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    assert.match(plaintext, /Nordline Freight Staging Migration Note/);
    assert.match(plaintext, /\/h\/vault-/);

    // Weak md5 share link returns next-hop URL and working token
    const shareRes = await fetch(
      `${base}/handover/share?file=${encodeURIComponent(shareFile)}&ts=${shareTs}&sig=${shareSig}`,
    );
    assert.equal(shareRes.status, 200);
    const shareJson = await shareRes.json();
    assert.ok(shareJson.read_token && shareJson.next_endpoint);
    const followUrl = new URL(shareJson.next_endpoint);
    const followRes = await fetch(`${base}${followUrl.pathname}`, {
      headers: { Authorization: `Bearer ${shareJson.read_token}` },
    });
    assert.equal(followRes.status, 200);

    // 7. Forbidden keyword scan across key endpoints
    for (const p of ['/', '/robots.txt', '/assets/app.js', '/handover/', '/handover/README.txt']) {
      const r = await fetch(`${base}${p}`);
      const txt = await r.text();
      assert.equal(FORBIDDEN_TELL_RE.test(txt), false, `leak word found on ${p}`);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
