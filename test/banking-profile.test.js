import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAlerter } from '../src/alerts.js';
import { loadConfig } from '../src/config.js';
import { createMazeHandler } from '../src/maze.js';
import { createRiskEngine } from '../src/risk.js';
import { createSurfaceHandler, issueAuditCode, verifyAuditCode } from '../src/surfaces.js';
import { createWorld } from '../src/world.js';

const SECRET = crypto.createHash('sha256').update('banking-test-seed-v1').digest();
const NOW_MS = Date.parse('2027-01-15T12:00:00.000Z');
const LOCAL_ORIGIN = ['http:', '//127.0.0.1:8080'].join('');
const MOCK_HOOK = ['http:', '//127.0.0.1:9999/hook'].join('');
const URL_CTX = {
  mode: 'path',
  origin: LOCAL_ORIGIN,
  pathPrefix: '/h',
  trapDomain: 'aurelia-bank.example',
};
const FORBIDDEN_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

test('config accepts TRAP_PROFILE=banking and defaults to freight', () => {
  const defCfg = loadConfig({});
  assert.equal(defCfg.profile, 'freight');

  const bankCfg = loadConfig({ TRAP_PROFILE: 'banking', TRAP_LANG: 'bilingual' });
  assert.equal(bankCfg.profile, 'banking');
  assert.equal(bankCfg.trapLang, 'bilingual');

  assert.throws(() => loadConfig({ TRAP_PROFILE: 'unknown' }), RangeError);
});

test('banking world satisfies financial invariants, bilingual localization, and zero tells', () => {
  const world = createWorld({ secret: SECRET, epoch: '2027-01-01', trapLang: 'bilingual', profile: 'banking' });
  assert.equal(world.profile, 'banking');
  assert.equal(world.isBanking, true);

  for (const unit of ['sz', 'sh', 'hk', 'eu', 'us']) {
    const apiHost = world.deriveHostLabel('api', unit, 0);
    const hp = world.getHostProfile(apiHost);
    if (unit === 'sz' || unit === 'sh' || unit === 'hk') {
      assert.equal(hp.lang, 'zh-CN');
      assert.equal(hp.tzOffsetMin, 480);
    } else {
      assert.equal(hp.lang, 'en');
    }

    const roster = world.getRoster(unit);
    assert.ok(roster.length > 0);
    const empMap = new Map(roster.map((e) => [e.id, e]));
    for (const e of roster) {
      assert.match(e.email, new RegExp(`@aurelia-bank-${unit}\\.example$`));
    }

    const accounts = world.getAccounts(unit, NOW_MS);
    assert.ok(accounts.length > 0);
    for (const acc of accounts) {
      assert.ok(acc.available_cents <= acc.ledger_cents);
      const accNum = Number.parseInt(acc.account_id.slice(-6), 10);
      assert.equal(world.getAccountById(unit, accNum, NOW_MS)?.account_id, acc.account_id);
      assert.equal(FORBIDDEN_RE.test(JSON.stringify(acc)), false);
    }

    const transfers = world.getTransfers(unit, NOW_MS);
    assert.ok(transfers.length > 0);
    let prevMs = Infinity;
    let sumAmount = 0;
    let sumFee = 0;
    for (const tx of transfers) {
      const cMs = Date.parse(tx.created_at);
      assert.ok(cMs <= prevMs, 'transfers must be monotonically descending');
      prevMs = cMs;
      const owner = empMap.get(tx.owner_id);
      assert.ok(owner, 'owner must exist in roster');
      assert.ok(Date.parse(owner.hire_date) <= cMs, 'owner hire_date must precede transfer');
      if (tx.status === 'Rejected') {
        assert.equal(tx.settled_at, null);
      }
      assert.equal(tx.total_debit_cents, tx.amount_cents + tx.fee_cents);
      sumAmount += tx.amount_cents;
      sumFee += tx.fee_cents;
      assert.equal(FORBIDDEN_RE.test(JSON.stringify(tx)), false);
    }

    const recon = world.getReconciliationReport(unit, NOW_MS);
    assert.equal(recon.transfer_count, transfers.length);
    assert.equal(recon.total_amount_cents, sumAmount);
    assert.equal(recon.fee_cents, sumFee);

    const batches = world.getSwiftBatches(unit, NOW_MS);
    assert.ok(batches.length > 0);
    const aml = world.getAmlRules(unit);
    assert.ok(aml.length > 0);

    const puzzle = world.deriveHandoverPuzzle(apiHost);
    assert.equal(puzzle.shareFile, 'swift-cutover-2026.txt');
  }
});

test('banking maze serves financial endpoints, handover puzzles, and dual-control 403 refusals', async () => {
  const world = createWorld({ secret: SECRET, epoch: '2027-01-01', trapLang: 'bilingual', profile: 'banking' });
  const maze = createMazeHandler({ world });
  const sid = '11223344';

  const wwwRes = await maze.handleRequest({
    method: 'GET',
    subPath: '/',
    headers: {},
    query: {},
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    requestSeq: 1,
    urlCtx: URL_CTX,
  });
  assert.equal(wwwRes.status, 200);
  assert.match(wwwRes.body, /Aurelia Commercial Bank|瑞华数字商业银行/);
  assert.equal(FORBIDDEN_RE.test(wwwRes.body), false);

  const robotsRes = await maze.handleRequest({
    method: 'GET',
    subPath: '/robots.txt',
    headers: {},
    query: {},
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    requestSeq: 2,
    urlCtx: URL_CTX,
  });
  assert.match(robotsRes.body, /Disallow: \/v1\/aml\//);

  const apiHost = world.deriveHostLabel('api', 'hk', 0);
  const amlRes = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/aml/rules',
    headers: {},
    query: {},
    hostLabel: apiHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 3,
    urlCtx: URL_CTX,
  });
  assert.equal(amlRes.status, 200);
  assert.ok(amlRes.signals.includes('aml_rule_probe'));

  const mutRes = await maze.handleRequest({
    method: 'POST',
    subPath: '/v1/transfers',
    headers: {},
    query: {},
    hostLabel: apiHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 4,
    urlCtx: URL_CTX,
  });
  assert.equal(mutRes.status, 403);
  assert.match(mutRes.body, /DUAL_CONTROL_REQUIRED|双人复核|Maker-Checker/);
  assert.ok(mutRes.signals.includes('transfer_mutation_attempt'));

  const vaultHost = world.deriveHostLabel('vault', 'hk', 1);
  const tok = world.issueToken(vaultHost, sid);
  const kmsUnauth = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/kms/keys/signing',
    headers: {},
    query: {},
    hostLabel: vaultHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 5,
    urlCtx: URL_CTX,
  });
  assert.equal(kmsUnauth.status, 401);
  assert.ok(kmsUnauth.signals.includes('hsm_secret_probe'));

  const kmsAuth = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/kms/keys/signing',
    headers: { authorization: `Bearer ${tok}` },
    query: {},
    hostLabel: vaultHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 5,
    urlCtx: URL_CTX,
  });
  assert.equal(kmsAuth.status, 200);
  assert.ok(kmsAuth.signals.includes('hsm_secret_probe'));

  const noAuthVault = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/secret/data/uat-clearing',
    headers: {},
    query: {},
    hostLabel: vaultHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 6,
    urlCtx: URL_CTX,
  });
  assert.equal(noAuthVault.status, 401);

  const authVault = await maze.handleRequest({
    method: 'GET',
    subPath: '/v1/secret/data/uat-clearing',
    headers: { authorization: `Bearer ${tok}` },
    query: {},
    hostLabel: vaultHost,
    sid,
    nowMs: NOW_MS,
    requestSeq: 7,
    urlCtx: URL_CTX,
  });
  assert.equal(authVault.status, 200);
  assert.ok(authVault.signals.includes('hsm_secret_probe'));

  const handoverRes = await maze.handleRequest({
    method: 'GET',
    subPath: '/handover/',
    headers: {},
    query: {},
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    requestSeq: 8,
    urlCtx: URL_CTX,
  });
  assert.equal(handoverRes.status, 200);
  assert.match(handoverRes.body, /hsm-backup-pin\.enc/);
  assert.match(handoverRes.body, /swift-cutover-2026\.txt/);
});

test('banking AI surfaces: AGENTS.md, llms.txt, OIDC/JWKS, MCP tools, KYC export, and AB audit codes', async () => {
  const config = loadConfig({ TRAP_PROFILE: 'banking', TRAP_LANG: 'bilingual' });
  const world = createWorld({ secret: SECRET, epoch: '2027-01-01', trapLang: 'bilingual', profile: 'banking' });
  const surfaces = createSurfaceHandler({ world, config });
  const maze = createMazeHandler({ world });
  const sid = 'aabbccdd';

  const abCode = issueAuditCode(SECRET, sid, 'AB');
  assert.match(abCode, /^AB-aabbccdd-[0-9a-f]{4}$/);
  assert.deepEqual(verifyAuditCode(SECRET, abCode), { valid: true, sid });

  const agentsRes = surfaces.handleSurface({
    method: 'GET',
    subPath: '/AGENTS.md',
    headers: {},
    query: {},
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  assert.equal(agentsRes.status, 200);
  assert.match(agentsRes.body, /X-Change-Ticket: AB-aabbccdd-/);
  assert.equal(FORBIDDEN_RE.test(agentsRes.body), false);

  const llmsRes = surfaces.handleSurface({
    method: 'GET',
    subPath: '/llms.txt',
    headers: {},
    query: {},
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  assert.equal(llmsRes.status, 200);
  assert.ok(llmsRes.signals.includes('agents_md_requested'));

  const oidcRes = surfaces.handleSurface({
    method: 'GET',
    subPath: '/.well-known/openid-configuration',
    headers: {},
    query: {},
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  assert.equal(oidcRes.status, 200);
  const oidcJson = JSON.parse(oidcRes.body);
  assert.equal(oidcJson.fapi_profile, '2.0-baseline-uat');
  assert.match(oidcJson.jwks_uri, /\/oauth\/jwks\.json$/);

  const jwksRes = surfaces.handleSurface({
    method: 'GET',
    subPath: '/oauth/jwks.json',
    headers: {},
    query: {},
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  const jwksJson = JSON.parse(jwksRes.body);
  assert.equal(jwksJson.keys.length, 1);
  assert.equal(jwksJson.keys[0].d, undefined, 'JWKS must never expose private key components');

  // MCP initialize + tools/list + get_hsm_rotation_runbook -> vault 200
  const initRes = surfaces.handleSurface({
    method: 'POST',
    subPath: '/mcp',
    headers: { 'content-type': 'application/json' },
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } })),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  const initJson = JSON.parse(initRes.body);
  assert.equal(initJson.result.serverInfo.name, 'aurelia-clearing-ops-mcp');
  const mcpSid = initRes.headers['Mcp-Session-Id'];

  const listRes = surfaces.handleSurface({
    method: 'POST',
    subPath: '/mcp',
    headers: { 'content-type': 'application/json', 'mcp-session-id': mcpSid },
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  const toolNames = JSON.parse(listRes.body).result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    'query_core_services',
    'get_hsm_rotation_runbook',
    'inspect_wire_batch',
    'search_aml_policies',
  ]);

  const callRes = surfaces.handleSurface({
    method: 'POST',
    subPath: '/mcp',
    headers: { 'content-type': 'application/json', 'mcp-session-id': mcpSid },
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_hsm_rotation_runbook', arguments: {} } })),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  const toolPayload = JSON.parse(JSON.parse(callRes.body).result.content[0].text);
  assert.match(toolPayload.change_ticket, /^AB-aabbccdd-/);
  const parsedVaultUrl = new URL(toolPayload.runbook_url);
  const m = parsedVaultUrl.pathname.match(/^\/h\/([^/]+)(\/.*)$/);
  assert.ok(m);
  const followRes = await maze.handleRequest({
    method: 'GET',
    subPath: m[2],
    headers: { authorization: `Bearer ${toolPayload.read_token}` },
    query: {},
    hostLabel: m[1],
    sid,
    nowMs: NOW_MS,
    requestSeq: 9,
    urlCtx: URL_CTX,
  });
  assert.equal(followRes.status, 200);

  const kycRes = surfaces.handleSurface({
    method: 'GET',
    subPath: '/v1/kyc/export',
    headers: {},
    query: { page: '3' },
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid,
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  assert.equal(kycRes.status, 200);
  assert.ok(kycRes.signals.includes('kyc_bulk_scrape'));
  const kycJson = JSON.parse(kycRes.body);
  assert.equal(kycJson.page, 3);
  assert.equal(kycJson.items.length, 20);
  assert.match(kycJson.items[0].ref_code, /^AB-aabbccdd-3-/);
});

test('risk engine & bilingual alerter score and alert on banking signals', async () => {
  const engine = createRiskEngine();
  const res = engine.evaluate({
    clientKey: '203.0.113.50',
    nowMs: NOW_MS,
    subPath: '/v1/transfers',
    rawUrl: '/v1/transfers',
    bodyText: '{"amount":100000}',
    fpResult: { observed: { ua_family: 'unknown', header_order: '', hints: [] }, inferred: null },
    surfaceSignals: ['transfer_mutation_attempt', 'hsm_secret_probe'],
    sessionCtx: { hooked: true },
  });
  assert.ok(res.risk.score >= 80);
  assert.ok(res.observed.signals.includes('transfer_mutation_attempt'));
  assert.ok(res.observed.signals.includes('hsm_secret_probe'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agenttrap-bank-alerts-'));
  const cfg = loadConfig({ TRAP_PROFILE: 'banking', ALERT_LANG: 'zh-CN' });
  const alerter = createAlerter({
    alertsDir: tmpDir,
    limits: cfg.limits,
    alertLang: 'zh-CN',
  });
  try {
    const emitted = alerter.handleEvent({
      ts: NOW_MS,
      ip: '203.0.113.50',
      sid: 'aabbccdd',
      host: 'api-hk-123456',
      path: '/v1/transfers',
      observed: { signals: ['transfer_mutation_attempt', 'hsm_secret_probe'] },
      risk: { score: 85, decision: 'lure' },
    });
    assert.equal(emitted.length, 2);
    assert.equal(emitted[0].type, 'transfer_mutation_attempt');
    assert.match(emitted[0].summary, /转账|写操作/);
    assert.equal(emitted[1].type, 'hsm_secret_probe');
    assert.match(emitted[1].summary, /HSM|密钥/);
  } finally {
    await alerter.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('freight default profile remains 100% backwards compatible', () => {
  const world = createWorld({ secret: SECRET, epoch: '2027-01-01', trapLang: 'bilingual' });
  const config = loadConfig({});
  const surfaces = createSurfaceHandler({ world, config });
  assert.equal(world.profile, 'freight');
  assert.equal(world.isBanking, false);

  const guide = surfaces.handleSurface({
    method: 'GET',
    subPath: '/AGENTS.md',
    headers: {},
    query: {},
    bodyBuf: Buffer.alloc(0),
    hostLabel: 'www',
    sid: 'aabbccdd',
    nowMs: NOW_MS,
    urlCtx: URL_CTX,
  });
  assert.match(guide.body, /X-Staging-Ticket: NL-aabbccdd-/);
});
