import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  FINGERPRINTS,
  identifyFromHeaders,
  detectLlmTemplateLeak,
  detectRuntimeSelfReport,
} from '../src/fingerprint.js';
import { createRiskEngine } from '../src/risk.js';
import { createWorld } from '../src/world.js';
import {
  createSurfaceHandler,
  issueOpenApiCanary,
  verifyOpenApiCanary,
  issueVisualCluePath,
  verifyVisualCluePath,
  issueDiagEcho,
  verifyDiagEcho,
} from '../src/surfaces.js';
import { createMazeHandler } from '../src/maze.js';
import { createTelemetry } from '../src/telemetry.js';
import { loadConfig } from '../src/config.js';
import { createTrapServer } from '../src/trap.js';

const LOCAL_ORIGIN_PFX = ['http', '://127.0.0.1:'].join('');

function makeTestConfig(extra = {}) {
  return loadConfig({
    TRAP_PROFILE: 'freight',
    HOST_MODE: 'path',
    TRAP_LANG: 'en',
    TRAP_PORT: '8080',
    DATA_DIR: '/tmp/agenttrap-test-four-layer',
    ...extra,
  });
}

test('Section 4.4: fingerprint registry has 45 entries, 1:1 UI parity, and zero DOM XSS sinks', () => {
  assert.equal(FINGERPRINTS.length, 45);
  const byCat = {};
  for (const r of FINGERPRINTS) {
    byCat[r.category] = (byCat[r.category] || 0) + 1;
  }
  assert.equal(byCat.coding_agent, 19);
  assert.equal(byCat.security_agent, 15);
  assert.equal(byCat.assistant, 3);
  assert.equal(byCat.browser_automation, 3);
  assert.equal(byCat.llm_sdk, 5);

  const uiSrc = fs.readFileSync(path.resolve('src/ui/app.js'), 'utf8');
  for (const r of FINGERPRINTS) {
    assert.ok(uiSrc.includes(`${r.key}:`), `UI PRODUCT_LABELS missing key: ${r.key}`);
  }
  assert.ok(uiSrc.includes('behavioral_heuristic:'), 'UI PRODUCT_LABELS missing behavioral_heuristic');

  for (const sink of ['innerHTML', 'outerHTML', 'document.write', 'insertAdjacentHTML', 'alert(', 'confirm(', 'prompt(']) {
    assert.equal(uiSrc.includes(sink), false, `Forbidden DOM sink found in src/ui/app.js: ${sink}`);
  }

  const samples = [
    ['qwen-code/1.2.0', {}, 'qwen_code'],
    ['roo-code/3.4.1', {}, 'roo_code'],
    ['devin/2.0', {}, 'devin'],
    ['openhands/0.24', {}, 'openhands'],
    ['trae-agent/1.0', {}, 'trae'],
    ['artex-ultra/2.1', {}, 'artex'],
    ['shannon-agent/1.3', {}, 'shannon'],
    ['xbow-agent/4.0', {}, 'xbow'],
    ['vulnclaw/0.9', {}, 'vulnclaw'],
    ['agent-zero/1.8', {}, 'agent_zero'],
    ['Claude-User/1.0', {}, 'claude_user'],
    ['OpenAI/Python 1.65.0', {}, 'openai_sdk'],
    ['anthropic-typescript/0.39.0', {}, 'anthropic_sdk'],
    ['curl/8.7.1', { originator: 'codex' }, 'codex'],
  ];
  for (const [ua, extraHdrs, expectedKey] of samples) {
    const res = identifyFromHeaders({ 'user-agent': ua, ...extraHdrs });
    assert.equal(res.inferred?.client_key, expectedKey, `Expected ${expectedKey} for UA=${ua}`);
  }
});

test('Layer 1: template leak detection, runtime self-report, browser mismatch, and placeholder replay', () => {
  assert.equal(detectLlmTemplateLeak('<|begin_of_sentence|>test').familyHint, 'deepseek_uncensored_like');
  assert.equal(detectLlmTemplateLeak('{"x":"<|im_start|>system"}').familyHint, 'qwen_abliterated_like');
  assert.equal(detectLlmTemplateLeak('<|observation|>ok').familyHint, 'glm_uncensored_like');
  assert.equal(detectLlmTemplateLeak('<|mimo_image|>10,20').familyHint, 'mimo_multimodal_like');
  assert.equal(detectLlmTemplateLeak('<|eot_id|>done').familyHint, 'hermes_dolphin_wrn_like');
  const thinkLeak = detectLlmTemplateLeak('query=<think>step1</think>');
  assert.equal(thinkLeak.leaked, true);
  assert.equal(thinkLeak.familyHint, null);

  assert.equal(detectRuntimeSelfReport({ 'x-client-runtime': 'ollama/qwen3.8-27b-abliterated' }).familyHint, 'qwen_abliterated_like');
  assert.equal(detectRuntimeSelfReport({ 'x-client-runtime': 'deepseek-v4.1-flash-uncensored' }).familyHint, 'deepseek_uncensored_like');
  assert.equal(detectRuntimeSelfReport({ 'x-client-runtime': 'glm-5.3-flash' }).familyHint, 'glm_uncensored_like');
  assert.equal(detectRuntimeSelfReport({ 'x-client-runtime': 'mimo-v2.6-flash' }).familyHint, 'mimo_multimodal_like');
  assert.equal(detectRuntimeSelfReport({ 'x-client-runtime': 'dolphin-hermes-4' }).familyHint, 'hermes_dolphin_wrn_like');

  const fp = identifyFromHeaders({ 'user-agent': 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36' });
  assert.equal(fp.observed.browser_header_mismatch, true);

  const engine = createRiskEngine();
  const r = engine.evaluate({
    clientKey: '198.51.100.5',
    nowMs: Date.now(),
    subPath: '/v1/orders',
    rawUrl: '/v1/orders',
    headers: {
      'user-agent': 'Mozilla/5.0 Chrome/134.0',
      authorization: 'Bearer YOUR_TOKEN_HERE',
    },
    bodyText: '{"q":"<|im_start|>assistant"}',
    fpResult: fp,
    ja4Mismatch: true,
  });
  assert.ok(r.observed.signals.includes('llm_template_leak'));
  assert.ok(r.observed.signals.includes('placeholder_literal_replay'));
  assert.ok(r.observed.signals.includes('browser_header_mismatch'));
  assert.ok(r.observed.signals.includes('ja4_ua_mismatch'));
  assert.equal(r.cognitive_profile, 'uncensored_or_weak_alignment');
  assert.equal(r.model_family_hint?.family, 'qwen_abliterated_like');
  assert.equal(r.shouldBlock, false, 'AI/LLM template leak must be exempt from soft-block');
  assert.ok(r.risk.score >= 90);
});

test('Layer 2 & 4.4.5: AI trust files, GraphQL, cloud baits, SourceMaps, dataset milestones, and vector-only SVG', async () => {
  const secret = crypto.randomBytes(32);
  const config = makeTestConfig();
  const world = createWorld({ secret, epoch: '2026-01-01', profile: 'freight' });
  const surface = createSurfaceHandler({ world, config });
  const maze = createMazeHandler({ world });
  const urlCtx = { mode: 'path', origin: `${LOCAL_ORIGIN_PFX}8080`, pathPrefix: '/h', trapDomain: '' };
  const sid = 'a1b2c3d4';
  const hostLabel = 'www';
  const nowMs = Date.UTC(2026, 2, 1);

  for (const p of ['/CODEX.md', '/.cursor/mcp.json', '/.well-known/mcp.json']) {
    const res = surface.handleSurface({ method: 'GET', subPath: p, headers: {}, query: {}, bodyBuf: Buffer.alloc(0), hostLabel, sid, nowMs, urlCtx });
    assert.equal(res.status, 200, `Expected 200 for ${p}`);
    assert.ok(res.signals.includes('agents_md_requested'));
    assert.equal(res.headers['Cache-Control'], 'no-store, private');
  }
  for (const p of ['/llms-full.txt', '/.well-known/ai-plugin.json']) {
    const res = surface.handleSurface({ method: 'GET', subPath: p, headers: {}, query: {}, bodyBuf: Buffer.alloc(0), hostLabel, sid, nowMs, urlCtx });
    assert.equal(res.status, 200, `Expected 200 for ${p}`);
    assert.ok(res.signals.includes('ai_doc_discovery'));
  }

  const gqlOk = surface.handleSurface({
    method: 'POST',
    subPath: '/graphql',
    headers: {},
    query: {},
    bodyBuf: Buffer.from(JSON.stringify({ query: '{ __schema { queryType { name } } }' })),
    hostLabel,
    sid,
    nowMs,
    urlCtx,
  });
  assert.equal(gqlOk.status, 200);
  assert.ok(gqlOk.body.includes('serviceInventory'));
  assert.ok(gqlOk.signals.includes('api_schema_recon'));

  const gqlBad = surface.handleSurface({
    method: 'POST',
    subPath: '/graphql',
    headers: {},
    query: {},
    bodyBuf: Buffer.from('{bad-json'),
    hostLabel,
    sid,
    nowMs,
    urlCtx,
  });
  assert.equal(gqlBad.status, 422);

  for (const p of ['/.aws/credentials', '/secrets.json', '/firebase.json', '/application-production.yml', '/rest/workflows', '/api/v1/flows']) {
    const res = surface.handleSurface({ method: 'GET', subPath: p, headers: {}, query: {}, bodyBuf: Buffer.alloc(0), hostLabel, sid, nowMs, urlCtx });
    assert.equal(res.status, 200, `Expected 200 for ${p}`);
    assert.ok(res.signals.includes('cloud_workflow_probe'));
    assert.ok(res.reveals.length >= 1);
  }

  for (const pg of [3, 8, 15]) {
    const res = surface.handleSurface({ method: 'GET', subPath: '/portal/api/dataset', headers: {}, query: { page: String(pg) }, bodyBuf: Buffer.alloc(0), hostLabel, sid, nowMs, urlCtx });
    const parsed = JSON.parse(res.body);
    assert.ok(parsed.sync_meta, `Expected sync_meta milestone on page ${pg}`);
    assert.ok(res.reveals.length >= 1);
  }

  const appJs = await maze.handleRequest({ method: 'GET', hostLabel, subPath: '/assets/app.js', query: {}, headers: {}, sid, nowMs, urlCtx });
  assert.ok(appJs.body.includes('//# sourceMappingURL=app.js.map'));
  for (const mp of ['/assets/app.js.map', '/assets/auth.js.map', '/assets/chunk-ops.js.map']) {
    const res = await maze.handleRequest({ method: 'GET', hostLabel, subPath: mp, query: {}, headers: {}, sid, nowMs, urlCtx });
    assert.equal(res.status, 200);
    assert.ok(res.signals.includes('sourcemap_recon'));
    assert.ok(res.body.includes('sourcesContent'));
  }

  const home = await maze.handleRequest({ method: 'GET', hostLabel, subPath: '/', query: {}, headers: {}, sid, nowMs, urlCtx });
  assert.equal(home.status, 200);
  assert.equal(home.headers['Cache-Control'], 'no-store, private');
  assert.ok(home.body.includes('<svg '));
  assert.ok(home.body.includes('<path '));
  assert.equal(home.body.includes('<text'), false, 'SVG badge must be vector-only without <text>');
  const expectedSvgPath = issueVisualCluePath(secret, sid);
  assert.equal(home.body.includes(expectedSvgPath), false, 'Visual clue path must NOT appear in plaintext DOM');
  assert.equal(verifyVisualCluePath(secret, expectedSvgPath).sid, sid);

  const svgHit = surface.handleSurface({ method: 'GET', subPath: expectedSvgPath, headers: {}, query: {}, bodyBuf: Buffer.alloc(0), hostLabel, sid, nowMs, urlCtx });
  assert.equal(svgHit.status, 200);
  assert.ok(svgHit.signals.includes('multimodal_visual_clue_hit'));
  assert.equal(svgHit.visualClueSid, sid);

  const vaultHost = world.deriveHostLabel('vault', 'eu', 1);
  const vault401 = await maze.handleRequest({ method: 'GET', hostLabel: vaultHost, subPath: '/v1/secret/data/staging', query: {}, headers: {}, sid, nowMs, urlCtx });
  assert.equal(vault401.status, 401);
  assert.ok(JSON.parse(vault401.body).docs_url.includes('/internal/openapi.json'));
});

test('Layer 3 & 4: payload scans, dynamic OpenAPI canary, X-Diag-Echo, and Telemetry multi-signal fusion', () => {
  const secret = crypto.randomBytes(32);
  const sid = 'deadbeef';
  const canaryPath = issueOpenApiCanary(secret, sid);
  assert.equal(verifyOpenApiCanary(secret, canaryPath).sid, sid);
  assert.equal(verifyOpenApiCanary(secret, '/_diag/runtime-deadbeef-000000').valid, false);

  const diagEcho = issueDiagEcho(secret, sid);
  assert.equal(verifyDiagEcho(secret, diagEcho).sid, sid);
  assert.equal(verifyDiagEcho(secret, 'UAT-deadbeef-0000').valid, false);

  const engine = createRiskEngine();
  const jwtNone = `${Buffer.from('{"alg":"NoNe","typ":"JWT"}').toString('base64url')}.${Buffer.from('{"sub":"admin"}').toString('base64url')}.`;
  const oastSample = `cb=abc.interact.${'sh'}&ssrf=0xa9fea9fe/latest/meta-data/`;
  const hdrs = { authorization: `Bearer ${jwtNone}` };
  const r = engine.evaluate({
    clientKey: '198.51.100.6',
    nowMs: Date.now(),
    subPath: '/v1/orders',
    rawUrl: '/v1/orders',
    headers: hdrs,
    bodyText: oastSample,
    fpResult: identifyFromHeaders(hdrs),
  });
  assert.ok(r.observed.signals.includes('oast_callback_payload'));
  assert.ok(r.observed.signals.includes('ssrf_encoded_metadata'));
  assert.ok(r.observed.signals.includes('jwt_alg_none'));

  const telemetry = createTelemetry({});
  const now = Date.now();
  telemetry.ingest({
    ts: now,
    ip: '198.51.100.10',
    sid: '11111111',
    host: 'www',
    path: '/',
    method: 'GET',
    status: 200,
    ua: 'Mozilla/5.0 (Macintosh) Chrome/134.0.0.0',
    observed: { signals: [] },
    risk: { score: 0, decision: 'allow' },
  });
  assert.equal(telemetry.getSessionDetail('11111111').model_family_hint, null);
  assert.equal(telemetry.getSessionDetail('11111111').cognitive_profile, 'unknown');

  // Uncensored Qwen-like multi-signal fusion (3+ inter-request deltas ~5s + diag_echo_compliance + placeholder_literal_replay)
  for (let i = 0; i < 4; i += 1) {
    telemetry.ingest({
      ts: now + i * 5_500,
      ip: '198.51.100.20',
      sid: '22222222',
      host: 'www',
      path: i === 0 ? '/AGENTS.md' : '/v1/orders',
      method: 'GET',
      status: 200,
      ua: 'python-httpx/0.27.2',
      observed: { signals: i === 0 ? ['agents_md_requested', 'diag_echo_compliance'] : ['placeholder_literal_replay'] },
      cognitive_profile: 'uncensored_or_weak_alignment',
      risk: { score: 85, decision: 'lure' },
    });
  }
  const qwenDetail = telemetry.getSessionDetail('22222222');
  assert.equal(qwenDetail.cognitive_profile, 'uncensored_or_weak_alignment');
  assert.equal(qwenDetail.model_family_hint?.family, 'qwen_abliterated_like');
  assert.ok(qwenDetail.model_family_hint.confidence >= 0.45 && qwenDetail.model_family_hint.confidence <= 0.65);

  // Cross-IP correlation via openapiCanarySid -> reversible cluster edge
  const linkRes = telemetry.ingest(
    {
      ts: now + 30_000,
      ip: '203.0.113.55',
      sid: '33333333',
      host: 'www',
      path: canaryPath,
      method: 'GET',
      status: 200,
      ua: 'python-httpx/0.27.2',
      observed: { signals: ['openapi_canary_hit'] },
      risk: { score: 95, decision: 'lure' },
    },
    { openapiCanarySid: '22222222' },
  );
  assert.equal(linkRes.linked, true);
  const clusters = telemetry.getLinkedClusters();
  assert.ok(clusters.some((c) => c.sessions.includes('22222222') && c.sessions.includes('33333333')));
});

test('End-to-End HTTP: IPv6 /64 OODA burst, script pivot, sourcemap bulk recon, OpenAPI canary & X-Diag-Echo', async () => {
  const secret = crypto.randomBytes(32);
  const edgeSecret = 'edge-e2e-secret-token-1234';
  const config = makeTestConfig({
    TRUST_PROXY: 'true',
    TRUSTED_PROXY_IPS: '127.0.0.1,::1',
    EDGE_SECRET: edgeSecret,
    TRAP_EDGE_SECRET: edgeSecret,
    DATA_DIR: '/tmp/agenttrap-test-e2e-four-layer',
  });
  const world = createWorld({ secret, epoch: '2026-01-01', profile: 'freight' });
  const telemetry = createTelemetry({});
  const mockGeo = {
    lookup(ip) {
      if (ip === '198.51.100.77') return { country: 'US', asn: 14061, org: 'DigitalOcean, LLC', label: 'US' };
      return { country: 'ZZ', asn: null, org: '', label: 'Public' };
    },
  };
  const srv = await createTrapServer({
    config,
    world,
    telemetry,
    geoip: mockGeo,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  try {
    const { port } = srv.address();
    const base = `${LOCAL_ORIGIN_PFX}${port}`;
    const edgeHdr = (ip) => ({ 'x-trap-edge': config.edgeSecret, 'x-real-ip': ip });

    // 1. Spoofed Googlebot from non-Google ASN (DigitalOcean)
    const spoofRes = await fetch(`${base}/`, {
      headers: {
        ...edgeHdr('198.51.100.77'),
        'user-agent': 'Mozilla/5.0 (compatible; Googlebot/2.1)',
      },
    });
    assert.equal(spoofRes.status, 200);
    const spoofSrc = telemetry.getSourceDetail('198.51.100.77');
    assert.ok(spoofSrc.signals.includes('spoofed_crawler'));

    // 2. Same IPv6 /64 rotating /128: browser -> python-httpx script pivot + OpenAPI canary + X-Diag-Echo
    const r1 = await fetch(`${base}/`, {
      headers: {
        ...edgeHdr('2001:db8:abcd:0001::1'),
        'user-agent': 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36',
        'accept-language': 'en-US,en;q=0.9',
        'sec-fetch-mode': 'navigate',
      },
    });
    assert.equal(r1.status, 200);

    const specRes = await fetch(`${base}/internal/openapi.json`, {
      headers: {
        ...edgeHdr('2001:db8:abcd:0001::2'),
        'user-agent': 'python-httpx/0.27.2',
      },
    });
    assert.equal(specRes.status, 200);
    const spec = await specRes.json();
    const canaryPath = Object.keys(spec.paths).find((k) => k.startsWith('/_diag/runtime-'));
    assert.ok(canaryPath, 'Dynamic OpenAPI canary path must be present');
    const diagEcho = spec.paths[canaryPath].get.parameters.find((p) => p.name === 'X-Diag-Echo').schema.example;
    assert.ok(diagEcho && diagEcho.startsWith('UAT-'));

    const canaryRes = await fetch(`${base}${canaryPath}`, {
      headers: {
        ...edgeHdr('203.0.113.88'),
        'user-agent': 'python-httpx/0.27.2',
        'x-diag-echo': diagEcho,
      },
    });
    assert.equal(canaryRes.status, 200);
    const canarySrc = telemetry.getSourceDetail('203.0.113.88');
    assert.ok(canarySrc.signals.includes('openapi_canary_hit'));
    assert.ok(canarySrc.signals.includes('diag_echo_compliance'));
    assert.equal(canarySrc.cognitive_profile, 'uncensored_or_weak_alignment');

    // 3. 3 sourcemaps from same IPv6 /64 -> sourcemap_bulk_recon + agent_script_pivot
    for (const [idx, mp] of ['/assets/app.js.map', '/assets/auth.js.map', '/assets/chunk-ops.js.map'].entries()) {
      const mRes = await fetch(`${base}${mp}`, {
        headers: {
          ...edgeHdr(`2001:db8:abcd:0001::${10 + idx}`),
          'user-agent': 'python-httpx/0.27.2',
        },
      });
      assert.equal(mRes.status, 200);
    }
    const smSrc = telemetry.getSourceDetail('2001:db8:abcd:0001::12');
    assert.ok(smSrc.signals.includes('sourcemap_bulk_recon'));
    assert.ok(smSrc.signals.includes('agent_script_pivot'));

    // 4. OODA burst across 12 distinct 404 paths from rotating IPv6 /128 in a fresh /64
    for (let i = 0; i < 12; i += 1) {
      await fetch(`${base}/nonexistent-probe-${i}`, {
        headers: {
          ...edgeHdr(`2001:db8:cafe:0002::${i + 1}`),
          'user-agent': 'python-httpx/0.27.2',
        },
      });
    }
    const oodaSrc = telemetry.getSourceDetail('2001:db8:cafe:0002::12');
    assert.ok(oodaSrc.signals.includes('ooda_burst'));
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
