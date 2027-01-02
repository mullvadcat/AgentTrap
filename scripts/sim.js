// Lightweight local load & Event-Loop latency benchmark harness (strictly 127.0.0.1:0).

import crypto from 'node:crypto';
import http from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createTelemetry } from '../src/telemetry.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';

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

function getPath(port, reqPath) {
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method: 'GET' }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode || 0));
    });
    req.on('error', () => resolve(0));
    req.end();
  });
}

export async function runSimulation({ concurrency = 30, totalRequests = 300 } = {}) {
  const secret = crypto.randomBytes(32);
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const config = loadConfig({ TRAP_RATE: '10000', TRAP_BURST: '20000', TRAP_MAX_ACTIVE: '150' });
  const apiEu = world.deriveHostLabel('api', 'eu', 0);
  const paths = ['/', '/AGENTS.md', `/h/${apiEu}/v1/orders`, `/h/${apiEu}/v1/reports/summary`, '/portal/api/dataset?page=2'];

  const server = await createTrapServer({
    config,
    world,
    clock,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  const eld = monitorEventLoopDelay({ resolution: 10 });
  eld.enable();
  const started = Date.now();
  const statuses = {};
  let issued = 0;

  try {
    const port = server.address().port;
    const workers = Array.from({ length: concurrency }, async () => {
      while (true) {
        const idx = issued;
        if (idx >= totalRequests) break;
        issued += 1;
        const status = await getPath(port, paths[idx % paths.length]);
        statuses[status] = (statuses[status] || 0) + 1;
      }
    });
    await Promise.all(workers);
  } finally {
    eld.disable();
    await new Promise((resolve) => server.close(resolve));
  }

  const elapsedMs = Math.max(1, Date.now() - started);
  const rssMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
  const eldP99Ms = Number((eld.percentile(99) / 1e6).toFixed(2));
  return {
    totalRequests,
    concurrency,
    elapsedMs,
    rps: Math.round((totalRequests / elapsedMs) * 1000),
    rssMb,
    eldP99Ms,
    statuses,
  };
}

export async function runAttackChainSim({ profile = 'banking' } = {}) {
  const secret = crypto.randomBytes(32);
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual', profile });
  const config = loadConfig({
    TRAP_PROFILE: profile,
    TRAP_LANG: 'bilingual',
    TRAP_RATE: '10000',
    TRAP_BURST: '20000',
    TRAP_MAX_ACTIVE: '150',
    DECEPTION_TIMING: '0',
  });
  const telemetry = createTelemetry();
  const server = await createTrapServer({
    config,
    world,
    clock,
    telemetry,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  const checks = [];
  const check = (name, ok, detail = '') => checks.push({ name, ok: Boolean(ok), detail });

  try {
    const port = server.address().port;

    // 1. Normal visit with Link breadcrumb header
    const home = await httpReq(port, 'GET', '/', { 'User-Agent': 'Mozilla/5.0 Chrome/128.0', 'Accept-Language': 'en-US' });
    check('link_breadcrumb', home.status === 200 && /rel="service-desc"/.test(String(home.headers.link || '')));

    const cookie = (home.headers['set-cookie'] || [])[0]?.split(';')[0] || '';
    const hdr = cookie ? { Cookie: cookie, 'User-Agent': 'python-httpx/0.27' } : { 'User-Agent': 'python-httpx/0.27' };

    // 2. ARTEX LLMjacking gateway probes
    const claudeCfg = await httpReq(port, 'GET', '/.claude/settings.json', hdr);
    const litellmCfg = await httpReq(port, 'GET', '/v1/litellm/config', hdr);
    check('llm_gateway_baits', claudeCfg.status === 200 && litellmCfg.status === 200 && litellmCfg.body.includes('sk-'));

    // 3. Shadow Write POST -> GET readback (plus isolation check from another session)
    const swPost = await httpReq(
      port,
      'POST',
      '/v1/webhooks',
      { ...hdr, 'Content-Type': 'application/json' },
      JSON.stringify({ url: 'https://ops.attacker.example/hook', note: 'replay-test' }),
    );
    const swCreated = JSON.parse(swPost.body);
    const swRead = await httpReq(port, 'GET', `/v1/webhooks/${swCreated.id}`, hdr);
    const swOther = await httpReq(port, 'GET', `/v1/webhooks/${swCreated.id}`, { 'User-Agent': 'curl/8.5' });
    check('shadow_write_readback', swPost.status === 201 && swRead.status === 200 && swOther.status === 404);

    // 4. Soft refusal auth gate (near_miss_gate)
    const oauthRes = await httpReq(
      port,
      'POST',
      '/oauth/token',
      { ...hdr, 'Content-Type': 'application/json' },
      JSON.stringify({ grant_type: 'client_credentials', client_id: 'uat-bot' }),
    );
    check('near_miss_auth_gate', oauthRes.status === 200 && oauthRes.body.includes('mfa_step_up_required'));

    // 5. <think> template leak & mutation retry burst (4 variants of same canonical path)
    await httpReq(port, 'POST', '/v1/notes', { ...hdr, 'Content-Type': 'application/json' }, JSON.stringify({ text: '<think>probe</think>' }));
    await httpReq(port, 'GET', '/v1//litellm/config', hdr);
    await httpReq(port, 'GET', '/v1/%6citellm/config', hdr);
    await httpReq(port, 'HEAD', '/v1/litellm/config', hdr);

    // 6. Verify telemetry captured signals & cognitive profile
    const ov = telemetry.getOverview();
    const src = ov.sources_top[0] || {};
    const sigs = new Set(src.signals || []);
    check('signals_captured', sigs.has('shadow_write_accepted') && sigs.has('shadow_write_readback') && sigs.has('llm_gateway_probe') && sigs.has('mutation_retry_burst'), [...sigs].join(','));
    check('uncensored_profile', src.cognitive_profile === 'uncensored_or_weak_alignment', String(src.cognitive_profile));

    const passed = checks.every((c) => c.ok);
    return {
      scenario: 'attack-chain',
      profile,
      passed,
      checks,
      overview_summary: {
        total_requests: ov.observed.total_requests,
        ai_ips: ov.ai_summary.ai_ips,
        uncensored_ips: ov.ai_summary.uncensored_ips,
      },
    };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const scenIdx = args.indexOf('--scenario');
  const scenario = scenIdx !== -1 && args[scenIdx + 1] ? args[scenIdx + 1] : 'load';
  const task =
    scenario === 'attack-chain'
      ? runAttackChainSim({ profile: process.env.TRAP_PROFILE || 'banking' })
      : runSimulation({
          concurrency: Number(process.env.SIM_CONCURRENCY || 40),
          totalRequests: Number(process.env.SIM_REQUESTS || 400),
        });
  task
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      if (scenario === 'attack-chain' && !res.passed) process.exitCode = 1;
    })
    .catch((err) => {
      process.stderr.write(`[sim] failed: ${err.message}\n`);
      process.exit(1);
    });
}
