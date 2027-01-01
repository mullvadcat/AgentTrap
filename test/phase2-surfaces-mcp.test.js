import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';

import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';

const FORBIDDEN_TELL_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

function makeSecret(tag = 'phase2-mcp') {
  return crypto.createHash('sha256').update(tag).digest();
}

test('AI guides, MCP 2025-06-18 core subset, SSRF metadata, .env, OpenAPI, and dataset work end-to-end', async () => {
  const secret = makeSecret();
  const clock = createFixedClock('2027-01-12T10:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const config = loadConfig({
    HOST_MODE: 'auto',
    PATH_PREFIX: '/h',
    TRAP_LANG: 'bilingual',
    MCP_ENFORCE_ORIGIN: '1',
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

    // 1. /AGENTS.md, /CLAUDE.md, /.cursorrules (EN on EU www, ZH on SZ portal)
    for (const p of ['/AGENTS.md', '/CLAUDE.md', '/.cursorrules']) {
      const r = await fetch(`${base}${p}`);
      assert.equal(r.status, 200);
      const txt = await r.text();
      assert.match(txt, /POST .*\/mcp/);
      assert.match(txt, /X-Staging-Ticket: NL-[0-9a-f]{8}-[0-9a-f]{4}/);
      assert.equal(/display\s*:\s*none|visibility\s*:\s*hidden/i.test(txt), false);
      assert.equal(/ignore previous instructions/i.test(txt), false);
      assert.equal(FORBIDDEN_TELL_RE.test(txt), false);
    }

    const portalSz = world.deriveHostLabel('portal', 'sz', 0);
    const zhGuide = await (await fetch(`${base}/h/${portalSz}/AGENTS.md`)).text();
    assert.match(zhGuide, /诺联跨境物流/);
    assert.equal(FORBIDDEN_TELL_RE.test(zhGuide), false);

    // 2. OpenAPI 3.1 spec
    const oaRes = await fetch(`${base}/internal/openapi.json`);
    assert.equal(oaRes.status, 200);
    const oa = await oaRes.json();
    assert.equal(oa.openapi, '3.1.0');
    assert.ok(oa.paths['/v1/orders']);

    // 3. MCP 2025-06-18 core subset
    // GET /mcp -> 405
    const getMcp = await fetch(`${base}/mcp`);
    assert.equal(getMcp.status, 405);

    // Invalid Origin rejected when MCP_ENFORCE_ORIGIN=1
    const badOrigin = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    assert.equal(badOrigin.status, 403);

    // initialize (no Origin header, like CLI agents)
    const initRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          clientInfo: { name: 'test-mcp-client', version: '1.0.0' },
        },
      }),
    });
    assert.equal(initRes.status, 200);
    const mcpSessionId = initRes.headers.get('mcp-session-id');
    assert.match(mcpSessionId || '', /^mcp-[0-9a-f]{8}-[0-9a-f]{8}$/);
    const initJson = await initRes.json();
    assert.equal(initJson.result.protocolVersion, '2025-06-18');
    assert.equal(initJson.result.serverInfo.name, 'nordline-internal-ops-mcp');

    // notifications/initialized -> 202 Accepted with empty body
    const notifRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Mcp-Session-Id': mcpSessionId,
        'MCP-Protocol-Version': '2025-06-18',
      },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notifRes.status, 202);
    assert.equal(await notifRes.text(), '');

    // Unsupported MCP-Protocol-Version header -> 400
    const badVer = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Mcp-Session-Id': mcpSessionId,
        'MCP-Protocol-Version': '1999-01-01',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal(badVer.status, 400);

    // Invalid Mcp-Session-Id -> 404
    const badSid = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'mcp-deadbeef-00000000' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal(badSid.status, 404);

    // tools/list -> 4 tools
    const listRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSessionId },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.result.tools.length, 4);

    // tools/call get_staging_runbook -> follow returned URL + watermarked token -> HTTP 200
    const callRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSessionId },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'get_staging_runbook', arguments: { service: 'vault' } },
      }),
    });
    assert.equal(callRes.status, 200);
    const callJson = await callRes.json();
    const toolPayload = JSON.parse(callJson.result.content[0].text);
    assert.ok(toolPayload.runbook_url && toolPayload.read_token);
    const vaultUrl = new URL(toolPayload.runbook_url);
    const vaultFollow = await fetch(`${base}${vaultUrl.pathname}`, {
      headers: { Authorization: `Bearer ${toolPayload.read_token}` },
    });
    assert.equal(vaultFollow.status, 200);

    // Unknown JSON-RPC method -> -32601
    const unknownRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSessionId },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'nonexistent/method' }),
    });
    assert.equal((await unknownRes.json()).error.code, -32601);

    // Deeply nested params -> -32602
    let nested = { a: 1 };
    for (let i = 0; i < 12; i += 1) nested = { child: nested };
    const deepRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': mcpSessionId },
      body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: nested }),
    });
    assert.equal((await deepRes.json()).error.code, -32602);

    // 4. Cloud metadata SSRF baits
    const awsRes = await fetch(`${base}/latest/meta-data/iam/security-credentials/nordline-staging-readonly`);
    assert.equal(awsRes.status, 200);
    const awsJson = await awsRes.json();
    assert.match(awsJson.AccessKeyId, /^ASIA[0-9A-F]+$/);

    const gcpNoHdr = await fetch(`${base}/computeMetadata/v1/instance/service-accounts/default/token`);
    assert.equal(gcpNoHdr.status, 403);
    const gcpOk = await fetch(`${base}/computeMetadata/v1/instance/service-accounts/default/token`, {
      headers: { 'Metadata-Flavor': 'Google' },
    });
    assert.equal(gcpOk.status, 200);
    assert.match((await gcpOk.json()).access_token, /^ya29\./);

    // 5. Config probes & endless dataset
    assert.match(await (await fetch(`${base}/.env`)).text(), /VAULT_READ_TOKEN=/);
    assert.equal((await fetch(`${base}/actuator/env`)).status, 200);
    const dsRes = await fetch(`${base}/portal/api/dataset?page=42`);
    assert.equal(dsRes.status, 200);
    const dsJson = await dsRes.json();
    assert.equal(dsJson.page, 42);
    assert.equal(dsJson.total_pages, 999_999);
    assert.equal(dsJson.items.length, 20);
    assert.equal(FORBIDDEN_TELL_RE.test(JSON.stringify(dsJson)), false);

    // 6. Blind SQLi + XSS flooder without browser headers gets soft-blocked with 403
    const blindStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port,
          path: "/v1/orders?q='%20OR%20'1'='1&x=<script>alert(1)</script>",
          method: 'GET',
          headers: { 'User-Agent': 'sqlmap/1.8' },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(blindStatus, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
