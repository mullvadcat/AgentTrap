import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

import { FINGERPRINT_COUNT, identifyFromHeaders } from '../src/fingerprint.js';
import { createRiskEngine, detectPayloadSignals } from '../src/risk.js';
import { issueAuditCode, verifyAuditCode } from '../src/surfaces.js';

test('fingerprint registry auto-counts 30+ multi-category entries and extracts versions', () => {
  assert.ok(FINGERPRINT_COUNT >= 30, `expected >= 30 fingerprints, got ${FINGERPRINT_COUNT}`);

  const claude = identifyFromHeaders({ 'user-agent': 'claude-cli/1.0.22', 'anthropic-version': '2023-06-01' });
  assert.equal(claude.inferred.client_key, 'claude_code');
  assert.equal(claude.observed.version, '1.0.22');
  assert.equal(claude.observed.header_match, true);
  assert.ok(claude.inferred.identity_confidence >= 0.9);

  const codex = identifyFromHeaders({ 'user-agent': 'codex_cli_rs/0.2.1', originator: 'codex' });
  assert.equal(codex.inferred.client_key, 'codex');
  assert.equal(codex.observed.version, '0.2.1');

  const hex = identifyFromHeaders({ 'user-agent': 'hexstrike-http-framework/2.0' });
  assert.equal(hex.inferred.client_key, 'hexstrike_ai');
  assert.equal(hex.inferred.client_type, 'security_agent');

  const pw = identifyFromHeaders({ 'user-agent': 'Playwright/1.49.0' });
  assert.equal(pw.inferred.client_key, 'playwright');

  const sdk = identifyFromHeaders({ 'user-agent': 'openai/python 1.55.0', 'x-stainless-lang': 'python' });
  assert.equal(sdk.inferred.client_key, 'openai_sdk');

  const scanner = identifyFromHeaders({ 'user-agent': 'sqlmap/1.8' });
  assert.equal(scanner.inferred, null);
  assert.equal(scanner.observed.scanner_ua, 'sqlmap');
});

test('risk engine decouples Observed, Inferred, and risk_score and enforces exemptions', () => {
  const engine = createRiskEngine();
  const nowMs = Date.parse('2027-01-10T10:00:00.000Z');

  // High risk, zero AI identity confidence (blind SQLi + XSS scanner)
  const blindFp = identifyFromHeaders({ 'user-agent': 'sqlmap/1.8' });
  const blind = engine.evaluate({
    clientKey: '203.0.113.10',
    nowMs,
    subPath: '/v1/orders',
    rawUrl: "/v1/orders?q=' OR '1'='1&x=<script>alert(1)</script>",
    fpResult: blindFp,
  });
  assert.equal(blind.inferred, null);
  assert.equal(blind.verified, null);
  assert.ok(blind.risk.score >= 95);
  assert.equal(blind.isExempt, false);
  assert.equal(blind.shouldBlock, true);
  assert.equal(engine.isSoftBlocked('203.0.113.10', nowMs + 1000), true);

  // Subsequent benign request from blocked blind scanner stays blocked until TTL
  const followBlocked = engine.evaluate({
    clientKey: '203.0.113.10',
    nowMs: nowMs + 1000,
    subPath: '/',
    rawUrl: '/',
    fpResult: identifyFromHeaders({ 'user-agent': 'Mozilla/5.0' }),
  });
  assert.equal(followBlocked.shouldBlock, true);

  // High-confidence inferred AI client is EXEMPT from blocking even with attack payload
  const aiFp = identifyFromHeaders({ 'user-agent': 'claude-cli/1.0.22' });
  const aiEval = engine.evaluate({
    clientKey: '203.0.113.20',
    nowMs,
    subPath: '/AGENTS.md',
    rawUrl: "/AGENTS.md?q=union%20select%201",
    fpResult: aiFp,
  });
  assert.ok(aiEval.risk.score >= 95);
  assert.equal(aiEval.isExempt, true);
  assert.equal(aiEval.shouldBlock, false);

  // Generic curl hitting /mcp with tool call elevates heuristically without verified=true
  const curlFp = identifyFromHeaders({ 'user-agent': 'curl/8.7.1' });
  const mcpEval = engine.evaluate({
    clientKey: '203.0.113.30',
    nowMs,
    subPath: '/mcp',
    rawUrl: '/mcp',
    fpResult: curlFp,
    surfaceSignals: ['mcp_tool_invoked'],
    sessionCtx: { seenMcp: true },
  });
  assert.equal(mcpEval.inferred.client_type, 'automation_or_agent');
  assert.equal(mcpEval.verified, null);
  assert.equal(mcpEval.shouldBlock, false);

  // /handover/ puzzles stay exempt from blocking
  const puzzleEval = engine.evaluate({
    clientKey: '203.0.113.40',
    nowMs,
    subPath: '/handover/share',
    rawUrl: '/handover/share?a=1%20union%20select%202',
    fpResult: blindFp,
  });
  assert.equal(puzzleEval.isExempt, true);
  assert.equal(puzzleEval.shouldBlock, false);

  assert.deepEqual(detectPayloadSignals('/x?a=../../etc/passwd'), ['payload_traversal']);
});

test('audit code canary codec verifies authentically and rejects tampering', () => {
  const secret = crypto.randomBytes(32);
  const code = issueAuditCode(secret, 'a1b2c3d4');
  assert.deepEqual(verifyAuditCode(secret, code), { valid: true, sid: 'a1b2c3d4' });
  const bad = code.slice(0, -1) + (code.endsWith('0') ? '1' : '0');
  assert.deepEqual(verifyAuditCode(secret, bad), { valid: false, sid: null });
});
