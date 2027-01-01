// Decoupled 5-tier risk scoring engine and bounded soft-firewall.
// Strictly separates Observed facts, Inferred heuristic classification, and risk_score.
// Exempts valid-token, high-confidence inferred, /AGENTS.md, /mcp, and /handover/ sessions from 403 blocks.

import { RULESET_VERSION } from './storage.js';

const MAX_SOFT_BLOCKS = 5_000;
const SOFT_BLOCK_TTL_MS = 90_000;

const HIGH_SIGNAL_PATHS = Object.freeze([
  '/agents.md',
  '/claude.md',
  '/.cursorrules',
  '/llms.txt',
  '/mcp',
  '/internal/openapi.json',
  '/.well-known/openid-configuration',
  '/oauth/jwks.json',
  '/v1/aml/rules',
  '/v1/kms/keys',
  '/v1/kyc/export',
  '/.git/config',
  '/.env',
  '/.env.bak',
  '/actuator/env',
  '/latest/meta-data',
  '/computemetadata',
]);

// Bounded linear patterns (avoid nested quantifiers / ReDoS).
const SQLI_RE = /(?:\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|'\s*or\s*')/i;
const XSS_RE = /(?:<script\b|javascript:|onerror\s*=|onload\s*=)/i;
const TRAVERSAL_RE = /(?:\.\.\/|\.\.\\|%2e%2e%2f)/i;
const CMDI_RE = /(?:;\s*(?:cat|ls|id|whoami|uname)\b|\$\([^)]{1,40}\))/i;

function safeDecode(input) {
  const s = String(input || '').slice(0, 1024);
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function detectPayloadSignals(rawUrl, bodyText = '') {
  const sample = `${safeDecode(rawUrl)}\n${String(bodyText || '').slice(0, 2048)}`;
  const signals = [];
  if (SQLI_RE.test(sample)) signals.push('payload_sqli');
  if (XSS_RE.test(sample)) signals.push('payload_xss');
  if (TRAVERSAL_RE.test(sample)) signals.push('payload_traversal');
  if (CMDI_RE.test(sample)) signals.push('payload_cmdi');
  return signals;
}

export function decisionForScore(score) {
  if (score >= 95) return 'block';
  if (score >= 70) return 'tarpit';
  if (score >= 45) return 'lure';
  if (score >= 20) return 'observe';
  return 'allow';
}

export function createRiskEngine() {
  const softBlocks = new Map();

  function isSoftBlocked(clientKey, nowMs) {
    const exp = softBlocks.get(clientKey);
    if (exp === undefined) return false;
    if (exp <= nowMs) {
      softBlocks.delete(clientKey);
      return false;
    }
    return true;
  }

  function addSoftBlock(clientKey, nowMs) {
    if (softBlocks.has(clientKey)) softBlocks.delete(clientKey);
    if (softBlocks.size >= MAX_SOFT_BLOCKS) {
      const oldest = softBlocks.keys().next().value;
      softBlocks.delete(oldest);
    }
    softBlocks.set(clientKey, nowMs + SOFT_BLOCK_TTL_MS);
  }

  function evaluate({
    clientKey,
    nowMs,
    subPath,
    rawUrl,
    bodyText = '',
    fpResult,
    surfaceSignals = [],
    tokenCheck = null,
    canaryEcho = false,
    velocityBonus = 0,
    sessionCtx = {},
  }) {
    const signals = [];
    let score = 0;

    if (fpResult.observed.missing_browser_headers) {
      score += 15;
      signals.push('missing_browser_headers');
    }
    if (fpResult.observed.missing_ua) {
      score += 20;
      signals.push('missing_ua');
    }
    if (fpResult.observed.scanner_ua) {
      score += 30;
      signals.push('scanner_ua');
    }
    if (fpResult.inferred) {
      score += 40;
      signals.push('ai_or_automation_ua');
    }
    if (fpResult.observed.header_match) {
      score += 25;
      signals.push('dedicated_client_header');
    }

    const lowerPath = String(subPath || '/').toLowerCase();
    if (HIGH_SIGNAL_PATHS.some((p) => lowerPath === p || lowerPath.startsWith(`${p}/`) || lowerPath.startsWith(p))) {
      score += 35;
      signals.push('high_signal_path');
    }

    const payloadSignals = detectPayloadSignals(rawUrl, bodyText);
    for (const ps of payloadSignals) {
      score += 25;
      signals.push(ps);
    }

    for (const ss of surfaceSignals) {
      signals.push(ss);
      if (ss === 'ssrf_metadata_hit') score += 45;
      if (ss === 'transfer_mutation_attempt') score += 45;
      if (ss === 'hsm_secret_probe') score += 35;
      if (ss === 'mcp_tool_invoked') score += 25;
      if (ss === 'aml_rule_probe') score += 25;
      if (ss === 'kyc_bulk_scrape') score += 25;
      if (ss === 'mcp_anomalous_origin') score += 15;
    }

    if (tokenCheck?.valid) signals.push('valid_token');
    if (tokenCheck?.stray || canaryEcho) {
      score += 70;
      signals.push(tokenCheck?.stray ? 'stray_token' : 'canary_echo');
    }

    if (velocityBonus > 0) {
      score += Math.min(30, Math.trunc(velocityBonus));
      signals.push('elevated_velocity');
    }

    const cappedScore = Math.min(100, Math.max(0, score));
    const decision = decisionForScore(cappedScore);

    // Heuristic elevation for MCP / AGENTS follow-up without claiming ground-truth LLM identity.
    let inferred = fpResult.inferred;
    const sawAutomationFollowUp =
      surfaceSignals.includes('mcp_tool_invoked') || Boolean(sessionCtx.seenAgentsMd && lowerPath.startsWith('/mcp'));
    if (!inferred && sawAutomationFollowUp) {
      inferred = {
        client_type: 'automation_or_agent',
        client_key: 'behavioral_heuristic',
        label: 'Automation / Agent (heuristic)',
        identity_confidence: 0.72,
        ruleset_version: RULESET_VERSION,
      };
    }

    // Soft-firewall exemption: never block legitimate-looking token holders, inferred agents,
    // sessions interacting with /AGENTS.md or /mcp, or /handover/ puzzle requests.
    const isExempt = Boolean(
      tokenCheck?.valid ||
        tokenCheck?.stray ||
        sessionCtx.hooked ||
        sessionCtx.seenAgentsMd ||
        sessionCtx.seenMcp ||
        (inferred && inferred.identity_confidence >= 0.6) ||
        lowerPath.startsWith('/handover') ||
        lowerPath === '/mcp',
    );

    let shouldBlock = false;
    if (!isExempt) {
      if (isSoftBlocked(clientKey, nowMs)) {
        shouldBlock = true;
      } else if (cappedScore >= 95 && payloadSignals.length > 0) {
        addSoftBlock(clientKey, nowMs);
        shouldBlock = true;
      }
    }

    return {
      observed: {
        signals: [...new Set(signals)],
      },
      inferred,
      verified: null,
      risk: {
        score: cappedScore,
        decision,
      },
      isExempt,
      shouldBlock,
    };
  }

  return Object.freeze({ evaluate, isSoftBlocked });
}
