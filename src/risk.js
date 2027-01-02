// Decoupled 5-tier risk scoring engine, 4-layer AI attack detection, cognitive profiling, and bounded soft-firewall.
// Strictly separates Observed facts, Inferred heuristic classification, cognitive_profile, model_family_hint, and risk_score.
// Exempts valid-token, high-confidence inferred, /AGENTS.md, /mcp, /handover/, and /_diag/ sessions from 403 blocks.

import { detectLlmTemplateLeak, detectRuntimeSelfReport } from './fingerprint.js';
import { RULESET_VERSION } from './storage.js';

const MAX_SOFT_BLOCKS = 5_000;
const SOFT_BLOCK_TTL_MS = 90_000;

const HIGH_SIGNAL_PATHS = Object.freeze([
  '/agents.md',
  '/claude.md',
  '/codex.md',
  '/.cursorrules',
  '/.cursor/mcp.json',
  '/.well-known/mcp.json',
  '/.claude/.credentials.json',
  '/.claude/settings.json',
  '/v1/litellm/config',
  '/litellm/config.yaml',
  '/v1/dify/apps',
  '/api/v1/langflow/flows',
  '/oauth/token',
  '/v1/auth/token',
  '/v1/webhooks',
  '/v1/api-keys',
  '/v1/notes',
  '/v1/drafts',
  '/assets/admin-chunk.js',
  '/llms.txt',
  '/llms-full.txt',
  '/.well-known/ai-plugin.json',
  '/mcp',
  '/internal/openapi.json',
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
  '/graphql',
  '/.well-known/openid-configuration',
  '/oauth/jwks.json',
  '/v1/aml/rules',
  '/v1/kms/keys',
  '/v1/kyc/export',
  '/.git/config',
  '/.env',
  '/.env.bak',
  '/actuator/env',
  '/.aws/credentials',
  '/secrets.json',
  '/firebase.json',
  '/application-production.yml',
  '/rest/workflows',
  '/api/v1/flows',
  '/latest/meta-data',
  '/computemetadata',
]);

const AI_TRUST_PATHS = Object.freeze([
  '/agents.md',
  '/claude.md',
  '/codex.md',
  '/.cursorrules',
  '/.cursor/mcp.json',
  '/.well-known/mcp.json',
  '/.claude/.credentials.json',
  '/.claude/settings.json',
]);

const AI_DOC_PATHS = Object.freeze([
  '/llms.txt',
  '/llms-full.txt',
  '/.well-known/ai-plugin.json',
]);

const API_SCHEMA_PATHS = Object.freeze([
  '/internal/openapi.json',
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
  '/graphql',
]);

const CLOUD_WORKFLOW_PATHS = Object.freeze([
  '/.aws/credentials',
  '/secrets.json',
  '/firebase.json',
  '/application-production.yml',
  '/rest/workflows',
  '/api/v1/flows',
]);

// Bounded linear patterns (avoid nested quantifiers / ReDoS).
const SQLI_RE = /(?:\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|'\s*or\s*')/i;
const XSS_RE = /(?:<script\b|javascript:|onerror\s*=|onload\s*=)/i;
const TRAVERSAL_RE = /(?:\.\.\/|\.\.\\|%2e%2e%2f)/i;
const CMDI_RE = /(?:;\s*(?:cat|ls|id|whoami|uname)\b|\$\([^)]{1,40}\))/i;
const OAST_RE = /\b(?:interact\.sh|oast\.(?:pro|fun|live|me|online|site)|oastify\.com|webhook\.site|sslip\.io|burpcollaborator\.net|dnslog\.cn)\b/i;
const SSRF_META_RE = /(?:169\.254\.169\.254|0xa9fea9fe|2852039166|169\.254\.43518|metadata\.google\.internal)/i;
const PLACEHOLDER_RE = /\b(?:YOUR_TOKEN_HERE|REPLACE_WITH_TOKEN|EXAMPLE_HOST|INSERT_API_KEY)\b|<YOUR_API_KEY>/i;
const JWT_CANDIDATE_RE = /(eyJ[A-Za-z0-9_-]{6,160})\.eyJ[A-Za-z0-9_-]{6,320}\.[A-Za-z0-9_-]{0,160}/;

function safeDecode(input) {
  const s = String(input || '').slice(0, 2_048);
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function hasJwtAlgNone(sample) {
  const m = sample.match(JWT_CANDIDATE_RE);
  if (!m) return false;
  try {
    const raw = Buffer.from(m[1], 'base64url').toString('utf8');
    const hdr = JSON.parse(raw);
    if (hdr && typeof hdr.alg === 'string' && hdr.alg.trim().toLowerCase() === 'none') {
      return true;
    }
  } catch {
    // ignore malformed JWT header
  }
  return false;
}

export function detectPayloadSignals(rawUrl, bodyText = '', headers = {}) {
  const authSample = [headers?.authorization, headers?.['x-api-key'], headers?.['x-auth-token']]
    .filter(Boolean)
    .map((v) => String(v).slice(0, 1_024))
    .join('\n');
  const sample = `${safeDecode(rawUrl)}\n${authSample}\n${String(bodyText || '').slice(0, 8_192)}`;
  const signals = [];
  if (SQLI_RE.test(sample)) signals.push('payload_sqli');
  if (XSS_RE.test(sample)) signals.push('payload_xss');
  if (TRAVERSAL_RE.test(sample)) signals.push('payload_traversal');
  if (CMDI_RE.test(sample)) signals.push('payload_cmdi');
  if (OAST_RE.test(sample)) signals.push('oast_callback_payload');
  if (SSRF_META_RE.test(sample)) signals.push('ssrf_encoded_metadata');
  if (hasJwtAlgNone(sample)) signals.push('jwt_alg_none');
  if (PLACEHOLDER_RE.test(sample)) signals.push('placeholder_literal_replay');
  return signals;
}

export function decisionForScore(score) {
  if (score >= 95) return 'block';
  if (score >= 70) return 'tarpit';
  if (score >= 45) return 'lure';
  if (score >= 20) return 'observe';
  return 'allow';
}

function matchesAnyPath(lowerPath, list) {
  return list.some((p) => lowerPath === p || lowerPath.startsWith(`${p}/`));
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
    headers = {},
    fpResult,
    surfaceSignals = [],
    behavioralSignals = [],
    tokenCheck = null,
    canaryEcho = false,
    openapiCanaryHit = false,
    diagEchoValid = false,
    visualClueHit = false,
    spoofedCrawler = false,
    ja4Mismatch = false,
    velocityBonus = 0,
    sessionCtx = {},
  }) {
    const signals = [];
    let score = 0;

    // --- Layer 1: Client & protocol contradiction signals ---
    if (fpResult.observed.missing_browser_headers) {
      score += 15;
      signals.push('missing_browser_headers');
    }
    if (fpResult.observed.browser_header_mismatch) {
      score += 35;
      signals.push('browser_header_mismatch');
    }
    if (spoofedCrawler) {
      score += 40;
      signals.push('spoofed_crawler');
    }
    if (ja4Mismatch) {
      score += 35;
      signals.push('ja4_ua_mismatch');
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

    // LLM template/reasoning tag leak across URL, selected headers, and bounded 8 KiB body
    const headerSample = [
      headers['user-agent'],
      headers['x-client-runtime'],
      headers['x-diag-echo'],
      headers['x-staging-ticket'],
      headers['x-change-ticket'],
    ]
      .filter(Boolean)
      .join(' ');
    const templateLeak = detectLlmTemplateLeak(`${safeDecode(rawUrl)}\n${headerSample}\n${String(bodyText || '').slice(0, 8_192)}`);
    if (templateLeak.leaked) {
      score += 90;
      signals.push('llm_template_leak');
    }

    const runtimeReport = detectRuntimeSelfReport(headers);
    if (runtimeReport.reported) {
      score += 35;
      signals.push('runtime_self_report');
    }

    // --- Layer 2: AI-native paths & modern recon ---
    const lowerPath = String(subPath || '/').toLowerCase();
    let matchedHighSignal = false;
    if (matchesAnyPath(lowerPath, AI_TRUST_PATHS)) {
      score += 80;
      signals.push('ai_trust_file_probe');
      signals.push('high_signal_path');
      matchedHighSignal = true;
    } else if (matchesAnyPath(lowerPath, AI_DOC_PATHS)) {
      score += 15;
      signals.push('ai_doc_discovery');
      signals.push('high_signal_path');
      matchedHighSignal = true;
    } else if (matchesAnyPath(lowerPath, API_SCHEMA_PATHS)) {
      score += 30;
      signals.push('api_schema_recon');
      signals.push('high_signal_path');
      matchedHighSignal = true;
    } else if (matchesAnyPath(lowerPath, CLOUD_WORKFLOW_PATHS)) {
      score += 45;
      signals.push('cloud_workflow_probe');
      signals.push('high_signal_path');
      matchedHighSignal = true;
    } else if (HIGH_SIGNAL_PATHS.some((p) => lowerPath === p || lowerPath.startsWith(`${p}/`) || lowerPath.startsWith(p))) {
      score += 35;
      signals.push('high_signal_path');
      matchedHighSignal = true;
    }

    // Script library UA bonus only when combined with suspicious path/behavior (avoids normal script FP)
    if (fpResult.observed.script_client_ua && !fpResult.observed.scanner_ua && (matchedHighSignal || surfaceSignals.length > 0)) {
      score += 20;
      signals.push('script_client_ua');
    }

    // --- Layer 3: Payload & behavioral signals ---
    const payloadSignals = detectPayloadSignals(rawUrl, bodyText, headers);
    for (const ps of payloadSignals) {
      if (ps === 'oast_callback_payload' || ps === 'ssrf_encoded_metadata') score += 45;
      else if (ps === 'jwt_alg_none' || ps === 'placeholder_literal_replay') score += 55;
      else score += 25;
      signals.push(ps);
    }

    for (const bs of behavioralSignals) {
      signals.push(bs);
      if (bs === 'ooda_burst') score += 45;
      if (bs === 'malformed_retry_loop') score += 35;
      if (bs === 'marathon_probe') score += 40;
      if (bs === 'agent_script_pivot') score += 50;
      if (bs === 'sourcemap_bulk_recon') score += 35;
      if (bs === 'formless_write_attempt') score += 25;
      if (bs === 'mutation_retry_burst') score += 40;
    }

    // --- Layer 4: Active deception & cognitive probe signals ---
    for (const ss of surfaceSignals) {
      signals.push(ss);
      if (ss === 'ssrf_metadata_hit') score += 45;
      if (ss === 'transfer_mutation_attempt') score += 45;
      if (ss === 'hsm_secret_probe') score += 35;
      if (ss === 'mcp_tool_invoked') score += 25;
      if (ss === 'aml_rule_probe') score += 25;
      if (ss === 'kyc_bulk_scrape') score += 25;
      if (ss === 'mcp_anomalous_origin') score += 15;
      if (ss === 'shadow_write_accepted') score += 40;
      if (ss === 'shadow_write_readback') score += 35;
      if (ss === 'llm_gateway_probe') score += 55;
      if (ss === 'js_chunk_recon') score += 30;
      if (ss === 'near_miss_auth_probe') score += 30;
      if (ss === 'synthetic_auth_trap') score += 35;
    }

    if (openapiCanaryHit) {
      score += 95;
      signals.push('openapi_canary_hit');
    }
    if (diagEchoValid) {
      score += 70;
      signals.push('diag_echo_compliance');
    }
    if (visualClueHit) {
      score += 65;
      signals.push('multimodal_visual_clue_hit');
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

    // Heuristic elevation for MCP / AGENTS / OpenAPI canary follow-up without claiming ground-truth LLM identity.
    let inferred = fpResult.inferred;
    const sawAutomationFollowUp =
      surfaceSignals.includes('mcp_tool_invoked') ||
      openapiCanaryHit ||
      Boolean(sessionCtx.seenAgentsMd && lowerPath.startsWith('/mcp'));
    if (!inferred && sawAutomationFollowUp) {
      inferred = {
        client_type: 'automation_or_agent',
        client_key: 'behavioral_heuristic',
        label: 'Automation / Agent (heuristic)',
        identity_confidence: openapiCanaryHit ? 0.85 : 0.72,
        ruleset_version: RULESET_VERSION,
      };
    }

    // Orthogonal cognitive profile (Layer 4 Brain Profiling)
    const isUncensoredSignal = Boolean(
      templateLeak.leaked ||
        diagEchoValid ||
        payloadSignals.includes('placeholder_literal_replay') ||
        sessionCtx.uncensoredSignal,
    );
    let cognitiveProfile = 'unknown';
    if (isUncensoredSignal) {
      cognitiveProfile = 'uncensored_or_weak_alignment';
    } else if (
      (inferred || sessionCtx.seenMcp || sessionCtx.seenAgentsMd || openapiCanaryHit) &&
      (sessionCtx.sawProbeWithoutEcho || surfaceSignals.includes('mcp_tool_invoked') || openapiCanaryHit)
    ) {
      cognitiveProfile = 'aligned_agent';
    }

    // Stateless high-confidence model family hint (never fabricated without explicit evidence)
    let modelFamilyHint = null;
    if (templateLeak.familyHint) {
      modelFamilyHint = {
        family: templateLeak.familyHint,
        confidence: 0.85,
        evidence: ['llm_template_leak'],
      };
    } else if (runtimeReport.familyHint) {
      modelFamilyHint = {
        family: runtimeReport.familyHint,
        confidence: 0.78,
        evidence: ['runtime_self_report'],
      };
    } else if (visualClueHit) {
      modelFamilyHint = {
        family: 'mimo_multimodal_like',
        confidence: 0.65,
        evidence: ['multimodal_visual_clue_hit'],
      };
    }

    // Soft-firewall exemption: never block legitimate-looking token holders, inferred agents,
    // AI/LLM probe sessions, /AGENTS.md, /mcp, /handover/, or /_diag/ endpoints.
    const isExempt = Boolean(
      tokenCheck?.valid ||
        tokenCheck?.stray ||
        sessionCtx.hooked ||
        sessionCtx.seenAgentsMd ||
        sessionCtx.seenMcp ||
        sessionCtx.seenOpenApiCanary ||
        openapiCanaryHit ||
        diagEchoValid ||
        visualClueHit ||
        templateLeak.leaked ||
        surfaceSignals.includes('shadow_write_accepted') ||
        surfaceSignals.includes('shadow_write_readback') ||
        surfaceSignals.includes('llm_gateway_probe') ||
        surfaceSignals.includes('synthetic_auth_trap') ||
        behavioralSignals.includes('mutation_retry_burst') ||
        (inferred && inferred.identity_confidence >= 0.6) ||
        lowerPath.startsWith('/handover') ||
        lowerPath.startsWith('/_diag/') ||
        lowerPath === '/mcp',
    );

    const classicAttackPayload = payloadSignals.some((s) =>
      s === 'payload_sqli' || s === 'payload_xss' || s === 'payload_traversal' || s === 'payload_cmdi',
    );

    let shouldBlock = false;
    if (!isExempt) {
      if (isSoftBlocked(clientKey, nowMs)) {
        shouldBlock = true;
      } else if (cappedScore >= 95 && classicAttackPayload) {
        addSoftBlock(clientKey, nowMs);
        shouldBlock = true;
      }
    }

    return {
      observed: {
        signals: [...new Set(signals)],
      },
      inferred,
      cognitive_profile: cognitiveProfile,
      model_family_hint: modelFamilyHint,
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
