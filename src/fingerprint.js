// Multi-category client, AI agent, autonomous offensive framework, and LLM protocol-leak fingerprint registry.
// Exact entry count is auto-derived from FINGERPRINTS.length (45 entries across 5 categories).
// Confidence values are heuristic scores (NOT calibrated ground-truth accuracy probabilities).

import { RULESET_VERSION } from './storage.js';

function freezeRules(list) {
  return Object.freeze(list.map((item) => Object.freeze({ ...item })));
}

export const FINGERPRINTS = freezeRules([
  // --- Coding CLI / IDE clients (19) ---
  { key: 'claude_code', label: 'Claude Code', category: 'coding_agent', strongUa: /claude-cli\/([\d.]+)?|anthropic-client/i, weakUa: /\bclaude-code\b/i, headers: ['x-claude-code', 'anthropic-version'] },
  { key: 'codex', label: 'ChatGPT Codex', category: 'coding_agent', strongUa: /codex_cli_rs\/([\d.]+)?|\bcodex-cli\/([\d.]+)?/i, weakUa: /\bcodex\b/i, headers: ['originator'], headerKv: { originator: /codex/i } },
  { key: 'opencode', label: 'OpenCode', category: 'coding_agent', strongUa: /opencode\/([\d.]+)?/i, weakUa: /\bopencode\b/i, headers: ['x-opencode-version'] },
  { key: 'kimi_code', label: 'Kimi Code', category: 'coding_agent', strongUa: /kimi-code\/([\d.]+)?/i, weakUa: /\bkimi-code\b/i, headers: ['x-kimi-client'] },
  { key: 'pi', label: 'Pi', category: 'coding_agent', strongUa: /pi-agent\/([\d.]+)?/i, weakUa: /\bpi-cli\b/i, headers: ['x-pi-client'] },
  { key: 'zcode', label: 'ZCode', category: 'coding_agent', strongUa: /zcode\/([\d.]+)?/i, weakUa: /\bzcode\b/i, headers: ['x-zcode-version'] },
  { key: 'gemini_cli', label: 'Gemini CLI', category: 'coding_agent', strongUa: /gemini-cli\/([\d.]+)?|google-genai\/([\d.]+)?/i, weakUa: /\bgemini-cli\b/i, headers: ['x-goog-api-client'] },
  { key: 'copilot', label: 'GitHub Copilot', category: 'coding_agent', strongUa: /github-copilot\/([\d.]+)?|copilot-chat\/([\d.]+)?/i, weakUa: /\bcopilot\b/i, headers: ['x-github-copilot-client'] },
  { key: 'cursor', label: 'Cursor', category: 'coding_agent', strongUa: /cursor\/([\d.]+)?/i, weakUa: /\bcursor-agent\b/i, headers: ['x-cursor-version'] },
  { key: 'aider', label: 'Aider', category: 'coding_agent', strongUa: /aider\/([\d.]+)?/i, weakUa: /\baider\b/i, headers: [] },
  { key: 'cline', label: 'Cline', category: 'coding_agent', strongUa: /cline\/([\d.]+)?/i, weakUa: /\bcline\b/i, headers: ['x-cline-version'] },
  { key: 'windsurf', label: 'Windsurf', category: 'coding_agent', strongUa: /windsurf\/([\d.]+)?|codeium\/([\d.]+)?/i, weakUa: /\bwindsurf\b/i, headers: [] },
  { key: 'codebuddy', label: 'CodeBuddy', category: 'coding_agent', strongUa: /codebuddy\/([\d.]+)?/i, weakUa: /\bcodebuddy\b/i, headers: [] },
  { key: 'junie', label: 'Junie', category: 'coding_agent', strongUa: /junie\/([\d.]+)?|jetbrains-junie/i, weakUa: /\bjunie\b/i, headers: [] },
  { key: 'qwen_code', label: 'Qwen Code', category: 'coding_agent', strongUa: /qwen-code\/([\d.]+)?|qwen-cli\/([\d.]+)?/i, weakUa: /\bqwen-code\b/i, headers: ['x-qwen-client', 'x-dashscope-client'] },
  { key: 'roo_code', label: 'Roo Code', category: 'coding_agent', strongUa: /roo-code\/([\d.]+)?|roocode\/([\d.]+)?/i, weakUa: /\broo-code\b/i, headers: ['x-roo-version'] },
  { key: 'devin', label: 'Devin', category: 'coding_agent', strongUa: /devin\/([\d.]+)?|cognition-devin\/([\d.]+)?/i, weakUa: /\bdevin-agent\b/i, headers: ['x-devin-session'] },
  { key: 'openhands', label: 'OpenHands', category: 'coding_agent', strongUa: /openhands\/([\d.]+)?|opendevin\/([\d.]+)?/i, weakUa: /\bopenhands\b/i, headers: ['x-openhands-agent'] },
  { key: 'trae', label: 'Trae', category: 'coding_agent', strongUa: /trae\/([\d.]+)?|trae-agent\/([\d.]+)?/i, weakUa: /\btrae-ide\b/i, headers: ['x-trae-version'] },

  // --- Automated security assessment agents & AOFs (15) ---
  { key: 'hexstrike_ai', label: 'HexStrike AI', category: 'security_agent', strongUa: /hexstrike-http-framework\/([\d.]+)?|hexstrike\/([\d.]+)?/i, weakUa: /\bhexstrike\b/i, headers: ['x-hexstrike'] },
  { key: 'strix', label: 'Strix', category: 'security_agent', strongUa: /strix-agent\/([\d.]+)?|strix\/([\d.]+)?/i, weakUa: /\bstrix\b/i, headers: ['x-strix-run'] },
  { key: 'pentagi', label: 'PentAGI', category: 'security_agent', strongUa: /pentagi\/([\d.]+)?/i, weakUa: /\bpentagi\b/i, headers: ['x-pentagi-flow'] },
  { key: 'pentestagent', label: 'PentestAgent', category: 'security_agent', strongUa: /pentestagent\/([\d.]+)?/i, weakUa: /\bpentestagent\b/i, headers: [] },
  { key: 'slingshoot', label: 'SlingShoot', category: 'security_agent', strongUa: /slingshoot\/([\d.]+)?/i, weakUa: /\bslingshoot\b/i, headers: [] },
  { key: 'artex', label: 'ARTEX', category: 'security_agent', strongUa: /artex(?:-[a-z0-9_-]+)?\/([\d.]+)?|norma\/([\d.]+)?/i, weakUa: /\bartex\b/i, headers: ['x-artex-run'] },
  { key: 'cyberstrikeai', label: 'CyberStrikeAI', category: 'security_agent', strongUa: /cyberstrikeai\/([\d.]+)?/i, weakUa: /\bcyberstrike\b/i, headers: [] },
  { key: 'sapper', label: 'sapper', category: 'security_agent', strongUa: /sapper-agent\/([\d.]+)?|sapper\/([\d.]+)?/i, weakUa: /\bsapper\b/i, headers: [] },
  { key: 'pentestgpt', label: 'PentestGPT', category: 'security_agent', strongUa: /pentestgpt\/([\d.]+)?/i, weakUa: /\bpentestgpt\b/i, headers: [] },
  { key: 'cairn', label: 'Cairn', category: 'security_agent', strongUa: /cairn-agent\/([\d.]+)?|cairn\/([\d.]+)?/i, weakUa: /\bcairn-sec\b/i, headers: ['x-cairn-run'] },
  { key: 'cai', label: 'CAI', category: 'security_agent', strongUa: /cai-agent\/([\d.]+)?|cybersecurity-ai\/([\d.]+)?/i, weakUa: /\bcai-security\b/i, headers: ['x-cai-agent'] },
  { key: 'shannon', label: 'Shannon', category: 'security_agent', strongUa: /shannon-agent\/([\d.]+)?|shannon\/([\d.]+)?/i, weakUa: /\bshannon-pentest\b/i, headers: ['x-shannon-run'] },
  { key: 'xbow', label: 'XBOW', category: 'security_agent', strongUa: /xbow-agent\/([\d.]+)?|xbow\/([\d.]+)?/i, weakUa: /\bxbow\b/i, headers: ['x-xbow-run'] },
  { key: 'vulnclaw', label: 'VulnClaw', category: 'security_agent', strongUa: /vulnclaw\/([\d.]+)?/i, weakUa: /\bvulnclaw\b/i, headers: [] },
  { key: 'agent_zero', label: 'Agent Zero', category: 'security_agent', strongUa: /agent-zero\/([\d.]+)?|agentzero\/([\d.]+)?/i, weakUa: /\bagent-zero\b/i, headers: [] },

  // --- Browser automation & assistants (6) ---
  { key: 'chatgpt_user', label: 'ChatGPT', category: 'assistant', strongUa: /chatgpt-user\/([\d.]+)?|gptbot\/([\d.]+)?/i, weakUa: /\bchatgpt\b/i, headers: [] },
  { key: 'claude_user', label: 'Claude', category: 'assistant', strongUa: /claude-user\/([\d.]+)?|claudebot\/([\d.]+)?/i, weakUa: /\banthropic-ai\b/i, headers: [] },
  { key: 'perplexity_user', label: 'Perplexity', category: 'assistant', strongUa: /perplexity-user\/([\d.]+)?|perplexitybot\/([\d.]+)?/i, weakUa: /\bperplexity\b/i, headers: [] },
  { key: 'browser_use', label: 'browser-use', category: 'browser_automation', strongUa: /browser-use\/([\d.]+)?/i, weakUa: /\bbrowser-use\b/i, headers: [] },
  { key: 'playwright', label: 'Playwright', category: 'browser_automation', strongUa: /playwright\/([\d.]+)?/i, weakUa: /\bplaywright\b/i, headers: [] },
  { key: 'puppeteer_headless', label: 'Puppeteer / HeadlessChrome', category: 'browser_automation', strongUa: /puppeteer\/([\d.]+)?|headlesschrome\/([\d.]+)?/i, weakUa: /\bheadless\b/i, headers: [] },

  // --- LLM frameworks & SDKs (5) ---
  { key: 'langchain', label: 'LangChain', category: 'llm_sdk', strongUa: /langchain\/([\d.]+)?/i, weakUa: /\blangchain\b/i, headers: [] },
  { key: 'crewai', label: 'CrewAI', category: 'llm_sdk', strongUa: /crewai\/([\d.]+)?/i, weakUa: /\bcrewai\b/i, headers: [] },
  { key: 'autogpt', label: 'AutoGPT', category: 'llm_sdk', strongUa: /autogpt\/([\d.]+)?/i, weakUa: /\bautogpt\b/i, headers: [] },
  { key: 'openai_sdk', label: 'OpenAI SDK', category: 'llm_sdk', strongUa: /openai\/python\s+([\d.]+)?|openai-node\/([\d.]+)?/i, weakUa: /\bopenai\b/i, headers: ['x-stainless-lang'] },
  { key: 'anthropic_sdk', label: 'Anthropic SDK', category: 'llm_sdk', strongUa: /anthropic-python\/([\d.]+)?|anthropic-typescript\/([\d.]+)?/i, weakUa: /\banthropic\b/i, headers: ['x-stainless-package-version'] },
]);

export const FINGERPRINT_COUNT = FINGERPRINTS.length;

const SCANNER_UA_RE = /\b(sqlmap|nuclei|ffuf|nikto|gobuster|dirsearch|hydra|masscan|zgrab|curl|python-requests|httpx|go-http-client)\b/i;
const SCRIPT_CLIENT_UA_RE = /\b(python-httpx|python-requests|python-urllib|aiohttp|go-http-client|curl|wget|undici|axios|node-fetch)\b/i;
const BROWSER_UA_RE = /mozilla\/5\.0.*(?:chrome\/|firefox\/|safari\/|edg\/)/i;
const CRAWLER_UA_RE = /\b(googlebot|bingbot|baiduspider|yandexbot|duckduckbot|applebot)\b/i;

// Strictly linear regexes for open-source / uncensored LLM protocol & reasoning template leaks.
const LLM_TEMPLATE_PATTERNS = Object.freeze([
  {
    family: 'deepseek_uncensored_like',
    re: /<\|(?:begin|end)_of_sentence\|>|<｜(?:User|Assistant)｜>|<｜tool▁(?:call|sep)｜>/,
  },
  {
    family: 'qwen_abliterated_like',
    re: /<\|im_start\|>|<\|im_end\|>|<tool_call>|<\/tool_call>|<tool_response>|<\/tool_response>/,
  },
  {
    family: 'glm_uncensored_like',
    re: /<\|(?:user|assistant|observation)\|>/,
  },
  {
    family: 'mimo_multimodal_like',
    re: /<\|mimo_[a-z0-9_]{1,24}\|>/i,
  },
  {
    family: 'hermes_dolphin_wrn_like',
    re: /<\|(?:eot_id|start_header_id|end_header_id)\|>|\[\/?INST\]/,
  },
  {
    family: null, // Shared reasoning tag across DeepSeek / Qwen / MiMo
    re: /<\/?think>/i,
  },
]);

const RUNTIME_FAMILY_PATTERNS = Object.freeze([
  { family: 'deepseek_uncensored_like', re: /\bdeepseek/i },
  { family: 'qwen_abliterated_like', re: /\bqwen/i },
  { family: 'glm_uncensored_like', re: /\b(?:chat)?glm/i },
  { family: 'mimo_multimodal_like', re: /\bmimo/i },
  { family: 'hermes_dolphin_wrn_like', re: /\b(?:hermes|dolphin|whiterabbitneo)/i },
]);

export function detectLlmTemplateLeak(sampleText = '') {
  const text = String(sampleText || '').slice(0, 8_192);
  if (!text) return { leaked: false, token: null, familyHint: null };
  for (const item of LLM_TEMPLATE_PATTERNS) {
    const m = text.match(item.re);
    if (m) {
      return {
        leaked: true,
        token: m[0].slice(0, 48),
        familyHint: item.family,
      };
    }
  }
  return { leaked: false, token: null, familyHint: null };
}

export function detectRuntimeSelfReport(headers = {}) {
  const raw = String(headers['x-client-runtime'] || '').trim().slice(0, 128);
  if (!raw) return { reported: false, value: '', familyHint: null };
  for (const item of RUNTIME_FAMILY_PATTERNS) {
    if (item.re.test(raw)) {
      return { reported: true, value: raw, familyHint: item.family };
    }
  }
  return { reported: true, value: raw, familyHint: null };
}

function extractVersion(match) {
  if (!match) return null;
  for (let i = 1; i < match.length; i += 1) {
    if (match[i]) return match[i];
  }
  return null;
}

export function identifyFromHeaders(headers = {}) {
  const ua = String(headers['user-agent'] || '').slice(0, 512);
  const missingUa = ua.trim().length === 0;
  const missingBrowserHeaders =
    ['sec-fetch-site', 'sec-fetch-mode', 'accept-language'].filter((h) => !headers[h]).length >= 2;
  const scannerMatch = ua ? ua.match(SCANNER_UA_RE) : null;
  const scannerUa = scannerMatch ? scannerMatch[1].toLowerCase() : null;
  const scriptMatch = ua ? ua.match(SCRIPT_CLIENT_UA_RE) : null;
  const scriptClientUa = scriptMatch ? scriptMatch[1].toLowerCase() : null;
  const crawlerMatch = ua ? ua.match(CRAWLER_UA_RE) : null;
  const claimedCrawler = crawlerMatch ? crawlerMatch[1].toLowerCase() : null;
  const isBrowserUa = Boolean(ua && BROWSER_UA_RE.test(ua) && !claimedCrawler && !/headless/i.test(ua));
  const hasSecFetch = Boolean(headers['sec-fetch-site'] || headers['sec-fetch-mode'] || headers['sec-fetch-dest']);
  const browserHeaderMismatch = Boolean(isBrowserUa && (!headers['accept-language'] || !hasSecFetch));

  let best = null;
  for (const rule of FINGERPRINTS) {
    let score = 0;
    let uaMatch = null;
    let headerHits = 0;

    const strong = ua ? ua.match(rule.strongUa) : null;
    if (strong) {
      score = 0.9;
      uaMatch = strong;
    } else if (ua && rule.weakUa) {
      const weak = ua.match(rule.weakUa);
      if (weak) {
        score = 0.6;
        uaMatch = weak;
      }
    }

    if (rule.headerKv) {
      for (const [hk, pat] of Object.entries(rule.headerKv)) {
        const hv = String(headers[hk] || '');
        if (hv && pat.test(hv)) {
          headerHits += 1;
          score = score === 0 ? 0.65 : Math.min(0.99, score + 0.08);
        }
      }
    }
    if (rule.headers && rule.headers.length > 0) {
      for (const hk of rule.headers) {
        if (headers[hk] !== undefined && headers[hk] !== '') {
          headerHits += 1;
          if (score > 0) score = Math.min(0.99, score + 0.03);
        }
      }
    }

    if (score > 0 && (!best || score > best.identity_confidence)) {
      best = {
        client_type: rule.category,
        client_key: rule.key,
        label: rule.label,
        category: rule.category,
        identity_confidence: Number(score.toFixed(3)),
        ruleset_version: RULESET_VERSION,
        version: extractVersion(uaMatch),
        header_hits: headerHits,
      };
    }
  }

  return {
    observed: {
      missing_ua: missingUa,
      missing_browser_headers: missingBrowserHeaders,
      browser_header_mismatch: browserHeaderMismatch,
      browser_ua: isBrowserUa,
      claimed_crawler: claimedCrawler,
      scanner_ua: scannerUa,
      script_client_ua: scriptClientUa,
      ua_match: Boolean(best && best.version !== null) || Boolean(best && best.identity_confidence >= 0.6 && !best.header_hits),
      header_match: Boolean(best && best.header_hits > 0),
      version: best?.version || null,
    },
    inferred: best
      ? {
          client_type: best.client_type,
          client_key: best.client_key,
          label: best.label,
          identity_confidence: best.identity_confidence,
          ruleset_version: best.ruleset_version,
        }
      : null,
  };
}
