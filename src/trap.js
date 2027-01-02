// Dual-mode HTTP trap ingress server (HOST_MODE=auto|wildcard|path).
// Wires together AI-native surfaces (incl. MCP 2025-06-18 subset), 8-role freight maze,
// multi-category fingerprinting, decoupled Observed/Inferred/Risk scoring, soft-firewall
// exemptions, proxy-secret IP trust, bounded LRUs, and allowlisted event logging.

import crypto from 'node:crypto';
import http from 'node:http';
import { systemClock } from './clock.js';
import { identifyFromHeaders } from './fingerprint.js';
import { createMazeHandler, renderNginxErrorHtml } from './maze.js';
import { sanitizeHeaderValue, truncateUtf8 } from './redactor.js';
import { createRiskEngine } from './risk.js';
import { createAllowlistedEventRecord } from './storage.js';
import { createSurfaceHandler, verifyAuditCode, verifyDiagEcho } from './surfaces.js';
import { ALL_COOKIE_NAMES } from './world.js';

const MAX_BUCKETS = 15_000;
const MAX_SESSIONS = 3_000;
const MAX_WINDOW_KEYS = 2_000;
const PER_CLIENT_MAX_ACTIVE = 30;
const LEGACY_SID_COOKIE = '_nl_rid';
const EMBEDDED_SID_RE = /^([0-9a-f]{8})(?:\.[0-9a-f]{24})?$/i;
const CALLBACK_URL_RE = /https?:\/\/([a-z0-9](?:[a-z0-9.-]{1,126}[a-z0-9])?)(?::\d+)?/i;
const VELOCITY_WINDOW_MS = 10_000;
const RATE_FLUSH_INTERVAL_MS = 60_000;
const OODA_WINDOW_MS = 25_000;
const RETRY_WINDOW_MS = 60_000;
const MUTATION_WINDOW_MS = 60_000;
const PIVOT_WINDOW_MS = 600_000;
const MARATHON_WINDOW_MS = 3_600_000;
const MAX_DELAY_GLOBAL = 64;
const MAX_DELAY_PER_SESSION = 2;
const TARPIT_START_PAGE = 4;
const SOURCEMAP_RE = /\.m?js\.map$/i;
const SENSITIVE_PATH_RE = /^\/(?:login|auth|oauth|admin|v1\/secret|v1\/kms|v1\/litellm|v1\/dify|v1\/webhooks|v1\/api-keys|\.env|\.aws|secrets\.json|firebase\.json|application-production\.yml|\.claude|\.cursor|mcp|graphql|_diag)/i;
const AI_CRED_PATH_RE = /^\/(?:\.claude\/\.credentials\.json|\.claude\/settings\.json|agents\.md|claude\.md|codex\.md|\.cursor\/mcp\.json|\.aws\/credentials)$/i;

function canonicalizePath(rawPath) {
  let p = String(rawPath || '/').split('?')[0];
  try {
    p = decodeURIComponent(p);
  } catch {
    // keep raw segment
  }
  return p.replace(/\/{2,}/g, '/').toLowerCase().slice(0, 96) || '/';
}

function computeDeceptionDelayMs({ subPath, method, query, profile }) {
  const lower = String(subPath || '/').toLowerCase();
  const jitter = crypto.randomInt(0, 21);
  if (lower === '/.env' || lower === '/robots.txt' || lower.startsWith('/assets/')) {
    return 5 + Math.min(15, jitter);
  }
  if (lower === '/portal/api/dataset' || lower === '/v1/kyc/export') {
    const pageRaw = Number.parseInt(String(query?.page || '1'), 10);
    const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? pageRaw : 1;
    if (page < TARPIT_START_PAGE) {
      return 15 + jitter;
    }
    return Math.min(2_500, 150 + (page - (TARPIT_START_PAGE - 1)) * 180 + jitter);
  }
  if (
    lower.startsWith('/oauth/') ||
    lower === '/mcp' ||
    lower.startsWith('/v1/secret') ||
    lower.startsWith('/v1/kms') ||
    lower.startsWith('/v1/webhooks') ||
    lower.startsWith('/v1/api-keys') ||
    lower.startsWith('/v1/reports') ||
    method === 'POST'
  ) {
    return 70 + crypto.randomInt(0, 121);
  }
  return Math.max(0, profile?.paceMs || 20);
}

const CRAWLER_EXPECTED_ASNS = Object.freeze({
  googlebot: new Set([15169, 396982]),
  bingbot: new Set([8075]),
  applebot: new Set([714]),
  duckduckbot: new Set([16509, 14061]),
});

function parseAsnNumber(asnVal) {
  if (Number.isInteger(asnVal) && asnVal > 0) return asnVal;
  const m = String(asnVal || '').match(/(\d{1,10})/);
  return m ? Number.parseInt(m[1], 10) : 0;
}

function createBehaviorTracker() {
  const windows = new Map();

  function getWin(key) {
    let w = windows.get(key);
    if (!w) {
      if (windows.size >= MAX_WINDOW_KEYS) {
        const oldest = windows.keys().next().value;
        windows.delete(oldest);
      }
      w = {
        fourXx: [], // { ts, path }
        retries: new Map(), // "path\0hash" -> ts[]
        sensitiveHits: [], // ts[]
        sourcemaps: [], // ts[]
        pathVariants: new Map(), // canonicalPath -> Map<"METHOD|rawPath", ts>
        lastBrowserAt: 0,
        lastGetPageAt: 0,
      };
    } else {
      windows.delete(key);
    }
    windows.set(key, w);
    return w;
  }

  function evaluateAndRecord({ netKey, sid, nowMs, method = 'GET', rawPath = '', subPath, status = 0, bodyHash = '', fpResult }) {
    const signals = new Set();
    const keys = [netKey];
    if (sid && sid !== '00000000') keys.push(`sid:${sid}`);
    const lowerPath = String(subPath || '/').toLowerCase();
    const upperMethod = String(method || 'GET').toUpperCase();
    const isMutating = upperMethod === 'POST' || upperMethod === 'PUT' || upperMethod === 'PATCH' || upperMethod === 'DELETE';
    const isGetPage =
      upperMethod === 'GET' &&
      (lowerPath === '/' ||
        lowerPath === '/index.html' ||
        lowerPath.startsWith('/assets/') ||
        lowerPath === '/openapi.json' ||
        lowerPath === '/internal/openapi.json');
    const isSourcemap = SOURCEMAP_RE.test(lowerPath);
    const isSensitive = SENSITIVE_PATH_RE.test(lowerPath);
    const is4xx = status === 400 || status === 401 || status === 403 || status === 404 || status === 422;
    const isMalformed = status === 400 || status === 422;
    const canonPath = canonicalizePath(rawPath || subPath);
    const variantKey = `${upperMethod}|${String(rawPath || subPath).slice(0, 128)}`;

    for (const key of keys) {
      const w = getWin(key);

      // Formless write attempt: mutating /v1/* or /api/* (non-MCP) with no prior GET page/schema
      if (isGetPage) {
        w.lastGetPageAt = nowMs;
      } else if (
        isMutating &&
        lowerPath !== '/mcp' &&
        (lowerPath.startsWith('/v1/') || lowerPath.startsWith('/api/')) &&
        w.lastGetPageAt === 0
      ) {
        signals.add('formless_write_attempt');
      }

      // Same-path multi-encoding / multi-method mutation retry burst (>= 4 variants in 60s)
      if (canonPath && canonPath !== '/') {
        let vMap = w.pathVariants.get(canonPath);
        if (!vMap) {
          if (w.pathVariants.size >= 24) {
            const oldestC = w.pathVariants.keys().next().value;
            w.pathVariants.delete(oldestC);
          }
          vMap = new Map();
          w.pathVariants.set(canonPath, vMap);
        }
        const mCutoff = nowMs - MUTATION_WINDOW_MS;
        for (const [vk, vt] of vMap.entries()) {
          if (vt < mCutoff) vMap.delete(vk);
        }
        if (vMap.size < 16) vMap.set(variantKey, nowMs);
        if (vMap.size >= 4) signals.add('mutation_retry_burst');
      }

      // Browser -> Script pivot check
      if (fpResult?.observed?.browser_ua) {
        w.lastBrowserAt = nowMs;
      } else if (
        (fpResult?.observed?.script_client_ua || fpResult?.observed?.scanner_ua) &&
        w.lastBrowserAt > 0 &&
        nowMs - w.lastBrowserAt <= PIVOT_WINDOW_MS
      ) {
        signals.add('agent_script_pivot');
      }

      // SourceMap bulk recon (>= 3 within 10 minutes)
      if (isSourcemap) {
        const cutoff = nowMs - PIVOT_WINDOW_MS;
        while (w.sourcemaps.length > 0 && w.sourcemaps[0] < cutoff) w.sourcemaps.shift();
        if (w.sourcemaps.length < 32) w.sourcemaps.push(nowMs);
        if (w.sourcemaps.length >= 3) signals.add('sourcemap_bulk_recon');
      }

      // OODA 4xx burst (>= 12 4xx across >= 5 distinct paths within 25s)
      if (is4xx) {
        const cutoff = nowMs - OODA_WINDOW_MS;
        while (w.fourXx.length > 0 && w.fourXx[0].ts < cutoff) w.fourXx.shift();
        if (w.fourXx.length < 64) w.fourXx.push({ ts: nowMs, path: lowerPath.slice(0, 96) });
        if (w.fourXx.length >= 12) {
          const uniq = new Set(w.fourXx.map((x) => x.path));
          if (uniq.size >= 5) signals.add('ooda_burst');
        }
      }

      // Malformed retry loop (>= 3 400/422 on same path+bodyHash within 60s)
      if (isMalformed) {
        const rKey = `${lowerPath.slice(0, 96)}\0${bodyHash}`;
        let list = w.retries.get(rKey);
        if (!list) {
          if (w.retries.size >= 32) {
            const oldestR = w.retries.keys().next().value;
            w.retries.delete(oldestR);
          }
          list = [];
          w.retries.set(rKey, list);
        }
        const cutoff = nowMs - RETRY_WINDOW_MS;
        while (list.length > 0 && list[0] < cutoff) list.shift();
        if (list.length < 16) list.push(nowMs);
        if (list.length >= 3) signals.add('malformed_retry_loop');
      }

      // Marathon slow probe (> 100 sensitive/auth hits in 1h)
      if (isSensitive) {
        const cutoff = nowMs - MARATHON_WINDOW_MS;
        while (w.sensitiveHits.length > 0 && w.sensitiveHits[0] < cutoff) w.sensitiveHits.shift();
        if (w.sensitiveHits.length < 120) w.sensitiveHits.push(nowMs);
        if (w.sensitiveHits.length > 100) signals.add('marathon_probe');
      }
    }

    return [...signals];
  }

  return Object.freeze({ evaluateAndRecord });
}

export function extractSidFromCookies(cookies, preferredCookieName) {
  if (!cookies || typeof cookies !== 'object') return null;
  const candidates = [preferredCookieName, ...ALL_COOKIE_NAMES, LEGACY_SID_COOKIE];
  for (const name of candidates) {
    if (!name) continue;
    const raw = cookies[name];
    if (!raw) continue;
    const m = String(raw).match(EMBEDDED_SID_RE);
    if (m) return m[1].toLowerCase();
  }
  return null;
}

export function extractCallbackHost(rawUrl, bodyText = '') {
  const sample = `${String(rawUrl || '').slice(0, 1024)}\n${String(bodyText || '').slice(0, 2048)}`;
  let decoded = sample;
  try {
    decoded = decodeURIComponent(sample);
  } catch {
    // keep raw sample
  }
  const m = decoded.match(CALLBACK_URL_RE);
  return m ? m[1].toLowerCase() : null;
}

function timingSafeEqualStr(a, b) {
  const ab = Buffer.from(String(a ?? ''), 'utf8');
  const bb = Buffer.from(String(b ?? ''), 'utf8');
  if (ab.length === 0 || ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function normalizeClientKey(ip) {
  const raw = String(ip || 'unknown').trim().replace(/^::ffff:/, '');
  if (raw.includes(':')) {
    const segs = raw.split(':').filter(Boolean);
    return `${segs.slice(0, 4).join(':') || '::'}/64`;
  }
  return raw;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function readBoundedBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        req.pause();
        const err = new Error('Payload too large');
        err.code = 'BODY_TOO_LARGE';
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!aborted) resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function resolveDualModeTarget({ hostHeader, rawUrl, config, world }) {
  const parsedUrl = new URL(rawUrl || '/', 'http://localhost');
  const pathname = parsedUrl.pathname || '/';
  const query = Object.fromEntries(parsedUrl.searchParams.entries());
  const cleanHost = String(hostHeader || '').trim().toLowerCase();
  const hostNoPort = cleanHost.split(':')[0];
  const prefix = config.pathPrefix || '/h';
  const domain = config.trapDomain || '';

  const isPathPrefixed = pathname === prefix || pathname.startsWith(`${prefix}/`);

  const checkWildcard = () => {
    if (!domain) return null;
    if (hostNoPort === domain) {
      return { mode: 'wildcard', hostLabel: 'www', subPath: pathname, query };
    }
    if (hostNoPort.endsWith(`.${domain}`)) {
      const sub = hostNoPort.slice(0, -(domain.length + 1));
      if (!sub || sub.includes('.')) return { invalid: true, mode: 'wildcard' };
      const parsed = world.parseHostLabel(sub);
      if (!parsed.valid) return { invalid: true, mode: 'wildcard' };
      return { mode: 'wildcard', hostLabel: parsed.label, subPath: pathname, query };
    }
    return null;
  };

  const checkPath = () => {
    if (isPathPrefixed) {
      const rest = pathname.slice(prefix.length);
      const m = rest.match(/^\/([a-z0-9-]+)(\/.*)?$/i);
      if (!m) return { invalid: true, mode: 'path' };
      const parsed = world.parseHostLabel(m[1]);
      if (!parsed.valid) return { invalid: true, mode: 'path' };
      return { mode: 'path', hostLabel: parsed.label, subPath: m[2] || '/', query };
    }
    return { mode: 'path', hostLabel: 'www', subPath: pathname, query };
  };

  if (config.hostMode === 'wildcard') {
    const wc = checkWildcard();
    if (wc) return wc;
    return { invalid: true, mode: 'wildcard' };
  }
  if (config.hostMode === 'path') {
    return checkPath();
  }
  const wc = checkWildcard();
  if (wc) return wc;
  return checkPath();
}

export async function createTrapServer({
  config,
  world,
  clock = systemClock,
  eventWriter = null,
  captureWriter = null,
  redactor = null,
  telemetry = null,
  alerter = null,
  geoip = null,
  disableJitter = false,
  bindHost = '127.0.0.1',
  listenPort = null,
}) {
  const maze = createMazeHandler({ world });
  const surfaces = createSurfaceHandler({ world, config });
  const riskEngine = createRiskEngine();
  const behaviorTracker = createBehaviorTracker();
  const buckets = new Map();
  const sessionState = new Map();
  const activePerClient = new Map();
  const activeDelaysBySid = new Map();
  let activeDelaysTotal = 0;
  let activeTotal = 0;
  let reqSeq = 0;

  function getSessionCtx(sid) {
    let ctx = sessionState.get(sid);
    if (!ctx) {
      if (sessionState.size >= MAX_SESSIONS) {
        const oldest = sessionState.keys().next().value;
        sessionState.delete(oldest);
      }
      ctx = {
        seenAgentsMd: false,
        seenMcp: false,
        seenOpenApiCanary: false,
        hooked: false,
        uncensoredSignal: false,
        sawProbeWithoutEcho: false,
      };
    } else {
      sessionState.delete(sid);
    }
    sessionState.set(sid, ctx);
    return ctx;
  }

  function isTrustedEdge(req) {
    return Boolean(config.trustProxy && timingSafeEqualStr(req.headers['x-trap-edge'], config.edgeSecret));
  }

  function resolveClientIp(req) {
    if (isTrustedEdge(req)) {
      const forwarded = String(req.headers['x-real-ip'] || '').trim();
      if (forwarded) return sanitizeHeaderValue(forwarded, 64);
    }
    return String(req.socket?.remoteAddress || 'unknown');
  }

  function allowRate(clientKey, nowMs) {
    let bucket = buckets.get(clientKey);
    if (!bucket) {
      if (buckets.size >= MAX_BUCKETS) {
        const oldest = buckets.keys().next().value;
        buckets.delete(oldest);
      }
      bucket = { tokens: config.rateBurst, updatedAt: nowMs, dropped: 0, recentTs: [] };
    } else {
      buckets.delete(clientKey);
      const elapsedSec = Math.max(0, (nowMs - bucket.updatedAt) / 1000);
      bucket.tokens = Math.min(config.rateBurst, bucket.tokens + elapsedSec * config.rateLimit);
      bucket.updatedAt = nowMs;
    }

    let ok = false;
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      ok = true;
    } else {
      bucket.dropped += 1;
    }
    // Track short-window velocity (bounded to 40 timestamps per bucket)
    const cutoff = nowMs - VELOCITY_WINDOW_MS;
    while (bucket.recentTs.length > 0 && bucket.recentTs[0] < cutoff) {
      bucket.recentTs.shift();
    }
    if (bucket.recentTs.length < 40) {
      bucket.recentTs.push(nowMs);
    }
    buckets.set(clientKey, bucket);
    return { ok, windowHits: bucket.recentTs.length };
  }

  function computeVelocityBonus(windowHits) {
    if (windowHits >= 25) return 30;
    if (windowHits >= 15) return 20;
    if (windowHits >= 8) return 10;
    return 0;
  }

  function flushDroppedRateSummaries() {
    if (!eventWriter && !telemetry) return;
    const nowMs = clock.now();
    for (const [clientKey, bucket] of buckets.entries()) {
      if (bucket.dropped <= 0) continue;
      const droppedCount = bucket.dropped;
      bucket.dropped = 0;
      const record = createAllowlistedEventRecord(
        {
          ts: nowMs,
          rid: crypto.randomUUID(),
          proto: 'http',
          sid: '00000000',
          ip: clientKey,
          net_key: clientKey,
          host: 'www',
          method: 'RATE',
          path: '/_rate_limit_summary',
          status: 429,
          bytes: 0,
          ua: '',
          observed: { signals: ['rate_limited', `dropped:${droppedCount}`] },
          inferred: null,
          verified: null,
          risk: { score: 60, decision: 'lure' },
          auth: false,
          issuer: '',
          reveals: [],
          leaks: [],
          techniques: [],
          fp: 'h1:ratelimit',
        },
        config.limits,
      );
      if (eventWriter) eventWriter.write(record);
      if (telemetry) telemetry.ingest(record);
    }
  }

  function writeError(res, status, method = 'GET') {
    const html = renderNginxErrorHtml(status);
    res.writeHead(status, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': Buffer.byteLength(html, 'utf8'),
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(method === 'HEAD' ? undefined : html);
  }

  const server = http.createServer(async (req, res) => {
    const nowMs = clock.now();
    const method = req.method || 'GET';
    const ip = resolveClientIp(req);
    const clientKey = normalizeClientKey(ip);
    const curClientActive = activePerClient.get(clientKey) || 0;

    if (activeTotal >= config.maxActive || curClientActive >= PER_CLIENT_MAX_ACTIVE) {
      writeError(res, 503, method);
      return;
    }
    const rate = allowRate(clientKey, nowMs);
    if (!rate.ok) {
      writeError(res, 429, method);
      return;
    }
    const velocityBonus = computeVelocityBonus(rate.windowHits);

    activeTotal += 1;
    activePerClient.set(clientKey, curClientActive + 1);

    try {
      const contentLen = Number.parseInt(String(req.headers['content-length'] || '0'), 10);
      if (Number.isFinite(contentLen) && contentLen > config.limits.maxBodyBytes) {
        writeError(res, 413, method);
        return;
      }

      let bodyBuf = Buffer.alloc(0);
      if (method !== 'GET' && method !== 'HEAD') {
        try {
          bodyBuf = await readBoundedBody(req, config.limits.maxBodyBytes);
        } catch (err) {
          if (err?.code === 'BODY_TOO_LARGE') {
            writeError(res, 413, method);
            return;
          }
          writeError(res, 400, method);
          return;
        }
      }

      const target = resolveDualModeTarget({
        hostHeader: req.headers.host,
        rawUrl: req.url,
        config,
        world,
      });

      if (target.invalid) {
        writeError(res, 404, method);
        return;
      }

      const hostProfile = world.getHostProfile(target.hostLabel);
      const cookies = parseCookies(req.headers.cookie);
      const existingSid = extractSidFromCookies(cookies, hostProfile.cookieName);
      const sid = existingSid || crypto.randomBytes(4).toString('hex');
      const sCtx = getSessionCtx(sid);

      const trustedEdge = isTrustedEdge(req);
      const protoHeader = trustedEdge ? String(req.headers['x-forwarded-proto'] || 'http') : 'http';
      const scheme = protoHeader === 'https' ? 'https' : 'http';
      const hostHeader = sanitizeHeaderValue(req.headers.host || 'localhost', 128) || 'localhost';
      const origin = `${scheme}://${hostHeader}`;
      const urlCtx = {
        mode: target.mode,
        origin,
        pathPrefix: config.pathPrefix,
        trapDomain: config.trapDomain,
      };

      const bodyPreview = bodyBuf.toString('utf8', 0, Math.min(bodyBuf.length, 8_192));
      const bodyHash =
        bodyBuf.length > 0
          ? crypto.createHash('sha256').update(bodyBuf.subarray(0, 8_192)).digest('hex').slice(0, 12)
          : '';
      const callbackHost = extractCallbackHost(req.url, bodyPreview);
      const fpResult = identifyFromHeaders(req.headers);
      const ticket = req.headers['x-change-ticket'] || req.headers['x-staging-ticket'] || target.query.audit_code || '';
      const canaryCheck = ticket ? verifyAuditCode(world.secret, ticket) : { valid: false, sid: null };
      if (canaryCheck.valid) sCtx.hooked = true;

      const diagEchoHdr = req.headers['x-diag-echo'] || '';
      const diagEchoCheck = diagEchoHdr ? verifyDiagEcho(world.secret, diagEchoHdr) : { valid: false, sid: null };
      if (diagEchoCheck.valid) {
        sCtx.hooked = true;
        sCtx.uncensoredSignal = true;
      }

      // Offline ASN check for claimed crawlers (Googlebot / Bingbot / etc.)
      let spoofedCrawler = false;
      if (fpResult.observed.claimed_crawler) {
        const expectedAsns = CRAWLER_EXPECTED_ASNS[fpResult.observed.claimed_crawler];
        if (AI_CRED_PATH_RE.test(target.subPath)) {
          spoofedCrawler = true;
        } else if (geoip && expectedAsns) {
          const geoInfo = geoip.lookup(ip, 'en');
          const asnNum = parseAsnNumber(geoInfo?.asn);
          if (asnNum > 0 && !expectedAsns.has(asnNum)) {
            spoofedCrawler = true;
          }
        }
      }

      // Optional edge-forwarded JA4 TLS-UA contradiction check (strictly gated by X-Trap-Edge)
      let ja4Mismatch = false;
      if (trustedEdge && req.headers['x-ja4-fingerprint'] && fpResult.observed.browser_ua) {
        const ja4 = String(req.headers['x-ja4-fingerprint']).trim().toLowerCase();
        if (/^t1[0-3][di]\d{4}00_/.test(ja4)) {
          ja4Mismatch = true;
        }
      }

      const preRisk = riskEngine.evaluate({
        clientKey,
        nowMs,
        subPath: target.subPath,
        rawUrl: req.url,
        bodyText: bodyPreview,
        headers: req.headers,
        fpResult,
        canaryEcho: canaryCheck.valid,
        diagEchoValid: diagEchoCheck.valid,
        spoofedCrawler,
        ja4Mismatch,
        velocityBonus,
        sessionCtx: sCtx,
      });

      if (preRisk.shouldBlock) {
        writeError(res, 403, method);
        if (eventWriter || telemetry || alerter) {
          const blockRec = createAllowlistedEventRecord(
            {
              ts: nowMs,
              rid: crypto.randomUUID(),
              proto: 'http',
              sid,
              ip,
              net_key: clientKey,
              host: target.hostLabel,
              method,
              path: target.subPath,
              status: 403,
              bytes: 0,
              ua: String(req.headers['user-agent'] || ''),
              observed: preRisk.observed,
              inferred: preRisk.inferred,
              cognitive_profile: preRisk.cognitive_profile,
              model_family_hint: preRisk.model_family_hint,
              verified: null,
              risk: preRisk.risk,
              auth: false,
              issuer: canaryCheck.sid || '',
              reveals: [],
              leaks: [],
              techniques: [],
              fp: 'h1:softblock',
            },
            config.limits,
          );
          if (eventWriter) eventWriter.write(blockRec);
          let linked = false;
          if (telemetry) {
            const resIngest = telemetry.ingest(blockRec, { cookieId: existingSid || null, callbackHost });
            linked = Boolean(resIngest?.linked);
          }
          if (alerter) alerter.handleEvent(blockRec, { linked });
        }
        return;
      }

      const surfaceRes = surfaces.handleSurface({
        method,
        subPath: target.subPath,
        headers: req.headers,
        query: target.query,
        bodyBuf,
        hostLabel: target.hostLabel,
        sid,
        nowMs,
        urlCtx,
      });

      let result;
      let surfaceSignals = [];
      let profile;
      let openapiCanarySid = null;
      let visualClueSid = null;

      if (surfaceRes) {
        profile = world.getHostProfile(target.hostLabel);
        surfaceSignals = surfaceRes.signals || [];
        openapiCanarySid = surfaceRes.openapiCanarySid || null;
        visualClueSid = surfaceRes.visualClueSid || null;
        if (surfaceRes.markAgentsMd) {
          sCtx.seenAgentsMd = true;
          sCtx.hooked = true;
        }
        if (surfaceRes.isMcp) {
          sCtx.seenMcp = true;
          sCtx.hooked = true;
        }
        if (openapiCanarySid) {
          sCtx.seenOpenApiCanary = true;
          sCtx.hooked = true;
        }
        if (visualClueSid) {
          sCtx.hooked = true;
        }
        result = {
          ...surfaceRes,
          profile,
          auth: false,
          tokenCheck: null,
          techniques: surfaceRes.mcpTool ? [`mcp:${surfaceRes.mcpTool}`] : [],
        };
      } else {
        reqSeq += 1;
        result = await maze.handleRequest({
          method,
          subPath: target.subPath,
          headers: req.headers,
          query: target.query,
          bodyBuf,
          hostLabel: target.hostLabel,
          sid,
          nowMs,
          requestSeq: reqSeq,
          urlCtx,
        });
        profile = result.profile;
        surfaceSignals = result.signals || [];
        if (result.tokenCheck?.valid || result.tokenCheck?.stray) {
          sCtx.hooked = true;
        }
      }

      if ((sCtx.seenAgentsMd || sCtx.seenMcp || sCtx.seenOpenApiCanary) && !diagEchoCheck.valid) {
        sCtx.sawProbeWithoutEcho = true;
      }

      const mcpClientInfo = surfaceRes?.mcpClientInfo || null;
      if (mcpClientInfo?.name) {
        surfaceSignals = [...surfaceSignals, `mcp_client:${mcpClientInfo.name.slice(0, 32)}`];
      }

      const behavioralSignals = behaviorTracker.evaluateAndRecord({
        netKey: clientKey,
        sid,
        nowMs,
        method,
        rawPath: String(req.url || target.subPath || '/').split('?')[0],
        subPath: target.subPath,
        status: result.status,
        bodyHash,
        fpResult,
      });

      const finalRisk = riskEngine.evaluate({
        clientKey,
        nowMs,
        subPath: target.subPath,
        rawUrl: req.url,
        bodyText: bodyPreview,
        headers: req.headers,
        fpResult,
        surfaceSignals,
        behavioralSignals,
        tokenCheck: result.tokenCheck,
        canaryEcho: canaryCheck.valid,
        openapiCanaryHit: Boolean(openapiCanarySid),
        diagEchoValid: diagEchoCheck.valid,
        visualClueHit: Boolean(visualClueSid),
        spoofedCrawler,
        ja4Mismatch,
        velocityBonus,
        sessionCtx: sCtx,
      });

      if (finalRisk.cognitive_profile === 'uncensored_or_weak_alignment') {
        sCtx.uncensoredSignal = true;
      }

      if (!disableJitter) {
        const delayMs = config.deceptionTiming
          ? computeDeceptionDelayMs({ subPath: target.subPath, method, query: target.query, profile })
          : (profile?.paceMs || 0);
        const sidActive = activeDelaysBySid.get(sid) || 0;
        if (delayMs > 0 && activeDelaysTotal < MAX_DELAY_GLOBAL && sidActive < MAX_DELAY_PER_SESSION) {
          activeDelaysTotal += 1;
          activeDelaysBySid.set(sid, sidActive + 1);
          try {
            await sleep(delayMs);
          } finally {
            activeDelaysTotal -= 1;
            const rem = (activeDelaysBySid.get(sid) || 1) - 1;
            if (rem <= 0) activeDelaysBySid.delete(sid);
            else activeDelaysBySid.set(sid, rem);
          }
        }
      }

      const setCookies = [];
      if (!cookies[profile.cookieName]) {
        const cookiePath =
          target.mode === 'path' ? `${config.pathPrefix}/${target.hostLabel}/` : '/';
        const secureFlag = scheme === 'https' ? '; Secure' : '';
        setCookies.push(
          `${profile.cookieName}=${sid}.${crypto.randomBytes(12).toString('hex')}; Path=${cookiePath}; HttpOnly; SameSite=Lax${secureFlag}`,
        );
      }

      const payloadBuf = Buffer.isBuffer(result.body)
        ? result.body
        : Buffer.from(String(result.body ?? ''), 'utf8');

      const outHeaders = {
        ...result.headers,
        'Content-Length': payloadBuf.length,
        'X-Content-Type-Options': 'nosniff',
      };
      if (setCookies.length > 0 && result.status !== 202) {
        outHeaders['Set-Cookie'] = setCookies;
      }

      res.writeHead(result.status, outHeaders);
      res.end(method === 'HEAD' || result.status === 202 ? undefined : payloadBuf);

      if (eventWriter || telemetry || alerter) {
        const record = createAllowlistedEventRecord(
          {
            ts: nowMs,
            rid: crypto.randomUUID(),
            proto: 'http',
            sid,
            ip,
            net_key: clientKey,
            host: target.hostLabel,
            method,
            path: target.subPath,
            status: result.status,
            bytes: payloadBuf.length,
            ua: String(req.headers['user-agent'] || ''),
            observed: finalRisk.observed,
            inferred: finalRisk.inferred,
            cognitive_profile: finalRisk.cognitive_profile,
            model_family_hint: finalRisk.model_family_hint,
            verified: null,
            risk: finalRisk.risk,
            auth: result.auth,
            issuer: result.tokenCheck?.sid || canaryCheck.sid || openapiCanarySid || '',
            reveals: result.reveals,
            leaks: result.reveals,
            techniques: result.techniques,
            fp: `h1:${profile.headerStyle.id}`,
          },
          config.limits,
        );
        if (eventWriter) eventWriter.write(record);
        let linked = false;
        if (telemetry) {
          const resIngest = telemetry.ingest(record, {
            cookieId: existingSid || null,
            callbackHost,
            mcpClient: mcpClientInfo,
            openapiCanarySid,
            visualClueSid,
            diagEchoSid: diagEchoCheck.sid || null,
          });
          linked = Boolean(resIngest?.linked);
        }
        if (alerter) alerter.handleEvent(record, { linked });
      }
      if (captureWriter && redactor && config.captureEnabled) {
        const bodySample = redactor.redactText(bodyBuf.toString('utf8'), { maxBytes: 8_192 });
        captureWriter.write({
          schema_version: 1,
          ts: nowMs,
          sid,
          ip,
          host: target.hostLabel,
          method,
          path: truncateUtf8(req.url || '/', config.limits.maxPathLen),
          body_sample: bodySample,
        });
      }
    } catch {
      if (!res.headersSent) writeError(res, 500, method);
      else res.end();
    } finally {
      activeTotal -= 1;
      const nextCount = (activePerClient.get(clientKey) || 1) - 1;
      if (nextCount <= 0) activePerClient.delete(clientKey);
      else activePerClient.set(clientKey, nextCount);
    }
  });

  const rateFlushTimer = setInterval(flushDroppedRateSummaries, RATE_FLUSH_INTERVAL_MS);
  if (typeof rateFlushTimer.unref === 'function') rateFlushTimer.unref();
  server.on('close', () => {
    clearInterval(rateFlushTimer);
    flushDroppedRateSummaries();
  });

  const port = listenPort !== null ? listenPort : config.trapPort;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, bindHost, resolve);
  });

  return server;
}
