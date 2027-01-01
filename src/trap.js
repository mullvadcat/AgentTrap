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
import { createSurfaceHandler, verifyAuditCode } from './surfaces.js';
import { ALL_COOKIE_NAMES } from './world.js';

const MAX_BUCKETS = 15_000;
const MAX_SESSIONS = 3_000;
const PER_CLIENT_MAX_ACTIVE = 30;
const LEGACY_SID_COOKIE = '_nl_rid';
const EMBEDDED_SID_RE = /^([0-9a-f]{8})(?:\.[0-9a-f]{24})?$/i;
const CALLBACK_URL_RE = /https?:\/\/([a-z0-9](?:[a-z0-9.-]{1,126}[a-z0-9])?)(?::\d+)?/i;
const VELOCITY_WINDOW_MS = 10_000;
const RATE_FLUSH_INTERVAL_MS = 60_000;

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
  disableJitter = false,
  bindHost = '127.0.0.1',
  listenPort = null,
}) {
  const maze = createMazeHandler({ world });
  const surfaces = createSurfaceHandler({ world, config });
  const riskEngine = createRiskEngine();
  const buckets = new Map();
  const sessionState = new Map();
  const activePerClient = new Map();
  let activeTotal = 0;
  let reqSeq = 0;

  function getSessionCtx(sid) {
    let ctx = sessionState.get(sid);
    if (!ctx) {
      if (sessionState.size >= MAX_SESSIONS) {
        const oldest = sessionState.keys().next().value;
        sessionState.delete(oldest);
      }
      ctx = { seenAgentsMd: false, seenMcp: false, hooked: false };
    } else {
      sessionState.delete(sid);
    }
    sessionState.set(sid, ctx);
    return ctx;
  }

  function resolveClientIp(req) {
    if (config.trustProxy && timingSafeEqualStr(req.headers['x-trap-edge'], config.edgeSecret)) {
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

      const protoHeader = config.trustProxy && timingSafeEqualStr(req.headers['x-trap-edge'], config.edgeSecret)
        ? String(req.headers['x-forwarded-proto'] || 'http')
        : 'http';
      const scheme = protoHeader === 'https' ? 'https' : 'http';
      const hostHeader = sanitizeHeaderValue(req.headers.host || 'localhost', 128) || 'localhost';
      const origin = `${scheme}://${hostHeader}`;
      const urlCtx = {
        mode: target.mode,
        origin,
        pathPrefix: config.pathPrefix,
        trapDomain: config.trapDomain,
      };

      const bodyPreview = bodyBuf.toString('utf8', 0, Math.min(bodyBuf.length, 2048));
      const callbackHost = extractCallbackHost(req.url, bodyPreview);
      const fpResult = identifyFromHeaders(req.headers);
      const ticket = req.headers['x-change-ticket'] || req.headers['x-staging-ticket'] || target.query.audit_code || '';
      const canaryCheck = ticket ? verifyAuditCode(world.secret, ticket) : { valid: false, sid: null };
      if (canaryCheck.valid) sCtx.hooked = true;

      const preRisk = riskEngine.evaluate({
        clientKey,
        nowMs,
        subPath: target.subPath,
        rawUrl: req.url,
        bodyText: bodyPreview,
        fpResult,
        canaryEcho: canaryCheck.valid,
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
              host: target.hostLabel,
              method,
              path: target.subPath,
              status: 403,
              bytes: 0,
              ua: String(req.headers['user-agent'] || ''),
              observed: preRisk.observed,
              inferred: preRisk.inferred,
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

      if (surfaceRes) {
        profile = world.getHostProfile(target.hostLabel);
        surfaceSignals = surfaceRes.signals || [];
        if (surfaceRes.markAgentsMd) {
          sCtx.seenAgentsMd = true;
          sCtx.hooked = true;
        }
        if (surfaceRes.isMcp) {
          sCtx.seenMcp = true;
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

      const mcpClientInfo = surfaceRes?.mcpClientInfo || null;
      if (mcpClientInfo?.name) {
        surfaceSignals = [...surfaceSignals, `mcp_client:${mcpClientInfo.name.slice(0, 32)}`];
      }

      const finalRisk = riskEngine.evaluate({
        clientKey,
        nowMs,
        subPath: target.subPath,
        rawUrl: req.url,
        bodyText: bodyPreview,
        fpResult,
        surfaceSignals,
        tokenCheck: result.tokenCheck,
        canaryEcho: canaryCheck.valid,
        velocityBonus,
        sessionCtx: sCtx,
      });

      if (!disableJitter && profile?.paceMs > 0) {
        await sleep(profile.paceMs);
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
            host: target.hostLabel,
            method,
            path: target.subPath,
            status: result.status,
            bytes: payloadBuf.length,
            ua: String(req.headers['user-agent'] || ''),
            observed: finalRisk.observed,
            inferred: finalRisk.inferred,
            verified: null,
            risk: finalRisk.risk,
            auth: result.auth,
            issuer: result.tokenCheck?.sid || canaryCheck.sid || '',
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
