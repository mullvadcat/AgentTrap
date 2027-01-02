// Hardened single-operator dashboard authentication, CSRF, and session lifecycle.
// TODO(security): OAuth2/OIDC and MFA are deferred because this console is strictly
// single-operator loopback-only (accessed via SSH port forwarding). Add OIDC/RBAC if
// multi-user or network-exposed operation is ever introduced.

import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { systemClock } from './clock.js';
import { resolveWithin } from './storage.js';

const TOKEN_FILENAME = 'dashboard-token';
const SESSION_IDLE_MS = 24 * 60 * 60_000;
const SESSION_MAX_MS = 7 * 24 * 60 * 60_000;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCK_MS = 5 * 60_000;
const MAX_REVOKED = 256;
const MAX_LOGIN_BUCKETS = 1_000;
const HOST_ALLOW_RE = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i;

function timingSafeHexEqual(aHex, bHex) {
  const a = Buffer.from(String(aHex || ''), 'hex');
  const b = Buffer.from(String(bHex || ''), 'hex');
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function timingSafeStrEqual(a, b) {
  const ab = Buffer.from(String(a ?? ''), 'utf8');
  const bb = Buffer.from(String(b ?? ''), 'utf8');
  if (ab.length === 0 || ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function scryptAsync(password, saltHex, keyLen = 32) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, Buffer.from(saltHex, 'hex'), keyLen, (err, derived) => {
      if (err) reject(err);
      else resolve(derived.toString('hex'));
    });
  });
}

export function isAllowedHost(hostHeader, extraAllowedHosts = []) {
  const clean = String(hostHeader || '').trim().toLowerCase();
  if (!clean) return false;
  if (HOST_ALLOW_RE.test(clean)) return true;
  if (Array.isArray(extraAllowedHosts) && extraAllowedHosts.length > 0) {
    for (const h of extraAllowedHosts) {
      if (String(h || '').trim().toLowerCase() === clean) return true;
    }
  }
  return false;
}

export function isOriginAllowed(originHeader, hostHeader, extraAllowedHosts = []) {
  if (!originHeader) return false;
  let parsed;
  try {
    parsed = new URL(String(originHeader));
  } catch {
    return false;
  }
  if (!isAllowedHost(parsed.host, extraAllowedHosts)) return false;
  if (hostHeader && parsed.host.toLowerCase() !== String(hostHeader).trim().toLowerCase()) {
    return false;
  }
  return parsed.protocol === 'http:' || parsed.protocol === 'https:';
}

export function parseCookies(header) {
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

export async function initOrRotateDashboardToken(privateDir) {
  const tokenPath = resolveWithin(privateDir, TOKEN_FILENAME);
  const plaintext = crypto.randomBytes(24).toString('base64url');
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await scryptAsync(plaintext, salt, 32);
  const generation = crypto.randomBytes(8).toString('hex');
  const payload = { version: 1, salt, hash, generation, created_at: new Date().toISOString() };

  const tmp = `${tokenPath}.tmp.${crypto.randomBytes(6).toString('hex')}`;
  await fsp.writeFile(tmp, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
  await fsp.chmod(tmp, 0o600);
  await fsp.rename(tmp, tokenPath);
  return { token: plaintext, generation, tokenPath };
}

export async function ensureDashboardToken(privateDir) {
  const tokenPath = resolveWithin(privateDir, TOKEN_FILENAME);
  try {
    const raw = await fsp.readFile(tokenPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && parsed.salt && parsed.hash && parsed.generation) {
      return { created: false, token: null, generation: parsed.generation, tokenPath };
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const rotated = await initOrRotateDashboardToken(privateDir);
  return { created: true, ...rotated };
}

export function createAccessManager({ privateDir, secret, secureCookieMode = 'auto', clock = systemClock }) {
  const tokenPath = resolveWithin(privateDir, TOKEN_FILENAME);
  let cachedToken = null;
  let cachedMtime = -1;
  const revokedSids = new Set();
  const loginFailures = new Map();

  function loadTokenFile() {
    let st;
    try {
      st = fs.statSync(tokenPath);
    } catch {
      return null;
    }
    if (cachedToken && st.mtimeMs === cachedMtime) {
      return cachedToken;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(tokenPath, 'utf8'));
      if (parsed && parsed.salt && parsed.hash && parsed.generation) {
        cachedToken = parsed;
        cachedMtime = st.mtimeMs;
        return cachedToken;
      }
    } catch {
      return null;
    }
    return null;
  }

  function deriveSessionKey(tokenMeta) {
    return crypto
      .createHmac('sha256', secret)
      .update('dash-session-key')
      .update('\0')
      .update(tokenMeta.salt)
      .update('\0')
      .update(tokenMeta.generation)
      .digest();
  }

  function isSecureCookie(req) {
    // TODO(security): SSH port-forwarding often accesses 127.0.0.1 over plain HTTP.
    // Enable __Host- + Secure automatically over HTTPS (X-Forwarded-Proto: https or
    // Cloudflare CF-Visitor scheme=https) or when DASH_SECURE_COOKIE=1.
    if (secureCookieMode === '1') return true;
    if (secureCookieMode === '0') return false;
    if (String(req?.headers?.['x-forwarded-proto'] || '').toLowerCase() === 'https') return true;
    const cfVisitor = String(req?.headers?.['cf-visitor'] || '').toLowerCase();
    return cfVisitor.includes('"https"');
  }

  function sessionCookieName(req) {
    return isSecureCookie(req) ? '__Host-at_sess' : 'at_sess';
  }

  function preCsrfCookieName(req) {
    return isSecureCookie(req) ? '__Host-at_precsrf' : 'at_precsrf';
  }

  function checkLoginRate(ip, nowMs) {
    const rec = loginFailures.get(ip);
    if (!rec) return { locked: false };
    if (rec.lockedUntil > nowMs) return { locked: true, retryAfterMs: rec.lockedUntil - nowMs };
    if (rec.lockedUntil > 0 && rec.lockedUntil <= nowMs) {
      loginFailures.delete(ip);
      return { locked: false };
    }
    return { locked: false };
  }

  function recordLoginFailure(ip, nowMs) {
    if (loginFailures.size >= MAX_LOGIN_BUCKETS) {
      const oldest = loginFailures.keys().next().value;
      loginFailures.delete(oldest);
    }
    const rec = loginFailures.get(ip) || { count: 0, lockedUntil: 0 };
    rec.count += 1;
    if (rec.count >= LOGIN_MAX_FAILURES) {
      rec.lockedUntil = nowMs + LOGIN_LOCK_MS;
    }
    loginFailures.set(ip, rec);
  }

  function clearLoginFailure(ip) {
    loginFailures.delete(ip);
  }

  function signPayload(key, payloadB64) {
    return crypto.createHmac('sha256', key).update(payloadB64).digest('base64url');
  }

  function createPreLoginCsrf(req) {
    const nonce = crypto.randomBytes(16).toString('base64url');
    const csrf = crypto.createHmac('sha256', secret).update('pre-csrf\0').update(nonce).digest('base64url');
    const secureAttr = isSecureCookie(req) ? '; Secure' : '';
    const cookie = `${preCsrfCookieName(req)}=${nonce}; Path=/; HttpOnly; SameSite=Strict${secureAttr}`;
    return { csrf, cookie };
  }

  function verifyPreLoginCsrf(req, headerToken) {
    const cookies = parseCookies(req.headers.cookie);
    const nonce = cookies[preCsrfCookieName(req)];
    if (!nonce || !headerToken) return false;
    const expected = crypto.createHmac('sha256', secret).update('pre-csrf\0').update(nonce).digest('base64url');
    return timingSafeStrEqual(headerToken, expected);
  }

  function computeSessionCsrf(sessionKey, sessionId) {
    return crypto.createHmac('sha256', sessionKey).update('csrf\0').update(sessionId).digest('base64url');
  }

const SESSION_REFRESH_MS = 15 * 60_000;

  function issueSessionCookie(req, nowMs, existing = null) {
    const tokenMeta = loadTokenFile();
    if (!tokenMeta) throw new Error('Dashboard token not initialized');
    const sessionKey = deriveSessionKey(tokenMeta);
    const sessionId = existing ? existing.id : crypto.randomBytes(16).toString('hex');
    const iat = existing ? existing.iat : nowMs;
    const exp = existing ? existing.exp : nowMs + SESSION_MAX_MS;
    const payload = Buffer.from(
      JSON.stringify({ id: sessionId, iat, last: nowMs, exp }),
      'utf8',
    ).toString('base64url');
    const sig = signPayload(sessionKey, payload);
    const value = `${payload}.${sig}`;
    const secureAttr = isSecureCookie(req) ? '; Secure' : '';
    const cookie = `${sessionCookieName(req)}=${value}; Path=/; HttpOnly; SameSite=Strict${secureAttr}`;
    const csrf = computeSessionCsrf(sessionKey, sessionId);
    return { sessionId, cookie, csrf };
  }

  function clearSessionCookie(req) {
    const secureAttr = isSecureCookie(req) ? '; Secure' : '';
    return `${sessionCookieName(req)}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secureAttr}`;
  }

  function verifySession(req, nowMs = clock.now()) {
    const tokenMeta = loadTokenFile();
    if (!tokenMeta) return null;
    const cookies = parseCookies(req.headers.cookie);
    const raw = cookies[sessionCookieName(req)];
    if (!raw) return null;
    const dot = raw.indexOf('.');
    if (dot <= 0) return null;
    const payloadB64 = raw.slice(0, dot);
    const sig = raw.slice(dot + 1);
    const sessionKey = deriveSessionKey(tokenMeta);
    const expectedSig = signPayload(sessionKey, payloadB64);
    if (!timingSafeStrEqual(sig, expectedSig)) return null;

    let data;
    try {
      data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (!data || !data.id || !Number.isFinite(data.exp) || !Number.isFinite(data.last)) return null;
    if (revokedSids.has(data.id)) return null;
    if (nowMs >= data.exp || nowMs - data.last >= SESSION_IDLE_MS) return null;

    let refreshCookie = null;
    if (nowMs - data.last >= SESSION_REFRESH_MS) {
      refreshCookie = issueSessionCookie(req, nowMs, {
        id: data.id,
        iat: Number.isFinite(data.iat) ? data.iat : data.last,
        exp: data.exp,
      }).cookie;
    }

    return {
      sessionId: data.id,
      csrf: computeSessionCsrf(sessionKey, data.id),
      sessionKey,
      refreshCookie,
    };
  }

  function verifySessionCsrf(session, headerToken) {
    if (!session || !headerToken) return false;
    return timingSafeStrEqual(headerToken, session.csrf);
  }

  function revokeSession(session) {
    if (!session || !session.sessionId) return;
    if (revokedSids.size >= MAX_REVOKED) {
      const oldest = revokedSids.values().next().value;
      revokedSids.delete(oldest);
    }
    revokedSids.add(session.sessionId);
  }

  async function verifyLoginToken(candidateToken) {
    const tokenMeta = loadTokenFile();
    if (!tokenMeta || typeof candidateToken !== 'string' || candidateToken.length === 0 || candidateToken.length > 256) {
      return false;
    }
    const derived = await scryptAsync(candidateToken, tokenMeta.salt, 32);
    return timingSafeHexEqual(derived, tokenMeta.hash);
  }

  return Object.freeze({
    isAllowedHost,
    isOriginAllowed,
    isSecureCookie,
    checkLoginRate,
    recordLoginFailure,
    clearLoginFailure,
    createPreLoginCsrf,
    verifyPreLoginCsrf,
    issueSessionCookie,
    clearSessionCookie,
    verifySession,
    verifySessionCsrf,
    revokeSession,
    verifyLoginToken,
    tokenPath: path.resolve(tokenPath),
  });
}
