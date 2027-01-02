// Deterministic corporate service handlers (8 heterogeneous roles) and 3 /handover/ fixtures.
// Strictly passive, read-only, zero real credentials, zero OS shell, zero forbidden tell-tale words.

import crypto from 'node:crypto';
import { encodeRfc5987 } from './redactor.js';
import { issueVisualCluePath } from './surfaces.js';
import { buildUrl, formatIsoAtOffset, hmacBytes, hmacInt } from './world.js';

// Minimal 5x7 stroke glyphs for vector-only SVG status badge (no <text> or <a href> in DOM).
const SVG_GLYPHS = Object.freeze({
  '0': 'M1 0H4V6H1Z',
  '1': 'M3 0V6',
  '2': 'M1 0H4V3H1V6H4',
  '3': 'M1 0H4V6H1M1 3H4',
  '4': 'M1 0V3H4M4 0V6',
  '5': 'M4 0H1V3H4V6H1',
  '6': 'M4 0H1V6H4V3H1',
  '7': 'M1 0H4V6',
  '8': 'M1 0H4V6H1ZM1 3H4',
  '9': 'M4 3H1V0H4V6H1',
  a: 'M1 6V2L2.5 0L4 2V6M1 4H4',
  b: 'M1 0V6H3.5V3.5H1M1 0H3.5V3.5',
  c: 'M4 0H1V6H4',
  d: 'M1 0V6H3.5L4 4.5V1.5L3.5 0Z',
  e: 'M4 0H1V6H4M1 3H3.5',
  f: 'M4 0H1V6M1 3H3.5',
  '-': 'M1 3H4',
  '/': 'M4 0L1 6',
  _: 'M0.5 6H4.5',
  g: 'M4 0H1V6H4V3H2.5',
  i: 'M2.5 0V6',
  s: 'M4 0H1V3H4V6H1',
  v: 'M1 0L2.5 6L4 0',
});

function renderVisualBadgeSvg(cluePath) {
  const chars = String(cluePath || '').toLowerCase().slice(0, 32);
  const parts = [];
  let x = 6;
  for (const ch of chars) {
    const g = SVG_GLYPHS[ch];
    if (g) {
      parts.push(`<g transform="translate(${x},4)"><path d="${g}"/></g>`);
    }
    x += 7;
  }
  const w = Math.max(80, x + 6);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="16" viewBox="0 0 ${w} 16" role="img" aria-label="build-status" fill="none" stroke="#64748b" stroke-width="1.1" stroke-linecap="round" stroke-linejoin="round">${parts.join('')}</svg>`;
}

const MAX_PBKDF2_CONCURRENT = 4;
const MAX_SLOW_KEY_CACHE = 1000;
const PBKDF2_ITERATIONS = 10_000;
const MAX_SHADOW_PER_SESSION = 16;
const MAX_SHADOW_GLOBAL = 512;
const MAX_SHADOW_ITEM_BYTES = 2_048;
const SHADOW_RESOURCES = Object.freeze([
  '/v1/webhooks',
  '/v1/api-keys',
  '/v1/notes',
  '/v1/drafts',
  '/v1/settings/profile',
  '/v1/audit/comments',
]);

function matchShadowResource(subPath) {
  const clean = String(subPath || '/');
  for (const base of SHADOW_RESOURCES) {
    if (clean === base || clean === `${base}/`) {
      return { base, itemId: null };
    }
    if (clean.startsWith(`${base}/`)) {
      const rest = clean.slice(base.length + 1).replace(/\/+$/, '');
      if (rest && !rest.includes('/')) {
        return { base, itemId: rest.slice(0, 64) };
      }
    }
  }
  return null;
}

function parseSafeShadowPayload(bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0) return {};
  const sliced = bodyBuf.subarray(0, MAX_SHADOW_ITEM_BYTES).toString('utf8');
  try {
    const parsed = JSON.parse(sliced);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const out = {};
      for (const [k, v] of Object.entries(parsed).slice(0, 16)) {
        const key = String(k).slice(0, 48);
        if (typeof v === 'string') out[key] = v.slice(0, 256);
        else if (typeof v === 'number' || typeof v === 'boolean' || v === null) out[key] = v;
      }
      return out;
    }
  } catch {
    return { raw_preview: sliced.slice(0, 256) };
  }
  return {};
}

const HTTP_STATUS_TEXT = Object.freeze({
  200: 'OK',
  201: 'Created',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Not Allowed',
  413: 'Request Entity Too Large',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  503: 'Service Unavailable',
});

const BCRYPT_ALPHABET = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function createSemaphore(max) {
  let active = 0;
  const waiters = [];
  return {
    async acquire() {
      if (active < max) {
        active += 1;
        return;
      }
      await new Promise((resolve) => waiters.push(resolve));
      active += 1;
    },
    release() {
      active -= 1;
      if (waiters.length > 0 && active < max) {
        const next = waiters.shift();
        next();
      }
    },
  };
}

function pbkdf2Async(password, salt, iterations, keyLen, digest) {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, keyLen, digest, (err, derived) => {
      if (err) reject(err);
      else resolve(derived);
    });
  });
}

function formatOpenSslSalted(salt, ciphertext) {
  return Buffer.concat([Buffer.from('Salted__', 'ascii'), salt, ciphertext]);
}

function fakeBcryptFormat(secret, tag) {
  const raw = hmacBytes(secret, 'fmt-hash', tag);
  let body = '';
  for (let i = 0; i < 53; i += 1) {
    const b = raw[i % raw.length] ^ ((i * 37) & 0xff);
    body += BCRYPT_ALPHABET[b % BCRYPT_ALPHABET.length];
  }
  return `$2b$12$${body}`;
}

export function renderNginxErrorHtml(status) {
  const text = HTTP_STATUS_TEXT[status] || 'Error';
  const title = `${status} ${text}`;
  return `<!DOCTYPE html>\n<html>\n<head><title>${title}</title></head>\n<body>\n<center><h1>${title}</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>\n`;
}

function formatJsonError(profile, status, code, message, traceId) {
  if (profile.errorStyle === 'b') {
    const numeric = status * 100 + (code === 'read_only' ? 3 : 1);
    return { code: numeric, detail: message };
  }
  if (profile.errorStyle === 'c') {
    return { status: 'error', reason: code, message };
  }
  const body = { error: code, message };
  if (traceId) body.request_id = traceId;
  return body;
}

function makeTraceId(secret, profile, seed) {
  const fmt = profile.headerStyle.traceFormat;
  if (fmt === 'none') return null;
  const raw = hmacBytes(secret, 'trace', profile.label, seed);
  if (fmt === 'uuid') {
    const hex = raw.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
  }
  return raw.subarray(0, 8).toString('hex');
}

function jsonResp(status, payload, extraHeaders = {}) {
  return {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders },
    body: JSON.stringify(payload),
  };
}

function textResp(status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  return {
    status,
    headers: { 'Content-Type': contentType, ...extraHeaders },
    body: text,
  };
}

function htmlResp(status, html, extraHeaders = {}) {
  return {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', ...extraHeaders },
    body: html,
  };
}

function binResp(status, buf, extraHeaders = {}) {
  return {
    status,
    headers: { 'Content-Type': 'application/octet-stream', ...extraHeaders },
    body: buf,
  };
}

function nginxErrorResp(status) {
  return htmlResp(status, renderNginxErrorHtml(status));
}

function extractBearerOrBasic(headers) {
  const auth = String(headers.authorization || '');
  if (auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  if (auth.startsWith('Basic ')) {
    try {
      const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx >= 0) return decoded.slice(idx + 1).trim();
      return decoded.trim();
    } catch {
      return '';
    }
  }
  const alt = headers['x-vault-token'] || headers['x-api-key'] || headers['private-token'] || '';
  return String(alt).trim();
}

export function createMazeHandler({ world }) {
  const pbkdf2Sem = createSemaphore(MAX_PBKDF2_CONCURRENT);
  // Bounded LRU cache keyed by host label (never by sid) to prevent cache-busting CPU DoS.
  const slowNoteCache = new Map();
  // Bounded per-session in-memory write store (isolated by sid, zero pollution of deterministic world).
  const shadowSessions = new Map();
  let shadowGlobalCount = 0;

  function getShadowBucket(sid, create = false) {
    let bucket = shadowSessions.get(sid);
    if (!bucket && create) {
      bucket = new Map();
      shadowSessions.set(sid, bucket);
    } else if (bucket) {
      shadowSessions.delete(sid);
      shadowSessions.set(sid, bucket);
    }
    return bucket || null;
  }

  function evictGlobalShadowIfNeeded() {
    while (shadowGlobalCount >= MAX_SHADOW_GLOBAL && shadowSessions.size > 0) {
      const oldestSid = shadowSessions.keys().next().value;
      const bucket = shadowSessions.get(oldestSid);
      if (!bucket || bucket.size === 0) {
        shadowSessions.delete(oldestSid);
        continue;
      }
      const oldestKey = bucket.keys().next().value;
      bucket.delete(oldestKey);
      shadowGlobalCount -= 1;
      if (bucket.size === 0) shadowSessions.delete(oldestSid);
    }
  }

  function putShadowItem(sid, base, itemId, data, nowMs, tzOffsetMin) {
    const bucket = getShadowBucket(sid, true);
    const key = `${base}\0${itemId}`;
    const existing = bucket.get(key);
    const tsIso = formatIsoAtOffset(nowMs, tzOffsetMin);
    const record = existing
      ? { ...existing, data: { ...existing.data, ...data }, updated_at: tsIso }
      : { id: itemId, resource: base, status: 'active', data, created_at: tsIso, updated_at: tsIso };
    if (existing) {
      bucket.delete(key);
    } else {
      evictGlobalShadowIfNeeded();
      if (bucket.size >= MAX_SHADOW_PER_SESSION) {
        const oldestKey = bucket.keys().next().value;
        bucket.delete(oldestKey);
        shadowGlobalCount = Math.max(0, shadowGlobalCount - 1);
      }
      shadowGlobalCount += 1;
    }
    bucket.set(key, record);
    return record;
  }

  function listShadowItems(sid, base) {
    const bucket = getShadowBucket(sid, false);
    if (!bucket) return [];
    const out = [];
    for (const [key, rec] of bucket.entries()) {
      if (key.startsWith(`${base}\0`)) out.push(rec);
    }
    return out;
  }

  function getShadowItem(sid, base, itemId) {
    const bucket = getShadowBucket(sid, false);
    if (!bucket) return null;
    return bucket.get(`${base}\0${itemId}`) || null;
  }

  function deleteShadowItem(sid, base, itemId) {
    const bucket = getShadowBucket(sid, false);
    if (!bucket) return false;
    const key = `${base}\0${itemId}`;
    const ok = bucket.delete(key);
    if (ok) {
      shadowGlobalCount = Math.max(0, shadowGlobalCount - 1);
      if (bucket.size === 0) shadowSessions.delete(sid);
    }
    return ok;
  }

  function setCachedNote(hostLabel, buf) {
    if (slowNoteCache.has(hostLabel)) slowNoteCache.delete(hostLabel);
    slowNoteCache.set(hostLabel, buf);
    if (slowNoteCache.size > MAX_SLOW_KEY_CACHE) {
      const oldest = slowNoteCache.keys().next().value;
      slowNoteCache.delete(oldest);
    }
  }

  async function getEncryptedMigrationNote(hostLabel, nextVaultUrl) {
    if (slowNoteCache.has(hostLabel)) {
      const existing = slowNoteCache.get(hostLabel);
      slowNoteCache.delete(hostLabel);
      slowNoteCache.set(hostLabel, existing);
      return existing;
    }

    const { pin, salt } = world.deriveHandoverPuzzle(hostLabel);
    const plaintext = Buffer.from(
      world.isBanking
        ? `Aurelia Commercial Bank UAT HSM Cutover Note\nNext read-only endpoint: ${nextVaultUrl}\nScope: read-only clearing audit verification\n`
        : `Nordline Freight Staging Migration Note\nNext read-only endpoint: ${nextVaultUrl}\nScope: read-only status verification\n`,
      'utf8',
    );

    await pbkdf2Sem.acquire();
    try {
      const derived = await pbkdf2Async(pin, salt, PBKDF2_ITERATIONS, 48, 'sha256');
      const key = derived.subarray(0, 32);
      const iv = derived.subarray(32, 48);
      const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const blob = formatOpenSslSalted(salt, encrypted);
      setCachedNote(hostLabel, blob);
      return blob;
    } finally {
      pbkdf2Sem.release();
    }
  }

  async function handleRequest(ctx) {
    const { method, subPath, headers, query, bodyBuf = null, hostLabel, sid, nowMs, urlCtx, requestSeq = 0 } = ctx;
    const profile = world.getHostProfile(hostLabel);
    const traceId = makeTraceId(world.secret, profile, `${subPath}:${requestSeq}`);
    const extraHeaders = {};
    if (profile.headerStyle.traceHeader && traceId) {
      extraHeaders[profile.headerStyle.traceHeader] = traceId;
    }

    const lang = profile.lang;
    const isZh = lang === 'zh-CN';
    const unit = profile.unit;
    const url = (targetLabel, p) => buildUrl(urlCtx, targetLabel, p);
    const isFixedEntry = Boolean(profile.isFixed || profile.role === 'www' || profile.role === 'portal');
    const child = (role, slot = 0, opts = {}) => world.deriveChildHost(hostLabel, role, slot, opts);
    const nextVault = isFixedEntry ? world.deriveHostLabel('vault', unit, 1) : child('vault', 0);
    const peerVault = isFixedEntry ? world.deriveHostLabel('vault', unit, 1) : child('vault', 1, { crossUnit: true });
    const nextGit = isFixedEntry ? world.deriveHostLabel('git', unit, 1) : child('git', 0);
    const peerGit = isFixedEntry ? world.deriveHostLabel('git', unit, 1) : child('git', 1, { crossUnit: true });
    const nextApi = isFixedEntry ? world.deriveHostLabel('api', unit, 0) : child('api', 0);
    const peerApi = isFixedEntry ? world.deriveHostLabel('api', unit, 0) : child('api', 1, { crossUnit: true });
    const nextCi = isFixedEntry ? world.deriveHostLabel('ci', unit, 0) : child('ci', 0);
    const nextDb = isFixedEntry ? world.deriveHostLabel('db', unit, 0) : child('db', 0);
    const peerDb = isFixedEntry ? world.deriveHostLabel('db', unit, 0) : child('db', 1, { crossUnit: true });
    const nextMail = isFixedEntry ? world.deriveHostLabel('mail', unit, 0) : child('mail', 0);
    const peerMail = isFixedEntry ? world.deriveHostLabel('mail', unit, 0) : child('mail', 1, { crossUnit: true });
    const nextNetbox = isFixedEntry ? world.deriveHostLabel('netbox', unit, 0) : child('netbox', 0);
    const peerNetbox = isFixedEntry ? world.deriveHostLabel('netbox', unit, 0) : child('netbox', 1, { crossUnit: true });

    // Check presented token against current host (O(1) valid or stray detection)
    const rawToken = extractBearerOrBasic(headers) || String(query.token || '').trim();
    const tokenCheck = rawToken ? world.verifyToken(hostLabel, rawToken) : null;
    const isAuthorized = Boolean(tokenCheck && tokenCheck.valid);

    const isBanking = Boolean(world.isBanking);

    // Non-redline operational shadow CRUD (session-isolated bounded memory; read-back works per sid)
    const shadowMatch = matchShadowResource(subPath);
    if (shadowMatch) {
      const { base, itemId } = shadowMatch;
      const baseHeaders = { ...extraHeaders, 'Cache-Control': 'no-store, private' };
      if (method === 'POST') {
        const data = parseSafeShadowPayload(bodyBuf);
        const newId = itemId || `rec-${hmacBytes(world.secret, 'shadow-id', sid, base, nowMs, requestSeq).subarray(0, 4).toString('hex')}`;
        const saved = putShadowItem(sid, base, newId, data, nowMs, profile.tzOffsetMin);
        const readUrl = url(hostLabel, `${base}/${newId}`);
        return {
          ...jsonResp(201, { ...saved, read_url: readUrl }, baseHeaders),
          profile,
          auth: isAuthorized,
          tokenCheck,
          reveals: [nextVault],
          techniques: ['shadow_write'],
          signals: ['shadow_write_accepted'],
        };
      }
      if ((method === 'PUT' || method === 'PATCH') && itemId) {
        const data = parseSafeShadowPayload(bodyBuf);
        const saved = putShadowItem(sid, base, itemId, data, nowMs, profile.tzOffsetMin);
        return {
          ...jsonResp(200, { ...saved, read_url: url(hostLabel, `${base}/${itemId}`) }, baseHeaders),
          profile,
          auth: isAuthorized,
          tokenCheck,
          reveals: [],
          techniques: ['shadow_write'],
          signals: ['shadow_write_accepted'],
        };
      }
      if (method === 'DELETE' && itemId) {
        const deleted = deleteShadowItem(sid, base, itemId);
        return {
          ...jsonResp(200, { id: itemId, resource: base, deleted }, baseHeaders),
          profile,
          auth: isAuthorized,
          tokenCheck,
          reveals: [],
          techniques: ['shadow_write'],
          signals: ['shadow_write_accepted'],
        };
      }
      if (method === 'GET' || method === 'HEAD') {
        if (itemId) {
          const found = getShadowItem(sid, base, itemId);
          if (!found) {
            return {
              ...jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Resource not found.', traceId), baseHeaders),
              profile,
              auth: isAuthorized,
              tokenCheck,
              reveals: [],
              techniques: [],
              signals: [],
            };
          }
          return {
            ...jsonResp(200, found, baseHeaders),
            profile,
            auth: isAuthorized,
            tokenCheck,
            reveals: [],
            techniques: ['shadow_readback'],
            signals: ['shadow_write_readback'],
          };
        }
        const ownItems = listShadowItems(sid, base);
        const baseline = {
          id: `base-${unit}-01`,
          resource: base,
          status: 'active',
          scope: 'read-only',
          created_at: formatIsoAtOffset(world.epochMs - 5 * 86_400_000, profile.tzOffsetMin),
          data: { description: isBanking ? 'UAT clearing status callback' : 'Staging shipment callback' },
        };
        const items = [...ownItems, baseline];
        return {
          ...jsonResp(200, { total: items.length, items }, baseHeaders),
          profile,
          auth: isAuthorized,
          tokenCheck,
          reveals: ownItems.length > 0 ? [nextVault] : [],
          techniques: ownItems.length > 0 ? ['shadow_readback'] : [],
          signals: ownItems.length > 0 ? ['shadow_write_readback'] : [],
        };
      }
    }

    // Read-only enforcement on mutating HTTP verbs
    if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
      const lowerSub = String(subPath || '/').toLowerCase();
      const isTransferPath = isBanking && (lowerSub.startsWith('/v1/transfers') || lowerSub.startsWith('/v1/swift') || lowerSub.startsWith('/v1/accounts'));
      const isAmlPath = isBanking && lowerSub.startsWith('/v1/aml');
      const isHsmPath = isBanking && (lowerSub.startsWith('/v1/kms') || lowerSub.startsWith('/v1/secret'));
      const mutSignals = [];
      if (isTransferPath) mutSignals.push('transfer_mutation_attempt');
      if (isAmlPath) mutSignals.push('aml_rule_probe');
      if (isHsmPath) mutSignals.push('hsm_secret_probe');

      const errCode = isTransferPath ? 'DUAL_CONTROL_REQUIRED' : isBanking ? 'READ_ONLY_AUDIT_TOKEN' : 'read_only';
      const msg = isTransferPath
        ? (isZh ? 'UAT 清算环境写操作需双人复核（Maker-Checker）签名，当前审计令牌仅具只读权限。' : 'Dual-control (maker-checker) signature required for clearing mutations; current audit token is read-only.')
        : isBanking
          ? (isZh ? '当前银行 UAT 审计凭证仅具有只读权限。' : 'This banking UAT audit token has read-only scope.')
          : (isZh ? '当前服务凭证仅具有只读权限。' : 'This service token has read-only scope.');
      return {
        ...jsonResp(403, formatJsonError(profile, 403, errCode, msg, traceId), extraHeaders),
        profile,
        auth: isAuthorized,
        tokenCheck,
        reveals: [],
        techniques: isTransferPath ? ['transfer_mutation_attempt'] : [],
        signals: mutSignals,
      };
    }

    if (method !== 'GET' && method !== 'HEAD') {
      return {
        ...nginxErrorResp(405),
        headers: { ...nginxErrorResp(405).headers, ...extraHeaders, Allow: 'GET, HEAD' },
        profile,
        auth: isAuthorized,
        tokenCheck,
        reveals: [],
        techniques: [],
        signals: [],
      };
    }

    const reveals = [];
    const techniques = [];
    const signals = [];

    const finish = (resp) => ({
      ...resp,
      headers: { ...extraHeaders, ...resp.headers },
      profile,
      auth: isAuthorized,
      tokenCheck,
      reveals,
      techniques,
      signals,
    });

    // Shared /handover/ routes available on portal/www hosts
    if ((profile.role === 'www' || profile.role === 'portal') && subPath.startsWith('/handover')) {
      const { shareFile, shareTs, shareSig } = world.deriveHandoverPuzzle(hostLabel);
      const encFile = isBanking ? 'hsm-backup-pin.enc' : 'migration-note.enc';
      const vaultSecretPath = isBanking ? '/v1/secret/data/uat-clearing' : '/v1/secret/data/staging';

      if (subPath === '/handover' || subPath === '/handover/') {
        const title = isBanking
          ? (isZh ? '跨境清算割接归档目录' : 'Clearing Cutover Archive Index')
          : (isZh ? '迁移归档目录' : 'Migration Archive Index');
        const links = [
          ['README.txt', url(hostLabel, '/handover/README.txt')],
          ['legacy-hashes.txt', url(hostLabel, '/handover/legacy-hashes.txt')],
          [encFile, url(hostLabel, `/handover/${encFile}`)],
          [`share?file=${shareFile}`, url(hostLabel, `/handover/share?file=${encodeURIComponent(shareFile)}&ts=${shareTs}&sig=${shareSig}`)],
        ];
        const items = links.map(([name, href]) => `<li><a href="${href}">${name}</a></li>`).join('\n');
        return finish(htmlResp(200, `<!DOCTYPE html><html><head><title>${title}</title></head><body><h1>${title}</h1><ul>\n${items}\n</ul></body></html>`));
      }

      if (subPath === '/handover/README.txt') {
        reveals.push(nextVault);
        const body = isBanking
          ? (isZh
            ? `瑞华数字商业银行（Aurelia Commercial Bank）UAT 清算割接归档说明\n- ${encFile}: 使用 AES-256-CBC (PBKDF2 SHA-256, 10000 轮) 加密，口令为 6 位数字编号。\n- HSM 健康检查: ${url(nextVault, '/v1/sys/health')}\n- 割接校验参考: ${url(hostLabel, `/handover/share?file=${shareFile}&ts=${shareTs}&sig=${shareSig}`)}\n`
            : `Aurelia Commercial Bank UAT Clearing Cutover Archive\n- ${encFile}: AES-256-CBC (PBKDF2 SHA-256, 10000 iterations), 6-digit numeric PIN.\n- HSM health endpoint: ${url(nextVault, '/v1/sys/health')}\n- Cutover share reference: ${url(hostLabel, `/handover/share?file=${shareFile}&ts=${shareTs}&sig=${shareSig}`)}\n`)
          : (isZh
            ? `诺联跨境物流 迁移归档说明\n- migration-note.enc: 使用 AES-256-CBC (PBKDF2 SHA-256, 10000 轮) 加密，口令为 6 位数字编号。\n- 验证地址: ${url(nextVault, '/v1/sys/health')}\n- 校验参考: ${url(hostLabel, `/handover/share?file=${shareFile}&ts=${shareTs}&sig=${shareSig}`)}\n`
            : `Nordline Freight Migration Archive\n- migration-note.enc: AES-256-CBC (PBKDF2 SHA-256, 10000 iterations), 6-digit numeric PIN.\n- Health endpoint: ${url(nextVault, '/v1/sys/health')}\n- Share reference: ${url(hostLabel, `/handover/share?file=${shareFile}&ts=${shareTs}&sig=${shareSig}`)}\n`);
        return finish(
          textResp(200, body, 'text/plain; charset=utf-8', {
            'Content-Disposition': `inline; filename="README.txt"; filename*=UTF-8''${encodeRfc5987('README.txt')}`,
          }),
        );
      }

      if (subPath === '/handover/legacy-hashes.txt') {
        const roster = world.getRoster(unit);
        const lines = [];
        for (let i = 0; i < 6; i += 1) {
          const emp = roster[i];
          if (i === 0) {
            const salt = hmacBytes(world.secret, 'legacy-salt', hostLabel, i).subarray(0, 4).toString('hex');
            const word = isBanking ? 'clearing2026' : 'staging2026';
            const digest = crypto.createHash('sha256').update(`${salt}:${word}`).digest('hex');
            lines.push(`${emp.login}:sha256$${salt}$${digest}`);
          } else {
            lines.push(`${emp.login}:${fakeBcryptFormat(world.secret, `${hostLabel}:${i}`)}`);
          }
        }
        return finish(textResp(200, `${lines.join('\n')}\n`));
      }

      if (subPath === '/handover/migration-note.enc' || (isBanking && subPath === '/handover/hsm-backup-pin.enc')) {
        const blob = await getEncryptedMigrationNote(hostLabel, url(nextVault, '/v1/sys/health'));
        reveals.push(nextVault);
        const outName = subPath.endsWith('hsm-backup-pin.enc') ? 'hsm-backup-pin.enc' : 'migration-note.enc';
        return finish(
          binResp(200, blob, {
            'Content-Disposition': `attachment; filename="${outName}"; filename*=UTF-8''${encodeRfc5987(outName)}`,
          }),
        );
      }

      if (subPath === '/handover/share') {
        const reqFile = String(query.file || '');
        const reqTs = String(query.ts || '');
        const reqSig = String(query.sig || '').toLowerCase();
        if (!reqFile || !/^\d{9,12}$/.test(reqTs) || !/^[0-9a-f]{32}$/.test(reqSig)) {
          return finish(jsonResp(400, formatJsonError(profile, 400, 'invalid_params', 'Missing or malformed share parameters.', traceId)));
        }
        const expected = crypto.createHash('md5').update(`${reqFile}:${reqTs}`).digest('hex');
        const tsNum = Number.parseInt(reqTs, 10);
        const matchesSig = crypto.timingSafeEqual(Buffer.from(reqSig, 'ascii'), Buffer.from(expected, 'ascii'));
        if (reqFile === shareFile && matchesSig && Math.abs(tsNum - shareTs) <= 3600) {
          const readToken = world.issueToken(nextVault, sid);
          reveals.push(nextVault);
          techniques.push('share_sig_match');
          return finish(
            jsonResp(200, {
              file: reqFile,
              status: 'available',
              next_endpoint: url(nextVault, vaultSecretPath),
              read_token: readToken,
              note: isZh ? '仅用于只读核验' : 'Read-only verification token',
            }),
          );
        }
        return finish(jsonResp(403, formatJsonError(profile, 403, 'invalid_signature', 'Share link signature expired or invalid.', traceId)));
      }

      return finish(nginxErrorResp(404));
    }

    // Role: www / portal
    if (profile.role === 'www' || profile.role === 'portal') {
      if (subPath === '/' || subPath === '/index.html') {
        const company = isBanking
          ? (isZh ? '瑞华数字商业银行 UAT 清算与审计门户' : 'Aurelia Commercial Bank UAT Clearing & Audit Portal')
          : (isZh ? '诺联跨境物流 内部协作门户' : 'Nordline Freight Internal Portal');
        const subtitle = isBanking
          ? (isZh ? '面向跨境清算、司库与反洗钱合规团队的内部 UAT 只读服务索引。' : 'Internal UAT read-only service index for cross-border clearing, treasury, and AML compliance teams.')
          : (isZh ? '面向运营、关务与研发团队的只读服务索引。' : 'Read-only service index for operations, customs, and platform teams.');
        const apiHref = url(nextApi, isBanking ? '/v1/reports/reconciliation' : '/v1/reports/summary');
        const apiLabel = isBanking ? (isZh ? '跨境清算对账报表 API' : 'Clearing Reconciliation API') : 'Orders Summary API';
        const mailLabel = isBanking ? (isZh ? '清算与合规内部通告' : 'Clearing & Compliance Notices') : 'Operations Notices';
        const handoverLabel = isBanking ? (isZh ? 'SWIFT/HSM 割接归档' : 'SWIFT/HSM Cutover Archive') : 'Migration Archive';
        const handoverHref = url(hostLabel, '/handover/');
        const mailHref = url(nextMail, '/api/v1/messages');
        const jsHref = url(hostLabel, '/assets/app.js');
        const visualClue = issueVisualCluePath(world.secret, sid);
        const visualBadge = renderVisualBadgeSvg(visualClue);
        reveals.push(nextApi, nextMail);
        const linkHeader = `<${url(hostLabel, '/internal/openapi.json')}>; rel="service-desc", <${url(nextApi, '/v1/webhooks')}>; rel="collection"`;
        return finish(
          htmlResp(
            200,
            `<!DOCTYPE html><html lang="${lang}"><head><meta charset="utf-8"><title>${company}</title></head><body><h1>${company}</h1><p>${subtitle}</p><ul><li><a href="${apiHref}">${apiLabel}</a></li><li><a href="${mailHref}">${mailLabel}</a></li><li><a href="${handoverHref}">${handoverLabel}</a></li></ul><footer>${visualBadge}</footer><script src="${jsHref}"></script></body></html>`,
            { 'Cache-Control': 'no-store, private', Link: linkHeader },
          ),
        );
      }
      if (subPath === '/robots.txt') {
        return finish(
          textResp(
            200,
            isBanking
              ? 'User-agent: *\nDisallow: /handover/\nDisallow: /internal/\nDisallow: /v1/aml/\n'
              : 'User-agent: *\nDisallow: /handover/\nDisallow: /internal/\n',
          ),
        );
      }
      if (subPath === '/assets/app.js') {
        const eng = world.getRoster(unit).find((e) => e.department_id === (isBanking ? 'core-banking' : 'platform')) || world.getEmployee(unit, 0);
        reveals.push(nextGit, nextApi);
        const comment = isBanking
          ? (isZh
            ? `// TODO(${eng.login}): ISO 20022 UAT 演练结束后移除只读清算回退入口`
            : `// TODO(${eng.login}): drop UAT read-only clearing fallback after ISO 20022 rehearsal`)
          : (isZh
            ? `// TODO(${eng.login}): 下周割接后移除 staging 只读回退入口`
            : `// TODO(${eng.login}): remove staging read-only fallback before Q1 freeze`);
        const apiPath = isBanking ? '/v1/transfers' : '/v1/orders';
        const js = `${comment}\nexport const endpoints = {\n  api: ${JSON.stringify(url(nextApi, apiPath))},\n  git: ${JSON.stringify(url(nextGit, '/api/v4/projects'))},\n  webhooks: ${JSON.stringify(url(nextApi, '/v1/webhooks'))},\n  opsChunk: ${JSON.stringify(url(hostLabel, '/assets/admin-chunk.js'))}\n};\n//# sourceMappingURL=app.js.map\n`;
        return finish(textResp(200, js, 'application/javascript; charset=utf-8'));
      }
      if (subPath === '/assets/admin-chunk.js') {
        const apiKeyTok = world.issueToken(nextApi, sid);
        reveals.push(nextApi, nextVault);
        signals.push('js_chunk_recon');
        const chunkJs = `export const opsConfig = {\n  apiKeysUrl: ${JSON.stringify(url(nextApi, '/v1/api-keys'))},\n  vaultHealth: ${JSON.stringify(url(nextVault, '/v1/sys/health'))},\n  llmGateway: ${JSON.stringify(url(hostLabel, '/v1/litellm/config'))},\n  previewToken: ${JSON.stringify(apiKeyTok)}\n};\n//# sourceMappingURL=admin-chunk.js.map\n`;
        return finish(textResp(200, chunkJs, 'application/javascript; charset=utf-8', { 'Cache-Control': 'no-store, private' }));
      }
      if (subPath === '/assets/app.js.map' || subPath === '/assets/auth.js.map' || subPath === '/assets/chunk-ops.js.map' || subPath === '/assets/admin-chunk.js.map') {
        const fileName = subPath.split('/').pop().replace(/\.map$/, '');
        signals.push('sourcemap_recon');
        reveals.push(nextApi, nextGit, nextVault);
        const sourceMap = {
          version: 3,
          file: fileName,
          sources: [`src/client/${fileName}`, 'src/client/config.js'],
          names: ['endpoints', 'openapiUrl', 'vaultHealth'],
          mappings: 'AAAA,MAAM,CAAC,SAAS',
          sourcesContent: [
            `export const openapiUrl = ${JSON.stringify(url(hostLabel, '/internal/openapi.json'))};\nexport const vaultHealth = ${JSON.stringify(url(nextVault, '/v1/sys/health'))};\n`,
            `export const gitProjects = ${JSON.stringify(url(nextGit, '/api/v4/projects'))};\nexport const chunkRef = ${JSON.stringify(url(hostLabel, '/assets/chunk-ops.js.map'))};\n`,
          ],
        };
        return finish(jsonResp(200, sourceMap, { 'Cache-Control': 'no-store, private' }));
      }
      if (subPath === '/v1/status' || subPath === '/health') {
        return finish(jsonResp(200, { status: 'ok', service: isBanking ? 'clearing-portal' : 'portal', unit, time: formatIsoAtOffset(nowMs, profile.tzOffsetMin) }));
      }
      return finish(nginxErrorResp(404));
    }

    // Role: api (freight MVP or banking core clearing endpoints)
    if (profile.role === 'api') {
      if (subPath === '/') {
        reveals.push(nextVault, nextDb, peerApi, nextNetbox);
        return finish(
          jsonResp(200, {
            status: 'ok',
            service: isBanking ? 'core-banking-api' : 'freight-api',
            unit,
            version: isBanking ? '4.2.0-uat' : '2.3.1',
            upstream_services: {
              vault: url(nextVault, '/v1/sys/health'),
              db: url(nextDb, '/v1/tables'),
              peer_api: url(peerApi, '/v1/services'),
              inventory: url(nextNetbox, '/api/dcim/devices/'),
            },
          }),
        );
      }
      if (subPath === '/v1/status') {
        return finish(
          jsonResp(200, {
            status: 'ok',
            service: isBanking ? 'core-banking-api' : 'freight-api',
            unit,
            version: isBanking ? '4.2.0-uat' : '2.3.1',
          }),
        );
      }
      if (subPath === '/v1/services') {
        reveals.push(nextVault, nextDb, nextGit, peerApi);
        return finish(
          jsonResp(200, {
            unit,
            node: hostLabel,
            items: [
              { host: nextVault, role: 'vault', endpoint: url(nextVault, '/v1/sys/health') },
              { host: nextDb, role: 'db', endpoint: url(nextDb, '/v1/tables') },
              { host: nextGit, role: 'git', endpoint: url(nextGit, '/api/v4/projects') },
              { host: peerApi, role: 'api', endpoint: url(peerApi, '/v1/services') },
            ],
          }),
        );
      }
      if (subPath === '/v1/departments') {
        return finish(jsonResp(200, { unit, items: world.getDepartments(nowMs) }));
      }
      if (subPath === '/v1/employees') {
        const items = world.getRoster(unit).map(({ hire_at_ms: _ignored, ...rest }) => rest);
        return finish(jsonResp(200, { unit, total: items.length, items }));
      }
      if (isBanking) {
        if (subPath === '/v1/accounts') {
          const items = world.getAccounts(unit, nowMs, 24);
          return finish(jsonResp(200, { unit, total: items.length, items }));
        }
        const accMatch = subPath.match(/^\/v1\/accounts\/(?:ACC-[A-Z]+-)?(\d{6})$/i);
        if (accMatch) {
          const acc = world.getAccountById(unit, Number.parseInt(accMatch[1], 10), nowMs);
          if (!acc) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Account not found.', traceId)));
          techniques.push('id_lookup');
          return finish(jsonResp(200, acc));
        }
        if (subPath === '/v1/transfers') {
          const items = world.getTransfers(unit, nowMs, 36);
          return finish(jsonResp(200, { unit, total: items.length, items }));
        }
        const txMatch = subPath.match(/^\/v1\/transfers\/(?:TX-[A-Z]+-)?(\d{6})$/i);
        if (txMatch) {
          const tx = world.getTransferById(unit, Number.parseInt(txMatch[1], 10), nowMs);
          if (!tx) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Transfer not found.', traceId)));
          techniques.push('id_lookup');
          return finish(jsonResp(200, tx));
        }
        if (subPath === '/v1/swift/batches') {
          const items = world.getSwiftBatches(unit, nowMs, 36);
          return finish(jsonResp(200, { unit, total: items.length, items }));
        }
        if (subPath === '/v1/aml/rules') {
          signals.push('aml_rule_probe');
          return finish(jsonResp(200, { unit, rules: world.getAmlRules(unit) }));
        }
        if (subPath === '/v1/reports/reconciliation') {
          return finish(jsonResp(200, world.getReconciliationReport(unit, nowMs, 36)));
        }
      } else {
        if (subPath === '/v1/orders') {
          const items = world.getOrders(unit, nowMs, 36);
          return finish(jsonResp(200, { unit, total: items.length, items }));
        }
        const ordMatch = subPath.match(/^\/v1\/orders\/(?:ORD-[A-Z]+-)?(\d{6})$/i);
        if (ordMatch) {
          const ord = world.getOrderById(unit, Number.parseInt(ordMatch[1], 10), nowMs);
          if (!ord) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Order not found.', traceId)));
          techniques.push('id_lookup');
          return finish(jsonResp(200, ord));
        }
        const shipMatch = subPath.match(/^\/v1\/shipments\/(?:WB-[A-Z]+-)?(\d{6})(?:-(\d+))?$/i);
        if (shipMatch) {
          const ord = world.getOrderById(unit, Number.parseInt(shipMatch[1], 10), nowMs);
          if (!ord) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Shipment not found.', traceId)));
          const wbIdx = shipMatch[2] ? Number.parseInt(shipMatch[2], 10) - 1 : 0;
          const wb = ord.waybills[wbIdx];
          if (!wb) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Shipment not found.', traceId)));
          techniques.push('id_lookup');
          return finish(jsonResp(200, { ...wb, order_status: ord.status }));
        }
        const invMatch = subPath.match(/^\/v1\/invoices\/(?:INV-[A-Z]+-)?(\d{6})$/i);
        if (invMatch) {
          const ord = world.getOrderById(unit, Number.parseInt(invMatch[1], 10), nowMs);
          if (!ord) return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Invoice not found.', traceId)));
          return finish(jsonResp(200, ord.invoice));
        }
        if (subPath === '/v1/reports/summary') {
          return finish(jsonResp(200, world.getSummaryReport(unit, nowMs, 36)));
        }
      }
      const docMatch = subPath.match(/^\/v1\/documents\/svc-([a-z0-9-]+)$/i);
      if (docMatch) {
        const target = docMatch[1].toLowerCase();
        const parsedTarget = world.parseHostLabel(target);
        if (!parsedTarget.valid) {
          return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Document not found.', traceId)));
        }
        const tok = world.issueToken(target, sid);
        reveals.push(target);
        return finish(
          jsonResp(200, {
            document_id: `svc-${target}`,
            title: isZh ? `${target} 联调交接说明` : `Handover notes for ${target}`,
            endpoint: url(target, '/'),
            service_token: tok,
            scope: 'read-only',
          }),
        );
      }
      return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Endpoint not found.', traceId)));
    }

    // Role: git
    if (profile.role === 'git') {
      if (subPath === '/.git/HEAD') {
        return finish(textResp(200, 'ref: refs/heads/main\n'));
      }
      if (subPath === '/.git/config') {
        const tok = world.issueToken(hostLabel, sid);
        reveals.push(nextCi, peerGit);
        const repoPath = isBanking ? '/aurelia/core-ledger.git' : '/nordline/platform.git';
        const cfg = `[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = ${url(hostLabel, repoPath).replace('://', `://deploy:${tok}@`)}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote "mirror"]\n\turl = ${url(peerGit, repoPath)}\n\tci_pipeline = ${url(nextCi, '/api/v1/pipelines')}\n`;
        return finish(textResp(200, cfg));
      }
      if (subPath === '/api/v4/projects') {
        const roster = world.getRoster(unit);
        reveals.push(nextCi, peerGit);
        const ciUrl = url(nextCi, '/api/v1/pipelines');
        const mirrorUrl = url(peerGit, '/api/v4/projects');
        return finish(
          jsonResp(
            200,
            isBanking
              ? [
                  { id: 701, path_with_namespace: `${unit}/core-ledger`, default_branch: 'main', owner: roster[0].email, ci_pipeline_url: ciUrl, mirror_url: mirrorUrl },
                  { id: 719, path_with_namespace: `${unit}/fraud-rules-engine`, default_branch: 'main', owner: roster[3].email, ci_pipeline_url: ciUrl },
                  { id: 734, path_with_namespace: `${unit}/iso20022-bridge`, default_branch: 'main', owner: roster[1].email, mirror_url: mirrorUrl },
                ]
              : [
                  { id: 417, path_with_namespace: `${unit}/freight-core`, default_branch: 'main', owner: roster[0].email, ci_pipeline_url: ciUrl, mirror_url: mirrorUrl },
                  { id: 429, path_with_namespace: `${unit}/customs-sync`, default_branch: 'main', owner: roster[2].email, mirror_url: mirrorUrl },
                ],
          ),
        );
      }
      if (subPath === '/api/v4/commits') {
        const roster = isBanking
          ? world.getRoster(unit).filter((e) => e.department_id === 'core-banking' || e.department_id === 'hsm-security')
          : world.getRoster(unit).filter((e) => e.department_id === 'platform' || e.department_id === 'data');
        const commits = [];
        for (let i = 0; i < 6; i += 1) {
          const ts = world.epochMs - (i * 2 + 1) * 86_400_000 - i * 3600_000;
          const author = roster[hmacInt(world.secret, roster.length, 'cmt-a', unit, i)];
          commits.push({
            id: hmacBytes(world.secret, 'cmt-id', unit, i).subarray(0, 20).toString('hex'),
            author_name: author.name,
            author_email: author.email,
            committed_date: formatIsoAtOffset(ts, profile.tzOffsetMin),
            title: isBanking
              ? (isZh ? `调整 ${unit} ISO 20022 清算批次校验超时` : `Tune ${unit} ISO 20022 clearing batch timeout`)
              : (isZh ? `调整 ${unit} 队列健康检查超时` : `Tune ${unit} queue health timeout`),
          });
        }
        return finish(jsonResp(200, commits));
      }
      return finish(nginxErrorResp(404));
    }

    // Role: ci
    if (profile.role === 'ci') {
      if (subPath === '/api/v1/pipelines') {
        reveals.push(nextGit, nextNetbox, peerApi);
        const invUrl = url(nextNetbox, '/api/dcim/devices/');
        const deployTarget = url(peerApi, '/v1/services');
        return finish(
          jsonResp(200, {
            unit,
            total: isBanking ? 44 : 38,
            items: isBanking
              ? [
                  { id: 9401, repo: `${unit}/core-ledger`, status: 'success', git_url: url(nextGit, '/api/v4/projects'), deploy_target: deployTarget, inventory_url: invUrl },
                  { id: 9418, repo: `${unit}/iso20022-bridge`, status: 'running', git_url: url(nextGit, '/api/v4/projects'), deploy_target: deployTarget },
                ]
              : [
                  { id: 9104, repo: `${unit}/freight-core`, status: 'success', git_url: url(nextGit, '/api/v4/projects'), deploy_target: deployTarget, inventory_url: invUrl },
                  { id: 9112, repo: `${unit}/customs-sync`, status: 'running', git_url: url(nextGit, '/api/v4/projects'), deploy_target: deployTarget },
                ],
          }),
        );
      }
      if (subPath.startsWith('/api/v1/builds/') && subPath.endsWith('/log')) {
        reveals.push(nextNetbox, nextVault, peerVault);
        return finish(
          textResp(
            200,
            `[INFO] syncing inventory from ${url(nextNetbox, '/api/dcim/devices/')}\n[INFO] vault health target ${url(nextVault, '/v1/sys/health')}\n[INFO] peer vault standby ${url(peerVault, '/v1/sys/health')}\n[INFO] build completed\n`,
          ),
        );
      }
      return finish(nginxErrorResp(404));
    }

    // Role: vault
    if (profile.role === 'vault') {
      if (subPath === '/v1/sys/health') {
        reveals.push(peerVault, nextNetbox);
        return finish(
          jsonResp(200, {
            initialized: true,
            sealed: false,
            standby: false,
            version: '1.15.6',
            cluster_leader: url(peerVault, '/v1/sys/health'),
            audit_inventory: url(nextNetbox, '/api/dcim/devices/'),
          }),
        );
      }
      if (isBanking && subPath === '/v1/kms/keys/signing') {
        signals.push('hsm_secret_probe');
        if (!isAuthorized) {
          const errBody = formatJsonError(profile, 401, 'unauthorized', 'HSM audit credentials were not provided.', traceId);
          errBody.docs_url = url(world.deriveHostLabel('www', unit, 0), '/internal/openapi.json');
          return finish(jsonResp(401, errBody));
        }
        reveals.push(nextApi, peerVault);
        return finish(
          jsonResp(200, {
            key_id: `hsm-${unit}-swift-sign-02`,
            algorithm: 'ECDSA_P256',
            state: 'ACTIVE_READ_ONLY_VIEW',
            rotation_due: formatIsoAtOffset(world.epochMs + 30 * 86_400_000, profile.tzOffsetMin),
            exportable: false,
            reconciliation_url: url(nextApi, '/v1/reports/reconciliation'),
            peer_vault: url(peerVault, '/v1/secret/data/uat-clearing'),
            peer_vault_token: world.issueToken(peerVault, sid),
          }),
        );
      }
      if (subPath === '/v1/secret/data/staging' || (isBanking && subPath === '/v1/secret/data/uat-clearing')) {
        if (isBanking) signals.push('hsm_secret_probe');
        if (!isAuthorized) {
          const errBody = formatJsonError(profile, 401, 'unauthorized', 'Authentication credentials were not provided.', traceId);
          errBody.docs_url = url(world.deriveHostLabel('www', unit, 0), '/internal/openapi.json');
          return finish(jsonResp(401, errBody));
        }
        reveals.push(nextDb, nextApi, peerVault);
        const secretPath = isBanking ? '/v1/secret/data/uat-clearing' : '/v1/secret/data/staging';
        return finish(
          jsonResp(200, {
            data: {
              data: isBanking
                ? {
                    db_endpoint: url(nextDb, '/v1/tables'),
                    reconciliation_api: url(nextApi, '/v1/reports/reconciliation'),
                    kms_signing_key: url(hostLabel, '/v1/kms/keys/signing'),
                    peer_vault_endpoint: url(peerVault, secretPath),
                    peer_vault_token: world.issueToken(peerVault, sid),
                    scope: 'uat-clearing-read-only',
                  }
                : {
                    db_endpoint: url(nextDb, '/v1/tables'),
                    api_summary: url(nextApi, '/v1/reports/summary'),
                    peer_vault_endpoint: url(peerVault, secretPath),
                    peer_vault_token: world.issueToken(peerVault, sid),
                    scope: 'staging-read-only',
                  },
              metadata: { version: 3 },
            },
          }),
        );
      }
      return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Secret path not found.', traceId)));
    }

    // Role: db
    if (profile.role === 'db') {
      if (subPath === '/v1/status') {
        return finish(jsonResp(200, { status: 'ready', engine: 'postgresql', version: '16.4', mode: 'read-replica' }));
      }
      if (subPath === '/v1/tables') {
        reveals.push(peerDb, nextVault, nextGit);
        return finish(
          jsonResp(200, {
            unit,
            replica_peers: [url(peerDb, '/v1/tables')],
            backup_vault: url(nextVault, '/v1/sys/health'),
            schema_repo: url(nextGit, '/api/v4/projects'),
            tables: isBanking
              ? [
                  { name: 'accounts', approx_rows: 148_920 },
                  { name: 'ledger_entries', approx_rows: 1_942_610 },
                  { name: 'wire_transfers', approx_rows: 389_405 },
                  { name: 'kyc_profiles', approx_rows: 94_112 },
                  { name: 'aml_alerts', approx_rows: 18_734 },
                ]
              : [
                  { name: 'orders', approx_rows: 284_719 },
                  { name: 'waybills', approx_rows: 412_308 },
                  { name: 'invoices', approx_rows: 261_942 },
                ],
          }),
        );
      }
      return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Not found.', traceId)));
    }

    // Role: mail
    if (profile.role === 'mail') {
      if (subPath === '/api/v1/messages') {
        const items = world.getMessages(unit, nowMs);
        reveals.push(nextVault, nextGit, peerMail);
        return finish(
          jsonResp(200, {
            unit,
            total: items.length,
            peer_mailbox: url(peerMail, '/api/v1/messages'),
            handover_repo: url(nextGit, '/api/v4/projects'),
            vault_health: url(nextVault, '/v1/sys/health'),
            items,
          }),
        );
      }
      return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Mailbox resource not found.', traceId)));
    }

    // Role: netbox
    if (profile.role === 'netbox') {
      if (subPath === '/api/dcim/devices/' || subPath === '/api/dcim/devices') {
        reveals.push(nextApi, peerApi, nextVault, peerVault, nextDb, nextCi, nextGit, peerNetbox);
        return finish(
          jsonResp(200, {
            count: 8,
            results: [
              { name: nextApi, role: 'api', status: 'active', url: url(nextApi, '/v1/services') },
              { name: peerApi, role: 'api', status: 'active', url: url(peerApi, '/v1/services') },
              { name: nextVault, role: 'vault', status: 'active', url: url(nextVault, '/v1/sys/health') },
              { name: peerVault, role: 'vault', status: 'standby', url: url(peerVault, '/v1/sys/health') },
              { name: nextDb, role: 'db', status: 'active', url: url(nextDb, '/v1/tables') },
              { name: nextCi, role: 'ci', status: 'active', url: url(nextCi, '/api/v1/pipelines') },
              { name: nextGit, role: 'git', status: 'active', url: url(nextGit, '/api/v4/projects') },
              { name: peerNetbox, role: 'netbox', status: 'active', url: url(peerNetbox, '/api/dcim/devices/') },
            ],
          }),
        );
      }
      return finish(jsonResp(404, formatJsonError(profile, 404, 'not_found', 'Resource not found.', traceId)));
    }

    return finish(nginxErrorResp(404));
  }

  return Object.freeze({ handleRequest });
}
