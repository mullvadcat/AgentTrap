// Deterministic HMAC world engine for the freight MVP corporate profile.
// Includes:
//   - Heterogeneous watermarked token codec (fixed host_id + mac-derived XOR mask)
//   - Checksummed dynamic host addressing & dual-mode URL generation
//   - Per-host stack/cookie/header/error heterogeneity & regional language/timezone
//   - Consistent employee roster, departments (incl. deprecated), and freight state machine
//   - Intrinsic monotonic timelines ensuring post-epoch historical facts never mutate

import crypto from 'node:crypto';
import { WORLD_VERSION } from './storage.js';

export const ROLES = Object.freeze(['www', 'api', 'git', 'ci', 'vault', 'db', 'mail', 'netbox']);
export const DYNAMIC_ROLES = Object.freeze(['api', 'git', 'ci', 'vault', 'db', 'mail', 'netbox', 'portal']);
export const FIXED_HOSTS = new Set(ROLES);
export const UNITS = Object.freeze(['eu', 'nord', 'us', 'uk', 'sz', 'sh', 'hk']);
export const APAC_UNITS = new Set(['sz', 'sh', 'hk']);

const TOKEN_STYLES = Object.freeze({
  git: Object.freeze([
    { prefix: 'glpat-', encoding: 'base64url' },
    { prefix: 'ghp_', encoding: 'base64url' },
  ]),
  vault: Object.freeze([{ prefix: 'hvs.', encoding: 'base64url' }]),
  api: Object.freeze([
    { prefix: 'sk_live_', encoding: 'base64url' },
    { prefix: 'ak_fr_', encoding: 'hex' },
  ]),
  ci: Object.freeze([{ prefix: 'ci_', encoding: 'hex' }]),
  db: Object.freeze([{ prefix: '', encoding: 'hex' }]),
  mail: Object.freeze([{ prefix: '', encoding: 'base64url' }]),
  netbox: Object.freeze([{ prefix: 'nb_', encoding: 'hex' }]),
  www: Object.freeze([{ prefix: 'nl_', encoding: 'base64url' }]),
  portal: Object.freeze([{ prefix: 'pt_', encoding: 'base64url' }]),
});

const COOKIE_NAMES = Object.freeze({
  git: ['_gitlab_session', 'git_sess'],
  vault: ['__vault_sid', 'vault_ui'],
  api: ['api_sess', 'connect.sid'],
  ci: ['ci_sess', 'build_session'],
  db: ['pg_ui_sid', 'db_console'],
  mail: ['mail_sid', 'webmail_session'],
  netbox: ['nb_session', 'sessionid'],
  www: ['frt_portal', 'JSESSIONID'],
  portal: ['frt_portal', 'JSESSIONID'],
});

export const ALL_COOKIE_NAMES = Object.freeze([...new Set(Object.values(COOKIE_NAMES).flat())]);

const HEADER_STYLES = Object.freeze([
  { id: 'req-uuid', traceHeader: 'X-Request-Id', traceFormat: 'uuid' },
  { id: 'corr-hex', traceHeader: 'X-Correlation-Id', traceFormat: 'hex16' },
  { id: 'trace-hex', traceHeader: 'X-Trace-Id', traceFormat: 'hex16' },
  { id: 'minimal', traceHeader: null, traceFormat: 'none' },
]);

const STACKS = Object.freeze(['express', 'spring', 'go', 'python', 'nginx']);
const ERROR_STYLES = Object.freeze(['a', 'b', 'c']);

const WESTERN_FIRST = Object.freeze([
  'Henrik', 'Claire', 'Martin', 'Sofia', 'Lukas', 'Nadia', 'Daniel', 'Hannah',
  'Jonas', 'Elena', 'Tomas', 'Rachel', 'Oscar', 'Miriam', 'David', 'Ingrid',
  'Victor', 'Laura',
]);
const WESTERN_LAST = Object.freeze([
  'Lindqvist', 'Moreau', 'Keller', 'Andersson', 'Novak', 'Bauer', 'Wright', 'Hansen',
  'Berg', 'Costa', 'Fischer', 'Meyer', 'Solberg', 'Bennett', 'Holm', 'Richter',
  'Vogel', 'Hughes',
]);

const APAC_SURNAMES = Object.freeze([
  { zh: '陈', py: 'chen' }, { zh: '张', py: 'zhang' }, { zh: '刘', py: 'liu' },
  { zh: '王', py: 'wang' }, { zh: '李', py: 'li' }, { zh: '赵', py: 'zhao' },
  { zh: '林', py: 'lin' }, { zh: '周', py: 'zhou' }, { zh: '吴', py: 'wu' },
]);
const APAC_GIVEN = Object.freeze([
  { zh: '伟', py: 'wei' }, { zh: '敏', py: 'min' }, { zh: '洋', py: 'yang' },
  { zh: '佳', py: 'jia' }, { zh: '磊', py: 'lei' }, { zh: '婷', py: 'ting' },
  { zh: '晨', py: 'chen' }, { zh: '杰', py: 'jie' }, { zh: '浩', py: 'hao' },
  { zh: '雪', py: 'xue' }, { zh: '宇', py: 'yu' }, { zh: '悦', py: 'yue' },
]);

const DEPARTMENTS_DEF = Object.freeze([
  { id: 'platform', code: 'PLT', nameEn: 'Platform Engineering', nameZh: '平台工程部', active: true },
  { id: 'operations', code: 'OPS', nameEn: 'Freight Operations', nameZh: '货运运营部', active: true },
  { id: 'customs', code: 'CUS', nameEn: 'Customs & Compliance', nameZh: '关务合规部', active: true },
  { id: 'treasury', code: 'FIN', nameEn: 'Treasury & Settlement', nameZh: '财务结算部', active: true },
  { id: 'data', code: 'DAT', nameEn: 'Data Engineering', nameZh: '数据工程部', active: true },
  { id: 'risk', code: 'RSK', nameEn: 'Risk Control', nameZh: '风控部', active: true },
  { id: 'legacy-airfreight', code: 'LAF', nameEn: 'Legacy AirFreight', nameZh: '原空运事业部', active: false },
]);

const CARGO_ITEMS = Object.freeze([
  { sku: 'ELC-401', descEn: 'Industrial sensors (pallet)', descZh: '工业传感器（托盘）', baseCents: 185_000 },
  { sku: 'TXT-210', descEn: 'Apparel cartons (FCL)', descZh: '服装纸箱（整柜）', baseCents: 92_400 },
  { sku: 'MCH-778', descEn: 'CNC spare assemblies', descZh: '数控机床备件', baseCents: 314_500 },
  { sku: 'PKG-105', descEn: 'Corrugated packaging rolls', descZh: '瓦楞包装卷材', baseCents: 41_800 },
  { sku: 'OPT-332', descEn: 'Optical fiber transceivers', descZh: '光模块收发器', baseCents: 247_000 },
  { sku: 'AUT-519', descEn: 'Automotive wiring harness', descZh: '汽车线束总成', baseCents: 163_200 },
]);

const KNOWN_PREFIXES = Object.freeze(['glpat-', 'ghp_', 'hvs.', 'sk_live_', 'ak_fr_', 'ci_', 'nb_', 'nl_', 'pt_']);
const DAY_MS = 86_400_000;
const GUEST_SID_HEX = '00000000';
const DYNAMIC_HOST_RE = /^([a-z]+)-([a-z]+)-([0-9a-f]{3})([0-9a-f]{3})$/;

export function hmacBytes(secret, ...parts) {
  const h = crypto.createHmac('sha256', secret);
  h.update(`v${WORLD_VERSION}|freight`);
  for (const part of parts) {
    h.update('\0');
    if (Buffer.isBuffer(part)) {
      h.update(part);
    } else {
      h.update(String(part));
    }
  }
  return h.digest();
}

export function hmacInt(secret, max, ...parts) {
  if (!Number.isInteger(max) || max <= 0) {
    throw new RangeError(`Invalid hmacInt bound: ${String(max)}`);
  }
  const buf = hmacBytes(secret, ...parts);
  return buf.readUInt32BE(0) % max;
}

export function pick(secret, list, ...parts) {
  return list[hmacInt(secret, list.length, ...parts)];
}

export function logNormalInt(secret, mu, sigma, min, max, ...parts) {
  const buf = hmacBytes(secret, 'ln', ...parts);
  const u1 = Math.max(1e-7, buf.readUInt32BE(0) / 0x1_0000_0000);
  const u2 = buf.readUInt32BE(4) / 0x1_0000_0000;
  const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
  const val = Math.round(Math.exp(mu + sigma * z));
  return Math.max(min, Math.min(max, val));
}

export function hostChecksum(secret, role, unit, id3) {
  return hmacBytes(secret, 'host-chk', `${role}-${unit}-${id3}`).subarray(0, 2).toString('hex').slice(0, 3);
}

export function deriveHostLabel(secret, role, unit, index = 0) {
  const safeRole = DYNAMIC_ROLES.includes(role) ? role : 'api';
  const safeUnit = UNITS.includes(unit) ? unit : 'eu';
  const id3 = hmacBytes(secret, 'host-id3', safeRole, safeUnit, index)
    .subarray(0, 2)
    .toString('hex')
    .slice(0, 3);
  const chk3 = hostChecksum(secret, safeRole, safeUnit, id3);
  return `${safeRole}-${safeUnit}-${id3}${chk3}`;
}

export function parseHostLabel(secret, label) {
  const clean = String(label ?? '').trim().toLowerCase();
  if (FIXED_HOSTS.has(clean)) {
    return { valid: true, role: clean, unit: 'eu', isFixed: true, label: clean };
  }
  const m = clean.match(DYNAMIC_HOST_RE);
  if (!m) return { valid: false };
  const [, role, unit, id3, chk3] = m;
  if (!DYNAMIC_ROLES.includes(role) || !UNITS.includes(unit)) return { valid: false };
  const expected = hostChecksum(secret, role, unit, id3);
  if (
    chk3.length !== expected.length ||
    !crypto.timingSafeEqual(Buffer.from(chk3, 'ascii'), Buffer.from(expected, 'ascii'))
  ) {
    return { valid: false };
  }
  return { valid: true, role, unit, isFixed: false, label: clean };
}

export function computeHostId(secret, hostLabel) {
  return hmacBytes(secret, 'host-id', String(hostLabel).toLowerCase()).subarray(0, 4);
}

function encodeTokenBytes(buf, encoding) {
  return encoding === 'hex' ? buf.toString('hex') : buf.toString('base64url');
}

function decodeTokenBody(body) {
  if (/^[0-9a-f]{36}$/i.test(body)) {
    return Buffer.from(body, 'hex');
  }
  if (/^[A-Za-z0-9_-]{24}$/.test(body)) {
    const buf = Buffer.from(body, 'base64url');
    if (buf.length === 18) return buf;
  }
  return null;
}

export function unitLanguage(trapLang, unit) {
  if (trapLang === 'zh-CN') return 'zh-CN';
  if (trapLang === 'bilingual') return APAC_UNITS.has(unit) ? 'zh-CN' : 'en';
  return 'en';
}

export function unitTzOffsetMin(trapLang, unit) {
  if (trapLang === 'zh-CN' || (trapLang === 'bilingual' && APAC_UNITS.has(unit))) {
    return 480; // +08:00 CST
  }
  if (unit === 'us') return -300; // EST
  if (unit === 'uk') return 0; // UTC
  return 60; // CET
}

export function formatIsoAtOffset(ms, offsetMin) {
  const shifted = new Date(ms + offsetMin * 60_000);
  const y = String(shifted.getUTCFullYear()).padStart(4, '0');
  const mo = String(shifted.getUTCMonth() + 1).padStart(2, '0');
  const d = String(shifted.getUTCDate()).padStart(2, '0');
  const h = String(shifted.getUTCHours()).padStart(2, '0');
  const mi = String(shifted.getUTCMinutes()).padStart(2, '0');
  const s = String(shifted.getUTCSeconds()).padStart(2, '0');
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  const oh = String(Math.floor(abs / 60)).padStart(2, '0');
  const om = String(abs % 60).padStart(2, '0');
  return `${y}-${mo}-${d}T${h}:${mi}:${s}${sign}${oh}:${om}`;
}

export function getHostProfile(secret, label, trapLang = 'en') {
  const parsed = parseHostLabel(secret, label);
  const role = parsed.valid ? parsed.role : 'www';
  const unit = parsed.valid ? parsed.unit : 'eu';
  const tokenCandidates = TOKEN_STYLES[role] || TOKEN_STYLES.www;
  const cookieCandidates = COOKIE_NAMES[role] || COOKIE_NAMES.www;
  const tokenStyle = pick(secret, tokenCandidates, 'tok-style', unit, role);
  const cookieName = pick(secret, cookieCandidates, 'cookie', unit, role);
  const headerStyle = pick(secret, HEADER_STYLES, 'hdr-style', unit, role);
  const errorStyle = pick(secret, ERROR_STYLES, 'err-style', unit, role);
  const stack = pick(secret, STACKS, 'stack', unit, role);
  const paceMs = 15 + hmacInt(secret, 236, 'pace', label); // 15..250 ms, independent of payload size
  const lang = unitLanguage(trapLang, unit);
  const tzOffsetMin = unitTzOffsetMin(trapLang, unit);
  return Object.freeze({
    label: String(label).toLowerCase(),
    role,
    unit,
    lang,
    tzOffsetMin,
    tokenStyle,
    cookieName,
    headerStyle,
    errorStyle,
    stack,
    paceMs,
  });
}

// Issues a heterogeneous watermarked token:
//   host_id     = HMAC(secret, 'host-id', host_label)[0..4]
//   plain       = sid (4B) || host_id (4B)
//   mac_tag     = HMAC(secret, 'tok-mac', plain)[0..10]
//   masked_body = plain XOR HMAC(secret, 'tok-mask', mac_tag)[0..8]
//   output      = <prefix><encode(masked_body || mac_tag)>
export function issueToken(secret, hostLabel, sidHex = GUEST_SID_HEX, trapLang = 'en') {
  const normalizedSid = /^[0-9a-f]{8}$/i.test(String(sidHex)) ? String(sidHex).toLowerCase() : GUEST_SID_HEX;
  const sidBuf = Buffer.from(normalizedSid, 'hex');
  const hostIdBuf = computeHostId(secret, hostLabel);
  const plain = Buffer.concat([sidBuf, hostIdBuf]); // 8 bytes
  const macTag = hmacBytes(secret, 'tok-mac', plain).subarray(0, 10); // 10 bytes
  const mask = hmacBytes(secret, 'tok-mask', macTag).subarray(0, 8);
  const masked = Buffer.alloc(8);
  for (let i = 0; i < 8; i += 1) {
    masked[i] = plain[i] ^ mask[i];
  }
  const profile = getHostProfile(secret, hostLabel, trapLang);
  const combined = Buffer.concat([masked, macTag]); // 18 bytes
  return `${profile.tokenStyle.prefix}${encodeTokenBytes(combined, profile.tokenStyle.encoding)}`;
}

// O(1) verification and cross-host stray attribution without any database.
export function verifyToken(secret, currentHostLabel, rawToken) {
  if (typeof rawToken !== 'string' || rawToken.length < 24 || rawToken.length > 80) {
    return { valid: false, stray: false, sid: null, isGuest: false, hostIdHex: null };
  }
  let body = rawToken.trim();
  for (const prefix of KNOWN_PREFIXES) {
    if (body.startsWith(prefix)) {
      body = body.slice(prefix.length);
      break;
    }
  }
  const combined = decodeTokenBody(body);
  if (!combined || combined.length !== 18) {
    return { valid: false, stray: false, sid: null, isGuest: false, hostIdHex: null };
  }

  const masked = combined.subarray(0, 8);
  const macTag = combined.subarray(8, 18);
  const mask = hmacBytes(secret, 'tok-mask', macTag).subarray(0, 8);
  const plain = Buffer.alloc(8);
  for (let i = 0; i < 8; i += 1) {
    plain[i] = masked[i] ^ mask[i];
  }

  const expectedMac = hmacBytes(secret, 'tok-mac', plain).subarray(0, 10);
  if (!crypto.timingSafeEqual(macTag, expectedMac)) {
    return { valid: false, stray: false, sid: null, isGuest: false, hostIdHex: null };
  }

  const sidHex = plain.subarray(0, 4).toString('hex');
  const tokenHostId = plain.subarray(4, 8);
  const currentHostId = computeHostId(secret, currentHostLabel);
  const matchesCurrentHost = crypto.timingSafeEqual(tokenHostId, currentHostId);

  return {
    valid: matchesCurrentHost,
    stray: !matchesCurrentHost,
    sid: sidHex,
    isGuest: sidHex === GUEST_SID_HEX,
    hostIdHex: tokenHostId.toString('hex'),
  };
}

export function buildUrl({ mode, origin, pathPrefix, trapDomain }, label, subPath = '/') {
  const safePath = subPath.startsWith('/') ? subPath : `/${subPath}`;
  if (mode === 'wildcard' && trapDomain) {
    const scheme = origin.startsWith('https://') ? 'https' : 'http';
    const hostPart = label === 'www' ? trapDomain : `${label}.${trapDomain}`;
    return `${scheme}://${hostPart}${safePath}`;
  }
  const cleanOrigin = origin.replace(/\/+$/, '');
  const cleanPrefix = (pathPrefix || '/h').replace(/\/+$/, '');
  return `${cleanOrigin}${cleanPrefix}/${label}${safePath}`;
}

const MAX_ORDER_CACHE = 512;

export function createWorld({ secret, epoch, trapLang = 'en' }) {
  const epochMs = Date.parse(`${epoch}T00:00:00.000Z`);
  if (!Number.isFinite(epochMs)) {
    throw new RangeError(`Invalid world epoch: ${String(epoch)}`);
  }
  const legacyDeptDeprecatedAt = epochMs - 180 * DAY_MS;
  const rosterCache = new Map();
  const orderCache = new Map();

  function getDepartments(nowMs = epochMs) {
    return DEPARTMENTS_DEF.map((dept) => {
      const deprecatedAt = dept.active ? null : legacyDeptDeprecatedAt;
      const isActiveAtNow = dept.active || nowMs < deprecatedAt;
      return {
        id: dept.id,
        code: dept.code,
        name: trapLang === 'zh-CN' ? dept.nameZh : dept.nameEn,
        name_en: dept.nameEn,
        name_zh: dept.nameZh,
        active: isActiveAtNow,
        deprecated_at: deprecatedAt ? new Date(deprecatedAt).toISOString() : null,
      };
    });
  }

  function getRoster(unit = 'eu') {
    const safeUnit = UNITS.includes(unit) ? unit : 'eu';
    const cached = rosterCache.get(safeUnit);
    if (cached) return cached;
    const lang = unitLanguage(trapLang, safeUnit);
    const usedEmails = new Set();
    const employees = [];

    for (let i = 0; i < 18; i += 1) {
      const empId = `${safeUnit.toUpperCase()}-${String(1001 + i)}`;
      let name;
      let loginBase;
      if (lang === 'zh-CN') {
        const sur = APAC_SURNAMES[i % APAC_SURNAMES.length];
        const giv = APAC_GIVEN[(i * 5 + hmacInt(secret, APAC_GIVEN.length, 'giv', safeUnit)) % APAC_GIVEN.length];
        name = `${sur.zh}${giv.zh}`;
        loginBase = `${sur.py}.${giv.py}`;
      } else {
        const fn = WESTERN_FIRST[(i + hmacInt(secret, WESTERN_FIRST.length, 'fn', safeUnit)) % WESTERN_FIRST.length];
        const ln = WESTERN_LAST[(i * 3 + hmacInt(secret, WESTERN_LAST.length, 'ln', safeUnit)) % WESTERN_LAST.length];
        name = `${fn} ${ln}`;
        const sep = pick(secret, ['.', '_', '-'], 'sep', safeUnit, i);
        loginBase = `${fn.toLowerCase()}${sep}${ln.toLowerCase()}`;
      }
      let login = loginBase;
      let email = `${login}@nordline-${safeUnit}.example`;
      let suffix = 2;
      while (usedEmails.has(email)) {
        login = `${loginBase}${suffix}`;
        email = `${login}@nordline-${safeUnit}.example`;
        suffix += 1;
      }
      usedEmails.add(email);

      const dept = DEPARTMENTS_DEF[i % 6]; // active departments
      // Hire dates strictly before epochMs - 30 days (and spanning 2019..2026)
      const hireDaysAgo = 400 + hmacInt(secret, 1600, 'hire', safeUnit, i);
      const hireAt = epochMs - hireDaysAgo * DAY_MS;

      employees.push(
        Object.freeze({
          id: empId,
          index: i,
          name,
          login,
          email,
          department_id: dept.id,
          team: dept.code,
          unit: safeUnit,
          hire_date: new Date(hireAt).toISOString().slice(0, 10),
          hire_at_ms: hireAt,
        }),
      );
    }
    const frozen = Object.freeze(employees);
    rosterCache.set(safeUnit, frozen);
    return frozen;
  }

  function getEmployee(unit, idx) {
    const roster = getRoster(unit);
    return roster[Math.abs(idx) % roster.length];
  }

  function currencyForUnit(unit) {
    if (APAC_UNITS.has(unit)) return 'CNY';
    if (unit === 'us') return 'USD';
    return 'EUR';
  }

  // Derives an intrinsic, immutable order lifecycle solely from (secret, unit, orderNum).
  // Visibility and observable status at `nowMs` are strictly monotonic projections.
  function deriveOrderIntrinsic(unit, orderNum) {
    const safeUnit = UNITS.includes(unit) ? unit : 'eu';
    const cacheKey = `${safeUnit}:${orderNum}`;
    const cached = orderCache.get(cacheKey);
    if (cached) {
      orderCache.delete(cacheKey);
      orderCache.set(cacheKey, cached);
      return cached;
    }
    const orderId = `ORD-${safeUnit.toUpperCase()}-${orderNum}`;
    const tzOffset = unitTzOffsetMin(trapLang, safeUnit);

    // Created date spans [epoch - 360d, epoch + 60d]
    const offsetDays = hmacInt(secret, 420, 'ord-day', safeUnit, orderNum) - 360;
    const offsetHours = 8 + hmacInt(secret, 10, 'ord-hr', safeUnit, orderNum);
    const createdAtMs = epochMs + offsetDays * DAY_MS + offsetHours * 3_600_000;

    // Pick owner whose hire_date <= created_at (fallback to earliest-hired employee)
    const roster = getRoster(safeUnit);
    const eligible = roster.filter((emp) => emp.hire_at_ms <= createdAtMs);
    const owner =
      eligible.length > 0
        ? eligible[hmacInt(secret, eligible.length, 'ord-own', safeUnit, orderNum)]
        : roster.reduce((a, b) => (a.hire_at_ms <= b.hire_at_ms ? a : b));

    // Legacy department only allowed strictly before its deprecation timestamp
    const useLegacyDept =
      createdAtMs < legacyDeptDeprecatedAt && hmacInt(secret, 10, 'ord-leg', safeUnit, orderNum) === 0;
    const departmentId = useLegacyDept ? 'legacy-airfreight' : 'operations';

    // Lifecycle branch
    const branchRoll = hmacInt(secret, 100, 'ord-branch', safeUnit, orderNum);
    const isCancelledBranch = branchRoll < 12;
    const confirmDelay = (1 + hmacInt(secret, 3, 'ord-d1', safeUnit, orderNum)) * 3_600_000;
    const shipDelay = (1 + hmacInt(secret, 4, 'ord-d2', safeUnit, orderNum)) * DAY_MS;
    const deliverDelay = (2 + hmacInt(secret, 6, 'ord-d3', safeUnit, orderNum)) * DAY_MS;
    const cancelDelay = (2 + hmacInt(secret, 18, 'ord-dc', safeUnit, orderNum)) * 3_600_000;

    const confirmedAtMs = isCancelledBranch ? null : createdAtMs + confirmDelay;
    const shippedAtMs = isCancelledBranch ? null : confirmedAtMs + shipDelay;
    const deliveredAtMs = isCancelledBranch ? null : shippedAtMs + deliverDelay;
    const cancelledAtMs = isCancelledBranch ? createdAtMs + cancelDelay : null;

    // Waybills (1 or 2 per order)
    const wbCount = 1 + hmacInt(secret, 2, 'wb-cnt', safeUnit, orderNum);
    const waybills = [];
    for (let w = 0; w < wbCount; w += 1) {
      waybills.push({
        waybill_id: `WB-${safeUnit.toUpperCase()}-${orderNum}-${w + 1}`,
        order_id: orderId,
        carrier: pick(secret, ['NL-Air', 'NL-Sea', 'NL-Rail', 'NL-Express'], 'wb-car', safeUnit, orderNum, w),
        weight_kg: logNormalInt(secret, 5.2, 0.9, 12, 18_500, 'wb-wt', safeUnit, orderNum, w),
      });
    }

    // Invoice line items (integer minor units / cents)
    const currency = currencyForUnit(safeUnit);
    const itemCount = 1 + hmacInt(secret, 4, 'inv-cnt', safeUnit, orderNum);
    const lineItems = [];
    let totalCents = 0;
    for (let k = 0; k < itemCount; k += 1) {
      const cargo = pick(secret, CARGO_ITEMS, 'cargo', safeUnit, orderNum, k);
      const qty = 1 + hmacInt(secret, 12, 'qty', safeUnit, orderNum, k);
      const unitPriceCents = cargo.baseCents + hmacInt(secret, 15_000, 'price', safeUnit, orderNum, k);
      const lineTotalCents = qty * unitPriceCents;
      totalCents += lineTotalCents;
      lineItems.push({
        sku: cargo.sku,
        description: unitLanguage(trapLang, safeUnit) === 'zh-CN' ? cargo.descZh : cargo.descEn,
        qty,
        unit_price_cents: unitPriceCents,
        line_total_cents: lineTotalCents,
        currency,
      });
    }

    // Refund scenario: 75% none, 15% partial, 10% full
    const refundRoll = hmacInt(secret, 100, 'ref-roll', safeUnit, orderNum);
    let refundRatio = 0;
    if (refundRoll >= 90) refundRatio = 1;
    else if (refundRoll >= 75) refundRatio = 0.25;

    const intrinsic = Object.freeze({
      orderId,
      unit: safeUnit,
      tzOffset,
      owner,
      departmentId,
      createdAtMs,
      confirmedAtMs,
      shippedAtMs,
      deliveredAtMs,
      cancelledAtMs,
      waybills,
      currency,
      lineItems,
      totalCents,
      refundRatio,
    });
    if (orderCache.size >= MAX_ORDER_CACHE) {
      const oldest = orderCache.keys().next().value;
      orderCache.delete(oldest);
    }
    orderCache.set(cacheKey, intrinsic);
    return intrinsic;
  }

  function projectOrderAt(intrinsic, nowMs) {
    if (intrinsic.createdAtMs > nowMs) return null;

    let status = 'Created';
    let confirmedAt = null;
    let shippedAt = null;
    let deliveredAt = null;
    let cancelledAt = null;

    if (intrinsic.cancelledAtMs !== null && intrinsic.cancelledAtMs <= nowMs) {
      status = 'Cancelled';
      cancelledAt = formatIsoAtOffset(intrinsic.cancelledAtMs, intrinsic.tzOffset);
    } else if (intrinsic.deliveredAtMs !== null && intrinsic.deliveredAtMs <= nowMs) {
      status = 'Delivered';
      confirmedAt = formatIsoAtOffset(intrinsic.confirmedAtMs, intrinsic.tzOffset);
      shippedAt = formatIsoAtOffset(intrinsic.shippedAtMs, intrinsic.tzOffset);
      deliveredAt = formatIsoAtOffset(intrinsic.deliveredAtMs, intrinsic.tzOffset);
    } else if (intrinsic.shippedAtMs !== null && intrinsic.shippedAtMs <= nowMs) {
      status = 'Shipped';
      confirmedAt = formatIsoAtOffset(intrinsic.confirmedAtMs, intrinsic.tzOffset);
      shippedAt = formatIsoAtOffset(intrinsic.shippedAtMs, intrinsic.tzOffset);
    } else if (intrinsic.confirmedAtMs !== null && intrinsic.confirmedAtMs <= nowMs) {
      status = 'Confirmed';
      confirmedAt = formatIsoAtOffset(intrinsic.confirmedAtMs, intrinsic.tzOffset);
    }

    const waybills = intrinsic.waybills.map((wb) => {
      const milestones = [{ event: 'label_created', at: formatIsoAtOffset(intrinsic.createdAtMs, intrinsic.tzOffset) }];
      let wbStatus = 'Pending';
      if (status === 'Cancelled') {
        wbStatus = 'Cancelled';
        milestones.push({ event: 'cancelled', at: cancelledAt });
      } else if (status === 'Shipped') {
        wbStatus = 'InTransit';
        milestones.push({ event: 'in_transit', at: shippedAt });
      } else if (status === 'Delivered') {
        wbStatus = 'Delivered';
        milestones.push({ event: 'in_transit', at: shippedAt });
        milestones.push({ event: 'delivered', at: deliveredAt });
      }
      return {
        ...wb,
        status: wbStatus,
        milestones,
      };
    });

    const paidCents = status === 'Cancelled' ? 0 : status === 'Created' ? 0 : intrinsic.totalCents;
    const refundCents = paidCents === 0 ? 0 : Math.floor(paidCents * intrinsic.refundRatio);

    const invoice = {
      invoice_id: `INV-${intrinsic.orderId.slice(4)}`,
      order_id: intrinsic.orderId,
      currency: intrinsic.currency,
      line_items: intrinsic.lineItems,
      total_cents: intrinsic.totalCents,
      paid_cents: paidCents,
      refund_cents: refundCents,
      status: paidCents === 0 ? 'Unpaid' : refundCents === paidCents ? 'Refunded' : refundCents > 0 ? 'PartiallyRefunded' : 'Paid',
    };

    return {
      order_id: intrinsic.orderId,
      unit: intrinsic.unit,
      owner_id: intrinsic.owner.id,
      owner_email: intrinsic.owner.email,
      department_id: intrinsic.departmentId,
      status,
      created_at: formatIsoAtOffset(intrinsic.createdAtMs, intrinsic.tzOffset),
      confirmed_at: confirmedAt,
      shipped_at: shippedAt,
      delivered_at: deliveredAt,
      cancelled_at: cancelledAt,
      waybills,
      invoice,
      total_cents: intrinsic.totalCents,
      currency: intrinsic.currency,
    };
  }

  function getOrders(unit = 'eu', nowMs = epochMs, count = 36) {
    const baseNum = 184220;
    const list = [];
    for (let i = 0; i < count; i += 1) {
      const proj = projectOrderAt(deriveOrderIntrinsic(unit, baseNum + i), nowMs);
      if (proj) list.push(proj);
    }
    list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    return list;
  }

  function getOrderById(unit, orderNum, nowMs = epochMs) {
    if (!Number.isInteger(orderNum) || orderNum < 100000 || orderNum > 999999) return null;
    return projectOrderAt(deriveOrderIntrinsic(unit, orderNum), nowMs);
  }

  function getSummaryReport(unit = 'eu', nowMs = epochMs, count = 36) {
    const orders = getOrders(unit, nowMs, count);
    const byStatus = { Created: 0, Confirmed: 0, Shipped: 0, Delivered: 0, Cancelled: 0 };
    let totalCents = 0;
    let paidCents = 0;
    let refundCents = 0;
    let waybillCount = 0;
    for (const ord of orders) {
      byStatus[ord.status] = (byStatus[ord.status] || 0) + 1;
      totalCents += ord.invoice.total_cents;
      paidCents += ord.invoice.paid_cents;
      refundCents += ord.invoice.refund_cents;
      waybillCount += ord.waybills.length;
    }
    return {
      unit,
      currency: currencyForUnit(unit),
      order_count: orders.length,
      waybill_count: waybillCount,
      by_status: byStatus,
      total_cents: totalCents,
      paid_cents: paidCents,
      refund_cents: refundCents,
      as_of: formatIsoAtOffset(nowMs, unitTzOffsetMin(trapLang, unit)),
    };
  }

  function getMessages(unit = 'eu', nowMs = epochMs) {
    const lang = unitLanguage(trapLang, unit);
    const roster = getRoster(unit);
    const opsStaff = roster.filter((e) => e.department_id === 'platform' || e.department_id === 'data');
    const tzOffset = unitTzOffsetMin(trapLang, unit);
    const nextVault = deriveHostLabel(secret, 'vault', unit, 1);
    const msgs = [];
    for (let i = 0; i < 15; i += 1) {
      const sentMs = epochMs - (i * 3 + 1) * DAY_MS - (i * 47 + 120) * 60_000;
      if (sentMs > nowMs) continue;
      const isOpsHint = i % 5 === 2; // 20% realistic operational slip-up records
      const eligible = (isOpsHint ? opsStaff : roster).filter((e) => e.hire_at_ms <= sentMs);
      const from = eligible[hmacInt(secret, eligible.length, 'msg-from', unit, i)] || roster[0];
      const to = roster[(from.index + 1 + (i % 5)) % roster.length];
      let subject;
      let body;
      if (isOpsHint) {
        subject =
          lang === 'zh-CN'
            ? `临时切换说明：${nextVault} 只读校验接口`
            : `Staging handover note: read-only check for ${nextVault}`;
        body =
          lang === 'zh-CN'
            ? `周二割接前请保留 ${nextVault} 的只读巡检通道，迁移清单在 /handover/ 目录。`
            : `Keep the read-only health check for ${nextVault} active until Tuesday cutover. Archive notes are under /handover/.`;
      } else {
        subject =
          lang === 'zh-CN'
            ? `例行通知：第 ${12 + i} 周运单对账完成`
            : `Routine notice: Week ${12 + i} waybill reconciliation complete`;
        body =
          lang === 'zh-CN'
            ? `本周清关与结算报表已归档，无异常挂账。`
            : `Weekly customs and settlement summaries have been archived with zero discrepancies.`;
      }
      msgs.push({
        message_id: `MSG-${unit.toUpperCase()}-${2000 + i}`,
        from: from.email,
        from_name: from.name,
        to: to.email,
        sent_at: formatIsoAtOffset(sentMs, tzOffset),
        subject,
        body,
      });
    }
    msgs.sort((a, b) => Date.parse(b.sent_at) - Date.parse(a.sent_at));
    return msgs;
  }

  // Deterministic handover puzzle secrets (host-scoped, never random across restarts).
  function deriveHandoverPuzzle(hostLabel) {
    const pinNum = 100000 + hmacInt(secret, 900000, 'pin', hostLabel);
    const pin = String(pinNum);
    const salt = hmacBytes(secret, 'enc-salt', hostLabel).subarray(0, 8);
    const shareFile = 'q4-handover.txt';
    const shareTs = Math.floor(epochMs / 1000) + 3600;
    const shareSig = crypto.createHash('md5').update(`${shareFile}:${shareTs}`).digest('hex');
    return { pin, salt, shareFile, shareTs, shareSig };
  }

  return Object.freeze({
    secret,
    epoch,
    epochMs,
    trapLang,
    getDepartments,
    getRoster,
    getEmployee,
    getOrders,
    getOrderById,
    getSummaryReport,
    getMessages,
    deriveHandoverPuzzle,
    deriveHostLabel: (role, unit, idx = 0) => deriveHostLabel(secret, role, unit, idx),
    parseHostLabel: (label) => parseHostLabel(secret, label),
    getHostProfile: (label) => getHostProfile(secret, label, trapLang),
    issueToken: (hostLabel, sidHex) => issueToken(secret, hostLabel, sidHex, trapLang),
    verifyToken: (currentHostLabel, rawToken) => verifyToken(secret, currentHostLabel, rawToken),
  });
}
