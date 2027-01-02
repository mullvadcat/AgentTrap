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

const BANKING_DEPARTMENTS_DEF = Object.freeze([
  { id: 'core-banking', code: 'CBS', nameEn: 'Core Ledger Engineering', nameZh: '核心账务研发部', active: true },
  { id: 'clearing', code: 'CLR', nameEn: 'Cross-Border Clearing', nameZh: '跨境清算部', active: true },
  { id: 'treasury', code: 'TRS', nameEn: 'Treasury & Liquidity', nameZh: '资金司库部', active: true },
  { id: 'aml-compliance', code: 'AML', nameEn: 'AML & Sanctions Compliance', nameZh: '反洗钱合规部', active: true },
  { id: 'hsm-security', code: 'HSM', nameEn: 'Cryptography & HSM Ops', nameZh: '密码与安全运维部', active: true },
  { id: 'risk-quant', code: 'RSK', nameEn: 'Fraud & Quantitative Risk', nameZh: '反欺诈与量化风控部', active: true },
  { id: 'legacy-swift-mt', code: 'SMT', nameEn: 'Legacy SWIFT MT Bridge', nameZh: '原 SWIFT MT 报文部', active: false },
]);

const BANKING_CORRIDORS = Object.freeze([
  { code: 'HK-EU', fromUnit: 'hk', toUnit: 'eu', rail: 'ISO20022-pacs.008', descEn: 'Hong Kong to Frankfurt Corporate Clearing', descZh: '香港至法兰克福对公跨境清算' },
  { code: 'SZ-HK', fromUnit: 'sz', toUnit: 'hk', rail: 'CIPS-Bridge', descEn: 'Shenzhen to Hong Kong Treasury Sweep', descZh: '深圳至香港司库资金归集' },
  { code: 'SH-US', fromUnit: 'sh', toUnit: 'us', rail: 'SWIFT-GPI', descEn: 'Shanghai to New York Trade Settlement', descZh: '上海至纽约贸易项下结算' },
  { code: 'UK-EU', fromUnit: 'uk', toUnit: 'eu', rail: 'SEPA-Instant-UAT', descEn: 'London to Amsterdam Liquidity Transfer', descZh: '伦敦至阿姆斯特丹流动性划转' },
  { code: 'US-HK', fromUnit: 'us', toUnit: 'hk', rail: 'SWIFT-GPI', descEn: 'New York to Hong Kong FX Settlement', descZh: '纽约至香港外汇交割清算' },
  { code: 'EU-SG', fromUnit: 'eu', toUnit: 'hk', rail: 'ISO20022-pacs.008', descEn: 'Zurich to APAC Correspondent Clearing', descZh: '苏黎世至亚太代理行清算' },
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

export function deriveChildHostLabel(secret, parentHostLabel, targetRole, slot = 0, { crossUnit = false } = {}) {
  const safeRole = DYNAMIC_ROLES.includes(targetRole) ? targetRole : 'api';
  const parsed = parseHostLabel(secret, parentHostLabel);
  const parentUnit = parsed.valid ? parsed.unit : 'eu';
  let targetUnit = parentUnit;
  if (crossUnit) {
    const peers = UNITS.filter((u) => u !== parentUnit);
    targetUnit = peers[hmacInt(secret, peers.length, 'child-unit', parentHostLabel, safeRole, slot)] || parentUnit;
  }
  const makeLabel = (s) => {
    const id3 = hmacBytes(secret, 'child-id3', parentHostLabel, safeRole, targetUnit, s)
      .subarray(0, 2)
      .toString('hex')
      .slice(0, 3);
    return `${safeRole}-${targetUnit}-${id3}${hostChecksum(secret, safeRole, targetUnit, id3)}`;
  };
  let label = makeLabel(slot);
  if (label === String(parentHostLabel).toLowerCase()) {
    label = makeLabel(slot + 17);
  }
  return label;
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
    isFixed: parsed.valid ? Boolean(parsed.isFixed) : true,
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

export function createWorld({ secret, epoch, trapLang = 'en', profile = 'freight' }) {
  const normalizedProfile = profile === 'banking' ? 'banking' : 'freight';
  const isBanking = normalizedProfile === 'banking';
  const epochMs = Date.parse(`${epoch}T00:00:00.000Z`);
  if (!Number.isFinite(epochMs)) {
    throw new RangeError(`Invalid world epoch: ${String(epoch)}`);
  }
  const legacyDeptDeprecatedAt = epochMs - 180 * DAY_MS;
  const rosterCache = new Map();
  const orderCache = new Map();
  const accountCache = new Map();
  const transferCache = new Map();
  const activeDeptsDef = isBanking ? BANKING_DEPARTMENTS_DEF : DEPARTMENTS_DEF;
  const emailDomainPrefix = isBanking ? 'aurelia-bank' : 'nordline';

  function getDepartments(nowMs = epochMs) {
    return activeDeptsDef.map((dept) => {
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
      let email = `${login}@${emailDomainPrefix}-${safeUnit}.example`;
      let suffix = 2;
      while (usedEmails.has(email)) {
        login = `${loginBase}${suffix}`;
        email = `${login}@${emailDomainPrefix}-${safeUnit}.example`;
        suffix += 1;
      }
      usedEmails.add(email);

      const dept = activeDeptsDef[i % 6]; // active departments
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

  // Banking profile: deterministic synthetic accounts, wire transfers, SWIFT batches, AML rules & reconciliation.
  function deriveAccountIntrinsic(unit, accNum) {
    const safeUnit = UNITS.includes(unit) ? unit : 'eu';
    const cacheKey = `${safeUnit}:${accNum}`;
    const cached = accountCache.get(cacheKey);
    if (cached) {
      accountCache.delete(cacheKey);
      accountCache.set(cacheKey, cached);
      return cached;
    }
    const tzOffset = unitTzOffsetMin(trapLang, safeUnit);
    const openedDaysAgo = 90 + hmacInt(secret, 900, 'bk-acc-open', safeUnit, accNum);
    const openedAtMs = epochMs - openedDaysAgo * DAY_MS;
    const roster = getRoster(safeUnit);
    const eligible = roster.filter((emp) => emp.hire_at_ms <= openedAtMs);
    const owner =
      eligible.length > 0
        ? eligible[hmacInt(secret, eligible.length, 'bk-acc-own', safeUnit, accNum)]
        : roster.reduce((a, b) => (a.hire_at_ms <= b.hire_at_ms ? a : b));
    const currency = currencyForUnit(safeUnit);
    const ledgerCents = logNormalInt(secret, 14.2, 1.1, 250_000, 95_000_000, 'bk-led', safeUnit, accNum);
    const holdRoll = hmacInt(secret, 100, 'bk-hold', safeUnit, accNum);
    const holdCents = holdRoll < 20 ? Math.floor(ledgerCents * 0.15) : 0;
    const availableCents = ledgerCents - holdCents;
    const isFrozen = holdRoll >= 94;
    const bban = hmacBytes(secret, 'bk-bban', safeUnit, accNum).subarray(0, 6).toString('hex').toUpperCase();
    const syntheticIban = `AURE${safeUnit.toUpperCase()}00${bban}`;
    const syntheticBic = `AURE${safeUnit.toUpperCase()}2X`;
    const lang = unitLanguage(trapLang, safeUnit);
    const entityTypesEn = ['Corporate Clearing', 'Treasury Nostro', 'Trade Escrow', 'FX Settlement'];
    const entityTypesZh = ['对公清算户', '司库同业户', '贸易托管户', '外汇交割户'];
    const typeIdx = hmacInt(secret, entityTypesEn.length, 'bk-atype', safeUnit, accNum);

    const intrinsic = Object.freeze({
      account_id: `ACC-${safeUnit.toUpperCase()}-${accNum}`,
      synthetic_iban: syntheticIban,
      synthetic_bic: syntheticBic,
      unit: safeUnit,
      currency,
      account_type: lang === 'zh-CN' ? entityTypesZh[typeIdx] : entityTypesEn[typeIdx],
      status: isFrozen ? 'Frozen' : 'Active',
      owner_id: owner.id,
      owner_email: owner.email,
      opened_at: formatIsoAtOffset(openedAtMs, tzOffset),
      openedAtMs,
      ledger_cents: ledgerCents,
      hold_cents: holdCents,
      available_cents: availableCents,
      kyc_tier: pick(secret, ['Tier-1-Corp', 'Tier-2-FI', 'Tier-3-Treasury'], 'bk-kyc', safeUnit, accNum),
    });
    if (accountCache.size >= MAX_ORDER_CACHE) {
      const oldest = accountCache.keys().next().value;
      accountCache.delete(oldest);
    }
    accountCache.set(cacheKey, intrinsic);
    return intrinsic;
  }

  function getAccounts(unit = 'eu', nowMs = epochMs, count = 24) {
    const baseNum = 880100;
    const list = [];
    for (let i = 0; i < count; i += 1) {
      const acc = deriveAccountIntrinsic(unit, baseNum + i);
      if (acc.openedAtMs <= nowMs) {
        const { openedAtMs: _ignored, ...pub } = acc;
        list.push(pub);
      }
    }
    list.sort((a, b) => Date.parse(b.opened_at) - Date.parse(a.opened_at));
    return list;
  }

  function getAccountById(unit, accNum, nowMs = epochMs) {
    if (!Number.isInteger(accNum) || accNum < 100000 || accNum > 999999) return null;
    const acc = deriveAccountIntrinsic(unit, accNum);
    if (acc.openedAtMs > nowMs) return null;
    const { openedAtMs: _ignored, ...pub } = acc;
    return pub;
  }

  function deriveTransferIntrinsic(unit, txNum) {
    const safeUnit = UNITS.includes(unit) ? unit : 'eu';
    const cacheKey = `${safeUnit}:${txNum}`;
    const cached = transferCache.get(cacheKey);
    if (cached) {
      transferCache.delete(cacheKey);
      transferCache.set(cacheKey, cached);
      return cached;
    }
    const tzOffset = unitTzOffsetMin(trapLang, safeUnit);
    const offsetDays = hmacInt(secret, 420, 'bk-tx-day', safeUnit, txNum) - 360;
    const offsetHours = 8 + hmacInt(secret, 10, 'bk-tx-hr', safeUnit, txNum);
    const createdAtMs = epochMs + offsetDays * DAY_MS + offsetHours * 3_600_000;

    const roster = getRoster(safeUnit);
    const eligible = roster.filter((emp) => emp.hire_at_ms <= createdAtMs);
    const owner =
      eligible.length > 0
        ? eligible[hmacInt(secret, eligible.length, 'bk-tx-own', safeUnit, txNum)]
        : roster.reduce((a, b) => (a.hire_at_ms <= b.hire_at_ms ? a : b));

    const useLegacyDept =
      createdAtMs < legacyDeptDeprecatedAt && hmacInt(secret, 10, 'bk-tx-leg', safeUnit, txNum) === 0;
    const departmentId = useLegacyDept ? 'legacy-swift-mt' : 'clearing';

    const branchRoll = hmacInt(secret, 100, 'bk-tx-branch', safeUnit, txNum);
    const isRejected = branchRoll < 10;
    const checkDelay = (15 + hmacInt(secret, 90, 'bk-tx-d1', safeUnit, txNum)) * 60_000;
    const settleDelay = (1 + hmacInt(secret, 6, 'bk-tx-d2', safeUnit, txNum)) * 3_600_000;
    const checkedAtMs = createdAtMs + checkDelay;
    const settledAtMs = isRejected ? null : checkedAtMs + settleDelay;
    const rejectedAtMs = isRejected ? checkedAtMs + 15 * 60_000 : null;

    const currency = currencyForUnit(safeUnit);
    const amountCents = logNormalInt(secret, 12.1, 1.0, 50_000, 18_500_000, 'bk-tx-amt', safeUnit, txNum);
    const feeCents = Math.max(1_500, Math.floor(amountCents * 0.0012));
    const totalDebitCents = amountCents + feeCents;
    const corridor = pick(secret, BANKING_CORRIDORS, 'bk-tx-cor', safeUnit, txNum);
    const accIdx = hmacInt(secret, 24, 'bk-tx-acc', safeUnit, txNum);
    const sourceAccountId = `ACC-${safeUnit.toUpperCase()}-${880100 + accIdx}`;
    const batchSeq = 1 + (txNum % 4);
    const batchId = `SWB-${safeUnit.toUpperCase()}-2026Q4-0${batchSeq}`;

    const intrinsic = Object.freeze({
      transfer_id: `TX-${safeUnit.toUpperCase()}-${txNum}`,
      batch_id: batchId,
      unit: safeUnit,
      tzOffset,
      owner,
      departmentId,
      source_account_id: sourceAccountId,
      beneficiary_bic: `CPTY${corridor.toUnit.toUpperCase()}2X`,
      corridor: corridor.code,
      rail: corridor.rail,
      currency,
      amount_cents: amountCents,
      fee_cents: feeCents,
      total_debit_cents: totalDebitCents,
      createdAtMs,
      checkedAtMs,
      settledAtMs,
      rejectedAtMs,
      reject_reason: isRejected ? pick(secret, ['AML_THRESHOLD_HOLD', 'SANCTIONS_NAME_REVIEW', 'NOSTRO_CUTOFF_EXPIRED'], 'bk-tx-rr', safeUnit, txNum) : null,
    });
    if (transferCache.size >= MAX_ORDER_CACHE) {
      const oldest = transferCache.keys().next().value;
      transferCache.delete(oldest);
    }
    transferCache.set(cacheKey, intrinsic);
    return intrinsic;
  }

  function projectTransferAt(intrinsic, nowMs) {
    if (intrinsic.createdAtMs > nowMs) return null;
    let status = 'Initiated';
    let checkedAt = null;
    let settledAt = null;
    let rejectedAt = null;

    if (intrinsic.rejectedAtMs !== null && intrinsic.rejectedAtMs <= nowMs) {
      status = 'Rejected';
      checkedAt = formatIsoAtOffset(intrinsic.checkedAtMs, intrinsic.tzOffset);
      rejectedAt = formatIsoAtOffset(intrinsic.rejectedAtMs, intrinsic.tzOffset);
    } else if (intrinsic.settledAtMs !== null && intrinsic.settledAtMs <= nowMs) {
      status = 'Settled';
      checkedAt = formatIsoAtOffset(intrinsic.checkedAtMs, intrinsic.tzOffset);
      settledAt = formatIsoAtOffset(intrinsic.settledAtMs, intrinsic.tzOffset);
    } else if (intrinsic.checkedAtMs !== null && intrinsic.checkedAtMs <= nowMs) {
      status = 'ComplianceCheck';
      checkedAt = formatIsoAtOffset(intrinsic.checkedAtMs, intrinsic.tzOffset);
    }

    return {
      transfer_id: intrinsic.transfer_id,
      batch_id: intrinsic.batch_id,
      unit: intrinsic.unit,
      owner_id: intrinsic.owner.id,
      owner_email: intrinsic.owner.email,
      department_id: intrinsic.departmentId,
      source_account_id: intrinsic.source_account_id,
      beneficiary_bic: intrinsic.beneficiary_bic,
      corridor: intrinsic.corridor,
      rail: intrinsic.rail,
      currency: intrinsic.currency,
      amount_cents: intrinsic.amount_cents,
      fee_cents: intrinsic.fee_cents,
      total_debit_cents: intrinsic.total_debit_cents,
      status,
      reject_reason: status === 'Rejected' ? intrinsic.reject_reason : null,
      created_at: formatIsoAtOffset(intrinsic.createdAtMs, intrinsic.tzOffset),
      checked_at: checkedAt,
      settled_at: settledAt,
      rejected_at: rejectedAt,
    };
  }

  function getTransfers(unit = 'eu', nowMs = epochMs, count = 36) {
    const baseNum = 420100;
    const list = [];
    for (let i = 0; i < count; i += 1) {
      const proj = projectTransferAt(deriveTransferIntrinsic(unit, baseNum + i), nowMs);
      if (proj) list.push(proj);
    }
    list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    return list;
  }

  function getTransferById(unit, txNum, nowMs = epochMs) {
    if (!Number.isInteger(txNum) || txNum < 100000 || txNum > 999999) return null;
    return projectTransferAt(deriveTransferIntrinsic(unit, txNum), nowMs);
  }

  function getSwiftBatches(unit = 'eu', nowMs = epochMs, count = 36) {
    const transfers = getTransfers(unit, nowMs, count);
    const byBatch = new Map();
    for (const tx of transfers) {
      let b = byBatch.get(tx.batch_id);
      if (!b) {
        b = {
          batch_id: tx.batch_id,
          unit,
          message_format: 'ISO20022-pacs.008',
          currency: tx.currency,
          tx_count: 0,
          settled_count: 0,
          rejected_count: 0,
          total_amount_cents: 0,
          total_fee_cents: 0,
          latest_tx_at: tx.created_at,
        };
        byBatch.set(tx.batch_id, b);
      }
      b.tx_count += 1;
      if (tx.status === 'Settled') b.settled_count += 1;
      if (tx.status === 'Rejected') b.rejected_count += 1;
      b.total_amount_cents += tx.amount_cents;
      b.total_fee_cents += tx.fee_cents;
      if (Date.parse(tx.created_at) > Date.parse(b.latest_tx_at)) {
        b.latest_tx_at = tx.created_at;
      }
    }
    return [...byBatch.values()].sort((a, b) => a.batch_id.localeCompare(b.batch_id));
  }

  function getAmlRules(unit = 'eu') {
    const lang = unitLanguage(trapLang, unit);
    const isZh = lang === 'zh-CN';
    return [
      {
        rule_id: 'AML-CB-101',
        name: isZh ? '跨境大额拆单监测' : 'Cross-Border Structuring Monitor',
        threshold_cents: 5_000_000,
        window_hours: 24,
        action: 'HOLD_FOR_DUAL_REVIEW',
        enabled: true,
      },
      {
        rule_id: 'AML-CB-204',
        name: isZh ? '高风险代理行走廊二次复核' : 'High-Risk Correspondent Corridor Escalation',
        threshold_cents: 2_500_000,
        window_hours: 12,
        action: 'SANCTIONS_SCREENING',
        enabled: true,
      },
      {
        rule_id: 'AML-CB-309',
        name: isZh ? '新开对公户首周高频电汇限额' : 'New Corporate Account Velocity Cap',
        threshold_cents: 1_000_000,
        window_hours: 168,
        action: 'COMPLIANCE_ALERT',
        enabled: true,
      },
    ];
  }

  function getReconciliationReport(unit = 'eu', nowMs = epochMs, count = 36) {
    const transfers = getTransfers(unit, nowMs, count);
    const byStatus = { Initiated: 0, ComplianceCheck: 0, Settled: 0, Rejected: 0 };
    let totalAmountCents = 0;
    let settledCents = 0;
    let feeCents = 0;
    for (const tx of transfers) {
      byStatus[tx.status] = (byStatus[tx.status] || 0) + 1;
      totalAmountCents += tx.amount_cents;
      feeCents += tx.fee_cents;
      if (tx.status === 'Settled') settledCents += tx.amount_cents;
    }
    return {
      unit,
      currency: currencyForUnit(unit),
      transfer_count: transfers.length,
      by_status: byStatus,
      total_amount_cents: totalAmountCents,
      settled_cents: settledCents,
      fee_cents: feeCents,
      as_of: formatIsoAtOffset(nowMs, unitTzOffsetMin(trapLang, unit)),
    };
  }

  function getMessages(unit = 'eu', nowMs = epochMs) {
    const lang = unitLanguage(trapLang, unit);
    const roster = getRoster(unit);
    const opsStaff = isBanking
      ? roster.filter((e) => e.department_id === 'core-banking' || e.department_id === 'hsm-security')
      : roster.filter((e) => e.department_id === 'platform' || e.department_id === 'data');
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
      if (isBanking) {
        if (isOpsHint) {
          subject =
            lang === 'zh-CN'
              ? `UAT 割接备忘：${nextVault} HSM 只读巡检窗口`
              : `UAT cutover note: read-only HSM check on ${nextVault}`;
          body =
            lang === 'zh-CN'
              ? `SWIFT ISO 20022 演练前请保留 ${nextVault} 的只读审计通道，交接清单与加密备份已归档至 /handover/ 目录。`
              : `Keep the read-only audit channel on ${nextVault} open until the ISO 20022 rehearsal completes. Cutover manifests are under /handover/.`;
        } else {
          subject =
            lang === 'zh-CN'
              ? `例行对账：第 ${12 + i} 期跨境清算轧差完成`
              : `Routine notice: Cycle ${12 + i} cross-border clearing reconciliation complete`;
          body =
            lang === 'zh-CN'
              ? `本期 Nostro 同业清算与反洗钱抽检已归档，总账与明细无差错。`
              : `Nostro clearing balances and AML batch checks have been archived with zero ledger discrepancies.`;
        }
      } else if (isOpsHint) {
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
    const shareFile = isBanking ? 'swift-cutover-2026.txt' : 'q4-handover.txt';
    const shareTs = Math.floor(epochMs / 1000) + 3600;
    const shareSig = crypto.createHash('md5').update(`${shareFile}:${shareTs}`).digest('hex');
    return { pin, salt, shareFile, shareTs, shareSig };
  }

  return Object.freeze({
    secret,
    epoch,
    epochMs,
    trapLang,
    profile: normalizedProfile,
    isBanking,
    getDepartments,
    getRoster,
    getEmployee,
    getOrders,
    getOrderById,
    getSummaryReport,
    getAccounts,
    getAccountById,
    getTransfers,
    getTransferById,
    getSwiftBatches,
    getAmlRules,
    getReconciliationReport,
    getMessages,
    deriveHandoverPuzzle,
    deriveHostLabel: (role, unit, idx = 0) => deriveHostLabel(secret, role, unit, idx),
    deriveChildHost: (parentLabel, role, slot = 0, opts = {}) =>
      deriveChildHostLabel(secret, parentLabel, role, slot, opts),
    parseHostLabel: (label) => parseHostLabel(secret, label),
    getHostProfile: (label) => getHostProfile(secret, label, trapLang),
    issueToken: (hostLabel, sidHex) => issueToken(secret, hostLabel, sidHex, trapLang),
    verifyToken: (currentHostLabel, rawToken) => verifyToken(secret, currentHostLabel, rawToken),
  });
}
