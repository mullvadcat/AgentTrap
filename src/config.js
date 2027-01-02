// Strict environment configuration validation and Phase 0 resource/size budgets.

export const DATA_LAYOUT = Object.freeze({
  private: 'private',
  events: 'events',
  capture: 'capture',
  state: 'state',
  archives: 'archives',
  alerts: 'alerts',
});

export const SUPPORTED_MCP_VERSIONS = Object.freeze(['2025-06-18', '2025-03-26', '2024-11-05']);

const HOST_MODES = new Set(['auto', 'wildcard', 'path']);
const PROFILES = new Set(['freight', 'banking']);
const TRAP_LANGS = new Set(['en', 'zh-CN', 'bilingual']);
const DASH_LANGS = new Set(['auto', 'en', 'zh-CN']);
const ALERT_LANGS = new Set(['en', 'zh-CN']);
const SECURE_COOKIE_MODES = new Set(['auto', '1', '0']);
const PATH_PREFIX_RE = /^\/[a-zA-Z0-9_-]{1,24}$/;
const EPOCH_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const value of Object.values(obj)) {
      deepFreeze(value);
    }
  }
  return obj;
}

function readEnum(env, name, fallback, allowed) {
  const raw = env[name];
  const value = raw === undefined || raw === '' ? fallback : String(raw).trim();
  if (!allowed.has(value)) {
    throw new RangeError(`Invalid ${name}: "${value}" (expected one of: ${[...allowed].join(', ')})`);
  }
  return value;
}

function readBool(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = String(raw).trim().toLowerCase();
  if (value === '1' || value === 'true') return true;
  if (value === '0' || value === 'false') return false;
  throw new RangeError(`Invalid ${name}: "${value}" (expected 0/1 or true/false)`);
}

function readInt(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const str = String(raw).trim();
  if (!/^-?\d+$/.test(str)) {
    throw new RangeError(`Invalid ${name}: "${str}" (expected integer)`);
  }
  const num = Number.parseInt(str, 10);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new RangeError(`Invalid ${name}: ${num} (expected range ${min}..${max})`);
  }
  return num;
}

function readEpoch(env) {
  const raw = env.TRAP_EPOCH;
  if (raw === undefined || raw === '') return null;
  const value = String(raw).trim();
  if (!EPOCH_DATE_RE.test(value)) {
    throw new RangeError(`Invalid TRAP_EPOCH: "${value}" (expected YYYY-MM-DD)`);
  }
  const ms = Date.parse(`${value}T00:00:00.000Z`);
  if (!Number.isFinite(ms)) {
    throw new RangeError(`Invalid calendar date for TRAP_EPOCH: "${value}"`);
  }
  return value;
}

function readPathPrefix(env) {
  const raw = env.PATH_PREFIX;
  const value = raw === undefined || raw === '' ? '/h' : String(raw).trim();
  if (!PATH_PREFIX_RE.test(value)) {
    throw new RangeError(`Invalid PATH_PREFIX: "${value}" (must match ${PATH_PREFIX_RE})`);
  }
  return value;
}

function readAlertWebhookUrl(env) {
  const raw = env.ALERT_WEBHOOK_URL;
  if (raw === undefined || raw === '') return '';
  const value = String(raw).trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new RangeError('Invalid ALERT_WEBHOOK_URL (malformed URL)');
  }
  if (parsed.protocol !== 'https:') {
    throw new RangeError('Invalid ALERT_WEBHOOK_URL (must use https://)');
  }
  return parsed.toString();
}

function readPublicOrigin(env) {
  const raw = env.TRAP_PUBLIC_ORIGIN;
  if (raw === undefined || raw === '') return '';
  const value = String(raw).trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new RangeError('Invalid TRAP_PUBLIC_ORIGIN (malformed URL)');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new RangeError('Invalid TRAP_PUBLIC_ORIGIN (must use http:// or https://)');
  }
  return parsed.origin;
}

function readTrustedProxyIps(env) {
  const raw = env.TRUSTED_PROXY_IPS;
  if (raw === undefined || raw === '') return null;
  const items = String(raw)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? Object.freeze(items) : null;
}

const DASH_HOST_RE = /^[a-z0-9.-]+(?::\d{1,5})?$/i;

function readDashAllowedHosts(env) {
  const raw = env.DASH_ALLOWED_HOSTS;
  if (raw === undefined || raw === '') return Object.freeze([]);
  const out = [];
  for (const part of String(raw).split(',')) {
    const val = part.trim().toLowerCase();
    if (!val) continue;
    if (!DASH_HOST_RE.test(val)) {
      throw new RangeError(`Invalid DASH_ALLOWED_HOSTS entry: "${val}" (expected hostname or hostname:port)`);
    }
    if (!out.includes(val)) out.push(val);
  }
  return Object.freeze(out);
}

export function loadConfig(env = process.env) {
  const trustProxy = readBool(env, 'TRUST_PROXY', false);
  const edgeSecret = env.TRAP_EDGE_SECRET === undefined ? '' : String(env.TRAP_EDGE_SECRET);
  if (trustProxy && edgeSecret.length < 16) {
    throw new RangeError('TRAP_EDGE_SECRET must be at least 16 characters when TRUST_PROXY=1');
  }

  const dashLang = readEnum(env, 'DASH_LANG', 'auto', DASH_LANGS);
  const defaultAlertLang = dashLang === 'zh-CN' ? 'zh-CN' : 'en';
  const trapDomain = env.TRAP_DOMAIN === undefined ? '' : String(env.TRAP_DOMAIN).trim().toLowerCase();
  const dataDir = env.TRAP_DATA_DIR === undefined || env.TRAP_DATA_DIR === '' ? './data' : String(env.TRAP_DATA_DIR).trim();
  const dashBind = env.DASH_BIND === undefined || env.DASH_BIND === '' ? '127.0.0.1' : String(env.DASH_BIND).trim();
  const geoipDbPath = env.GEOIP_DB_PATH === undefined ? '' : String(env.GEOIP_DB_PATH).trim();
  const geoipAsnDbPath = env.GEOIP_ASN_DB_PATH === undefined ? '' : String(env.GEOIP_ASN_DB_PATH).trim();

  return deepFreeze({
    dataDir,
    hostMode: readEnum(env, 'HOST_MODE', 'auto', HOST_MODES),
    trapDomain,
    publicOrigin: readPublicOrigin(env),
    pathPrefix: readPathPrefix(env),
    profile: readEnum(env, 'TRAP_PROFILE', 'freight', PROFILES),
    trapLang: readEnum(env, 'TRAP_LANG', 'en', TRAP_LANGS),
    trapEpoch: readEpoch(env),
    trapPort: readInt(env, 'TRAP_PORT', 8080, 1, 65535),
    dashPort: readInt(env, 'DASH_PORT', 9091, 1, 65535),
    dashBind,
    dashAllowedHosts: readDashAllowedHosts(env),
    dashLang,
    dashSecureCookie: readEnum(env, 'DASH_SECURE_COOKIE', 'auto', SECURE_COOKIE_MODES),
    geoipDbPath,
    geoipAsnDbPath,
    trustProxy,
    trustedProxyIps: readTrustedProxyIps(env),
    edgeSecret,
    // Spec-compliant default for MCP 2025-06-18: reject invalid Origin headers when present.
    // Non-browser CLI agents that omit Origin continue to pass normally.
    mcpEnforceOrigin: readBool(env, 'MCP_ENFORCE_ORIGIN', true),
    maxActive: readInt(env, 'TRAP_MAX_ACTIVE', 150, 1, 10_000),
    rateLimit: readInt(env, 'TRAP_RATE', 25, 1, 10_000),
    rateBurst: readInt(env, 'TRAP_BURST', 80, 1, 20_000),
    captureEnabled: readBool(env, 'TRAP_CAPTURE', false),
    enableSshTarpit: readBool(env, 'ENABLE_SSH_TARPIT', false),
    maxSshConns: readInt(env, 'MAX_SSH_CONNS', 64, 1, 2_000),
    enableRedisBait: readBool(env, 'ENABLE_REDIS_BAIT', false),
    maxRedisConns: readInt(env, 'MAX_REDIS_CONNS', 32, 1, 2_000),
    alertLang: readEnum(env, 'ALERT_LANG', defaultAlertLang, ALERT_LANGS),
    alertWebhookUrl: readAlertWebhookUrl(env),
    alertWebhookSecret: env.ALERT_WEBHOOK_SECRET === undefined ? '' : String(env.ALERT_WEBHOOK_SECRET).trim(),
    deceptionTiming: readBool(env, 'DECEPTION_TIMING', true),
    limits: {
      // Single-record size and async backpressure limits
      maxBodyBytes: 65_536,
      maxUaLen: 512,
      maxPathLen: 1024,
      maxMcpArgBytes: 16_384,
      maxMcpDepth: 8,
      maxJsonlLineBytes: 16_384,
      maxLogQueueBytes: 4 * 1024 * 1024,
      maxAlertBytes: 4_096,
      maxDashboardPageSize: 100,
      maxDashboardResponseBytes: 512 * 1024,
      // Disk caps
      eventsMaxBytes: 150 * 1024 * 1024,
      alertsMaxBytes: 10 * 1024 * 1024,
      alertsMaxShards: 2,
      captureMaxBytes: 500 * 1024 * 1024,
      captureTtlDays: 7,
      archivesMaxBytes: 200 * 1024 * 1024,
      archivesMaxCount: 2,
      // Memory targets & degradation policy (targets pending benchmark validation)
      rssTargetMb: 150,
      v8OldSpaceMb: 256,
      containerMemLimitMb: 384,
      containerMemSwapMb: 512,
      degradationOrder: ['pause_capture', 'throttle_nonessential_stats', 'drop_low_priority_logs'],
    },
  });
}
