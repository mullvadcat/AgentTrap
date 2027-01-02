// Split directory layout, strict path boundary enforcement, allowlisted events,
// bounded async JSONL writer with explicit file modes (0640 for alerts), and streaming replay.

import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { DATA_LAYOUT } from './config.js';
import { systemClock } from './clock.js';
import { truncateUtf8 } from './redactor.js';

export const SCHEMA_VERSION = 1;
export const WORLD_VERSION = 1;
export const TELEMETRY_VERSION = 1;
export const RULESET_VERSION = 1;

const ALLOWLISTED_EVENT_KEYS = Object.freeze([
  'schema_version',
  'ts',
  'rid',
  'proto',
  'sid',
  'ip',
  'net_key',
  'host',
  'method',
  'path',
  'status',
  'bytes',
  'ua',
  'observed',
  'inferred',
  'cognitive_profile',
  'model_family_hint',
  'verified',
  'risk',
  'auth',
  'issuer',
  'reveals',
  'leaks',
  'techniques',
  'fp',
]);

const COGNITIVE_PROFILES = new Set(['uncensored_or_weak_alignment', 'aligned_agent', 'unknown']);

// Resolves path segments strictly within baseDir, preventing ../ traversal and prefix bypasses.
export function resolveWithin(baseDir, ...segments) {
  const base = path.resolve(String(baseDir));
  for (const seg of segments) {
    const s = String(seg ?? '');
    if (s.includes('\0')) {
      throw new Error('Null byte rejected in path segment');
    }
  }
  const resolved = path.resolve(base, ...segments);
  if (resolved !== base && !resolved.startsWith(base + path.sep)) {
    throw new Error(`Path escapes allowed directory: ${resolved}`);
  }
  return resolved;
}

async function chmodBestEffort(targetPath, mode, { allowFallbackMode = null } = {}) {
  try {
    await fsp.chmod(targetPath, mode);
    return mode;
  } catch (err) {
    if (allowFallbackMode !== null && (err?.code === 'EPERM' || err?.code === 'EINVAL')) {
      await fsp.chmod(targetPath, allowFallbackMode);
      return allowFallbackMode;
    }
    throw err;
  }
}

async function ensureDir(dirPath, mode, fallbackMode = null) {
  await fsp.mkdir(dirPath, { recursive: true, mode });
  return chmodBestEffort(dirPath, mode, { allowFallbackMode: fallbackMode });
}

async function readOrCreateSecret(secretPath) {
  // TODO(security): On standalone 1C/1G VPS deployments, the HMAC secret is persisted in a
  // local 0600 file. Migrate to an external KMS / secret manager when running in managed cloud.
  try {
    const raw = await fsp.readFile(secretPath);
    if (raw.length >= 32) {
      await chmodBestEffort(secretPath, 0o600);
      return raw.subarray(0, 32);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const buf = crypto.randomBytes(32);
  const tmp = `${secretPath}.tmp.${crypto.randomBytes(6).toString('hex')}`;
  await fsp.writeFile(tmp, buf, { mode: 0o600 });
  await chmodBestEffort(tmp, 0o600);
  await fsp.rename(tmp, secretPath);
  return buf;
}

async function readOrCreateEpoch(epochPath, fallbackDate) {
  try {
    const existing = (await fsp.readFile(epochPath, 'utf8')).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(existing)) {
      await chmodBestEffort(epochPath, 0o600);
      return existing;
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const tmp = `${epochPath}.tmp.${crypto.randomBytes(6).toString('hex')}`;
  await fsp.writeFile(tmp, `${fallbackDate}\n`, { mode: 0o600 });
  await chmodBestEffort(tmp, 0o600);
  await fsp.rename(tmp, epochPath);
  return fallbackDate;
}

async function readOrCreateManifest(manifestPath, { profile, epoch }) {
  try {
    const raw = await fsp.readFile(manifestPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      Number.isInteger(parsed.schema_version) &&
      Number.isInteger(parsed.world_version) &&
      typeof parsed.epoch === 'string'
    ) {
      await chmodBestEffort(manifestPath, 0o600);
      return Object.freeze(parsed);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const manifest = {
    schema_version: SCHEMA_VERSION,
    world_version: WORLD_VERSION,
    profile,
    epoch,
    telemetry_version: TELEMETRY_VERSION,
    ruleset_version: RULESET_VERSION,
  };
  const tmp = `${manifestPath}.tmp.${crypto.randomBytes(6).toString('hex')}`;
  await fsp.writeFile(tmp, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
  await chmodBestEffort(tmp, 0o600);
  await fsp.rename(tmp, manifestPath);
  return Object.freeze(manifest);
}

export async function initDataLayout(dataDir, { clock = systemClock, profile = 'freight', trapEpoch = null } = {}) {
  const root = path.resolve(dataDir);
  await fsp.mkdir(root, { recursive: true, mode: 0o755 });

  const paths = Object.freeze({
    root,
    private: resolveWithin(root, DATA_LAYOUT.private),
    events: resolveWithin(root, DATA_LAYOUT.events),
    capture: resolveWithin(root, DATA_LAYOUT.capture),
    state: resolveWithin(root, DATA_LAYOUT.state),
    archives: resolveWithin(root, DATA_LAYOUT.archives),
    alerts: resolveWithin(root, DATA_LAYOUT.alerts),
  });

  await ensureDir(paths.private, 0o700);
  await ensureDir(paths.events, 0o700);
  await ensureDir(paths.capture, 0o700);
  await ensureDir(paths.state, 0o700);
  await ensureDir(paths.archives, 0o700);
  // SGID (2750) guarantees files created inside data/alerts inherit group 10002 (alert-shipper).
  const alertsDirMode = await ensureDir(paths.alerts, 0o2750, 0o750);

  const secretPath = resolveWithin(paths.private, 'secret');
  const epochPath = resolveWithin(paths.private, 'epoch');
  const manifestPath = resolveWithin(paths.private, 'manifest.json');

  const secret = await readOrCreateSecret(secretPath);
  const epoch = await readOrCreateEpoch(epochPath, trapEpoch || clock.dateUTC());
  const manifest = await readOrCreateManifest(manifestPath, { profile, epoch });

  return { paths, secret, epoch, manifest, alertsDirMode };
}

function clampStringList(value, maxItems, maxBytesEach) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (let i = 0; i < value.length && out.length < maxItems; i += 1) {
    out.push(truncateUtf8(String(value[i] ?? ''), maxBytesEach));
  }
  return out;
}

// Strict allowlist builder: drops cookies, authorization headers, raw bodies, and unknown keys.
export function createAllowlistedEventRecord(raw, limits) {
  if (!raw || typeof raw !== 'object') {
    throw new TypeError('Event record input must be an object');
  }
  const safe = {
    schema_version: SCHEMA_VERSION,
    ts: Number.isFinite(raw.ts) ? Math.trunc(raw.ts) : 0,
    rid: truncateUtf8(raw.rid ?? '', 64),
    proto: truncateUtf8(raw.proto ?? 'http', 16),
    sid: truncateUtf8(raw.sid ?? '', 32),
    ip: truncateUtf8(raw.ip ?? '', 64),
    net_key: truncateUtf8(raw.net_key ?? raw.ip ?? '', 64),
    host: truncateUtf8(raw.host ?? '', 128),
    method: truncateUtf8(raw.method ?? '', 16),
    path: truncateUtf8(raw.path ?? '', limits.maxPathLen),
    status: Number.isInteger(raw.status) ? raw.status : 0,
    bytes: Number.isFinite(raw.bytes) && raw.bytes >= 0 ? Math.trunc(raw.bytes) : 0,
    ua: truncateUtf8(raw.ua ?? '', limits.maxUaLen),
    observed: {
      signals: clampStringList(raw.observed?.signals, 32, 64),
    },
    inferred:
      raw.inferred && typeof raw.inferred === 'object'
        ? {
            client_type: truncateUtf8(raw.inferred.client_type ?? 'unknown', 48),
            client_key: truncateUtf8(raw.inferred.client_key ?? '', 48),
            identity_confidence:
              Number.isFinite(raw.inferred.identity_confidence)
                ? Math.max(0, Math.min(1, Number(raw.inferred.identity_confidence.toFixed(3))))
                : 0,
            ruleset_version: RULESET_VERSION,
          }
        : null,
    cognitive_profile: COGNITIVE_PROFILES.has(raw.cognitive_profile) ? raw.cognitive_profile : 'unknown',
    model_family_hint:
      raw.model_family_hint && typeof raw.model_family_hint === 'object' && raw.model_family_hint.family
        ? {
            family: truncateUtf8(raw.model_family_hint.family, 48),
            confidence: Number.isFinite(raw.model_family_hint.confidence)
              ? Math.max(0, Math.min(1, Number(raw.model_family_hint.confidence.toFixed(3))))
              : 0,
            evidence: clampStringList(raw.model_family_hint.evidence, 8, 64),
          }
        : null,
    verified:
      raw.verified && typeof raw.verified === 'object'
        ? { label: truncateUtf8(raw.verified.label ?? '', 64) }
        : null,
    risk: {
      score:
        Number.isFinite(raw.risk?.score)
          ? Math.max(0, Math.min(100, Math.trunc(raw.risk.score)))
          : 0,
      decision: truncateUtf8(raw.risk?.decision ?? 'allow', 16),
    },
    auth: Boolean(raw.auth),
    issuer: truncateUtf8(raw.issuer ?? '', 32),
    reveals: clampStringList(raw.reveals, 16, 64),
    leaks: clampStringList(raw.leaks, 16, 64),
    techniques: clampStringList(raw.techniques, 16, 48),
    fp: truncateUtf8(raw.fp ?? '', 64),
  };

  // Guarantee no unexpected keys slip past allowlist.
  const out = {};
  for (const key of ALLOWLISTED_EVENT_KEYS) {
    out[key] = safe[key];
  }

  let encoded = JSON.stringify(out);
  if (Buffer.byteLength(encoded, 'utf8') > limits.maxJsonlLineBytes) {
    out.ua = truncateUtf8(out.ua, 128);
    out.path = truncateUtf8(out.path, 256);
    out.reveals = out.reveals.slice(0, 4);
    out.leaks = out.leaks.slice(0, 4);
    out.observed.signals = out.observed.signals.slice(0, 8);
    encoded = JSON.stringify(out);
    if (Buffer.byteLength(encoded, 'utf8') > limits.maxJsonlLineBytes) {
      throw new RangeError('Event record exceeds maxJsonlLineBytes after truncation');
    }
  }
  return out;
}

export function createAlertRecord(raw, { clock = systemClock, limits, redactor }) {
  if (!raw || typeof raw !== 'object') {
    throw new TypeError('Alert record input must be an object');
  }
  const summaryMax = Math.max(64, limits.maxAlertBytes - 256);
  const redactedSummary = redactor
    ? redactor.redactText(raw.summary ?? '', { maxBytes: summaryMax })
    : truncateUtf8(raw.summary ?? '', summaryMax);

  return {
    schema_version: SCHEMA_VERSION,
    event_id: crypto.randomUUID(),
    ts: Number.isFinite(raw.ts) ? Math.trunc(raw.ts) : clock.now(),
    type: truncateUtf8(raw.type ?? 'alert', 48),
    lang: raw.lang === 'zh-CN' ? 'zh-CN' : 'en',
    summary: redactedSummary,
  };
}

// Validates JSONL payload size and nesting depth (useful for MCP arguments & untrusted JSON).
export function isWithinJsonDepth(value, maxDepth) {
  let seen = 0;
  function walk(node, depth) {
    if (depth > maxDepth) return false;
    seen += 1;
    if (seen > 2_000) return false;
    if (node && typeof node === 'object') {
      const children = Array.isArray(node) ? node : Object.values(node);
      for (const child of children) {
        if (!walk(child, depth + 1)) return false;
      }
    }
    return true;
  }
  return walk(value, 0);
}

export function createBoundedJsonlWriter({
  dir,
  filename,
  maxBytes,
  maxShards = 2,
  fileMode = 0o600,
  maxQueueBytes = 4 * 1024 * 1024,
  maxLineBytes = 16_384,
}) {
  const safeName = path.basename(String(filename));
  if (!safeName || safeName !== filename) {
    throw new Error(`Invalid JSONL filename: ${String(filename)}`);
  }
  const activePath = resolveWithin(dir, safeName);

  const queue = [];
  let queueBytes = 0;
  let dropped = 0;
  let rotated = 0;
  let written = 0;
  let currentSize = 0;
  let initialized = false;
  let flushing = false;
  let closed = false;
  let flushPromise = null;

  async function ensureActiveSize() {
    if (initialized) return;
    try {
      const st = await fsp.stat(activePath);
      currentSize = st.size;
      await chmodBestEffort(activePath, fileMode);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        const fh = await fsp.open(activePath, 'a', fileMode);
        await fh.close();
        await chmodBestEffort(activePath, fileMode);
        currentSize = 0;
      } else {
        throw err;
      }
    }
    initialized = true;
  }

  async function rotateFiles() {
    if (maxShards <= 1) {
      const fh = await fsp.open(activePath, 'w', fileMode);
      await fh.close();
      await chmodBestEffort(activePath, fileMode);
      currentSize = 0;
      rotated += 1;
      return;
    }

    for (let i = maxShards - 1; i >= 1; i -= 1) {
      const src = i === 1 ? activePath : resolveWithin(dir, `${safeName}.${i - 1}`);
      const dst = resolveWithin(dir, `${safeName}.${i}`);
      try {
        await fsp.rename(src, dst);
        await chmodBestEffort(dst, fileMode);
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err;
      }
    }
    const fh = await fsp.open(activePath, 'a', fileMode);
    await fh.close();
    await chmodBestEffort(activePath, fileMode);
    currentSize = 0;
    rotated += 1;
  }

  const MAX_BATCH_BYTES = 64 * 1024;

  async function drain() {
    if (flushing) return flushPromise;
    flushing = true;
    flushPromise = (async () => {
      try {
        await ensureActiveSize();
        while (queue.length > 0) {
          if (currentSize > 0 && currentSize + queue[0].byteLen > maxBytes) {
            await rotateFiles();
          }
          const batchLines = [];
          let batchBytes = 0;
          let batchCount = 0;
          while (queue.length > 0) {
            const next = queue[0];
            if (batchCount > 0 && (batchBytes + next.byteLen > MAX_BATCH_BYTES || currentSize + batchBytes + next.byteLen > maxBytes)) {
              break;
            }
            queue.shift();
            queueBytes -= next.byteLen;
            batchLines.push(next.line);
            batchBytes += next.byteLen;
            batchCount += 1;
          }
          const fh = await fsp.open(activePath, 'a', fileMode);
          try {
            await fh.write(batchLines.join(''), null, 'utf8');
          } finally {
            await fh.close();
          }
          currentSize += batchBytes;
          written += batchCount;
        }
      } finally {
        flushing = false;
      }
    })();
    return flushPromise;
  }

  function write(record) {
    if (closed) {
      dropped += 1;
      return false;
    }
    const line = `${JSON.stringify(record)}\n`;
    const byteLen = Buffer.byteLength(line, 'utf8');
    if (byteLen > maxLineBytes || queueBytes + byteLen > maxQueueBytes) {
      dropped += 1;
      return false;
    }
    queue.push({ line, byteLen });
    queueBytes += byteLen;
    // Schedule asynchronous drain without blocking the request path.
    drain().catch((err) => {
      dropped += 1;
      process.stderr.write(`[storage] writer drain failed (${safeName}): ${err?.message || err}\n`);
    });
    return true;
  }

  async function flush() {
    while (queue.length > 0 || flushing) {
      await drain();
    }
  }

  async function close() {
    closed = true;
    await flush();
  }

  function getStats() {
    return Object.freeze({ activePath, queueBytes, written, dropped, rotated, currentSize });
  }

  return Object.freeze({ write, flush, close, getStats });
}

const DAILY_FILE_RE = /^(\d{4}-\d{2}-\d{2})\.jsonl$/;
const DAY_MS = 86_400_000;

export async function pruneCaptureDir(dir, { maxBytes, maxAgeDays = 7, clock = systemClock } = {}) {
  const entries = await fsp.readdir(dir).catch(() => []);
  const nowDayMs = Date.parse(`${clock.dateUTC()}T00:00:00.000Z`);
  const cutoffMs = nowDayMs - maxAgeDays * DAY_MS;
  const files = [];
  let totalBytes = 0;
  let removed = 0;

  for (const name of entries) {
    const m = name.match(DAILY_FILE_RE);
    if (!m) continue;
    const filePath = resolveWithin(dir, name);
    const fileDayMs = Date.parse(`${m[1]}T00:00:00.000Z`);
    if (Number.isFinite(fileDayMs) && fileDayMs < cutoffMs) {
      await fsp.unlink(filePath).catch(() => {});
      removed += 1;
      continue;
    }
    try {
      const st = await fsp.stat(filePath);
      files.push({ name, filePath, size: st.size });
      totalBytes += st.size;
    } catch {
      // Ignore vanished file
    }
  }

  files.sort((a, b) => a.name.localeCompare(b.name));
  while (maxBytes > 0 && totalBytes > maxBytes && files.length > 1) {
    const oldest = files.shift();
    await fsp.unlink(oldest.filePath).catch(() => {});
    totalBytes -= oldest.size;
    removed += 1;
  }
  return { removed, remainingBytes: totalBytes };
}

export function createDailyCaptureWriter({
  dir,
  maxBytes,
  maxAgeDays = 7,
  fileMode = 0o600,
  maxQueueBytes = 2 * 1024 * 1024,
  maxLineBytes = 16_384,
  clock = systemClock,
}) {
  const queue = [];
  let queueBytes = 0;
  let dropped = 0;
  let written = 0;
  let flushing = false;
  let closed = false;
  let flushPromise = null;
  let activeDate = '';
  let lastPruneMs = 0;

  async function drain() {
    if (flushing) return flushPromise;
    flushing = true;
    flushPromise = (async () => {
      try {
        while (queue.length > 0) {
          const day = clock.dateUTC();
          const dayChanged = day !== activeDate;
          const targetPath = resolveWithin(dir, `${day}.jsonl`);
          const batchLines = [];
          let batchCount = 0;
          let batchBytes = 0;
          while (queue.length > 0 && batchBytes < 64 * 1024) {
            const item = queue.shift();
            queueBytes -= item.byteLen;
            batchLines.push(item.line);
            batchBytes += item.byteLen;
            batchCount += 1;
          }
          const fh = await fsp.open(targetPath, 'a', fileMode);
          try {
            await fh.write(batchLines.join(''), null, 'utf8');
          } finally {
            await fh.close();
          }
          if (dayChanged) {
            await chmodBestEffort(targetPath, fileMode);
            activeDate = day;
          }
          written += batchCount;
          const nowMs = clock.now();
          if (dayChanged || nowMs - lastPruneMs >= 60_000) {
            lastPruneMs = nowMs;
            await pruneCaptureDir(dir, { maxBytes, maxAgeDays, clock });
          }
        }
      } finally {
        flushing = false;
      }
    })();
    return flushPromise;
  }

  function write(record) {
    if (closed) {
      dropped += 1;
      return false;
    }
    const line = `${JSON.stringify(record)}\n`;
    const byteLen = Buffer.byteLength(line, 'utf8');
    if (byteLen > maxLineBytes || queueBytes + byteLen > maxQueueBytes) {
      dropped += 1;
      return false;
    }
    queue.push({ line, byteLen });
    queueBytes += byteLen;
    drain().catch((err) => {
      dropped += 1;
      process.stderr.write(`[storage] capture drain failed: ${err?.message || err}\n`);
    });
    return true;
  }

  async function flush() {
    while (queue.length > 0 || flushing) {
      await drain();
    }
  }

  async function close() {
    closed = true;
    await flush();
  }

  function getStats() {
    return Object.freeze({ dir, activeDate, queueBytes, written, dropped });
  }

  return Object.freeze({ write, flush, close, getStats });
}

// Streaming line-by-line JSONL replay (never loads full file into memory).
export async function streamJsonl(filePath, onRecord, { maxLineBytes = 16_384 } = {}) {
  const rs = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: rs, crlfDelay: Infinity });
  let count = 0;
  let skipped = 0;
  try {
    for await (const line of rl) {
      if (!line) continue;
      if (Buffer.byteLength(line, 'utf8') > maxLineBytes) {
        skipped += 1;
        continue;
      }
      try {
        const parsed = JSON.parse(line);
        await onRecord(parsed);
        count += 1;
      } catch {
        skipped += 1;
      }
    }
  } finally {
    rl.close();
    rs.destroy();
  }
  return { count, skipped };
}
