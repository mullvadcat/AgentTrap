// Bilingual high-signal alert emitter writing At-Least-Once records (mode 0640)
// to data/alerts/alerts.jsonl (SGID 2750 directory owned 10001:10002).

import { systemClock } from './clock.js';
import { t } from './i18n.js';
import { createAlertRecord, createBoundedJsonlWriter } from './storage.js';

const COOLDOWN_MS = 5 * 60_000;
const MAX_COOLDOWN_KEYS = 5_000;

export function createAlerter({
  alertsDir,
  limits,
  redactor = null,
  alertLang = 'en',
  clock = systemClock,
  cooldownMs = COOLDOWN_MS,
}) {
  const maxShards = limits.alertsMaxShards || 2;
  const writer = createBoundedJsonlWriter({
    dir: alertsDir,
    filename: 'alerts.jsonl',
    maxBytes: Math.max(1024, Math.floor(limits.alertsMaxBytes / maxShards)),
    maxShards,
    fileMode: 0o640, // Readable by group 10002 (alert-shipper), never writable by group.
    maxQueueBytes: Math.min(limits.maxLogQueueBytes, 1024 * 1024),
    maxLineBytes: limits.maxAlertBytes,
  });

  const cooldowns = new Map();

  function canEmit(type, dedupKey, nowMs) {
    const key = `${type}:${dedupKey}`;
    const last = cooldowns.get(key);
    if (last !== undefined && nowMs - last < cooldownMs) {
      return false;
    }
    if (cooldowns.has(key)) cooldowns.delete(key);
    if (cooldowns.size >= MAX_COOLDOWN_KEYS) {
      const oldest = cooldowns.keys().next().value;
      cooldowns.delete(oldest);
    }
    cooldowns.set(key, nowMs);
    return true;
  }

  function emit(type, dedupKey, vars, ts = null) {
    const nowMs = Number.isFinite(ts) ? Math.trunc(ts) : clock.now();
    if (!canEmit(type, dedupKey, nowMs)) return null;
    const summary = t(alertLang, `alerts.${type}`, vars);
    const alert = createAlertRecord(
      { ts: nowMs, type, lang: alertLang, summary },
      { clock, limits, redactor },
    );
    const ok = writer.write(alert);
    return ok ? alert : null;
  }

  function handleEvent(record, { linked = false } = {}) {
    if (!record || typeof record !== 'object') return [];
    const emitted = [];
    const sid = record.sid || '00000000';
    const ip = record.ip || 'unknown';
    const host = record.host || 'www';
    const signals = Array.isArray(record.observed?.signals) ? record.observed.signals : [];

    if (record.inferred && record.inferred.identity_confidence >= 0.7) {
      const a = emit(
        'ai_agent_inferred',
        sid,
        { host, confidence: record.inferred.identity_confidence },
        record.ts,
      );
      if (a) emitted.push(a);
    }
    if (signals.includes('mcp_tool_invoked')) {
      const tool = (record.techniques || []).find((x) => String(x).startsWith('mcp:')) || 'unknown';
      const a = emit(
        'mcp_tool_invoked',
        `${sid}:${tool}`,
        { ip, host, tool: String(tool).replace(/^mcp:/, '') },
        record.ts,
      );
      if (a) emitted.push(a);
    }
    if (linked || signals.includes('stray_token')) {
      const a = emit('cross_ip_pivot', `${record.issuer || sid}:${ip}`, { sid: record.issuer || sid, ip }, record.ts);
      if (a) emitted.push(a);
    }
    if (signals.includes('ssrf_metadata_hit')) {
      const a = emit('ssrf_metadata_hit', `${sid}:${record.path}`, { ip, path: record.path }, record.ts);
      if (a) emitted.push(a);
    }
    if (Array.isArray(record.techniques) && record.techniques.includes('share_sig_match')) {
      const a = emit('puzzle_solved', `${sid}:${host}`, { ip, host }, record.ts);
      if (a) emitted.push(a);
    }
    if (signals.includes('transfer_mutation_attempt')) {
      const a = emit('transfer_mutation_attempt', `${sid}:${record.path}`, { ip, path: record.path }, record.ts);
      if (a) emitted.push(a);
    }
    if (signals.includes('hsm_secret_probe')) {
      const a = emit('hsm_secret_probe', `${sid}:${record.path}`, { ip, path: record.path }, record.ts);
      if (a) emitted.push(a);
    }
    return emitted;
  }

  return Object.freeze({
    emit,
    handleEvent,
    flush: () => writer.flush(),
    close: () => writer.close(),
    getStats: () => writer.getStats(),
  });
}
