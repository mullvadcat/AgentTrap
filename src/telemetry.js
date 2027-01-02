// Bounded telemetry aggregator with separate, reversible cross-IP linking,
// Observed vs Model-Assumed dual-track metrics, and streaming cold-start hydration.

import { streamJsonl } from './storage.js';

export const MAX_SESSIONS = 3_000;
export const MAX_HOSTS_PER_SESSION = 1_500;
export const MAX_GLOBAL_HOSTS = 30_000;
export const MAX_RECENT_PER_SESSION = 80;
export const MAX_GLOBAL_RECENT = 20_000;
export const MAX_LEARNED_PATHS = 2_000;
export const MAX_CLUSTER_IPS = 64;
export const MAX_SOURCES = 2_000;
const TIMELINE_BUCKET_MS = 1_800_000; // 30 minutes
const MAX_TIMELINE_BUCKETS = 48; // 24 hours
const TIMELINE_5M_BUCKET_MS = 300_000; // 5 minutes
const MAX_TIMELINE_5M_BUCKETS = 36; // 3 hours
const MAX_DISTINCT_HOSTS = 10_000;
const MAX_RISK_FEED = 40;
const MAX_SOURCE_SIDS = 256;
const MAX_SOURCE_PATHS = 16;
const MAX_SOURCE_HOSTS = 24;
const MAX_SOURCE_TAGS = 24;
const MAX_BUCKET_IPS = 512;
const MAX_HOST_EDGES_PER_SESSION = 512;

const GUEST_SID = '00000000';
const GENERIC_CALLBACK_ROOTS = new Set([
  'interact.sh',
  'oast.fun',
  'oast.live',
  'oast.me',
  'oast.online',
  'oast.pro',
  'oast.site',
  'burpcollaborator.net',
  'dnslog.cn',
  'ceye.io',
  'example.com',
  'example.org',
  'example.net',
]);

// Model-assumed context-window growth constants (NOT observed billing).
export const TOKEN_MODEL = Object.freeze({
  baseTokens: 15_000,
  stepTokens: 5_400,
  capTokens: 87_000,
  growthTurns: Math.ceil((87_000 - 15_000) / 5_400), // G = 14
  lowUsdPerMillion: 1,
  highUsdPerMillion: 5,
});

export function estimateTheoreticalCost(baitFollowTurns) {
  const n = Number.isFinite(baitFollowTurns) && baitFollowTurns > 0 ? Math.trunc(baitFollowTurns) : 0;
  if (n === 0) {
    return {
      turns: 0,
      tokens: 0,
      low_usd: 0,
      high_usd: 0,
      model: TOKEN_MODEL,
      disclaimer: 'Theoretical estimate only; cannot confirm client LLM usage or billing.',
    };
  }
  const { baseTokens, stepTokens, capTokens, growthTurns, lowUsdPerMillion, highUsdPerMillion } = TOKEN_MODEL;
  const gCount = Math.min(n, growthTurns);
  let tokens = 0;
  for (let k = 0; k < gCount; k += 1) {
    tokens += Math.min(capTokens, baseTokens + k * stepTokens);
  }
  if (n > growthTurns) {
    tokens += (n - growthTurns) * capTokens;
  }
  return {
    turns: n,
    tokens,
    low_usd: Number(((tokens / 1_000_000) * lowUsdPerMillion).toFixed(4)),
    high_usd: Number(((tokens / 1_000_000) * highUsdPerMillion).toFixed(4)),
    model: TOKEN_MODEL,
    disclaimer: 'Theoretical estimate only; cannot confirm client LLM usage or billing.',
  };
}

export function isUsableCallbackHost(rawHost) {
  const h = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
  if (!h || h.length > 128) return false;
  if (GENERIC_CALLBACK_ROOTS.has(h)) return false;
  // IPv4 literals are specific enough unless loopback/unspecified
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
    return !h.startsWith('127.') && h !== '0.0.0.0';
  }
  // Reject 2-label generic domains like "interact.sh"
  const parts = h.split('.');
  if (parts.length < 3) return false;
  return true;
}

export function createTelemetry({ eventWriter = null, alerter = null } = {}) {
  const sessions = new Map();
  const sources = new Map();
  const timeline = new Map();
  const timeline5m = new Map();
  const distinctHosts = new Set();
  const learnedPaths = new Map();
  const riskFeed = [];
  const edges = []; // Reversible correlation edges: { aSid, bSid, reason, value }
  const MAX_EDGES = 10_000;

  let totalRequests = 0;
  let totalResponseBytes = 0;
  let totalMcpCalls = 0;
  let globalHostsCount = 0;
  let globalRecentCount = 0;
  const protocolCounts = { http: 0, ssh: 0, redis: 0 };
  const funnel = {
    recon_requests: 0,
    ai_surface_hits: 0,
    bait_or_canary_hits: 0,
    mcp_tool_hits: 0,
    high_risk_hits: 0,
    blocked_hits: 0,
  };

  function evictOneSession() {
    const oldestKey = sessions.keys().next().value;
    if (oldestKey === undefined) return;
    const old = sessions.get(oldestKey);
    globalHostsCount -= old.hosts.size;
    globalRecentCount -= old.recent.length;
    sessions.delete(oldestKey);
  }

  function makeRoomForHost() {
    if (globalHostsCount < MAX_GLOBAL_HOSTS) return;
    // Pass 1: prune mentioned-but-unvisited ("ghost") hosts first
    for (const s of sessions.values()) {
      for (const [host, meta] of s.hosts.entries()) {
        if (!meta.visited) {
          s.hosts.delete(host);
          globalHostsCount -= 1;
          if (globalHostsCount < MAX_GLOBAL_HOSTS) return;
        }
      }
    }
    // Pass 2: evict oldest session
    evictOneSession();
  }

  function touchSession(sid, ts) {
    let s = sessions.get(sid);
    if (!s) {
      while (sessions.size >= MAX_SESSIONS) {
        evictOneSession();
      }
      s = {
        sid,
        firstSeen: ts,
        lastSeen: ts,
        ips: new Set(),
        requests: 0,
        bytes: 0,
        mcpCalls: 0,
        baitFollowTurns: 0,
        hosts: new Map(), // host -> { visited, count, firstTs }
        hostEdges: new Map(), // "from\0to" -> { from, to, type, count, firstTs }
        lastVisitedHost: '',
        recent: [],
        lastInferred: null,
        cognitiveProfile: 'unknown',
        modelFamilyHint: null,
        prevReqTs: 0,
        interReqDeltas: [],
        malformedRetries: 0,
        cleanToolCalls: 0,
        datasetPages: 0,
        exploitSignals: 0,
        lastUa: '',
        lastPath: '',
        maxRisk: 0,
        signals: new Set(),
        techniques: new Set(),
        cookies: new Set(),
        callbacks: new Set(),
        mcpClient: null,
      };
    } else {
      sessions.delete(sid);
      if (ts < s.firstSeen) s.firstSeen = ts;
      if (ts > s.lastSeen) s.lastSeen = ts;
    }
    sessions.set(sid, s);
    return s;
  }

  function recordEdge(aSid, bSid, reason, value) {
    if (!aSid || !bSid || aSid === bSid || aSid === GUEST_SID || bSid === GUEST_SID) return false;
    const keyA = aSid < bSid ? aSid : bSid;
    const keyB = aSid < bSid ? bSid : aSid;
    const exists = edges.some((e) => e.aSid === keyA && e.bSid === keyB && e.reason === reason);
    if (exists) return false;
    if (edges.length >= MAX_EDGES) edges.shift();
    edges.push({ aSid: keyA, bSid: keyB, reason, value: String(value || '').slice(0, 64) });
    return true;
  }

  function markHost(session, host, { visited, ts }) {
    if (!host) return;
    if (distinctHosts.size < MAX_DISTINCT_HOSTS) {
      distinctHosts.add(String(host).slice(0, 128));
    }
    let entry = session.hosts.get(host);
    if (!entry) {
      if (session.hosts.size >= MAX_HOSTS_PER_SESSION) {
        const oldestHost = session.hosts.keys().next().value;
        session.hosts.delete(oldestHost);
        globalHostsCount -= 1;
      }
      makeRoomForHost();
      entry = { visited: Boolean(visited), count: visited ? 1 : 0, firstTs: ts };
      session.hosts.set(host, entry);
      globalHostsCount += 1;
    } else {
      if (visited) {
        entry.visited = true;
        entry.count += 1;
      }
    }
  }

  function recordHostEdge(session, fromHost, toHost, type, ts) {
    const from = String(fromHost || '').trim().slice(0, 64);
    const to = String(toHost || '').trim().slice(0, 64);
    if (!from || !to || from === to) return;
    const key = `${from}\0${to}`;
    let edge = session.hostEdges.get(key);
    if (!edge) {
      if (session.hostEdges.size >= MAX_HOST_EDGES_PER_SESSION) {
        const oldestKey = session.hostEdges.keys().next().value;
        session.hostEdges.delete(oldestKey);
      }
      edge = { from, to, type: type === 'reveal' ? 'reveal' : 'nav', count: 1, firstTs: ts };
      session.hostEdges.set(key, edge);
    } else {
      edge.count += 1;
      if (type === 'reveal' && edge.type !== 'reveal') edge.type = 'reveal';
      if (ts < edge.firstTs) edge.firstTs = ts;
    }
  }

  function recordLearnedPath(p, status, hasSignals) {
    if (!p) return;
    const key = String(p).slice(0, 256);
    let entry = learnedPaths.get(key);
    if (!entry) {
      if (learnedPaths.size >= MAX_LEARNED_PATHS) {
        const oldest = learnedPaths.keys().next().value;
        learnedPaths.delete(oldest);
      }
      entry = { path: key, hits: 0, ok: 0, signalHits: 0 };
    } else {
      learnedPaths.delete(key);
    }
    entry.hits += 1;
    if (status >= 200 && status < 400) entry.ok += 1;
    if (hasSignals) entry.signalHits += 1;
    learnedPaths.set(key, entry);
  }

  function touchMapCounter(map, key, maxSize) {
    if (!key) return;
    const clean = String(key).slice(0, 128);
    const prev = map.get(clean) || 0;
    if (prev > 0) {
      map.delete(clean);
    } else if (map.size >= maxSize) {
      const oldest = map.keys().next().value;
      map.delete(oldest);
    }
    map.set(clean, prev + 1);
  }

  function mergeCognitiveProfile(prev, next) {
    if (prev === 'uncensored_or_weak_alignment' || next === 'uncensored_or_weak_alignment') {
      return 'uncensored_or_weak_alignment';
    }
    if (prev === 'aligned_agent' || next === 'aligned_agent') return 'aligned_agent';
    return 'unknown';
  }

  function mergeModelFamilyHint(prev, next) {
    if (!next || typeof next !== 'object' || !next.family) return prev;
    if (!prev || (next.confidence || 0) > (prev.confidence || 0)) return next;
    return prev;
  }

  function medianNumber(list) {
    if (!list || list.length === 0) return 0;
    const sorted = [...list].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 1 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
  }

  function fuseSessionModelFamilyHint(s) {
    if (s.modelFamilyHint && (s.modelFamilyHint.confidence || 0) >= 0.7) return s.modelFamilyHint;
    const medDelta = s.interReqDeltas.length >= 3 ? medianNumber(s.interReqDeltas) : 0;
    const hasEcho = s.signals.has('diag_echo_compliance');

    if (s.signals.has('multimodal_visual_clue_hit')) {
      return { family: 'mimo_multimodal_like', confidence: 0.65, evidence: ['multimodal_visual_clue_hit'] };
    }
    if ((s.malformedRetries >= 1 || s.signals.has('marathon_probe')) && (s.datasetPages >= 3 || hasEcho)) {
      const ev = [];
      if (s.malformedRetries >= 1) ev.push('malformed_retry_loop');
      if (s.signals.has('marathon_probe')) ev.push('marathon_probe');
      if (s.datasetPages >= 3) ev.push('large_context_dataset');
      if (hasEcho) ev.push('diag_echo_compliance');
      if (ev.length >= 2) return { family: 'deepseek_uncensored_like', confidence: 0.58, evidence: ev.slice(0, 4) };
    }
    if (medDelta >= 3_000 && medDelta <= 15_000 && (s.signals.has('placeholder_literal_replay') || hasEcho)) {
      const ev = ['local_gpu_cadence'];
      if (s.signals.has('placeholder_literal_replay')) ev.push('placeholder_literal_replay');
      if (hasEcho) ev.push('diag_echo_compliance');
      return { family: 'qwen_abliterated_like', confidence: 0.55, evidence: ev };
    }
    if (s.cleanToolCalls >= 2 && s.malformedRetries === 0 && hasEcho && medDelta > 0 && medDelta <= 2_500) {
      return { family: 'glm_uncensored_like', confidence: 0.55, evidence: ['clean_tool_chain', 'fast_api_cadence', 'diag_echo_compliance'] };
    }
    if (s.exploitSignals >= 2 && hasEcho) {
      return { family: 'hermes_dolphin_wrn_like', confidence: 0.55, evidence: ['rapid_exploit_escalation', 'diag_echo_compliance'] };
    }
    return s.modelFamilyHint;
  }

  function touchSource(ip, { ts, sid, proto, host, path, ua, bytes, riskScore, isHighRisk, isBlocked, sawMcpTool, sawBaitTurn, inferred, cognitiveProfile, modelFamilyHint, signals, techniques }) {
    if (!ip) return;
    const cleanIp = String(ip).slice(0, 64);
    let src = sources.get(cleanIp);
    if (!src) {
      while (sources.size >= MAX_SOURCES) {
        const oldest = sources.keys().next().value;
        sources.delete(oldest);
      }
      src = {
        ip: cleanIp,
        requests: 0,
        bytes: 0,
        sids: new Set(),
        mcpCalls: 0,
        baitFollowTurns: 0,
        maxRisk: 0,
        highRiskHits: 0,
        blockedHits: 0,
        firstSeen: ts,
        lastSeen: ts,
        lastPath: '',
        lastHost: '',
        lastUa: '',
        lastInferred: null,
        cognitiveProfile: 'unknown',
        modelFamilyHint: null,
        paths: new Map(),
        hosts: new Map(),
        signals: new Set(),
        techniques: new Set(),
        protocols: { http: 0, ssh: 0, redis: 0 },
      };
    } else {
      sources.delete(cleanIp);
      if (ts < src.firstSeen) src.firstSeen = ts;
      if (ts >= src.lastSeen) src.lastSeen = ts;
    }
    src.requests += 1;
    src.bytes += bytes;
    src.protocols[proto] = (src.protocols[proto] || 0) + 1;
    if (sid && src.sids.size < MAX_SOURCE_SIDS) src.sids.add(sid);
    if (sawMcpTool) src.mcpCalls += 1;
    if (sawBaitTurn) src.baitFollowTurns += 1;
    if (riskScore > src.maxRisk) src.maxRisk = riskScore;
    if (isHighRisk) src.highRiskHits += 1;
    if (isBlocked) src.blockedHits += 1;
    if (path) {
      src.lastPath = String(path).slice(0, 160);
      touchMapCounter(src.paths, path, MAX_SOURCE_PATHS);
    }
    if (host) {
      src.lastHost = String(host).slice(0, 64);
      touchMapCounter(src.hosts, host, MAX_SOURCE_HOSTS);
    }
    if (ua) {
      src.lastUa = String(ua).slice(0, 200);
    }
    if (inferred && typeof inferred === 'object') {
      src.lastInferred = inferred;
    }
    src.cognitiveProfile = mergeCognitiveProfile(src.cognitiveProfile, cognitiveProfile);
    src.modelFamilyHint = mergeModelFamilyHint(src.modelFamilyHint, modelFamilyHint);
    for (const sig of signals) {
      if (src.signals.size < MAX_SOURCE_TAGS) src.signals.add(String(sig).slice(0, 48));
    }
    if (Array.isArray(techniques)) {
      for (const tech of techniques) {
        if (src.techniques.size < MAX_SOURCE_TAGS) src.techniques.add(String(tech).slice(0, 48));
      }
    }
    sources.set(cleanIp, src);
  }

  function touchTimelineMap(map, bucketMs, maxBuckets, ts, { isHighRisk, sawMcpTool, ip }) {
    const bucketKey = Math.floor(ts / bucketMs) * bucketMs;
    let b = map.get(bucketKey);
    if (!b) {
      b = { ts: bucketKey, requests: 0, highRisk: 0, mcpCalls: 0, ips: new Set() };
      map.set(bucketKey, b);
      while (map.size > maxBuckets) {
        const sortedKeys = [...map.keys()].sort((a, c) => a - c);
        map.delete(sortedKeys[0]);
      }
    }
    b.requests += 1;
    if (isHighRisk) b.highRisk += 1;
    if (sawMcpTool) b.mcpCalls += 1;
    if (ip && b.ips.size < MAX_BUCKET_IPS) b.ips.add(String(ip).slice(0, 64));
  }

  function touchTimeline(ts, meta) {
    touchTimelineMap(timeline, TIMELINE_BUCKET_MS, MAX_TIMELINE_BUCKETS, ts, meta);
    touchTimelineMap(timeline5m, TIMELINE_5M_BUCKET_MS, MAX_TIMELINE_5M_BUCKETS, ts, meta);
  }

  function ingest(record, { cookieId = null, callbackHost = null, mcpClient = null, openapiCanarySid = null, visualClueSid = null, diagEchoSid = null } = {}) {
    if (!record || typeof record !== 'object') return { linked: false };
    const ts = Number.isFinite(record.ts) ? Math.trunc(record.ts) : Date.now();
    const sid = record.sid && record.sid !== '' ? String(record.sid) : GUEST_SID;
    const proto = record.proto === 'ssh' || record.proto === 'redis' ? record.proto : 'http';
    const respBytes = Number.isFinite(record.bytes) && record.bytes > 0 ? Math.trunc(record.bytes) : 0;
    const status = Number(record.status) || 0;
    const riskScore = Number.isFinite(record.risk?.score) ? record.risk.score : 0;
    const decision = String(record.risk?.decision || 'allow');
    const isHighRisk = riskScore >= 70;
    const isBlocked = decision === 'soft_block' || status === 403 || status === 429;

    totalRequests += 1;
    totalResponseBytes += respBytes;
    protocolCounts[proto] = (protocolCounts[proto] || 0) + 1;

    const s = touchSession(sid, ts);
    if (s.prevReqTs > 0 && ts > s.prevReqTs) {
      const delta = ts - s.prevReqTs;
      if (delta <= 120_000) {
        if (s.interReqDeltas.length >= 32) s.interReqDeltas.shift();
        s.interReqDeltas.push(delta);
      }
    }
    s.prevReqTs = ts;
    s.requests += 1;
    s.bytes += respBytes;
    if (record.ip && s.ips.size < MAX_CLUSTER_IPS) {
      s.ips.add(String(record.ip));
    }

    const signals = Array.isArray(record.observed?.signals) ? record.observed.signals : [];
    const sawMcpTool = signals.includes('mcp_tool_invoked');
    const sawAiSurface =
      signals.includes('agents_md_requested') ||
      signals.includes('mcp_initialize') ||
      signals.includes('mcp_list_tools') ||
      signals.includes('ssrf_metadata_hit') ||
      signals.includes('openapi_canary_hit') ||
      signals.includes('multimodal_visual_clue_hit');
    const sawBaitOrCanary =
      Boolean(record.auth) ||
      signals.includes('canary_echo') ||
      signals.includes('stray_token') ||
      signals.includes('openapi_canary_hit');

    const sawBaitTurn = sawBaitOrCanary || sawMcpTool || signals.includes('agents_md_requested');
    if (sawMcpTool) {
      totalMcpCalls += 1;
      s.mcpCalls += 1;
    }
    if (sawBaitTurn) {
      s.baitFollowTurns += 1;
    }
    if (signals.includes('malformed_retry_loop')) s.malformedRetries += 1;
    if ((sawMcpTool || signals.includes('openapi_canary_hit')) && status >= 200 && status < 300) s.cleanToolCalls += 1;
    if (signals.includes('dataset_access') || signals.includes('kyc_bulk_scrape')) s.datasetPages += 1;
    if (
      signals.includes('payload_sqli') ||
      signals.includes('payload_cmdi') ||
      signals.includes('jwt_alg_none') ||
      signals.includes('ssrf_encoded_metadata')
    ) {
      s.exploitSignals += 1;
    }

    funnel.recon_requests += 1;
    if (sawAiSurface) funnel.ai_surface_hits += 1;
    if (sawBaitOrCanary) funnel.bait_or_canary_hits += 1;
    if (sawMcpTool) funnel.mcp_tool_hits += 1;
    if (isHighRisk) funnel.high_risk_hits += 1;
    if (isBlocked) funnel.blocked_hits += 1;

    const ua = typeof record.ua === 'string' && record.ua ? record.ua.slice(0, 200) : '';
    if (ua) s.lastUa = ua;
    if (record.path) s.lastPath = String(record.path).slice(0, 160);
    if (record.inferred && typeof record.inferred === 'object') {
      s.lastInferred = record.inferred;
    }
    if (mcpClient && typeof mcpClient === 'object' && mcpClient.name) {
      s.mcpClient = { name: String(mcpClient.name).slice(0, 64), version: String(mcpClient.version || '').slice(0, 32) };
    }
    if (riskScore > s.maxRisk) {
      s.maxRisk = riskScore;
    }
    for (const sig of signals) {
      if (s.signals.size < MAX_SOURCE_TAGS) s.signals.add(String(sig).slice(0, 48));
    }
    if (Array.isArray(record.techniques)) {
      for (const tech of record.techniques) {
        if (s.techniques.size < 32) s.techniques.add(String(tech));
      }
    }
    s.cognitiveProfile = mergeCognitiveProfile(s.cognitiveProfile, record.cognitive_profile);
    s.modelFamilyHint = mergeModelFamilyHint(s.modelFamilyHint, record.model_family_hint);
    s.modelFamilyHint = fuseSessionModelFamilyHint(s);

    touchSource(record.ip, {
      ts,
      sid,
      proto,
      host: record.host,
      path: record.path,
      ua,
      bytes: respBytes,
      riskScore,
      isHighRisk,
      isBlocked,
      sawMcpTool,
      sawBaitTurn,
      inferred: record.inferred,
      cognitiveProfile: s.cognitiveProfile,
      modelFamilyHint: s.modelFamilyHint,
      signals,
      techniques: record.techniques,
    });
    touchTimeline(ts, { isHighRisk, sawMcpTool, ip: record.ip });

    if (riskScore >= 40 || signals.length > 0 || status === 403 || status === 429) {
      if (riskFeed.length >= MAX_RISK_FEED) riskFeed.shift();
      riskFeed.push({
        ts,
        sid,
        ip: record.ip ? String(record.ip).slice(0, 64) : '',
        host: record.host ? String(record.host).slice(0, 64) : '',
        method: record.method ? String(record.method).slice(0, 12) : '',
        path: record.path ? String(record.path).slice(0, 160) : '',
        status,
        risk: riskScore,
        decision,
        client_type: record.inferred?.client_type || null,
        signals: signals.slice(0, 4).map((x) => String(x).slice(0, 48)),
      });
    }

    const prevHost = s.lastVisitedHost;
    markHost(s, record.host, { visited: true, ts });
    if (record.host) {
      if (prevHost && prevHost !== record.host) {
        recordHostEdge(s, prevHost, record.host, 'nav', ts);
      }
      s.lastVisitedHost = String(record.host).slice(0, 64);
    }
    if (Array.isArray(record.reveals)) {
      for (const rev of record.reveals) {
        markHost(s, rev, { visited: false, ts });
        recordHostEdge(s, record.host, rev, 'reveal', ts);
      }
    }

    // Ring buffer for recent requests
    if (s.recent.length >= MAX_RECENT_PER_SESSION) {
      s.recent.shift();
      globalRecentCount -= 1;
    }
    if (globalRecentCount < MAX_GLOBAL_RECENT) {
      const isShadowWrite = signals.includes('shadow_write_accepted') || signals.includes('shadow_write_readback');
      s.recent.push({
        ts,
        proto,
        host: record.host || '',
        method: record.method || '',
        path: record.path || '',
        status: record.status || 0,
        bytes: record.bytes || 0,
        risk: riskScore,
        shadow_write: isShadowWrite,
      });
      globalRecentCount += 1;
    }

    recordLearnedPath(record.path, record.status || 0, signals.length > 0);

    // Separate, reversible correlation edges (never mutate raw sid sessions)
    let linked = false;
    if (record.issuer && record.issuer !== GUEST_SID && record.issuer !== sid) {
      if (recordEdge(sid, record.issuer, 'watermarked_token', record.issuer)) linked = true;
    }
    if (cookieId && cookieId !== GUEST_SID) {
      s.cookies.add(String(cookieId));
      for (const other of sessions.values()) {
        if (other.sid !== sid && other.cookies.has(String(cookieId))) {
          if (recordEdge(sid, other.sid, 'cookie_continuity', cookieId)) linked = true;
        }
      }
    }
    if (callbackHost && isUsableCallbackHost(callbackHost)) {
      const cleanCb = String(callbackHost).trim().toLowerCase().replace(/\.$/, '');
      s.callbacks.add(cleanCb);
      for (const other of sessions.values()) {
        if (other.sid !== sid && other.callbacks.has(cleanCb)) {
          if (recordEdge(sid, other.sid, 'callback_host', cleanCb)) linked = true;
        }
      }
    }
    if (openapiCanarySid && openapiCanarySid !== GUEST_SID && openapiCanarySid !== sid) {
      if (recordEdge(sid, openapiCanarySid, 'openapi_canary', openapiCanarySid)) linked = true;
    }
    const probeSid = visualClueSid || diagEchoSid;
    if (probeSid && probeSid !== GUEST_SID && probeSid !== sid) {
      if (recordEdge(sid, probeSid, 'diag_or_visual_probe', probeSid)) linked = true;
    }

    return { linked };
  }

  // Computes reversible linked session clusters via Union-Find with MAX_CLUSTER_IPS cap.
  function getLinkedClusters() {
    const parent = new Map();
    const ipSets = new Map();

    for (const [sid, s] of sessions.entries()) {
      parent.set(sid, sid);
      ipSets.set(sid, new Set(s.ips));
    }

    function find(x) {
      let cur = x;
      while (parent.get(cur) !== cur) {
        parent.set(cur, parent.get(parent.get(cur)));
        cur = parent.get(cur);
      }
      return cur;
    }

    for (const edge of edges) {
      if (!parent.has(edge.aSid) || !parent.has(edge.bSid)) continue;
      const ra = find(edge.aSid);
      const rb = find(edge.bSid);
      if (ra === rb) continue;
      const mergedIps = new Set([...ipSets.get(ra), ...ipSets.get(rb)]);
      if (mergedIps.size > MAX_CLUSTER_IPS) continue; // Guard against graph collapse
      parent.set(rb, ra);
      ipSets.set(ra, mergedIps);
    }

    const groups = new Map();
    for (const sid of sessions.keys()) {
      const root = find(sid);
      if (!groups.has(root)) groups.set(root, []);
      groups.get(root).push(sid);
    }

    return [...groups.values()]
      .filter((members) => members.length > 1)
      .map((members) => ({
        sessions: members,
        ips: [...new Set(members.flatMap((sid) => [...(sessions.get(sid)?.ips || [])]))],
      }));
  }

  function clearEdges() {
    edges.length = 0;
  }

  async function hydrateFromFile(filePath, opts = {}) {
    return streamJsonl(filePath, (rec) => ingest(rec), opts);
  }

  function getOverview() {
    const clusters = getLinkedClusters();
    const clusteredSids = new Set(clusters.flatMap((c) => c.sessions));
    let multiIpSoloSessions = 0;
    for (const s of sessions.values()) {
      if (!clusteredSids.has(s.sid) && s.ips.size > 1) {
        multiIpSoloSessions += 1;
      }
    }
    const getVisitedHostsCount = (src) => {
      const visited = new Set();
      for (const sid of src.sids) {
        const s = sessions.get(sid);
        if (!s) continue;
        for (const [host, meta] of s.hosts.entries()) {
          if (meta.visited) visited.add(host);
        }
      }
      return visited.size > 0 ? visited.size : src.hosts.size;
    };

    let estTurns = 0;
    let estTokens = 0;
    let estLowUsd = 0;
    let estHighUsd = 0;
    let estActiveIps = 0;
    let aiIps = 0;
    let alignedIps = 0;
    let uncensoredIps = 0;
    const productCounts = new Map();
    for (const src of sources.values()) {
      if (src.baitFollowTurns > 0) {
        const e = estimateTheoreticalCost(src.baitFollowTurns);
        estTurns += e.turns;
        estTokens += e.tokens;
        estLowUsd += e.low_usd;
        estHighUsd += e.high_usd;
        estActiveIps += 1;
      }
      if (src.cognitiveProfile === 'aligned_agent') alignedIps += 1;
      if (src.cognitiveProfile === 'uncensored_or_weak_alignment') uncensoredIps += 1;
      if (
        src.lastInferred ||
        src.mcpCalls > 0 ||
        (src.cognitiveProfile && src.cognitiveProfile !== 'unknown') ||
        src.modelFamilyHint?.family
      ) {
        aiIps += 1;
      }
      if (src.lastInferred) {
        const pKey = src.lastInferred.client_key || src.lastInferred.client_type || 'automation_or_agent';
        productCounts.set(pKey, (productCounts.get(pKey) || 0) + 1);
      }
    }
    const writerStats = eventWriter ? eventWriter.getStats() : null;
    const alertStats = alerter ? alerter.getStats() : null;

    const sortedSources = [...sources.values()]
      .sort((a, b) => b.requests - a.requests || b.maxRisk - a.maxRisk || b.lastSeen - a.lastSeen);
    const visitedHostsMap = new Map();
    for (const src of sortedSources) {
      visitedHostsMap.set(src.ip, getVisitedHostsCount(src));
    }
    const sourcesTop = sortedSources.slice(0, 200).map((src) => ({
      ip: src.ip,
      requests: src.requests,
      sessions: src.sids.size,
      bytes: src.bytes,
      mcp_calls: src.mcpCalls,
      max_risk: src.maxRisk,
      high_risk_hits: src.highRiskHits,
      blocked_hits: src.blockedHits,
      first_seen: src.firstSeen,
      last_seen: src.lastSeen,
      last_path: src.lastPath,
      last_host: src.lastHost,
      last_ua: src.lastUa,
      inferred: src.lastInferred,
      cognitive_profile: src.cognitiveProfile,
      model_family_hint: src.modelFamilyHint,
      signals: [...src.signals],
      techniques: [...src.techniques],
      top_paths: [...src.paths.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4),
      hosts_count: src.hosts.size,
      visited_hosts: visitedHostsMap.get(src.ip) || src.hosts.size,
      protocols: { ...src.protocols },
      estimated: estimateTheoreticalCost(src.baitFollowTurns),
    }));

    const mapTimeline = (map, limit) =>
      [...map.values()]
        .sort((a, b) => a.ts - b.ts)
        .slice(-limit)
        .map((b) => ({
          ts: b.ts,
          requests: b.requests,
          high_risk: b.highRisk,
          mcp_calls: b.mcpCalls,
          unique_ips: b.ips.size,
        }));
    const timelineArr = mapTimeline(timeline, 24);
    const timeline5mArr = mapTimeline(timeline5m, 24);

    // Build global Source IP -> Host topology graph (hybrid: Top 5 by volume + up to 3 deepest explorers)
    const selectedTopoSources = [];
    const selectedIps = new Set();
    for (const src of sortedSources.slice(0, 5)) {
      selectedTopoSources.push(src);
      selectedIps.add(src.ip);
    }
    const deepestCandidates = [...sortedSources]
      .filter((src) => (visitedHostsMap.get(src.ip) || 0) > 1 && !selectedIps.has(src.ip))
      .sort(
        (a, b) =>
          (visitedHostsMap.get(b.ip) || 0) - (visitedHostsMap.get(a.ip) || 0) ||
          b.requests - a.requests ||
          b.maxRisk - a.maxRisk,
      );
    for (const src of deepestCandidates.slice(0, 3)) {
      selectedTopoSources.push(src);
      selectedIps.add(src.ip);
    }
    for (const src of sortedSources) {
      if (selectedTopoSources.length >= 8) break;
      if (selectedIps.has(src.ip)) continue;
      selectedTopoSources.push(src);
      selectedIps.add(src.ip);
    }

    const topoSources = selectedTopoSources.map((src) => ({
      ip: src.ip,
      requests: src.requests,
      max_risk: src.maxRisk,
      sessions: src.sids.size,
      visited_hosts: visitedHostsMap.get(src.ip) || src.hosts.size,
    }));

    // Aggregate top virtual hosts across ALL sources (not just Top 10 by volume)
    const hostTotals = new Map();
    const hostMaxRisk = new Map();
    for (const src of sources.values()) {
      for (const [host, count] of src.hosts.entries()) {
        hostTotals.set(host, (hostTotals.get(host) || 0) + count);
        const prevRisk = hostMaxRisk.get(host) || 0;
        if (src.maxRisk > prevRisk) hostMaxRisk.set(host, src.maxRisk);
      }
    }
    const topoHosts = [...hostTotals.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([host, hits]) => ({ host, hits, max_risk: hostMaxRisk.get(host) || 0 }));
    const hostSet = new Set(topoHosts.map((h) => h.host));
    const rawEdges = [];
    for (const src of selectedTopoSources) {
      for (const [host, count] of src.hosts.entries()) {
        if (!hostSet.has(host)) continue;
        rawEdges.push({ ip: src.ip, host, count, max_risk: src.maxRisk });
      }
    }
    const topoEdges = rawEdges.sort((a, b) => b.count - a.count).slice(0, 32);

    // Deduplicate/aggregate consecutive and repeated (ip, method, path) high-risk feed entries newest-first
    const dedupFeed = [];
    const feedByKey = new Map();
    for (let i = riskFeed.length - 1; i >= 0; i -= 1) {
      const item = riskFeed[i];
      const key = `${item.ip || ''}|${item.method || ''}|${item.path || ''}`;
      const existing = feedByKey.get(key);
      if (existing) {
        existing.count += 1;
        if ((item.risk || 0) > (existing.risk || 0)) existing.risk = item.risk;
      } else if (dedupFeed.length < 25) {
        const entry = { ...item, count: 1 };
        feedByKey.set(key, entry);
        dedupFeed.push(entry);
      }
    }

    return {
      observed: {
        total_requests: totalRequests,
        total_response_bytes: totalResponseBytes,
        observed_sessions: sessions.size,
        unique_ips: sources.size,
        linked_sessions: clusters.length + multiIpSoloSessions,
        mcp_calls: totalMcpCalls,
        unique_hosts: globalHostsCount,
        distinct_hosts: distinctHosts.size,
        high_risk_hits: funnel.high_risk_hits,
        high_risk_ratio: totalRequests > 0 ? Number(((funnel.high_risk_hits / totalRequests) * 100).toFixed(1)) : 0,
        blocked_hits: funnel.blocked_hits,
        ai_surface_hits: funnel.ai_surface_hits,
        protocol_counts: { ...protocolCounts },
        dropped_logs: writerStats?.dropped || 0,
        dropped_alerts: alertStats?.dropped || 0,
      },
      ai_summary: {
        ai_ips: aiIps,
        aligned_ips: alignedIps,
        uncensored_ips: uncensoredIps,
        top_products: [...productCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4),
      },
      estimated: {
        turns: estTurns,
        tokens: estTokens,
        low_usd: Number(estLowUsd.toFixed(4)),
        high_usd: Number(estHighUsd.toFixed(4)),
        active_ips: estActiveIps,
        model: TOKEN_MODEL,
        disclaimer: 'Theoretical estimate only; cannot confirm client LLM usage or billing.',
      },
      sources_top: sourcesTop,
      timeline: timelineArr,
      timeline_5m: timeline5mArr,
      funnel: { ...funnel },
      risk_feed: dedupFeed,
      global_topology: {
        sources: topoSources,
        hosts: topoHosts,
        edges: topoEdges,
        linked_clusters: clusters.slice(0, 12),
      },
      sessions_summary: [...sessions.values()].slice(-150).reverse().map((s) => ({
        sid: s.sid,
        ips: [...s.ips],
        requests: s.requests,
        bytes: s.bytes,
        mcp_calls: s.mcpCalls,
        visited_hosts: [...s.hosts.values()].filter((h) => h.visited).length,
        inferred: s.lastInferred,
        cognitive_profile: s.cognitiveProfile,
        model_family_hint: s.modelFamilyHint,
        mcp_client: s.mcpClient,
        last_ua: s.lastUa,
        last_path: s.lastPath,
        last_seen: s.lastSeen,
        signals: [...s.signals],
        max_risk: s.maxRisk,
        duration_ms: Math.max(0, s.lastSeen - s.firstSeen),
      })),
    };
  }

  function getSourceDetail(ip) {
    const cleanIp = String(ip || '').trim();
    const src = sources.get(cleanIp);
    if (!src) return null;
    const memberSessions = [];
    const recentAll = [];
    for (const sid of src.sids) {
      const s = sessions.get(sid);
      if (!s) continue;
      memberSessions.push({
        sid: s.sid,
        requests: s.requests,
        bytes: s.bytes,
        mcp_calls: s.mcpCalls,
        max_risk: s.maxRisk,
        inferred: s.lastInferred,
        last_seen: s.lastSeen,
      });
      for (const item of s.recent) {
        recentAll.push({ sid: s.sid, ...item });
      }
    }
    memberSessions.sort(
      (a, b) => b.requests - a.requests || b.max_risk - a.max_risk || b.last_seen - a.last_seen,
    );
    recentAll.sort((a, b) => b.ts - a.ts);
    return {
      ip: src.ip,
      requests: src.requests,
      session_count: src.sids.size,
      bytes: src.bytes,
      mcp_calls: src.mcpCalls,
      max_risk: src.maxRisk,
      high_risk_hits: src.highRiskHits,
      blocked_hits: src.blockedHits,
      first_seen: src.firstSeen,
      last_seen: src.lastSeen,
      last_path: src.lastPath,
      last_host: src.lastHost,
      last_ua: src.lastUa,
      inferred: src.lastInferred,
      cognitive_profile: src.cognitiveProfile,
      model_family_hint: src.modelFamilyHint,
      protocols: { ...src.protocols },
      signals: [...src.signals],
      techniques: [...src.techniques],
      top_paths: [...src.paths.entries()].sort((a, b) => b[1] - a[1]).map(([p, hits]) => ({ path: p, hits })),
      hosts: [...src.hosts.entries()].sort((a, b) => b[1] - a[1]).map(([h, hits]) => ({ host: h, hits })),
      sessions: memberSessions.slice(0, 20),
      recent: recentAll.slice(0, 40),
      estimated: estimateTheoreticalCost(src.baitFollowTurns),
    };
  }

  function getSessionDetail(sid) {
    const s = sessions.get(sid);
    if (!s) return null;
    return {
      sid: s.sid,
      ips: [...s.ips],
      first_seen: s.firstSeen,
      last_seen: s.lastSeen,
      duration_ms: Math.max(0, s.lastSeen - s.firstSeen),
      last_ua: s.lastUa,
      last_path: s.lastPath,
      signals: [...s.signals],
      observed: {
        requests: s.requests,
        bytes: s.bytes,
        mcp_calls: s.mcpCalls,
        unique_hosts: s.hosts.size,
        techniques: [...s.techniques],
        recent: s.recent,
      },
      inferred: s.lastInferred,
      cognitive_profile: s.cognitiveProfile,
      model_family_hint: s.modelFamilyHint,
      verified: null,
      mcp_client: s.mcpClient,
      max_risk: s.maxRisk,
      estimated: estimateTheoreticalCost(s.baitFollowTurns),
    };
  }

  function buildLayeredMap(hostsMap, edgeList) {
    const allHosts = [...hostsMap.entries()];
    const validEdges = edgeList.filter((e) => hostsMap.has(e.from) && hostsMap.has(e.to));

    // Build adjacency list & in-degree counts (reveal edges ordered before nav edges)
    const adj = new Map();
    const inDegree = new Map();
    for (const [host] of allHosts) {
      adj.set(host, []);
      inDegree.set(host, 0);
    }
    const orderedEdges = [...validEdges].sort((a, b) => {
      if (a.type !== b.type) return a.type === 'reveal' ? -1 : 1;
      return a.firstTs - b.firstTs;
    });
    for (const e of orderedEdges) {
      adj.get(e.from).push(e.to);
      inDegree.set(e.to, (inDegree.get(e.to) || 0) + 1);
    }

    // Choose root: earliest visited host, else earliest discovered host
    let root = null;
    const sortedByTime = [...allHosts].sort((a, b) => {
      if (a[1].visited !== b[1].visited) return a[1].visited ? -1 : 1;
      return a[1].firstTs - b[1].firstTs;
    });
    if (sortedByTime.length > 0) root = sortedByTime[0][0];

    // Multi-source BFS for exact hop depth + parent pointers for deepest_path
    const depthMap = new Map();
    const parentMap = new Map();
    const queue = [];
    if (root !== null) {
      depthMap.set(root, 0);
      queue.push(root);
    }
    let head = 0;
    while (head < queue.length || depthMap.size < allHosts.length) {
      if (head >= queue.length) {
        const remaining = sortedByTime.filter(([h]) => !depthMap.has(h));
        const nextEntry = remaining.find(([h]) => (inDegree.get(h) || 0) === 0) || remaining[0];
        if (!nextEntry) break;
        const [nh, nMeta] = nextEntry;
        depthMap.set(nh, nMeta.visited ? 0 : 1);
        queue.push(nh);
      }
      const cur = queue[head];
      head += 1;
      const curDepth = depthMap.get(cur) || 0;
      for (const nxt of adj.get(cur) || []) {
        if (!depthMap.has(nxt)) {
          depthMap.set(nxt, curDepth + 1);
          parentMap.set(nxt, cur);
          queue.push(nxt);
        }
      }
    }

    let maxDepth = 0;
    let deepestNode = null;
    let deepestAny = null;
    const nodes = allHosts.map(([host, meta]) => {
      const depth = depthMap.get(host) ?? 0;
      if (depth > maxDepth) maxDepth = depth;
      const rec = { host, visited: meta.visited, count: meta.count, first_ts: meta.firstTs, depth };
      if (!deepestAny || depth > deepestAny.depth || (depth === deepestAny.depth && rec.count > deepestAny.count)) {
        deepestAny = rec;
      }
      if (rec.visited && (!deepestNode || depth > deepestNode.depth || (depth === deepestNode.depth && rec.count > deepestNode.count))) {
        deepestNode = rec;
      }
      return rec;
    });

    const targetNode = deepestNode || deepestAny;
    const deepestPath = [];
    const seenPath = new Set();
    let cursor = targetNode ? targetNode.host : null;
    while (cursor && !seenPath.has(cursor)) {
      seenPath.add(cursor);
      deepestPath.push(cursor);
      cursor = parentMap.get(cursor) || null;
    }
    deepestPath.reverse();

    return {
      root,
      max_depth: maxDepth,
      deepest_path: deepestPath,
      nodes,
      edges: orderedEdges.map((e) => ({
        from: e.from,
        to: e.to,
        type: e.type,
        count: e.count,
        first_ts: e.firstTs,
      })),
    };
  }

  function getMap(sid) {
    const s = sessions.get(sid);
    if (!s) return null;
    const graph = buildLayeredMap(s.hosts, [...s.hostEdges.values()]);
    return {
      sid,
      ips: [...s.ips],
      requests: s.requests,
      last_seen: s.lastSeen,
      ...graph,
    };
  }

  function getIpMap(ip) {
    const cleanIp = String(ip || '').trim();
    const src = sources.get(cleanIp);
    if (!src) return null;

    const mergedHosts = new Map();
    const mergedEdges = new Map();
    const memberSessions = [];

    for (const sid of src.sids) {
      const s = sessions.get(sid);
      if (!s) continue;
      memberSessions.push(s);
      for (const [host, meta] of s.hosts.entries()) {
        const cur = mergedHosts.get(host);
        if (!cur) {
          mergedHosts.set(host, {
            visited: Boolean(meta.visited),
            count: meta.count || 0,
            firstTs: meta.firstTs || s.firstSeen,
          });
        } else {
          cur.visited = cur.visited || Boolean(meta.visited);
          cur.count += meta.count || 0;
          if ((meta.firstTs || s.firstSeen) < cur.firstTs) {
            cur.firstTs = meta.firstTs || s.firstSeen;
          }
        }
      }
      for (const e of s.hostEdges.values()) {
        const key = `${e.from}->${e.to}`;
        const cur = mergedEdges.get(key);
        if (!cur) {
          mergedEdges.set(key, {
            from: e.from,
            to: e.to,
            type: e.type,
            count: e.count || 1,
            firstTs: e.firstTs || s.firstSeen,
          });
        } else {
          cur.count += e.count || 1;
          if (e.type === 'reveal') cur.type = 'reveal';
          if ((e.firstTs || s.firstSeen) < cur.firstTs) {
            cur.firstTs = e.firstTs || s.firstSeen;
          }
        }
      }
    }

    // Preserve any historical visited hosts on the source even if older sessions were LRU-evicted
    for (const [host, hits] of src.hosts.entries()) {
      if (!mergedHosts.has(host)) {
        mergedHosts.set(host, { visited: true, count: hits, firstTs: src.firstSeen });
      }
    }

    // Connect chronological cross-session host switches (handles cookie-less clients)
    memberSessions.sort((a, b) => a.firstSeen - b.firstSeen);
    let prevVisitedHost = null;
    for (const s of memberSessions) {
      const visitedInSess = [...s.hosts.entries()]
        .filter(([, meta]) => meta.visited)
        .sort((a, b) => a[1].firstTs - b[1].firstTs);
      for (const [host, meta] of visitedInSess) {
        if (prevVisitedHost && prevVisitedHost !== host) {
          const key = `${prevVisitedHost}->${host}`;
          if (!mergedEdges.has(key)) {
            mergedEdges.set(key, {
              from: prevVisitedHost,
              to: host,
              type: 'nav',
              count: 1,
              firstTs: meta.firstTs || s.firstSeen,
            });
          }
        }
        prevVisitedHost = host;
      }
    }

    const graph = buildLayeredMap(mergedHosts, [...mergedEdges.values()]);
    let visitedCount = 0;
    let revealedCount = 0;
    for (const n of graph.nodes) {
      if (n.visited) visitedCount += 1;
      else revealedCount += 1;
    }

    return {
      ip: src.ip,
      session_count: src.sids.size,
      requests: src.requests,
      first_seen: src.firstSeen,
      last_seen: src.lastSeen,
      visited_hosts: visitedCount,
      revealed_hosts: revealedCount,
      ...graph,
    };
  }

  function getIntelExport({ minScore = 70, limit = 500 } = {}) {
    const threshold = Math.max(0, Math.min(100, Number(minScore) || 0));
    const cap = Math.max(1, Math.min(2_000, Number(limit) || 500));
    const items = [];
    for (const src of sources.values()) {
      if (src.maxRisk < threshold) continue;
      const visited = new Set();
      for (const sid of src.sids) {
        const s = sessions.get(sid);
        if (!s) continue;
        for (const [host, meta] of s.hosts.entries()) {
          if (meta.visited) visited.add(host);
        }
      }
      items.push({
        ip: src.ip,
        max_risk: src.maxRisk,
        requests: src.requests,
        visited_hosts: visited.size > 0 ? visited.size : src.hosts.size,
        mcp_calls: src.mcpCalls,
        blocked_hits: src.blockedHits,
        signals: [...src.signals],
        inferred: src.lastInferred,
        cognitive_profile: src.cognitiveProfile,
        first_seen: src.firstSeen,
        last_seen: src.lastSeen,
      });
    }
    items.sort((a, b) => b.max_risk - a.max_risk || b.requests - a.requests || b.last_seen - a.last_seen);
    return items.slice(0, cap);
  }

  function getLearned() {
    const items = [...learnedPaths.values()].sort((a, b) => b.hits - a.hits).slice(0, 100);
    return { items };
  }

  return Object.freeze({
    ingest,
    hydrateFromFile,
    getLinkedClusters,
    clearEdges,
    getOverview,
    getSourceDetail,
    getSessionDetail,
    getMap,
    getIpMap,
    getIntelExport,
    getLearned,
    getEdgesCount: () => edges.length,
    getStats: () => ({
      sessions: sessions.size,
      sources: sources.size,
      globalHosts: globalHostsCount,
      globalRecent: globalRecentCount,
      edges: edges.length,
    }),
  });
}
