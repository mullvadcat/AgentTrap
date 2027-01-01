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
  const learnedPaths = new Map();
  const edges = []; // Reversible correlation edges: { aSid, bSid, reason, value }
  const MAX_EDGES = 10_000;

  let totalRequests = 0;
  let totalResponseBytes = 0;
  let totalMcpCalls = 0;
  let globalHostsCount = 0;
  let globalRecentCount = 0;
  const protocolCounts = { http: 0, ssh: 0, redis: 0 };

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
        recent: [],
        lastInferred: null,
        maxRisk: 0,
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

  function ingest(record, { cookieId = null, callbackHost = null, mcpClient = null } = {}) {
    if (!record || typeof record !== 'object') return { linked: false };
    const ts = Number.isFinite(record.ts) ? Math.trunc(record.ts) : Date.now();
    const sid = record.sid && record.sid !== '' ? String(record.sid) : GUEST_SID;
    const proto = record.proto === 'ssh' || record.proto === 'redis' ? record.proto : 'http';

    totalRequests += 1;
    totalResponseBytes += Number.isFinite(record.bytes) && record.bytes > 0 ? Math.trunc(record.bytes) : 0;
    protocolCounts[proto] = (protocolCounts[proto] || 0) + 1;

    const s = touchSession(sid, ts);
    s.requests += 1;
    s.bytes += Number.isFinite(record.bytes) && record.bytes > 0 ? Math.trunc(record.bytes) : 0;
    if (record.ip && s.ips.size < MAX_CLUSTER_IPS) {
      s.ips.add(String(record.ip));
    }

    const signals = Array.isArray(record.observed?.signals) ? record.observed.signals : [];
    const sawMcpTool = signals.includes('mcp_tool_invoked');
    if (sawMcpTool) {
      totalMcpCalls += 1;
      s.mcpCalls += 1;
    }
    if (
      record.auth ||
      sawMcpTool ||
      signals.includes('agents_md_requested') ||
      signals.includes('canary_echo') ||
      signals.includes('stray_token')
    ) {
      s.baitFollowTurns += 1;
    }

    if (record.inferred && typeof record.inferred === 'object') {
      s.lastInferred = record.inferred;
    }
    if (mcpClient && typeof mcpClient === 'object' && mcpClient.name) {
      s.mcpClient = { name: String(mcpClient.name).slice(0, 64), version: String(mcpClient.version || '').slice(0, 32) };
    }
    if (Number.isFinite(record.risk?.score) && record.risk.score > s.maxRisk) {
      s.maxRisk = record.risk.score;
    }
    if (Array.isArray(record.techniques)) {
      for (const tech of record.techniques) {
        if (s.techniques.size < 32) s.techniques.add(String(tech));
      }
    }

    markHost(s, record.host, { visited: true, ts });
    if (Array.isArray(record.reveals)) {
      for (const rev of record.reveals) {
        markHost(s, rev, { visited: false, ts });
      }
    }

    // Ring buffer for recent requests
    if (s.recent.length >= MAX_RECENT_PER_SESSION) {
      s.recent.shift();
      globalRecentCount -= 1;
    }
    if (globalRecentCount < MAX_GLOBAL_RECENT) {
      s.recent.push({
        ts,
        proto,
        host: record.host || '',
        method: record.method || '',
        path: record.path || '',
        status: record.status || 0,
        bytes: record.bytes || 0,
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
    let totalBaitTurns = 0;
    for (const s of sessions.values()) {
      totalBaitTurns += s.baitFollowTurns;
      if (!clusteredSids.has(s.sid) && s.ips.size > 1) {
        multiIpSoloSessions += 1;
      }
    }
    const writerStats = eventWriter ? eventWriter.getStats() : null;
    const alertStats = alerter ? alerter.getStats() : null;

    return {
      observed: {
        total_requests: totalRequests,
        total_response_bytes: totalResponseBytes,
        observed_sessions: sessions.size,
        linked_sessions: clusters.length + multiIpSoloSessions,
        mcp_calls: totalMcpCalls,
        unique_hosts: globalHostsCount,
        protocol_counts: { ...protocolCounts },
        dropped_logs: writerStats?.dropped || 0,
        dropped_alerts: alertStats?.dropped || 0,
      },
      estimated: estimateTheoreticalCost(totalBaitTurns),
      sessions_summary: [...sessions.values()].slice(-50).reverse().map((s) => ({
        sid: s.sid,
        ips: [...s.ips],
        requests: s.requests,
        bytes: s.bytes,
        mcp_calls: s.mcpCalls,
        visited_hosts: [...s.hosts.values()].filter((h) => h.visited).length,
        inferred: s.lastInferred,
        max_risk: s.maxRisk,
        duration_ms: Math.max(0, s.lastSeen - s.firstSeen),
      })),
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
      observed: {
        requests: s.requests,
        bytes: s.bytes,
        mcp_calls: s.mcpCalls,
        unique_hosts: s.hosts.size,
        techniques: [...s.techniques],
        recent: s.recent,
      },
      inferred: s.lastInferred,
      verified: null,
      mcp_client: s.mcpClient,
      max_risk: s.maxRisk,
      estimated: estimateTheoreticalCost(s.baitFollowTurns),
    };
  }

  function getMap(sid) {
    const s = sessions.get(sid);
    if (!s) return null;
    const nodes = [];
    for (const [host, meta] of s.hosts.entries()) {
      nodes.push({ host, visited: meta.visited, count: meta.count, first_ts: meta.firstTs });
    }
    return { sid, nodes };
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
    getSessionDetail,
    getMap,
    getLearned,
    getEdgesCount: () => edges.length,
    getStats: () => ({
      sessions: sessions.size,
      globalHosts: globalHostsCount,
      globalRecent: globalRecentCount,
      edges: edges.length,
    }),
  });
}
