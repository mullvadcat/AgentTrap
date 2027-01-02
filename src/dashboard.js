// Hardened loopback/internal dashboard backend.
// Enforces Host allowlist, method allowlist, strict CSP (no unsafe-inline/eval),
// Origin + Synchronizer/Double-Submit CSRF checks, sliding session refresh, and zero secret exposure.

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAccessManager, isAllowedHost, isOriginAllowed, parseCookies } from './access.js';
import { systemClock } from './clock.js';
import { createGeoIpResolver } from './geoip.js';
import { normalizeLang, resolveLang } from './i18n.js';
import { resolveWithin } from './storage.js';

const UI_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'ui');
const STATIC_FILES = Object.freeze({
  'app.js': 'application/javascript; charset=utf-8',
  'login.js': 'application/javascript; charset=utf-8',
  'map.js': 'application/javascript; charset=utf-8',
  'styles.css': 'text/css; charset=utf-8',
  'icon-192.png': 'image/png',
  'icon-512.png': 'image/png',
});

const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
});

function readJsonBody(req, maxBytes = 8_192) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.pause();
        reject(new Error('BODY_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res, status, html, extraHeaders = {}, method = 'GET') {
  const buf = Buffer.from(html, 'utf8');
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(method === 'HEAD' ? undefined : buf);
}

function mergeCookieHeaders(extraHeaders, refreshCookie) {
  if (!refreshCookie) return extraHeaders;
  const existing = extraHeaders['Set-Cookie'];
  if (!existing) return { ...extraHeaders, 'Set-Cookie': refreshCookie };
  const list = Array.isArray(existing) ? [...existing, refreshCookie] : [existing, refreshCookie];
  return { ...extraHeaders, 'Set-Cookie': list };
}

function collectRuntimeStats(dataDir) {
  const mem = process.memoryUsage();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMemPct = totalMem > 0 ? Number((((totalMem - freeMem) / totalMem) * 100).toFixed(1)) : 0;
  const load1 = Number((os.loadavg()[0] || 0).toFixed(2));
  const cpuCores = Math.max(1, os.cpus()?.length || 1);
  let diskUsedPct = null;
  let diskAvailGb = null;
  if (dataDir && typeof fs.statfsSync === 'function') {
    try {
      const st = fs.statfsSync(dataDir);
      const total = st.blocks * st.bsize;
      const avail = st.bavail * st.bsize;
      if (total > 0) {
        diskUsedPct = Number((((total - avail) / total) * 100).toFixed(1));
        diskAvailGb = Number((avail / 1_073_741_824).toFixed(1));
      }
    } catch {
      // leave null if filesystem stats unavailable
    }
  }
  return {
    uptime_sec: Math.floor(process.uptime()),
    rss_mb: Number((mem.rss / 1_048_576).toFixed(1)),
    rss_budget_mb: 384,
    heap_mb: Number((mem.heapUsed / 1_048_576).toFixed(1)),
    cpu_load_1m: load1,
    cpu_cores: cpuCores,
    mem_total_mb: Math.round(totalMem / 1_048_576),
    mem_used_pct: usedMemPct,
    disk_used_pct: diskUsedPct,
    disk_avail_gb: diskAvailGb,
  };
}

export async function createDashboardServer({
  config,
  manifest,
  secret,
  privateDir,
  dataDir = null,
  stateDir = null,
  telemetry = null,
  geoip: injectedGeoip = null,
  clock = systemClock,
  phase = 4,
  bindHost = null,
  listenPort = null,
}) {
  const resolvedDataDir = dataDir || (privateDir ? path.dirname(privateDir) : null);
  const geoip =
    injectedGeoip ||
    createGeoIpResolver({
      dataDir: resolvedDataDir,
      dbPath: config.geoipDbPath || '',
      asnDbPath: config.geoipAsnDbPath || '',
    });
  const access = createAccessManager({
    privateDir,
    secret,
    secureCookieMode: config.dashSecureCookie,
    clock,
  });
  const loginTpl = await fsp.readFile(resolveWithin(UI_DIR, 'login.html'), 'utf8');
  const indexTpl = await fsp.readFile(resolveWithin(UI_DIR, 'index.html'), 'utf8');
  const manifestBuf = await fsp.readFile(resolveWithin(UI_DIR, 'manifest.webmanifest'));
  const swBuf = await fsp.readFile(resolveWithin(UI_DIR, 'sw.js'));
  const staticCache = new Map();
  for (const filename of Object.keys(STATIC_FILES)) {
    staticCache.set(filename, await fsp.readFile(resolveWithin(UI_DIR, filename)));
  }

  let runCounter = 1;
  const runsStatePath = stateDir ? resolveWithin(stateDir, 'runs.json') : null;
  if (runsStatePath) {
    try {
      const saved = JSON.parse(await fsp.readFile(runsStatePath, 'utf8'));
      if (Number.isInteger(saved?.run_id) && saved.run_id >= 1) {
        runCounter = saved.run_id;
      }
    } catch {
      // ignore missing/corrupt optional state
    }
  }

  async function persistRunCounter() {
    if (!runsStatePath) return;
    const tmp = `${runsStatePath}.tmp.${process.pid}`;
    await fsp.writeFile(tmp, `${JSON.stringify({ run_id: runCounter, updated_at: clock.iso() })}\n`, { mode: 0o600 });
    await fsp.rename(tmp, runsStatePath);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const method = req.method || 'GET';
      if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
        sendJson(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, HEAD, POST' });
        return;
      }

      let parsedUrl;
      try {
        parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
      } catch {
        sendJson(res, 400, { error: 'invalid_url' });
        return;
      }
      const reqPath = parsedUrl.pathname;

      // Internal container healthcheck endpoint (never exposes secrets)
      if (reqPath === '/healthz' && (method === 'GET' || method === 'HEAD')) {
        const body = JSON.stringify({
          status: 'ok',
          phase,
          schema_version: manifest.schema_version,
          world_version: manifest.world_version,
          profile: manifest.profile,
          epoch: manifest.epoch,
          run_id: runCounter,
          ts: clock.iso(),
        });
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
        });
        res.end(method === 'HEAD' ? undefined : body);
        return;
      }

      // Strict DNS rebinding protection via Host allowlist (loopback + optional DASH_ALLOWED_HOSTS)
      if (!isAllowedHost(req.headers.host, config.dashAllowedHosts)) {
        sendJson(res, 403, { error: 'invalid_host' });
        return;
      }

      const cookies = parseCookies(req.headers.cookie);
      const uiLang = resolveLang({
        queryLang: parsedUrl.searchParams.get('lang'),
        cookieLang: cookies.at_lang,
        envLang: config.dashLang,
        acceptLanguage: req.headers['accept-language'],
      });
      const nowMs = clock.now();
      const clientIp = String(req.socket?.remoteAddress || '127.0.0.1');

      // PWA manifest & service worker (static shell only; zero auth/API caching)
      if ((method === 'GET' || method === 'HEAD') && reqPath === '/manifest.webmanifest') {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/manifest+json; charset=utf-8',
          'Content-Length': manifestBuf.length,
        });
        res.end(method === 'HEAD' ? undefined : manifestBuf);
        return;
      }
      if ((method === 'GET' || method === 'HEAD') && reqPath === '/sw.js') {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/javascript; charset=utf-8',
          'Service-Worker-Allowed': '/',
          'Content-Length': swBuf.length,
        });
        res.end(method === 'HEAD' ? undefined : swBuf);
        return;
      }

      // Static assets (cached in memory at startup; no auth required for login.js/styles.css)
      if ((method === 'GET' || method === 'HEAD') && reqPath.startsWith('/static/')) {
        const file = reqPath.slice('/static/'.length);
        if (!Object.hasOwn(STATIC_FILES, file)) {
          sendJson(res, 404, { error: 'not_found' });
          return;
        }
        const content = staticCache.get(file);
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': STATIC_FILES[file],
          'Content-Length': content.length,
        });
        res.end(method === 'HEAD' ? undefined : content);
        return;
      }

      // Login page with pre-session CSRF bootstrap
      if ((method === 'GET' || method === 'HEAD') && reqPath === '/login') {
        const { csrf, cookie } = access.createPreLoginCsrf(req);
        const html = loginTpl.replace('__CSRF_TOKEN__', csrf).replace('__LANG__', uiLang);
        sendHtml(res, 200, html, { 'Set-Cookie': cookie }, method);
        return;
      }

      // Require Origin + application/json on every POST state-changing endpoint
      if (method === 'POST') {
        if (!isOriginAllowed(req.headers.origin, req.headers.host, config.dashAllowedHosts)) {
          sendJson(res, 403, { error: 'invalid_origin' });
          return;
        }
        const ct = String(req.headers['content-type'] || '').toLowerCase();
        if (!ct.startsWith('application/json')) {
          sendJson(res, 415, { error: 'unsupported_media_type' });
          return;
        }
      }

      // POST /login
      if (method === 'POST' && reqPath === '/login') {
        const rate = access.checkLoginRate(clientIp, nowMs);
        if (rate.locked) {
          sendJson(res, 429, { error: 'too_many_attempts' });
          return;
        }
        const csrfHeader = req.headers['x-csrf-token'];
        if (!access.verifyPreLoginCsrf(req, csrfHeader)) {
          sendJson(res, 403, { error: 'invalid_csrf' });
          return;
        }
        let body;
        try {
          body = await readJsonBody(req);
        } catch {
          sendJson(res, 400, { error: 'invalid_json' });
          return;
        }
        const ok = await access.verifyLoginToken(body?.token);
        if (!ok) {
          access.recordLoginFailure(clientIp, nowMs);
          sendJson(res, 401, { error: 'invalid_token' });
          return;
        }
        access.clearLoginFailure(clientIp);
        const { cookie, csrf } = access.issueSessionCookie(req, nowMs);
        sendJson(res, 200, { ok: true, csrf, lang: uiLang }, { 'Set-Cookie': cookie });
        return;
      }

      // Authenticated routes below
      const session = access.verifySession(req, nowMs);

      if ((method === 'GET' || method === 'HEAD') && reqPath === '/') {
        if (!session) {
          res.writeHead(302, { ...SECURITY_HEADERS, Location: '/login' });
          res.end();
          return;
        }
        const html = indexTpl.replace('__CSRF_TOKEN__', session.csrf).replace('__LANG__', uiLang);
        sendHtml(res, 200, html, mergeCookieHeaders({}, session.refreshCookie), method);
        return;
      }

      if (!session) {
        sendJson(res, 401, { error: 'unauthorized' });
        return;
      }

      const authHeaders = mergeCookieHeaders({}, session.refreshCookie);

      if (method === 'POST') {
        if (!access.verifySessionCsrf(session, req.headers['x-csrf-token'])) {
          sendJson(res, 403, { error: 'invalid_csrf' });
          return;
        }

        if (reqPath === '/logout') {
          access.revokeSession(session);
          sendJson(res, 200, { ok: true }, { 'Set-Cookie': access.clearSessionCookie(req) });
          return;
        }

        if (reqPath === '/api/lang') {
          let body;
          try {
            body = await readJsonBody(req);
          } catch {
            sendJson(res, 400, { error: 'invalid_json' });
            return;
          }
          const nextLang = normalizeLang(body?.lang);
          if (!nextLang) {
            sendJson(res, 400, { error: 'invalid_lang' });
            return;
          }
          const secureAttr = access.isSecureCookie(req) ? '; Secure' : '';
          sendJson(
            res,
            200,
            { ok: true, lang: nextLang },
            mergeCookieHeaders(
              { 'Set-Cookie': `at_lang=${nextLang}; Path=/; SameSite=Strict${secureAttr}` },
              session.refreshCookie,
            ),
          );
          return;
        }

        if (reqPath === '/api/runs') {
          runCounter += 1;
          await persistRunCounter();
          sendJson(res, 200, { ok: true, run_id: runCounter }, authHeaders);
          return;
        }

        sendJson(res, 404, { error: 'not_found' }, authHeaders);
        return;
      }

      // Authenticated GET APIs
      if (reqPath === '/api/overview') {
        const overview = telemetry
          ? telemetry.getOverview()
          : {
              observed: {
                total_requests: 0,
                total_response_bytes: 0,
                observed_sessions: 0,
                unique_ips: 0,
                linked_sessions: 0,
                mcp_calls: 0,
                unique_hosts: 0,
                high_risk_hits: 0,
                high_risk_ratio: 0,
                blocked_hits: 0,
                ai_surface_hits: 0,
                protocol_counts: { http: 0, ssh: 0, redis: 0 },
                dropped_logs: 0,
                dropped_alerts: 0,
              },
              estimated: { turns: 0, tokens: 0, low_usd: 0, high_usd: 0, disclaimer: '' },
              sources_top: [],
              timeline: [],
              funnel: {
                recon_requests: 0,
                ai_surface_hits: 0,
                bait_or_canary_hits: 0,
                mcp_tool_hits: 0,
                high_risk_hits: 0,
                blocked_hits: 0,
              },
              risk_feed: [],
              global_topology: { sources: [], hosts: [], edges: [], linked_clusters: [] },
              sessions_summary: [],
            };
        const enrichedOverview = {
          ...overview,
          sources_top: (overview.sources_top || []).map((s) => ({ ...s, geo: geoip.lookup(s.ip, uiLang) })),
          risk_feed: (overview.risk_feed || []).map((f) => ({ ...f, geo: f.ip ? geoip.lookup(f.ip, uiLang) : null })),
          global_topology: overview.global_topology
            ? {
                ...overview.global_topology,
                sources: (overview.global_topology.sources || []).map((s) => ({ ...s, geo: geoip.lookup(s.ip, uiLang) })),
              }
            : { sources: [], hosts: [], edges: [], linked_clusters: [] },
          sessions_summary: (overview.sessions_summary || []).map((s) => ({
            ...s,
            geo: Array.isArray(s.ips) && s.ips[0] ? geoip.lookup(s.ips[0], uiLang) : null,
          })),
        };
        sendJson(
          res,
          200,
          {
            run_id: runCounter,
            lang: uiLang,
            csrf: session.csrf,
            manifest,
            geoip_meta: { has_database: geoip.hasDatabase, source: geoip.source },
            runtime: collectRuntimeStats(resolvedDataDir),
            ...enrichedOverview,
          },
          authHeaders,
        );
        return;
      }

      if (reqPath.startsWith('/api/sources/')) {
        let rawIp;
        try {
          rawIp = decodeURIComponent(reqPath.slice('/api/sources/'.length));
        } catch {
          sendJson(res, 400, { error: 'invalid_ip' }, authHeaders);
          return;
        }
        if (!/^[0-9a-fA-F:.\-\/]{3,64}$/.test(rawIp)) {
          sendJson(res, 400, { error: 'invalid_ip' }, authHeaders);
          return;
        }
        const detail = telemetry ? telemetry.getSourceDetail(rawIp) : null;
        if (!detail) {
          sendJson(res, 404, { error: 'not_found' }, authHeaders);
          return;
        }
        sendJson(res, 200, { ...detail, geo: geoip.lookup(detail.ip, uiLang) }, authHeaders);
        return;
      }

      const sessMatch = reqPath.match(/^\/api\/sessions\/([0-9a-f]{8})$/i);
      if (sessMatch) {
        const detail = telemetry ? telemetry.getSessionDetail(sessMatch[1].toLowerCase()) : null;
        if (!detail) {
          sendJson(res, 404, { error: 'not_found' }, authHeaders);
          return;
        }
        const geo = Array.isArray(detail.ips) && detail.ips[0] ? geoip.lookup(detail.ips[0], uiLang) : null;
        sendJson(res, 200, { ...detail, geo }, authHeaders);
        return;
      }

      if (reqPath.startsWith('/api/map/ip/')) {
        let rawIp;
        try {
          rawIp = decodeURIComponent(reqPath.slice('/api/map/ip/'.length));
        } catch {
          sendJson(res, 400, { error: 'invalid_ip' }, authHeaders);
          return;
        }
        if (!/^[0-9a-fA-F:.\-\/]{3,64}$/.test(rawIp)) {
          sendJson(res, 400, { error: 'invalid_ip' }, authHeaders);
          return;
        }
        const ipMap = telemetry ? telemetry.getIpMap(rawIp) : null;
        if (!ipMap) {
          sendJson(res, 404, { error: 'not_found' }, authHeaders);
          return;
        }
        sendJson(res, 200, { ...ipMap, geo: geoip.lookup(ipMap.ip, uiLang) }, authHeaders);
        return;
      }

      const mapMatch = reqPath.match(/^\/api\/map\/([0-9a-f]{8})$/i);
      if (mapMatch) {
        const mapData = telemetry ? telemetry.getMap(mapMatch[1].toLowerCase()) : null;
        if (!mapData) {
          sendJson(res, 404, { error: 'not_found' }, authHeaders);
          return;
        }
        const geo = Array.isArray(mapData.ips) && mapData.ips[0] ? geoip.lookup(mapData.ips[0], uiLang) : null;
        sendJson(res, 200, { ...mapData, geo }, authHeaders);
        return;
      }

      if (reqPath === '/api/learned') {
        sendJson(res, 200, telemetry ? telemetry.getLearned() : { items: [] }, authHeaders);
        return;
      }

      if (reqPath === '/api/export/intel') {
        const format = String(parsedUrl.searchParams.get('format') || 'txt').trim().toLowerCase();
        const allowedFormats = new Set(['txt', 'nginx', 'cloudflare', 'aws-waf', 'crowdsec', 'json']);
        if (!allowedFormats.has(format)) {
          sendJson(res, 400, { error: 'invalid_format' }, authHeaders);
          return;
        }
        const rawScore = Number.parseInt(String(parsedUrl.searchParams.get('min_score') ?? '70'), 10);
        const minScore = Number.isFinite(rawScore) ? Math.max(0, Math.min(100, rawScore)) : 70;
        const rows = telemetry ? telemetry.getIntelExport({ minScore, limit: 500 }) : [];

        const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
        const isValidIp = (ip) => /^[0-9a-fA-F:.]{2,45}$/.test(String(ip || ''));
        const safeRows = rows.filter((r) => isValidIp(r.ip));

        let payload = '';
        let contentType = 'text/plain; charset=utf-8';
        let ext = 'txt';
        if (format === 'txt') {
          payload = safeRows.map((r) => r.ip).join('\n') + (safeRows.length ? '\n' : '');
        } else if (format === 'nginx') {
          ext = 'conf';
          payload = safeRows.map((r) => `deny ${r.ip}; # risk=${r.max_risk} req=${r.requests}`).join('\n') + (safeRows.length ? '\n' : '');
        } else if (format === 'cloudflare') {
          contentType = 'text/csv; charset=utf-8';
          ext = 'csv';
          payload = `ip,notes\n${safeRows.map((r) => `${r.ip},${csvEsc(`agenttrap risk=${r.max_risk} req=${r.requests} hosts=${r.visited_hosts}`)}`).join('\n')}\n`;
        } else if (format === 'aws-waf') {
          contentType = 'application/json; charset=utf-8';
          ext = 'json';
          const cidrs = safeRows.map((r) => (r.ip.includes(':') ? `${r.ip}/128` : `${r.ip}/32`));
          payload = JSON.stringify({ min_score: minScore, count: cidrs.length, addresses: cidrs }, null, 2);
        } else if (format === 'crowdsec') {
          payload = safeRows.map((r) => `cscli decisions add --ip ${r.ip} --duration 24h --type ban --reason "risk_${r.max_risk}"`).join('\n') + (safeRows.length ? '\n' : '');
          ext = 'sh';
        } else {
          contentType = 'application/json; charset=utf-8';
          ext = 'json';
          const enriched = safeRows.map((r) => ({ ...r, geo: geoip.lookup(r.ip, uiLang) }));
          payload = JSON.stringify({ min_score: minScore, generated_at: new Date(nowMs).toISOString(), count: enriched.length, items: enriched }, null, 2);
        }
        const buf = Buffer.from(payload, 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          ...authHeaders,
          'Content-Type': contentType,
          'Content-Length': buf.length,
          'Content-Disposition': `attachment; filename="agenttrap-intel-${format}.${ext}"`,
        });
        res.end(method === 'HEAD' ? undefined : buf);
        return;
      }

      sendJson(res, 404, { error: 'not_found' }, authHeaders);
    } catch (err) {
      process.stderr.write(`[dashboard] request error: ${err?.message || 'unknown'}\n`);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error' });
      } else {
        res.end();
      }
    }
  });

  const host = bindHost !== null ? bindHost : config.dashBind;
  const port = listenPort !== null ? listenPort : config.dashPort;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  return server;
}
