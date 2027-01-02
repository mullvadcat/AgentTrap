// Isolated At-Least-Once alert-shipper sidecar (UID 10002).
// Mounts ONLY ./data/alerts:/app/alerts:ro and ./shipper-state:/app/state:rw.
// Uses single-resolution custom lookup inside node:https to prevent DNS Rebinding (TOCTOU)
// and rejects reserved IPv4/IPv6/CGNAT/IPv4-mapped ranges and 3xx redirects.

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs/promises';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

function parseIpv4Int(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num;
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const base = parseIpv4Int(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

export function isReservedIp(rawIp) {
  const clean = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(clean);
  if (version === 4) {
    const ipInt = parseIpv4Int(clean);
    if (ipInt === null) return true;
    return (
      inCidr4(ipInt, '0.0.0.0', 8) ||
      inCidr4(ipInt, '10.0.0.0', 8) ||
      inCidr4(ipInt, '100.64.0.0', 10) ||
      inCidr4(ipInt, '127.0.0.0', 8) ||
      inCidr4(ipInt, '169.254.0.0', 16) ||
      inCidr4(ipInt, '172.16.0.0', 12) ||
      inCidr4(ipInt, '192.168.0.0', 16) ||
      inCidr4(ipInt, '224.0.0.0', 4) ||
      inCidr4(ipInt, '240.0.0.0', 4)
    );
  }
  if (version === 6) {
    if (clean === '::' || clean === '::1') return true;
    // IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:7f00:1)
    if (clean.startsWith('::ffff:')) {
      const rest = clean.slice(7);
      if (net.isIP(rest) === 4) return isReservedIp(rest);
      return true;
    }
    const first = clean.split(':')[0] || '0';
    const val = Number.parseInt(first, 16);
    if (!Number.isFinite(val)) return true;
    if ((val & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((val & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((val & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    return false;
  }
  return true; // Unknown/invalid address -> fail closed
}

export function validateWebhookUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    throw new RangeError('Invalid webhook URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new RangeError('Webhook URL must use https://');
  }
  if (parsed.username || parsed.password) {
    throw new RangeError('Webhook URL must not contain credentials');
  }
  const hostNoBrackets = parsed.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(hostNoBrackets) && isReservedIp(hostNoBrackets)) {
    throw new RangeError(`Webhook target IP is reserved: ${hostNoBrackets}`);
  }
  return parsed;
}

// Single-resolution lookup callback prevents DNS Rebinding (TOCTOU) while preserving TLS SNI.
export function createSafeHttpsSender({ dnsLookup = dns.lookup, timeoutMs = 5_000, webhookSecret = '' } = {}) {
  return async function sendAlert(webhookUrl, alertObj) {
    const parsed = validateWebhookUrl(webhookUrl);
    const body = JSON.stringify(alertObj);
    const headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body, 'utf8'),
      'Idempotency-Key': String(alertObj.event_id || ''),
    };
    if (webhookSecret) {
      const ts = String(Math.floor(Date.now() / 1000));
      const sig = crypto.createHmac('sha256', webhookSecret).update(`${ts}.${body}`).digest('hex');
      headers['X-AgentTrap-Timestamp'] = ts;
      headers['X-AgentTrap-Signature'] = `sha256=${sig}`;
    }

    const safeLookup = (hostname, options, callback) => {
      dnsLookup(hostname, { all: false, verbatim: true }, (err, address, family) => {
        if (err) {
          callback(err);
          return;
        }
        if (isReservedIp(address)) {
          const blocked = new Error(`Webhook DNS resolved to reserved IP: ${address}`);
          blocked.code = 'SSRF_BLOCKED';
          callback(blocked);
          return;
        }
        if (options && options.all) {
          callback(null, [{ address, family }]);
        } else {
          callback(null, address, family);
        }
      });
    };

    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          protocol: 'https:',
          hostname: parsed.hostname,
          port: parsed.port || 443,
          path: `${parsed.pathname}${parsed.search}`,
          method: 'POST',
          servername: parsed.hostname,
          lookup: safeLookup,
          timeout: timeoutMs,
          headers,
        },
        (res) => {
          res.resume();
          const code = res.statusCode || 0;
          if (code >= 300 && code < 400) {
            const err = new Error(`Redirect refused (${code})`);
            err.code = 'REDIRECT_BLOCKED';
            reject(err);
            return;
          }
          if (code >= 200 && code < 300) {
            resolve({ statusCode: code });
            return;
          }
          reject(new Error(`Webhook responded with HTTP ${code}`));
        },
      );
      req.on('timeout', () => req.destroy(new Error('Webhook request timed out')));
      req.on('error', reject);
      req.end(body);
    });
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function createAlertShipper({
  alertsDir = '/app/alerts',
  stateDir = '/app/state',
  webhookUrl = '',
  webhookSecret = process.env.ALERT_WEBHOOK_SECRET || '',
  sendFn = null,
  maxRetries = 3,
  baseBackoffMs = 50,
}) {
  const alertsPath = path.join(alertsDir, 'alerts.jsonl');
  const checkpointPath = path.join(stateDir, 'checkpoint.json');
  const sender = sendFn || createSafeHttpsSender({ webhookSecret });

  let state = { inode: 0, offset: 0, dropped_alerts: 0, delivered_alerts: 0 };
  let queueLag = 0;

  async function loadCheckpoint() {
    try {
      const raw = await fs.readFile(checkpointPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        state = {
          inode: Number(parsed.inode) || 0,
          offset: Number(parsed.offset) || 0,
          dropped_alerts: Number(parsed.dropped_alerts) || 0,
          delivered_alerts: Number(parsed.delivered_alerts) || 0,
        };
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
  }

  async function saveCheckpoint() {
    const tmp = `${checkpointPath}.tmp.${process.pid}`;
    await fs.writeFile(tmp, `${JSON.stringify(state)}\n`, { mode: 0o600 });
    await fs.rename(tmp, checkpointPath);
  }

  async function deliverWithRetry(alertObj) {
    let lastErr;
    for (let attempt = 0; attempt < maxRetries; attempt += 1) {
      try {
        await sender(webhookUrl, alertObj);
        return true;
      } catch (err) {
        lastErr = err;
        if (err?.code === 'SSRF_BLOCKED' || err?.code === 'REDIRECT_BLOCKED') {
          break; // Never retry hard SSRF/redirect violations
        }
        if (attempt + 1 < maxRetries) {
          await sleep(baseBackoffMs * 2 ** attempt);
        }
      }
    }
    return false;
  }

  const MAX_READ_CHUNK = 64 * 1024;
  const rotatedAlertsPath = path.join(alertsDir, 'alerts.jsonl.1');

  async function drainFileRange(filePath, fileSize, startOffset, updateStateOffset) {
    let offset = startOffset;
    let delivered = 0;
    let dropped = 0;
    const fh = await fs.open(filePath, 'r');
    try {
      while (offset < fileSize) {
        const toRead = Math.min(MAX_READ_CHUNK, fileSize - offset);
        const buf = Buffer.allocUnsafe(toRead);
        const { bytesRead } = await fh.read(buf, 0, toRead, offset);
        if (bytesRead <= 0) break;
        const slice = buf.subarray(0, bytesRead);
        const text = slice.toString('utf8');
        let idx = 0;
        let lineFound = false;

        while (idx < text.length) {
          const nl = text.indexOf('\n', idx);
          if (nl === -1) break;
          lineFound = true;
          const line = text.slice(idx, nl);
          const lineBytes = Buffer.byteLength(`${line}\n`, 'utf8');
          idx = nl + 1;
          offset += lineBytes;

          if (line.trim()) {
            let alertObj;
            try {
              alertObj = JSON.parse(line);
            } catch {
              dropped += 1;
              state.dropped_alerts += 1;
              if (updateStateOffset) {
                state.offset = offset;
                await saveCheckpoint();
              }
              continue;
            }
            const ok = await deliverWithRetry(alertObj);
            if (ok) {
              delivered += 1;
              state.delivered_alerts += 1;
            } else {
              dropped += 1;
              state.dropped_alerts += 1;
            }
          }
          if (updateStateOffset) {
            state.offset = offset;
            await saveCheckpoint();
          }
        }

        if (!lineFound) {
          if (bytesRead < MAX_READ_CHUNK) break;
          offset += bytesRead;
          dropped += 1;
          state.dropped_alerts += 1;
          if (updateStateOffset) {
            state.offset = offset;
            await saveCheckpoint();
          }
        }
      }
    } finally {
      await fh.close();
    }
    return { delivered, dropped, endOffset: offset };
  }

  async function pollOnce() {
    if (!webhookUrl) return { delivered: 0, dropped: 0, queueLag: 0 };
    let st;
    try {
      st = await fs.stat(alertsPath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        queueLag = 0;
        return { delivered: 0, dropped: 0, queueLag: 0 };
      }
      throw err;
    }

    let delivered = 0;
    let dropped = 0;

    // Handle file rotation: drain any unread tail from alerts.jsonl.1 if its inode matches previous checkpoint
    if (state.inode !== 0 && state.inode !== st.ino) {
      try {
        const stRot = await fs.stat(rotatedAlertsPath);
        if (stRot.ino === state.inode && stRot.size > state.offset) {
          const tail = await drainFileRange(rotatedAlertsPath, stRot.size, state.offset, false);
          delivered += tail.delivered;
          dropped += tail.dropped;
        }
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err;
      }
      state.inode = st.ino;
      state.offset = 0;
      await saveCheckpoint();
    } else if (state.inode === 0 || st.size < state.offset) {
      state.inode = st.ino;
      state.offset = 0;
      await saveCheckpoint();
    }

    queueLag = Math.max(0, st.size - state.offset);
    if (queueLag === 0) return { delivered, dropped, queueLag: 0 };

    const cur = await drainFileRange(alertsPath, st.size, state.offset, true);
    delivered += cur.delivered;
    dropped += cur.dropped;
    queueLag = Math.max(0, st.size - state.offset);
    return { delivered, dropped, queueLag };
  }

  return Object.freeze({
    loadCheckpoint,
    saveCheckpoint,
    pollOnce,
    getState: () => ({ ...state, queue_lag: queueLag }),
  });
}

async function main() {
  const alertsDir = process.env.ALERTS_DIR || '/app/alerts';
  const stateDir = process.env.STATE_DIR || '/app/state';
  const webhookUrl = process.env.ALERT_WEBHOOK_URL || '';
  const webhookSecret = process.env.ALERT_WEBHOOK_SECRET || '';

  await fs.access(alertsDir, fs.constants.R_OK);
  await fs.access(stateDir, fs.constants.W_OK);

  const shipper = createAlertShipper({ alertsDir, stateDir, webhookUrl, webhookSecret });
  await shipper.loadCheckpoint();
  if (webhookUrl) {
    validateWebhookUrl(webhookUrl);
  }
  await shipper.saveCheckpoint();

  process.stdout.write(
    `[alert-shipper] ready alerts=${alertsDir} state=${stateDir} webhook=${webhookUrl ? 'configured' : 'disabled'}\n`,
  );

  const timer = setInterval(() => {
    shipper.pollOnce().catch((err) => {
      process.stderr.write(`[alert-shipper] poll error: ${err.message}\n`);
    });
  }, 5_000);
  const stop = () => {
    clearInterval(timer);
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`[alert-shipper] failed: ${err.message}\n`);
    process.exit(1);
  });
}
