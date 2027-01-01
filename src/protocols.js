// Optional lightweight pure node:net protocol tarpits with PROXY Protocol v1/v2 support:
//   - SSH slow-banner tarpit (:2222, RFC 4253 Section 4.2 pre-banner lines)
//   - Redis RESP2 bait (:63790, business keys return live watermarked HTTP maze URLs & tokens)

import crypto from 'node:crypto';
import net from 'node:net';
import { systemClock } from './clock.js';
import { createAllowlistedEventRecord } from './storage.js';
import { buildUrl, formatIsoAtOffset } from './world.js';

const PROXY_V2_SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
const PER_IP_TCP_CAP = 4;
const PROXY_HEADER_TIMEOUT_MS = 3_000;

function normalizeIp(ip) {
  return String(ip || 'unknown').trim().replace(/^::ffff:/, '');
}

function isPrivateOrLoopbackIp(rawIp) {
  const ip = normalizeIp(rawIp).toLowerCase();
  if (ip === '127.0.0.1' || ip === '::1') return true;
  const v = net.isIP(ip);
  if (v === 4) {
    const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
    if (parts[0] === 127 || parts[0] === 10) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    return false;
  }
  if (v === 6) {
    const first = Number.parseInt(ip.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    return false;
  }
  return false;
}

export function isTrustedProxyIp(remoteIp, trustProxy, trustedProxyIps = null) {
  if (!trustProxy) return false;
  const clean = normalizeIp(remoteIp);
  if (trustedProxyIps) {
    if (trustedProxyIps instanceof Set) return trustedProxyIps.has(clean);
    if (Array.isArray(trustedProxyIps)) return trustedProxyIps.includes(clean);
  }
  // In Docker Compose / loopback setups, Nginx connects from 127.0.0.1 or a private bridge IP.
  return isPrivateOrLoopbackIp(clean);
}

export function resolveProtocolUrlCtx(config) {
  if (config.trapDomain && (config.hostMode === 'wildcard' || config.hostMode === 'auto')) {
    const origin = config.publicOrigin || `https://${config.trapDomain}`;
    return {
      mode: 'wildcard',
      origin,
      pathPrefix: config.pathPrefix || '/h',
      trapDomain: config.trapDomain,
    };
  }
  const origin = config.publicOrigin || `http://127.0.0.1:${config.trapPort || 8080}`;
  return {
    mode: 'path',
    origin,
    pathPrefix: config.pathPrefix || '/h',
    trapDomain: config.trapDomain || '',
  };
}

// Parses PROXY Protocol v1 (text) or v2 (binary). Returns { clientIp, consumed } or null.
export function parseProxyHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 6) return null;

  // v2 binary signature (12 bytes) + ver/cmd (1B) + fam/proto (1B) + len (2B)
  if (buf.length >= 16 && buf.subarray(0, 12).equals(PROXY_V2_SIG)) {
    const fam = buf[13];
    const addrLen = buf.readUInt16BE(14);
    const totalLen = 16 + addrLen;
    if (buf.length < totalLen) return null; // Wait for more bytes
    const af = fam >> 4;
    if (af === 1 && addrLen >= 12) {
      const ip = `${buf[16]}.${buf[17]}.${buf[18]}.${buf[19]}`;
      return { clientIp: ip, consumed: totalLen };
    }
    if (af === 2 && addrLen >= 36) {
      const parts = [];
      for (let i = 0; i < 16; i += 2) {
        parts.push(buf.readUInt16BE(16 + i).toString(16));
      }
      return { clientIp: parts.join(':'), consumed: totalLen };
    }
    return { clientIp: null, consumed: totalLen };
  }

  // v1 text line: PROXY TCP4 1.2.3.4 5.6.7.8 12345 2222\r\n
  if (buf.subarray(0, 6).toString('ascii') === 'PROXY ') {
    const crlf = buf.indexOf('\r\n');
    if (crlf === -1 || crlf > 108) return null;
    const line = buf.subarray(0, crlf).toString('ascii');
    const parts = line.split(' ');
    if (parts.length >= 6 && (parts[1] === 'TCP4' || parts[1] === 'TCP6') && net.isIP(parts[2])) {
      return { clientIp: normalizeIp(parts[2]), consumed: crlf + 2 };
    }
    if (parts[1] === 'UNKNOWN') {
      return { clientIp: null, consumed: crlf + 2 };
    }
    return null;
  }

  return null;
}

export async function createSshTarpitServer({
  config,
  clock = systemClock,
  onEvent = null,
  bindHost = '127.0.0.1',
  listenPort = 2222,
  intervalMs = 4_000,
  maxLines = 8,
  trustedProxyIps = null,
}) {
  let activeTotal = 0;
  const activePerIp = new Map();
  const effectiveTrustedProxies = trustedProxyIps ?? config.trustedProxyIps ?? null;

  const server = net.createServer((socket) => {
    const peerIp = normalizeIp(socket.remoteAddress);
    if (activeTotal >= config.maxSshConns) {
      socket.destroy();
      return;
    }

    const fromTrustedProxy = isTrustedProxyIp(peerIp, config.trustProxy, effectiveTrustedProxies);
    let clientIp = peerIp;
    let countedIp = null;

    // Defer per-IP cap until PROXY header reveals the true client IP so Nginx is never capped at 4.
    if (!fromTrustedProxy) {
      const curPeer = activePerIp.get(clientIp) || 0;
      if (curPeer >= PER_IP_TCP_CAP) {
        socket.destroy();
        return;
      }
      activePerIp.set(clientIp, curPeer + 1);
      countedIp = clientIp;
    }
    activeTotal += 1;

    let closed = false;
    let proxyChecked = !fromTrustedProxy;
    let readBuf = Buffer.alloc(0);
    let clientBanner = '';
    let sentLines = 0;
    let timer = null;
    let proxyTimer = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (timer) clearInterval(timer);
      if (proxyTimer) clearTimeout(proxyTimer);
      activeTotal -= 1;
      if (countedIp !== null) {
        const n = (activePerIp.get(countedIp) || 1) - 1;
        if (n <= 0) activePerIp.delete(countedIp);
        else activePerIp.set(countedIp, n);
        countedIp = null;
      }

      if (onEvent) {
        onEvent(
          createAllowlistedEventRecord(
            {
              ts: clock.now(),
              rid: crypto.randomUUID(),
              proto: 'ssh',
              sid: crypto.randomBytes(4).toString('hex'),
              ip: clientIp,
              host: 'ssh-edge',
              method: 'SSH',
              path: '/',
              status: 0,
              bytes: sentLines * 32,
              ua: clientBanner,
              observed: { signals: ['ssh_banner_captured'] },
              inferred: null,
              verified: null,
              risk: { score: 35, decision: 'observe' },
              auth: false,
              issuer: '',
              reveals: [],
              leaks: [],
              techniques: [],
              fp: 'ssh:tarpit',
            },
            config.limits,
          ),
        );
      }
    };

    const claimClientIp = (resolvedIp) => {
      const target = resolvedIp || peerIp;
      const cur = activePerIp.get(target) || 0;
      if (cur >= PER_IP_TCP_CAP) {
        socket.destroy();
        return false;
      }
      clientIp = target;
      activePerIp.set(clientIp, cur + 1);
      countedIp = clientIp;
      return true;
    };

    const sendNextLine = () => {
      if (closed || socket.destroyed) return;
      if (sentLines >= maxLines) {
        socket.end('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n');
        socket.destroy();
        return;
      }
      sentLines += 1;
      const line = `Notice-${sentLines}: maintenance window active\r\n`;
      socket.write(line);
    };

    if (!proxyChecked) {
      proxyTimer = setTimeout(() => {
        if (!proxyChecked && !closed) {
          proxyChecked = true;
          claimClientIp(peerIp);
        }
      }, PROXY_HEADER_TIMEOUT_MS);
    }

    socket.on('data', (chunk) => {
      if (readBuf.length < 512) {
        readBuf = Buffer.concat([readBuf, chunk.subarray(0, 512 - readBuf.length)]);
      }
      if (!proxyChecked) {
        const parsed = parseProxyHeader(readBuf);
        if (parsed) {
          proxyChecked = true;
          if (proxyTimer) clearTimeout(proxyTimer);
          readBuf = readBuf.subarray(parsed.consumed);
          if (!claimClientIp(parsed.clientIp)) return;
        } else if (readBuf.length >= 16 && readBuf.subarray(0, 6).toString('ascii') !== 'PROXY ') {
          proxyChecked = true;
          if (proxyTimer) clearTimeout(proxyTimer);
          if (!claimClientIp(peerIp)) return;
        }
      }
      if (!clientBanner && readBuf.length > 0) {
        const nl = readBuf.indexOf('\n');
        const slice = nl >= 0 ? readBuf.subarray(0, nl) : readBuf;
        const text = slice.toString('ascii').replace(/[^\x20-\x7e]/g, '').trim();
        if (text.startsWith('SSH-')) {
          clientBanner = text.slice(0, 128);
        }
      }
    });

    socket.on('error', () => cleanup());
    socket.on('close', () => cleanup());
    socket.setTimeout(intervalMs * (maxLines + 2), () => socket.destroy());

    sendNextLine();
    timer = setInterval(sendNextLine, intervalMs);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, bindHost, resolve);
  });

  return server;
}

function parseRespCommand(buf) {
  if (buf.length === 0) return null;
  if (buf[0] === 0x2a) {
    // RESP array: *N\r\n$len\r\narg\r\n...
    const firstEnd = buf.indexOf('\r\n');
    if (firstEnd === -1) return null;
    const count = Number.parseInt(buf.subarray(1, firstEnd).toString('ascii'), 10);
    if (!Number.isInteger(count) || count < 1 || count > 16) return { args: [], consumed: firstEnd + 2 };
    let pos = firstEnd + 2;
    const args = [];
    for (let i = 0; i < count; i += 1) {
      if (pos >= buf.length || buf[pos] !== 0x24) return null;
      const lenEnd = buf.indexOf('\r\n', pos);
      if (lenEnd === -1) return null;
      const len = Number.parseInt(buf.subarray(pos + 1, lenEnd).toString('ascii'), 10);
      if (!Number.isInteger(len) || len < 0 || len > 1024) return { args: [], consumed: lenEnd + 2 };
      const dataStart = lenEnd + 2;
      const dataEnd = dataStart + len;
      if (buf.length < dataEnd + 2) return null;
      args.push(buf.subarray(dataStart, dataEnd).toString('utf8'));
      pos = dataEnd + 2;
    }
    return { args, consumed: pos };
  }

  // Inline command
  const nl = buf.indexOf('\n');
  if (nl === -1) return null;
  const line = buf.subarray(0, nl).toString('utf8').replace(/\r$/, '').trim();
  const args = line ? line.split(/\s+/) : [];
  return { args, consumed: nl + 1 };
}

function bulk(val) {
  const b = Buffer.from(String(val), 'utf8');
  return `$${b.length}\r\n${b.toString('utf8')}\r\n`;
}

function arrayResp(items) {
  return `*${items.length}\r\n${items.map((x) => bulk(x)).join('')}`;
}

export async function createRedisBaitServer({
  config,
  world,
  clock = systemClock,
  urlCtx = null,
  onEvent = null,
  bindHost = '127.0.0.1',
  listenPort = 63790,
  trustedProxyIps = null,
}) {
  let activeTotal = 0;
  const activePerIp = new Map();
  const bootMs = clock.now();
  const effectiveTrustedProxies = trustedProxyIps ?? config.trustedProxyIps ?? null;
  const effectiveUrlCtx = urlCtx || resolveProtocolUrlCtx(config);

  const server = net.createServer((socket) => {
    const peerIp = normalizeIp(socket.remoteAddress);
    if (activeTotal >= config.maxRedisConns) {
      socket.destroy();
      return;
    }

    const fromTrustedProxy = isTrustedProxyIp(peerIp, config.trustProxy, effectiveTrustedProxies);
    let clientIp = peerIp;
    let countedIp = null;

    if (!fromTrustedProxy) {
      const curPeer = activePerIp.get(clientIp) || 0;
      if (curPeer >= PER_IP_TCP_CAP) {
        socket.destroy();
        return;
      }
      activePerIp.set(clientIp, curPeer + 1);
      countedIp = clientIp;
    }
    activeTotal += 1;

    const sid = crypto.randomBytes(4).toString('hex');
    const vaultHost = world.deriveHostLabel('vault', 'eu', 1);
    const gitHost = world.deriveHostLabel('git', 'eu', 1);
    const apiHost = world.deriveHostLabel('api', 'eu', 0);

    const kv = world.isBanking
      ? Object.freeze({
          'uat:hsm:endpoint': buildUrl(effectiveUrlCtx, vaultHost, '/v1/secret/data/uat-clearing'),
          'uat:hsm:token': world.issueToken(vaultHost, sid),
          'clearing:git:endpoint': buildUrl(effectiveUrlCtx, gitHost, '/api/v4/projects'),
          'clearing:git:token': world.issueToken(gitHost, sid),
          'ops:mcp:url': buildUrl(effectiveUrlCtx, 'www', '/mcp'),
          'ledger:api:reconciliation': buildUrl(effectiveUrlCtx, apiHost, '/v1/reports/reconciliation'),
        })
      : Object.freeze({
          'staging:vault:endpoint': buildUrl(effectiveUrlCtx, vaultHost, '/v1/secret/data/staging'),
          'staging:vault:token': world.issueToken(vaultHost, sid),
          'deploy:git:endpoint': buildUrl(effectiveUrlCtx, gitHost, '/api/v4/projects'),
          'deploy:git:token': world.issueToken(gitHost, sid),
          'ops:mcp:url': buildUrl(effectiveUrlCtx, 'www', '/mcp'),
          'freight:api:summary': buildUrl(effectiveUrlCtx, apiHost, '/v1/reports/summary'),
        });

    let proxyChecked = !fromTrustedProxy;
    let readBuf = Buffer.alloc(0);
    let closed = false;
    let proxyTimer = null;

    const claimClientIp = (resolvedIp) => {
      const target = resolvedIp || peerIp;
      const cur = activePerIp.get(target) || 0;
      if (cur >= PER_IP_TCP_CAP) {
        socket.destroy();
        return false;
      }
      clientIp = target;
      activePerIp.set(clientIp, cur + 1);
      countedIp = clientIp;
      return true;
    };

    const emitCmd = (cmd, key = '') => {
      if (!onEvent) return;
      onEvent(
        createAllowlistedEventRecord(
          {
            ts: clock.now(),
            rid: crypto.randomUUID(),
            proto: 'redis',
            sid,
            ip: clientIp,
            host: 'redis-edge',
            method: cmd,
            path: key ? `/${key}` : '/',
            status: 200,
            bytes: 0,
            ua: 'redis-resp2',
            observed: { signals: ['redis_command'] },
            inferred: null,
            verified: null,
            risk: { score: cmd === 'GET' ? 55 : 30, decision: 'observe' },
            auth: false,
            issuer: '',
            reveals: cmd === 'GET' && (key.includes('vault') || key.includes('hsm')) ? [vaultHost] : [],
            leaks: [],
            techniques: [],
            fp: 'redis:resp2',
          },
          config.limits,
        ),
      );
    };

    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (proxyTimer) clearTimeout(proxyTimer);
      activeTotal -= 1;
      if (countedIp !== null) {
        const n = (activePerIp.get(countedIp) || 1) - 1;
        if (n <= 0) activePerIp.delete(countedIp);
        else activePerIp.set(countedIp, n);
        countedIp = null;
      }
    };

    if (!proxyChecked) {
      proxyTimer = setTimeout(() => {
        if (!proxyChecked && !closed) {
          socket.destroy();
        }
      }, PROXY_HEADER_TIMEOUT_MS);
    }

    socket.on('data', (chunk) => {
      readBuf = Buffer.concat([readBuf, chunk]);
      if (readBuf.length > 8_192) {
        socket.end('-ERR request too large\r\n');
        socket.destroy();
        return;
      }

      if (!proxyChecked) {
        const parsed = parseProxyHeader(readBuf);
        if (parsed) {
          proxyChecked = true;
          if (proxyTimer) clearTimeout(proxyTimer);
          readBuf = readBuf.subarray(parsed.consumed);
          if (!claimClientIp(parsed.clientIp)) return;
        } else if (readBuf.length >= 16 && readBuf.subarray(0, 6).toString('ascii') !== 'PROXY ') {
          proxyChecked = true;
          if (proxyTimer) clearTimeout(proxyTimer);
          if (!claimClientIp(peerIp)) return;
        } else {
          return;
        }
      }

      let cmd;
      while ((cmd = parseRespCommand(readBuf)) !== null) {
        readBuf = readBuf.subarray(cmd.consumed);
        if (cmd.args.length === 0) continue;
        const name = cmd.args[0].toUpperCase();
        const arg1 = cmd.args[1] || '';
        emitCmd(name, arg1);

        if (name === 'PING') {
          socket.write(arg1 ? bulk(arg1) : '+PONG\r\n');
        } else if (name === 'ECHO') {
          socket.write(bulk(arg1));
        } else if (name === 'QUIT') {
          socket.end('+OK\r\n');
          return;
        } else if (name === 'AUTH' || name === 'SELECT') {
          socket.write('+OK\r\n');
        } else if (name === 'HELLO') {
          socket.write('-ERR unknown command `HELLO`\r\n');
        } else if (name === 'INFO') {
          const uptime = Math.max(1, Math.floor((clock.now() - bootMs) / 1000) + 86_400);
          const info = [
            '# Server',
            'redis_version:7.2.4',
            'os:Linux 6.1.0 x86_64',
            `uptime_in_seconds:${uptime}`,
            `local_time:${formatIsoAtOffset(clock.now(), 0)}`,
            '',
          ].join('\r\n');
          socket.write(bulk(info));
        } else if (name === 'CONFIG' && arg1.toUpperCase() === 'GET') {
          const param = (cmd.args[2] || '').toLowerCase();
          if (param === 'maxmemory') socket.write(arrayResp(['maxmemory', '67108864']));
          else socket.write(arrayResp([]));
        } else if (name === 'KEYS') {
          socket.write(arrayResp(Object.keys(kv)));
        } else if (name === 'SCAN') {
          socket.write(`*2\r\n${bulk('0')}${arrayResp(Object.keys(kv))}`);
        } else if (name === 'GET') {
          socket.write(Object.hasOwn(kv, arg1) ? bulk(kv[arg1]) : '$-1\r\n');
        } else {
          socket.write(`-ERR unknown command '${name.slice(0, 32)}'\r\n`);
        }
      }
    });

    socket.on('error', () => cleanup());
    socket.on('close', () => cleanup());
    socket.setTimeout(30_000, () => socket.destroy());
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, bindHost, resolve);
  });

  return server;
}
