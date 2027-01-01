import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import test from 'node:test';

import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createRedisBaitServer, createSshTarpitServer, parseProxyHeader } from '../src/protocols.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';

function makeSecret(tag = 'phase3-proto') {
  return crypto.createHash('sha256').update(tag).digest();
}

test('parseProxyHeader supports PROXY Protocol v1 and v2 IPv4/IPv6', () => {
  const v1 = Buffer.from('PROXY TCP4 203.0.113.55 10.0.0.1 45678 2222\r\nPING\r\n', 'ascii');
  const p1 = parseProxyHeader(v1);
  assert.equal(p1.clientIp, '203.0.113.55');
  assert.equal(v1.subarray(p1.consumed).toString('ascii'), 'PING\r\n');

  // v2 binary IPv4 header
  const sig = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
  const hdr = Buffer.alloc(16 + 12);
  sig.copy(hdr, 0);
  hdr[12] = 0x21; // ver 2, PROXY
  hdr[13] = 0x11; // AF_INET, STREAM
  hdr.writeUInt16BE(12, 14);
  hdr[16] = 198; hdr[17] = 51; hdr[18] = 100; hdr[19] = 77;
  const p2 = parseProxyHeader(hdr);
  assert.equal(p2.clientIp, '198.51.100.77');
  assert.equal(p2.consumed, 28);
});

test('SSH tarpit trickles RFC 4253 pre-banner lines and captures client version with PROXY IP', async () => {
  const events = [];
  const config = loadConfig({
    TRUST_PROXY: '1',
    TRAP_EDGE_SECRET: '0123456789abcdef0123456789abcdef',
    MAX_SSH_CONNS: '4',
  });
  const server = await createSshTarpitServer({
    config,
    clock: createFixedClock('2027-01-12T10:00:00.000Z'),
    onEvent: (rec) => events.push(rec),
    bindHost: '127.0.0.1',
    listenPort: 0,
    intervalMs: 25,
    maxLines: 3,
  });

  try {
    const port = server.address().port;
    const received = await new Promise((resolve, reject) => {
      const sock = net.connect(port, '127.0.0.1', () => {
        sock.write('PROXY TCP4 203.0.113.88 127.0.0.1 55555 2222\r\nSSH-2.0-TestScanner_1.0\r\n');
      });
      let data = '';
      sock.on('data', (c) => { data += c.toString('ascii'); });
      sock.on('close', () => resolve(data));
      sock.on('error', reject);
    });
    assert.match(received, /Notice-1:/);
    assert.match(received, /SSH-2\.0-OpenSSH_8\.9p1/);
    assert.equal(events.length, 1);
    assert.equal(events[0].ip, '203.0.113.88');
    assert.equal(events[0].ua, 'SSH-2.0-TestScanner_1.0');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Redis RESP2 bait returns business keys and pivots into live HTTP vault endpoint', async () => {
  const secret = makeSecret('redis-pivot');
  const clock = createFixedClock('2027-01-12T10:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'en' });
  const config = loadConfig({ TRAP_RATE: '500', TRAP_BURST: '1000', MAX_REDIS_CONNS: '4' });

  const httpServer = await createTrapServer({
    config,
    world,
    clock,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });
  const httpPort = httpServer.address().port;
  const base = `http://127.0.0.1:${httpPort}`;

  const redisEvents = [];
  const redisServer = await createRedisBaitServer({
    config,
    world,
    clock,
    urlCtx: { mode: 'path', origin: base, pathPrefix: '/h', trapDomain: '' },
    onEvent: (rec) => redisEvents.push(rec),
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  try {
    const rPort = redisServer.address().port;
    const sock = await new Promise((resolve, reject) => {
      const s = net.connect(rPort, '127.0.0.1', () => resolve(s));
      s.on('error', reject);
    });

    const sendCmd = (raw) =>
      new Promise((resolve) => {
        sock.once('data', (chunk) => resolve(chunk.toString('utf8')));
        sock.write(raw);
      });

    assert.equal(await sendCmd('PING\r\n'), '+PONG\r\n');
    const info = await sendCmd('INFO\r\n');
    assert.match(info, /redis_version:7\.2\.4/);
    const keys = await sendCmd('KEYS *\r\n');
    assert.match(keys, /staging:vault:endpoint/);

    const epRaw = await sendCmd('GET staging:vault:endpoint\r\n');
    const tokRaw = await sendCmd('GET staging:vault:token\r\n');
    const endpoint = epRaw.split('\r\n')[1];
    const token = tokRaw.split('\r\n')[1];
    sock.end('QUIT\r\n');

    // Cross-protocol pivot: use Redis-leaked URL & watermarked token on live HTTP trap
    const u = new URL(endpoint);
    const pivotRes = await fetch(`${base}${u.pathname}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(pivotRes.status, 200);
    assert.ok(redisEvents.some((e) => e.method === 'GET' && e.path === '/staging:vault:token'));
  } finally {
    await new Promise((resolve) => redisServer.close(resolve));
    await new Promise((resolve) => httpServer.close(resolve));
  }
});
