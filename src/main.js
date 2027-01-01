// AgentTrap main entrypoint (Phase 1: dual-mode freight maze + loopback health endpoint).

import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.js';
import { systemClock } from './clock.js';
import { createBoundedJsonlWriter, initDataLayout } from './storage.js';
import { createTrapServer } from './trap.js';
import { createWorld } from './world.js';

export async function createHealthServer({ config, manifest, clock = systemClock, phase = 1 }) {
  const server = http.createServer((req, res) => {
    const method = req.method || 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Cache-Control': 'no-store',
        Allow: 'GET, HEAD',
      });
      res.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }

    const reqPath = (req.url || '/').split('?')[0];
    if (reqPath === '/healthz') {
      const body = JSON.stringify({
        status: 'ok',
        phase,
        schema_version: manifest.schema_version,
        world_version: manifest.world_version,
        profile: manifest.profile,
        epoch: manifest.epoch,
        ts: clock.iso(),
      });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Cache-Control': 'no-store',
        'Content-Length': Buffer.byteLength(body, 'utf8'),
      });
      res.end(method === 'HEAD' ? undefined : body);
      return;
    }

    res.writeHead(404, {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Cache-Control': 'no-store',
    });
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.dashPort, config.dashBind, resolve);
  });

  return server;
}

async function run() {
  const config = loadConfig(process.env);
  const { paths, secret, epoch, manifest } = await initDataLayout(config.dataDir, {
    clock: systemClock,
    profile: config.profile,
    trapEpoch: config.trapEpoch,
  });

  const world = createWorld({ secret, epoch, trapLang: config.trapLang });
  const eventWriter = createBoundedJsonlWriter({
    dir: paths.events,
    filename: 'events.jsonl',
    maxBytes: config.limits.eventsMaxBytes,
    maxShards: 2,
    fileMode: 0o600,
    maxQueueBytes: config.limits.maxLogQueueBytes,
    maxLineBytes: config.limits.maxJsonlLineBytes,
  });

  const trapBind = process.env.TRAP_BIND || config.dashBind;
  const trapServer = await createTrapServer({
    config,
    world,
    clock: systemClock,
    eventWriter,
    bindHost: trapBind,
  });
  const healthServer = await createHealthServer({ config, manifest, clock: systemClock, phase: 1 });

  const hAddr = healthServer.address();
  const tAddr = trapServer.address();
  process.stdout.write(
    `[agenttrap] phase=1 ready profile=${manifest.profile} epoch=${manifest.epoch} trap=http://${tAddr.address}:${tAddr.port} health=http://${hAddr.address}:${hAddr.port}/healthz\n`,
  );

  const shutdown = async () => {
    trapServer.close();
    healthServer.close();
    await eventWriter.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run().catch((err) => {
    process.stderr.write(`[agenttrap] startup failed: ${err.message}\n`);
    process.exit(1);
  });
}
