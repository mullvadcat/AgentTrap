// Phase 0 entrypoint: validates config, initializes least-privilege storage layout,
// and exposes a minimal loopback-safe health endpoint (no secrets exposed).

import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.js';
import { systemClock } from './clock.js';
import { initDataLayout } from './storage.js';

export async function createHealthServer({ config, manifest, clock = systemClock }) {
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
        phase: 0,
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
  const { manifest } = await initDataLayout(config.dataDir, {
    clock: systemClock,
    profile: config.profile,
    trapEpoch: config.trapEpoch,
  });
  const server = await createHealthServer({ config, manifest, clock: systemClock });
  const addr = server.address();
  const host = typeof addr === 'object' && addr ? addr.address : config.dashBind;
  const port = typeof addr === 'object' && addr ? addr.port : config.dashPort;
  process.stdout.write(
    `[agenttrap] phase=0 ready profile=${manifest.profile} epoch=${manifest.epoch} health=http://${host}:${port}/healthz\n`,
  );

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run().catch((err) => {
    process.stderr.write(`[agenttrap] startup failed: ${err.message}\n`);
    process.exit(1);
  });
}
