// AgentTrap main entrypoint (Phase 3: dual-mode HTTP maze + AI surfaces + telemetry + alerts + opt-in TCP).

import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createAlerter } from './alerts.js';
import { systemClock } from './clock.js';
import { loadConfig } from './config.js';
import { createRedisBaitServer, createSshTarpitServer } from './protocols.js';
import { createRedactor } from './redactor.js';
import { createBoundedJsonlWriter, initDataLayout } from './storage.js';
import { createTelemetry } from './telemetry.js';
import { createTrapServer } from './trap.js';
import { createWorld } from './world.js';

export async function createHealthServer({ config, manifest, clock = systemClock, phase = 3 }) {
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

  const redactor = createRedactor(secret);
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
  const captureWriter = config.captureEnabled
    ? createBoundedJsonlWriter({
        dir: paths.capture,
        filename: `capture-${systemClock.dateUTC()}.jsonl`,
        maxBytes: config.limits.captureMaxBytes,
        maxShards: 2,
        fileMode: 0o600,
        maxQueueBytes: config.limits.maxLogQueueBytes,
        maxLineBytes: config.limits.maxJsonlLineBytes,
      })
    : null;
  const alerter = createAlerter({
    alertsDir: paths.alerts,
    limits: config.limits,
    redactor,
    alertLang: config.alertLang,
    clock: systemClock,
  });
  const telemetry = createTelemetry({ eventWriter, alerter });

  // Streaming cold-start hydration (never loads full events.jsonl into memory).
  try {
    await telemetry.hydrateFromFile(path.join(paths.events, 'events.jsonl'), {
      maxLineBytes: config.limits.maxJsonlLineBytes,
    });
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      process.stderr.write(`[agenttrap] hydrate warning: ${err.message}\n`);
    }
  }

  const onProtoEvent = (rec) => {
    eventWriter.write(rec);
    telemetry.ingest(rec);
    alerter.handleEvent(rec);
  };

  const trapBind = process.env.TRAP_BIND || config.dashBind;
  const trapServer = await createTrapServer({
    config,
    world,
    clock: systemClock,
    eventWriter,
    captureWriter,
    redactor,
    telemetry,
    alerter,
    bindHost: trapBind,
  });

  const sshServer = config.enableSshTarpit
    ? await createSshTarpitServer({ config, clock: systemClock, onEvent: onProtoEvent, bindHost: trapBind })
    : null;
  const redisServer = config.enableRedisBait
    ? await createRedisBaitServer({ config, world, clock: systemClock, onEvent: onProtoEvent, bindHost: trapBind })
    : null;
  const healthServer = await createHealthServer({ config, manifest, clock: systemClock, phase: 3 });

  const hAddr = healthServer.address();
  const tAddr = trapServer.address();
  process.stdout.write(
    `[agenttrap] phase=3 ready profile=${manifest.profile} epoch=${manifest.epoch} trap=http://${tAddr.address}:${tAddr.port} health=http://${hAddr.address}:${hAddr.port}/healthz ssh=${Boolean(sshServer)} redis=${Boolean(redisServer)}\n`,
  );

  const shutdown = async () => {
    trapServer.close();
    healthServer.close();
    if (sshServer) sshServer.close();
    if (redisServer) redisServer.close();
    await eventWriter.close();
    if (captureWriter) await captureWriter.close();
    await alerter.close();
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
