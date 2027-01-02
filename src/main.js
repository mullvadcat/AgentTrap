// AgentTrap main entrypoint (Phase 4: complete deception maze + hardened bilingual dashboard).

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ensureDashboardToken } from './access.js';
import { createAlerter } from './alerts.js';
import { systemClock } from './clock.js';
import { loadConfig } from './config.js';
import { createDashboardServer } from './dashboard.js';
import { createGeoIpResolver } from './geoip.js';
import { createRedisBaitServer, createSshTarpitServer, resolveProtocolUrlCtx } from './protocols.js';
import { createRedactor } from './redactor.js';
import { createBoundedJsonlWriter, createDailyCaptureWriter, initDataLayout } from './storage.js';
import { createTelemetry } from './telemetry.js';
import { createTrapServer } from './trap.js';
import { createWorld } from './world.js';

export { createDashboardServer };

async function run() {
  const config = loadConfig(process.env);
  const { paths, secret, epoch, manifest } = await initDataLayout(config.dataDir, {
    clock: systemClock,
    profile: config.profile,
    trapEpoch: config.trapEpoch,
  });

  const tokInfo = await ensureDashboardToken(paths.private);
  if (tokInfo.created && process.stdout.isTTY) {
    process.stdout.write(`[agenttrap] initial dashboard token (shown once): ${tokInfo.token}\n`);
  }

  const redactor = createRedactor(secret);
  const geoip = createGeoIpResolver({
    dataDir: config.dataDir,
    dbPath: config.geoipDbPath || '',
    asnDbPath: config.geoipAsnDbPath || '',
  });
  const world = createWorld({ secret, epoch, trapLang: config.trapLang, profile: config.profile });
  const eventWriter = createBoundedJsonlWriter({
    dir: paths.events,
    filename: 'events.jsonl',
    maxBytes: Math.floor(config.limits.eventsMaxBytes / 2),
    maxShards: 2,
    fileMode: 0o600,
    maxQueueBytes: config.limits.maxLogQueueBytes,
    maxLineBytes: config.limits.maxJsonlLineBytes,
  });
  const captureWriter = config.captureEnabled
    ? createDailyCaptureWriter({
        dir: paths.capture,
        clock: systemClock,
        maxTotalBytes: config.limits.captureMaxBytes,
        maxAgeDays: config.limits.captureTtlDays,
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

  // Replay rotated shard (.1) first, then active events.jsonl in chronological order.
  for (const name of ['events.jsonl.1', 'events.jsonl']) {
    try {
      await telemetry.hydrateFromFile(path.join(paths.events, name), {
        maxLineBytes: config.limits.maxJsonlLineBytes,
      });
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        process.stderr.write(`[agenttrap] hydrate warning (${name}): ${err.message}\n`);
      }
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
    geoip,
    bindHost: trapBind,
  });

  const protoUrlCtx = resolveProtocolUrlCtx(config);
  const sshServer = config.enableSshTarpit
    ? await createSshTarpitServer({
        config,
        clock: systemClock,
        onEvent: onProtoEvent,
        bindHost: trapBind,
        trustedProxyIps: config.trustedProxyIps,
      })
    : null;
  const redisServer = config.enableRedisBait
    ? await createRedisBaitServer({
        config,
        world,
        clock: systemClock,
        urlCtx: protoUrlCtx,
        onEvent: onProtoEvent,
        bindHost: trapBind,
        trustedProxyIps: config.trustedProxyIps,
      })
    : null;

  const dashServer = await createDashboardServer({
    config,
    manifest,
    secret,
    privateDir: paths.private,
    dataDir: config.dataDir,
    stateDir: paths.state,
    telemetry,
    geoip,
    clock: systemClock,
    phase: 4,
  });

  const hAddr = dashServer.address();
  const tAddr = trapServer.address();
  process.stdout.write(
    `[agenttrap] phase=4 ready profile=${manifest.profile} epoch=${manifest.epoch} trap=http://${tAddr.address}:${tAddr.port} dashboard=http://${hAddr.address}:${hAddr.port} ssh=${Boolean(sshServer)} redis=${Boolean(redisServer)}\n`,
  );

  const shutdown = async () => {
    trapServer.close();
    dashServer.close();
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
