// Lightweight local load & Event-Loop latency benchmark harness (strictly 127.0.0.1:0).

import crypto from 'node:crypto';
import http from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { createFixedClock } from '../src/clock.js';
import { loadConfig } from '../src/config.js';
import { createTrapServer } from '../src/trap.js';
import { createWorld } from '../src/world.js';

function getPath(port, reqPath) {
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method: 'GET' }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode || 0));
    });
    req.on('error', () => resolve(0));
    req.end();
  });
}

export async function runSimulation({ concurrency = 30, totalRequests = 300 } = {}) {
  const secret = crypto.randomBytes(32);
  const clock = createFixedClock('2027-01-15T12:00:00.000Z');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const config = loadConfig({ TRAP_RATE: '10000', TRAP_BURST: '20000', TRAP_MAX_ACTIVE: '150' });
  const apiEu = world.deriveHostLabel('api', 'eu', 0);
  const paths = ['/', '/AGENTS.md', `/h/${apiEu}/v1/orders`, `/h/${apiEu}/v1/reports/summary`, '/portal/api/dataset?page=2'];

  const server = await createTrapServer({
    config,
    world,
    clock,
    disableJitter: true,
    bindHost: '127.0.0.1',
    listenPort: 0,
  });

  const eld = monitorEventLoopDelay({ resolution: 10 });
  eld.enable();
  const started = Date.now();
  const statuses = {};
  let issued = 0;

  try {
    const port = server.address().port;
    const workers = Array.from({ length: concurrency }, async () => {
      while (true) {
        const idx = issued;
        if (idx >= totalRequests) break;
        issued += 1;
        const status = await getPath(port, paths[idx % paths.length]);
        statuses[status] = (statuses[status] || 0) + 1;
      }
    });
    await Promise.all(workers);
  } finally {
    eld.disable();
    await new Promise((resolve) => server.close(resolve));
  }

  const elapsedMs = Math.max(1, Date.now() - started);
  const rssMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
  const eldP99Ms = Number((eld.percentile(99) / 1e6).toFixed(2));
  return {
    totalRequests,
    concurrency,
    elapsedMs,
    rps: Math.round((totalRequests / elapsedMs) * 1000),
    rssMb,
    eldP99Ms,
    statuses,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runSimulation({
    concurrency: Number(process.env.SIM_CONCURRENCY || 40),
    totalRequests: Number(process.env.SIM_REQUESTS || 400),
  })
    .then((res) => process.stdout.write(`${JSON.stringify(res, null, 2)}\n`))
    .catch((err) => {
      process.stderr.write(`[sim] failed: ${err.message}\n`);
      process.exit(1);
    });
}
