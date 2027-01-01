// Phase 0 stub for the isolated alert-shipper sidecar (UID 10002).
// Verifies read-only access to /app/alerts and writable access to /app/state only.
// Full At-Least-Once HTTPS webhook delivery with single-resolution lookup lands in Phase 3.

import fs from 'node:fs/promises';
import path from 'node:path';

const alertsDir = process.env.ALERTS_DIR || '/app/alerts';
const stateDir = process.env.STATE_DIR || '/app/state';

async function main() {
  await fs.access(alertsDir, fs.constants.R_OK);
  await fs.access(stateDir, fs.constants.W_OK);
  const checkpointPath = path.join(stateDir, 'checkpoint.json');
  try {
    await fs.access(checkpointPath);
  } catch {
    await fs.writeFile(checkpointPath, JSON.stringify({ inode: 0, offset: 0 }) + '\n', { mode: 0o600 });
  }
  process.stdout.write('[alert-shipper] phase=0 boundary verified (waiting for Phase 3 webhook runner)\n');
  const timer = setInterval(() => {}, 60_000);
  const stop = () => {
    clearInterval(timer);
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch((err) => {
  process.stderr.write(`[alert-shipper] failed: ${err.message}\n`);
  process.exit(1);
});
