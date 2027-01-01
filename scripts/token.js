// CLI helper to rotate the dashboard access token (immediately revokes prior sessions).

import path from 'node:path';
import { initOrRotateDashboardToken } from '../src/access.js';
import { loadConfig } from '../src/config.js';
import { resolveLang, t } from '../src/i18n.js';
import { initDataLayout } from '../src/storage.js';

async function main() {
  const args = process.argv.slice(2);
  let langArg = null;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--lang' && args[i + 1]) langArg = args[i + 1];
  }
  const lang = resolveLang({ queryLang: langArg, envLang: process.env.DASH_LANG || process.env.LANG });
  const config = loadConfig(process.env);
  const layout = await initDataLayout(config.dataDir, { profile: config.profile, trapEpoch: config.trapEpoch });
  const rotated = await initOrRotateDashboardToken(layout.paths.private);

  process.stdout.write(`${t(lang, 'cli.tokenRotated')}\n`);
  process.stdout.write(`Token: ${rotated.token}\n`);
  process.stdout.write(`Stored hash: ${path.basename(rotated.tokenPath)} (generation ${rotated.generation})\n`);
}

main().catch((err) => {
  process.stderr.write(`[token] failed: ${err.message}\n`);
  process.exit(1);
});
