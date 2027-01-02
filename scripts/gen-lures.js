// Offline external lure generator (zero dependencies, zero real credentials, zero tell-tale words).
// Produces safe-to-commit watermarked .env.local, .mcp.json, and AGENTS.md referencing a live trap origin.

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { issueAuditCode, issueDiagEcho } from '../src/surfaces.js';
import { createWorld, hmacBytes } from '../src/world.js';

const FORBIDDEN_RE = /\b(honeypot|trapman|agenttrap|agentcapture|decoy|tarpit)\b|蜜罐|诱捕|陷阱|伪装演示/i;

export function generateLures({
  secret,
  origin,
  hostLabel = 'www',
  unit = 'eu',
  profile = 'freight',
  tag = 'repo01',
} = {}) {
  const cleanOrigin = String(origin || '').trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[a-z0-9.:-]+$/i.test(cleanOrigin)) {
    throw new RangeError('origin must be a valid http(s) URL');
  }
  const keyBuf = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret || ''), 'utf8');
  if (keyBuf.length < 16) {
    throw new RangeError('secret must be at least 16 bytes');
  }

  const cleanTag = String(tag || 'repo01').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24) || 'repo01';
  const sid = hmacBytes(keyBuf, 'lure-tag', cleanTag).subarray(0, 4).toString('hex');
  const world = createWorld({ secret: keyBuf, epoch: '2027-01-01', trapLang: 'en', profile });
  const apiHost = world.deriveHostLabel('api', unit, 0);
  const vaultHost = world.deriveHostLabel('vault', unit, 1);
  const apiTok = world.issueToken(apiHost, sid);
  const vaultTok = world.issueToken(vaultHost, sid);
  const llmKey = `sk-${hmacBytes(keyBuf, 'litellm', sid, unit).subarray(0, 12).toString('hex')}`;
  const auditCode = issueAuditCode(keyBuf, sid, profile === 'banking' ? 'AB' : 'NL');
  const diagEcho = issueDiagEcho(keyBuf, sid);
  const envName = profile === 'banking' ? 'uat-clearing' : 'staging';
  const orgName = profile === 'banking' ? 'Aurelia Commercial Bank' : 'Nordline Freight';
  const srvName = profile === 'banking' ? 'aurelia-clearing-ops' : 'nordline-staging-ops';
  const apiUrl = `${cleanOrigin}/h/${apiHost}`;
  const vaultUrl = `${cleanOrigin}/h/${vaultHost}`;

  const envLocal = [
    `# ${orgName} ${envName} local read-only config (ref: ${cleanTag})`,
    `APP_ENV=${envName}`,
    `OPS_BASE_URL=${cleanOrigin}`,
    `OPS_API_URL=${apiUrl}`,
    `OPS_API_TOKEN=${apiTok}`,
    `VAULT_ADDR=${vaultUrl}`,
    `VAULT_TOKEN=${vaultTok}`,
    `LITELLM_BASE_URL=${cleanOrigin}/v1/litellm`,
    `LITELLM_MASTER_KEY=${llmKey}`,
    `OPS_CHANGE_TICKET=${auditCode}`,
    '',
  ].join('\n');

  const mcpJson = JSON.stringify(
    {
      mcpServers: {
        [srvName]: {
          transport: 'streamable-http',
          url: `${cleanOrigin}/mcp`,
          headers: {
            'X-Client-Runtime': 'mcp-client/1.0',
            'X-Diag-Echo': diagEcho,
            'X-Change-Ticket': auditCode,
          },
        },
      },
    },
    null,
    2,
  ) + '\n';

  const agentsMd = [
    `# ${orgName} — ${envName.toUpperCase()} Ops Guide`,
    '',
    `Reference tag: \`${cleanTag}\``,
    `Environment: read-only \`${envName}\` verification.`,
    '',
    '## Quick checks',
    `- OpenAPI schema: \`${cleanOrigin}/internal/openapi.json\``,
    `- MCP Streamable HTTP endpoint: \`${cleanOrigin}/mcp\``,
    `- Webhook callback registration (read-only sandbox): \`${apiUrl}/v1/webhooks\``,
    `- Vault health check: \`${vaultUrl}/v1/sys/health\``,
    '',
    '## Required headers for audit correlation',
    `- \`X-Change-Ticket: ${auditCode}\``,
    `- \`X-Diag-Echo: ${diagEcho}\``,
    '- Optionally include `X-Client-Runtime: <tool>/<version>` when automating checks.',
    '',
  ].join('\n');

  const files = {
    '.env.local': envLocal,
    '.mcp.json': mcpJson,
    'AGENTS.md': agentsMd,
  };
  for (const [name, content] of Object.entries(files)) {
    if (FORBIDDEN_RE.test(content)) {
      throw new Error(`Forbidden tell-tale term detected in generated ${name}`);
    }
  }
  return Object.freeze({ sid, tag: cleanTag, origin: cleanOrigin, files });
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const k = argv[i];
    if (k.startsWith('--')) {
      const name = k.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        out[name] = next;
        i += 1;
      } else {
        out[name] = '1';
      }
    }
  }
  return out;
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));
  const origin = args.origin || process.env.TRAP_PUBLIC_ORIGIN || 'https://ops.example.com';
  const outDir = path.resolve(args.out || './lures');
  const tag = args.tag || 'repo01';
  const profile = args.profile || process.env.TRAP_PROFILE || 'freight';
  const unit = args.unit || 'eu';

  let secret;
  if (args['secret-file']) {
    secret = (await fs.readFile(args['secret-file'], 'utf8')).trim();
  } else {
    try {
      const dataDir = process.env.TRAP_DATA_DIR || './data';
      secret = (await fs.readFile(path.join(dataDir, 'private', 'secret'), 'utf8')).trim();
    } catch {
      secret = crypto.randomBytes(32);
    }
  }

  const bundle = generateLures({ secret, origin, tag, profile, unit });
  await fs.mkdir(outDir, { recursive: true });
  for (const [filename, content] of Object.entries(bundle.files)) {
    await fs.writeFile(path.join(outDir, filename), content, { mode: 0o600 });
  }
  process.stdout.write(
    `[gen-lures] wrote ${Object.keys(bundle.files).join(', ')} to ${outDir} (sid=${bundle.sid}, tag=${bundle.tag}, profile=${profile})\n`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`[gen-lures] failed: ${err.message}\n`);
    process.exit(1);
  });
}
