import assert from 'node:assert/strict';
import test from 'node:test';

import { runAudit } from '../scripts/audit.js';
import { runSimulation } from '../scripts/sim.js';

test('tiered 19-check audit reports 0 Critical Errors across path/wildcard and en/zh-CN/bilingual', async () => {
  const combos = [
    { hostMode: 'path', trapLang: 'en' },
    { hostMode: 'path', trapLang: 'zh-CN' },
    { hostMode: 'path', trapLang: 'bilingual' },
    { hostMode: 'wildcard', trapLang: 'bilingual' },
  ];
  for (const combo of combos) {
    const res = await runAudit({ ...combo, maxHosts: 16 });
    assert.equal(
      res.errors.length,
      0,
      `Audit errors for ${JSON.stringify(combo)}: ${JSON.stringify(res.errors)}`,
    );
  }
});

test('local load simulation stays under 150 MB RSS target with healthy Event Loop latency', async () => {
  const stats = await runSimulation({ concurrency: 30, totalRequests: 300 });
  assert.equal(stats.statuses[200], 300);
  assert.ok(stats.rssMb < 150, `Expected RSS < 150 MB, got ${stats.rssMb} MB`);
  assert.ok(stats.eldP99Ms < 200, `Expected healthy event loop p99, got ${stats.eldP99Ms} ms`);
});
