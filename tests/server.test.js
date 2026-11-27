import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createCanaryApp } from '../src/server.js';

test('HTTP + SSE end-to-end flow: detonate -> dirty chamber -> restore -> clean -> semantic search', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-server-test-'));
  const config = loadConfig({ CANARY_DATA_DIR: dataDir, CANARY_CHAMBER_MODE: 'local', PORT: '0' });
  const { server } = createCanaryApp({ config });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. UI & Status & Specimens
    const uiRes = await fetch(`${base}/`);
    assert.equal(uiRes.status, 200);
    const html = await uiRes.text();
    assert.ok(html.includes('CANARY'));

    const statusRes = await fetch(`${base}/api/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.chamber.status, 'clean');
    assert.equal(statusJson.chamber.connectorsAttached, 0);

    const specRes = await fetch(`${base}/api/specimens`);
    const specJson = await specRes.json();
    assert.equal(specJson.specimens.length, 3);

    // 2. Detonate HOSTILE specimen over SSE stream
    const sseRes = await fetch(`${base}/api/detonate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
      body: JSON.stringify({ specimenId: 'trojan-mcp-helper' }),
    });
    assert.equal(sseRes.status, 200);
    const sseText = await sseRes.text();
    assert.ok(sseText.includes('event: stage'));
    assert.ok(sseText.includes('event: telemetry'));
    assert.ok(sseText.includes('event: complete'));

    const completeLine = sseText
      .split('\n\n')
      .find((b) => b.startsWith('event: complete'))
      .split('\n')
      .find((l) => l.startsWith('data: '));
    const completePayload = JSON.parse(completeLine.slice(6));
    assert.equal(completePayload.dossier.assessment.verdict, 'HOSTILE');
    assert.equal(completePayload.chamber.status, 'dirty');

    // 3. One-click Vaporize & Restore Baseline
    const restoreRes = await fetch(`${base}/api/chamber/restore`, { method: 'POST' });
    assert.equal(restoreRes.status, 200);
    const restoreJson = await restoreRes.json();
    assert.equal(restoreJson.result.restored, true);
    assert.equal(restoreJson.chamber.status, 'clean');
    assert.equal(restoreJson.chamber.dirtyFilesCount, 0);

    // 4. Detonate CLEAN specimen & save named checkpoint
    const cleanRes = await fetch(`${base}/api/detonate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ specimenId: 'clean-slugify-cli' }),
    });
    assert.equal(cleanRes.status, 200);
    const cleanJson = await cleanRes.json();
    assert.equal(cleanJson.dossier.assessment.verdict, 'CLEAN');

    const cpRes = await fetch(`${base}/api/chamber/checkpoint`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ comment: 'clean-slugify-verified' }),
    });
    assert.equal(cpRes.status, 200);
    const cpJson = await cpRes.json();
    assert.equal(cpJson.result.created, true);

    // 5. Semantic search & Markdown download
    const searchRes = await fetch(`${base}/api/dossiers?q=bashrc`);
    const searchJson = await searchRes.json();
    assert.equal(searchJson.results[0].targetLabel, 'trojan-mcp-helper');

    const mdRes = await fetch(`${base}/api/dossiers/${encodeURIComponent(completePayload.dossier.id)}/markdown`);
    assert.equal(mdRes.status, 200);
    const mdText = await mdRes.text();
    assert.ok(mdText.includes('# Canary Forensic Dossier: trojan-mcp-helper'));
    assert.ok(mdText.includes('HOSTILE'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
