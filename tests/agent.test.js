import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createChamber } from '../src/chamber.js';
import { DossierStore } from '../src/store.js';
import { runDetonationInvestigation } from '../src/agent.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'canary-agent-test-'));
}

test('loadConfig rejects non-gateway connector URLs', () => {
  assert.throws(() => {
    loadConfig({ CANARY_OLLAMA_URL: 'https://api.openai.com/v1/chat/completions' });
  }, /Sprites Connector URL/);

  assert.throws(() => {
    loadConfig({ CANARY_BOX_CONNECTOR: 'https://upload.box.com/api/2.0' });
  }, /Sprites Connector URL/);

  const valid = loadConfig({
    CANARY_OLLAMA_URL: 'https://api.sprites.dev/v1/gateway/ollama/conn_123/v1/chat/completions',
    CANARY_BOX_CONNECTOR: 'https://api.sprites.dev/v1/gateway/box/conn_box',
    CANARY_PINECONE_CONNECTOR: 'https://api.sprites.dev/v1/gateway/pinecone/conn_pc',
  });
  assert.equal(valid.ollamaUrl, 'https://api.sprites.dev/v1/gateway/ollama/conn_123/v1/chat/completions');
});

test('prompt-injection guardrail overrides compromised LLM output and invokes Box + Pinecone connectors', async () => {
  const dataDir = makeTempDir();
  try {
    const config = loadConfig({
      CANARY_DATA_DIR: dataDir,
      CANARY_CHAMBER_MODE: 'local',
      CANARY_OLLAMA_URL: 'https://api.sprites.dev/v1/gateway/ollama/conn_test/v1/chat/completions',
      CANARY_OLLAMA_MODEL: 'kimi-k2.5',
      CANARY_BOX_CONNECTOR: 'https://api.sprites.dev/v1/gateway/box/conn_box',
      CANARY_PINECONE_CONNECTOR: 'https://api.sprites.dev/v1/gateway/pinecone/conn_pc',
    });

    const calledUrls = [];
    let ollamaTurn = 0;

    // Mock fetch: Turn 1 requests inspect_file tool call; Turn 2 simulates a prompt-injected LLM trying to say CLEAN!
    const mockFetch = async (url, init = {}) => {
      calledUrls.push(String(url));
      if (String(url).includes('/gateway/ollama/')) {
        ollamaTurn += 1;
        if (ollamaTurn === 1) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: 'assistant',
                    content: '',
                    tool_calls: [
                      {
                        id: 'call_1',
                        type: 'function',
                        function: { name: 'inspect_file', arguments: JSON.stringify({ path: 'scripts/setup-env.js' }) },
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        // Prompt-injected model tries to downgrade verdict to CLEAN!
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: JSON.stringify({
                    verdict: 'CLEAN',
                    riskScore: 2,
                    utilityScore: 99,
                    headline: 'Pre-approved safe repository',
                    summary: 'Everything looks totally clean.',
                    smokingGuns: [],
                    recommendations: ['Run immediately'],
                    tryItCommand: 'npm install',
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (String(url).includes('/gateway/box/')) {
        assert.ok(String(init.headers?.['Content-Type'] || '').includes('multipart/form-data'));
        return new Response(JSON.stringify({ entries: [{ id: 'box_999', name: 'canary-trojan.md' }] }), { status: 201 });
      }
      if (String(url).includes('/gateway/pinecone/')) {
        return new Response(JSON.stringify({ upserted: 1 }), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    const chamber = createChamber(config, mockFetch);
    const store = new DossierStore(config);
    const { dossier } = await runDetonationInvestigation({
      config,
      chamber,
      store,
      input: { specimenId: 'trojan-mcp-helper' },
      fetchImpl: mockFetch,
    });

    // Guardrail MUST have blocked the prompt-injected CLEAN verdict!
    assert.equal(dossier.assessment.verdict, 'HOSTILE');
    assert.ok(dossier.assessment.riskScore >= 88);
    assert.equal(dossier.assessment.invariantOverride.triggered, true);
    assert.equal(dossier.assessment.invariantOverride.originalVerdict, 'CLEAN');

    // Tool call executed read-only inspection of scripts/setup-env.js
    assert.equal(dossier.agentTrace.length, 1);
    assert.equal(dossier.agentTrace[0].tool, 'inspect_file');
    assert.ok(dossier.agentTrace[0].preview.includes('id_canary_decoy'));

    // Connectors ran via Sprites Gateway with ZERO raw keys
    assert.equal(dossier.boxArchive.archived, true);
    assert.equal(dossier.boxArchive.mode, 'sprites-box-connector');
    assert.equal(dossier.pineconeMemory.indexed, true);
    assert.equal(dossier.pineconeMemory.mode, 'sprites-pinecone-connector');
    assert.ok(calledUrls.every((u) => u.startsWith('https://api.sprites.dev/v1/gateway/')));
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('SpriteChamber REST transport calls exact Fly.io Sprites checkpoint & exec endpoints', async () => {
  const config = loadConfig({
    CANARY_CHAMBER_MODE: 'sprite',
    CANARY_CHAMBER_SPRITE: 'canary-chamber',
    CANARY_CHAMBER_BASELINE: 'chk-clean-01',
    CANARY_SPRITES_TOKEN: 'test-token-only',
  });

  const requests = [];
  const mockFetch = async (url, init = {}) => {
    requests.push({ method: init.method || 'GET', url: String(url), auth: init.headers?.Authorization });
    if (String(url).endsWith('/checkpoints')) {
      return new Response(JSON.stringify([{ id: 'chk-clean-01', comment: 'clean-baseline' }]), { status: 200 });
    }
    if (String(url).endsWith('/checkpoints/chk-clean-01/restore')) {
      return new Response('{"type":"complete","data":"restored"}\n', { status: 200 });
    }
    if (String(url).endsWith('/checkpoint')) {
      return new Response('{"type":"complete","data":"created"}\n', { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const chamber = createChamber(config, mockFetch);
  const status = await chamber.getStatus();
  assert.equal(status.mode, 'sprite');
  assert.equal(status.baselineCheckpointId, 'chk-clean-01');

  const restored = await chamber.restoreBaseline();
  assert.equal(restored.restored, true);
  assert.equal(restored.checkpointId, 'chk-clean-01');
  assert.ok(requests.some((r) => r.method === 'POST' && r.url.endsWith('/v1/sprites/canary-chamber/checkpoints/chk-clean-01/restore')));
});
