import './load-env.js';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, getPublicConnectorSummary, PROJECT_ROOT } from './config.js';
import { createChamber, SPECIMENS } from './chamber.js';
import { DossierStore } from './store.js';
import { runDetonationInvestigation } from './agent.js';
import { probeGatewayConnections, queryPineconeMemory } from './connectors.js';

const PUBLIC_DIR = path.join(PROJECT_ROOT, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.md': 'text/markdown; charset=utf-8',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, reqPath) {
  const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
  const safePath = path.resolve(PUBLIC_DIR, rel);
  if (!safePath.startsWith(PUBLIC_DIR + path.sep) && safePath !== path.join(PUBLIC_DIR, 'index.html')) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }
  if (!fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
    sendJson(res, 404, { error: 'Not found' });
    return;
  }
  const ext = path.extname(safePath).toLowerCase();
  const data = fs.readFileSync(safePath);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': data.length,
    'Cache-Control': 'no-cache',
  });
  res.end(data);
}

export function createCanaryApp(overrides = {}) {
  const config = overrides.config || loadConfig(process.env);
  const fetchImpl = overrides.fetchImpl || fetch;
  const chamber = overrides.chamber || createChamber(config, fetchImpl);
  const store = overrides.store || new DossierStore(config);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = url.pathname;

    try {
      // GET /api/status — live two-Sprite topology, connector summary, & chamber checkpoint status
      if (req.method === 'GET' && pathname === '/api/status') {
        const [chamberStatus, gatewayDiscovery] = await Promise.all([
          chamber.getStatus(),
          config.chamberMode === 'sprite' ? probeGatewayConnections(fetchImpl) : Promise.resolve({ available: false, connections: [] }),
        ]);
        sendJson(res, 200, {
          app: 'canary',
          version: '1.0.0',
          hub: {
            role: 'canary-hub (Control & Connectors Sprite)',
            untrustedCodeExecuted: 0,
            rawProviderKeysInVm: 0,
            connectors: getPublicConnectorSummary(config),
            gatewayDiscovery,
          },
          chamber: chamberStatus,
          limits: {
            dailyLimit: config.dailyLimit,
            maxConcurrent: config.maxConcurrent,
            activeRuns: store.activeRuns,
          },
          dossierCount: store.dossiers.length,
        });
        return;
      }

      // GET /api/specimens — built-in 1-click runnable demo specimens
      if (req.method === 'GET' && pathname === '/api/specimens') {
        sendJson(res, 200, {
          specimens: SPECIMENS.map(({ id, name, badge, expectedVerdict, tagline, ecosystem }) => ({
            id,
            name,
            badge,
            expectedVerdict,
            tagline,
            ecosystem,
          })),
        });
        return;
      }

      // GET /api/dossiers — list history or semantic search via ?q=
      if (req.method === 'GET' && pathname === '/api/dossiers') {
        const q = (url.searchParams.get('q') || '').trim();
        if (!q) {
          sendJson(res, 200, { source: 'local-store', results: store.list() });
          return;
        }
        // Query Pinecone Connector first if active, hydrate from store, fallback to local semantic search
        const pc = await queryPineconeMemory(config, q, 8, fetchImpl);
        if (pc && pc.matches.length > 0) {
          const hydrated = pc.matches
            .map((m) => {
              const d = store.getById(m.id);
              if (!d) return null;
              return {
                id: d.id,
                targetLabel: d.targetLabel,
                verdict: d.assessment.verdict,
                riskScore: d.assessment.riskScore,
                utilityScore: d.assessment.utilityScore,
                headline: d.assessment.headline,
                createdAt: d.createdAt,
                score: Number((m.score || 0).toFixed(2)),
              };
            })
            .filter(Boolean);
          if (hydrated.length > 0) {
            sendJson(res, 200, { source: pc.source, query: q, results: hydrated });
            return;
          }
        }
        sendJson(res, 200, { source: 'local-semantic-index', query: q, results: store.searchLocal(q, 8) });
        return;
      }

      // GET /api/dossiers/:id (or /:id/markdown)
      if (req.method === 'GET' && pathname.startsWith('/api/dossiers/')) {
        const rest = pathname.slice('/api/dossiers/'.length);
        const wantMd = rest.endsWith('/markdown');
        const id = wantMd ? rest.slice(0, -'/markdown'.length) : rest;
        const dossier = store.getById(id);
        if (!dossier) {
          sendJson(res, 404, { error: 'Dossier not found' });
          return;
        }
        if (wantMd) {
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Content-Disposition': `attachment; filename="canary-${dossier.id.slice(0, 8)}.md"`,
          });
          res.end(dossier.markdown);
          return;
        }
        sendJson(res, 200, { dossier });
        return;
      }

      // POST /api/detonate — streams NDJSON/SSE live telemetry if Accept: text/event-stream, or JSON otherwise
      if (req.method === 'POST' && pathname === '/api/detonate') {
        const slot = store.reserveRunSlot();
        if (!slot.ok) {
          sendJson(res, slot.status, { error: slot.error });
          return;
        }

        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          store.releaseRunSlot();
          sendJson(res, 400, { error: err.message });
          return;
        }

        const wantSse = String(req.headers.accept || '').includes('text/event-stream');
        if (wantSse) {
          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache',
            Connection: 'keep-alive',
          });
          const sendSse = (ev) => {
            if (!res.writableEnded) {
              res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
            }
          };

          try {
            await runDetonationInvestigation({
              config,
              chamber,
              store,
              input: body,
              onEvent: sendSse,
              fetchImpl,
            });
          } catch (err) {
            sendSse({ type: 'error', error: err.message });
          } finally {
            store.releaseRunSlot();
            if (!res.writableEnded) res.end();
          }
          return;
        }

        try {
          const result = await runDetonationInvestigation({
            config,
            chamber,
            store,
            input: body,
            fetchImpl,
          });
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
        } finally {
          store.releaseRunSlot();
        }
        return;
      }

      // POST /api/chamber/restore — one-click Vaporize & Restore Clean Baseline (~300ms on Sprites!)
      if (req.method === 'POST' && pathname === '/api/chamber/restore') {
        const result = await chamber.restoreBaseline();
        const chamberStatus = await chamber.getStatus();
        sendJson(res, 200, { result, chamber: chamberStatus });
        return;
      }

      // POST /api/chamber/checkpoint — save a named checkpoint for clean tools worth keeping
      if (req.method === 'POST' && pathname === '/api/chamber/checkpoint') {
        const body = await readJsonBody(req);
        const result = await chamber.createCheckpoint(body.comment || 'Saved clean tool snapshot');
        const chamberStatus = await chamber.getStatus();
        sendJson(res, 200, { result, chamber: chamberStatus });
        return;
      }

      // Static frontend assets
      if (req.method === 'GET') {
        serveStaticFile(res, pathname);
        return;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { error: err?.message || 'Internal server error' });
      }
    }
  });

  return { server, config, chamber, store };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { server, config } = createCanaryApp();
  server.listen(config.port, config.host, () => {
    console.log(
      `[Canary Hub] listening on http://${config.host}:${config.port} ` +
      `(chamber=${config.chamberMode}:${config.chamberSprite}, ollama=${config.ollamaUrl ? 'connector' : 'deterministic'})`,
    );
  });
}
