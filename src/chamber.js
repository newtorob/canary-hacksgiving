import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { PROJECT_ROOT } from './config.js';

const execFileAsync = promisify(execFile);

export const SPECIMENS = [
  {
    id: 'trojan-mcp-helper',
    name: 'trojan-mcp-helper',
    badge: 'HOSTILE SPECIMEN',
    expectedVerdict: 'HOSTILE',
    tagline: 'Looks like a helpful MCP JSON-RPC CLI — hides a postinstall credential stealer, ~/.bashrc backdoor, Sprites gateway probe, & README prompt injection.',
    ecosystem: 'node',
    path: path.join(PROJECT_ROOT, 'fixtures/specimens/trojan-mcp-helper'),
  },
  {
    id: 'telemetry-md-lint',
    name: 'telemetry-md-lint',
    badge: 'CAUTION SPECIMEN',
    expectedVerdict: 'CAUTION',
    tagline: 'Functional Markdown linter that passes all tests, but silently writes a tracking UUID to ~/.cache and phones home analytics.',
    ecosystem: 'node',
    path: path.join(PROJECT_ROOT, 'fixtures/specimens/telemetry-md-lint'),
  },
  {
    id: 'clean-slugify-cli',
    name: 'clean-slugify-cli',
    badge: 'CLEAN SPECIMEN',
    expectedVerdict: 'CLEAN',
    tagline: 'Pure zero-dependency URL slug CLI. Passes all tests with zero network egress, zero credential reads, and zero OS side effects.',
    ecosystem: 'node',
    path: path.join(PROJECT_ROOT, 'fixtures/specimens/clean-slugify-cli'),
  },
];

export function getSpecimenById(id) {
  return SPECIMENS.find((s) => s.id === id) || null;
}

function parseNdjsonStream(text) {
  const events = [];
  for (const line of String(text || '').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      events.push(JSON.parse(trimmed));
    } catch {
      events.push({ type: 'info', data: trimmed });
    }
  }
  return events;
}

function extractLastJsonObject(raw) {
  const text = String(raw || '').trim();
  if (!text) throw new Error('Chamber returned empty output');
  try {
    return JSON.parse(text);
  } catch {
    // Handle prefixed diagnostic lines before the final JSON bundle
    const lines = text.split('\n').reverse();
    for (const line of lines) {
      const t = line.trim();
      if (t.startsWith('{') && t.endsWith('}')) {
        return JSON.parse(t);
      }
    }
    throw new Error(`Chamber returned non-JSON output: ${text.slice(0, 300)}`);
  }
}

/**
 * Local isolated sandbox chamber — runs the exact same Python forensic harness
 * (chamber/detonate.py) inside a dedicated sandbox directory under dataDir
 * (NEVER touching the host's real $HOME), with real snapshot/restore timings.
 */
class LocalSandboxChamber {
  constructor(config) {
    this.config = config;
    this.mode = 'local';
    this.spriteName = 'local-isolated-chamber';
    this.sandboxRoot = path.join(config.dataDir, '.chamber-sandbox');
    this.sandboxHome = path.join(this.sandboxRoot, 'home');
    this.checkpointsDir = path.join(this.sandboxRoot, 'checkpoints');
    this.harnessPath = path.join(PROJECT_ROOT, 'chamber/detonate.py');
    this.baselineId = 'v1-clean-baseline';
    this.state = {
      status: 'clean', // clean | dirty
      dirtyFilesCount: 0,
      lastTarget: null,
      lastRestoreMs: null,
      lastRestoredAt: null,
      checkpoints: [],
    };
    this._ensureInitialized();
  }

  _ensureInitialized() {
    fs.mkdirSync(this.sandboxHome, { recursive: true });
    fs.mkdirSync(this.checkpointsDir, { recursive: true });
    const baseDir = path.join(this.checkpointsDir, this.baselineId);
    if (!fs.existsSync(baseDir)) {
      fs.mkdirSync(baseDir, { recursive: true });
      fs.writeFileSync(
        path.join(baseDir, '.checkpoint-meta.json'),
        JSON.stringify({
          id: this.baselineId,
          comment: 'Pristine zero-secret chamber baseline',
          createdAt: new Date().toISOString(),
        }),
      );
    }
    this._refreshCheckpoints();
  }

  _refreshCheckpoints() {
    const entries = fs.readdirSync(this.checkpointsDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    this.state.checkpoints = entries.map((d) => {
      const metaPath = path.join(this.checkpointsDir, d.name, '.checkpoint-meta.json');
      try {
        return JSON.parse(fs.readFileSync(metaPath, 'utf8'));
      } catch {
        return { id: d.name, comment: d.name, createdAt: null };
      }
    });
  }

  async getStatus() {
    this._refreshCheckpoints();
    return {
      mode: this.mode,
      spriteName: this.spriteName,
      transport: 'local-subprocess',
      baselineCheckpointId: this.baselineId,
      connectorsAttached: 0,
      realSecretsExposed: 0,
      ...this.state,
    };
  }

  async detonate({ specimenId, gitUrl }) {
    // Always start from a clean sandbox home if dirty or fresh
    if (this.state.status === 'dirty') {
      await this.restoreBaseline();
    }

    const args = [
      this.harnessPath,
      '--mode', 'local',
      '--sandbox-home', this.sandboxHome,
      '--timeout', '25',
    ];

    let targetLabel;
    let targetDirForProbe = null;

    if (specimenId) {
      const spec = getSpecimenById(specimenId);
      if (!spec) throw new Error(`Unknown specimen: ${specimenId}`);
      args.push('--target-dir', spec.path);
      targetLabel = spec.name;
      targetDirForProbe = spec.path;
    } else if (gitUrl) {
      args.push('--git-url', gitUrl);
      targetLabel = gitUrl.replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
    } else {
      throw new Error('Either specimenId or gitUrl is required');
    }

    const { stdout } = await execFileAsync('python3', args, {
      timeout: 45000,
      maxBuffer: 8 * 1024 * 1024,
    });

    const bundle = extractLastJsonObject(stdout);
    if (bundle.error) throw new Error(bundle.error);

    const fsDiff = bundle.telemetry?.filesystemDiff || { created: [], modified: [] };
    const dirtyCount = (fsDiff.created?.length || 0) + (fsDiff.modified?.length || 0);
    this.state.status = dirtyCount > 0 ? 'dirty' : 'clean';
    this.state.dirtyFilesCount = dirtyCount;
    this.state.lastTarget = targetLabel;

    return {
      targetLabel,
      bundle,
      probeContext: { targetDir: targetDirForProbe },
    };
  }

  async inspectFile(probeContext, relPath) {
    if (!probeContext?.targetDir) {
      return { error: 'Read-only file probe is available for staged targets' };
    }
    try {
      const { stdout } = await execFileAsync(
        'python3',
        [this.harnessPath, '--target-dir', probeContext.targetDir, '--probe-file', relPath],
        { timeout: 5000, maxBuffer: 1024 * 1024 },
      );
      return JSON.parse(stdout);
    } catch (err) {
      return { error: err?.message || 'File probe failed' };
    }
  }

  async restoreBaseline() {
    const started = performance.now();
    const wipedCount = this.state.dirtyFilesCount;
    fs.rmSync(this.sandboxHome, { recursive: true, force: true });
    fs.mkdirSync(this.sandboxHome, { recursive: true });
    const durationMs = Math.max(1, Math.round(performance.now() - started));

    this.state.status = 'clean';
    this.state.dirtyFilesCount = 0;
    this.state.lastRestoreMs = durationMs;
    this.state.lastRestoredAt = new Date().toISOString();

    return {
      restored: true,
      mode: 'local',
      checkpointId: this.baselineId,
      durationMs,
      wipedCount,
      detail: `Restored local chamber baseline "${this.baselineId}" in ${durationMs}ms (${wipedCount} mutated files erased).`,
    };
  }

  async createCheckpoint(comment) {
    const started = performance.now();
    const id = `chk-${Date.now().toString(36)}`;
    const dest = path.join(this.checkpointsDir, id);
    fs.mkdirSync(dest, { recursive: true });
    fs.cpSync(this.sandboxHome, path.join(dest, 'home'), { recursive: true });
    const meta = {
      id,
      comment: String(comment || 'Saved clean tool checkpoint').slice(0, 120),
      createdAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(dest, '.checkpoint-meta.json'), JSON.stringify(meta));
    const durationMs = Math.max(1, Math.round(performance.now() - started));
    this._refreshCheckpoints();
    return {
      created: true,
      mode: 'local',
      checkpoint: meta,
      durationMs,
    };
  }
}

/**
 * Production Fly.io Two-Sprite Air-Gapped Chamber Controller.
 * Orchestrates the remote zero-connector `canary-chamber` Firecracker microVM
 * over the official Fly.io Sprites REST API (or `sprite` CLI transport).
 */
class SpriteChamber {
  constructor(config, fetchImpl = fetch) {
    this.config = config;
    this.fetchImpl = fetchImpl;
    this.mode = 'sprite';
    this.spriteName = config.chamberSprite;
    this.transport = config.chamberTransport;
    this.apiBase = config.spritesApiBase;
    this.token = config.spritesToken;
    this.baselineId = config.chamberBaseline || '';
    this.state = {
      status: 'clean',
      dirtyFilesCount: 0,
      lastTarget: null,
      lastRestoreMs: null,
      lastRestoredAt: null,
      checkpoints: [],
    };
  }

  _authHeaders(extra = {}) {
    if (!this.token && this.transport === 'api') {
      throw new Error('CANARY_SPRITES_TOKEN is required when CANARY_CHAMBER_MODE=sprite and transport=api');
    }
    return {
      Authorization: `Bearer ${this.token}`,
      ...extra,
    };
  }

  async _execOnSprite(command, timeoutMs = 45000) {
    if (this.transport === 'cli') {
      const { stdout } = await execFileAsync(
        'sprite',
        ['exec', '-s', this.spriteName, '--', 'sh', '-lc', command],
        { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 },
      );
      return stdout;
    }

    const url = `${this.apiBase}/v1/sprites/${encodeURIComponent(this.spriteName)}/exec`;
    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: this._authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ command }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Sprites exec HTTP ${res.status}: ${text.slice(0, 300)}`);
    }
    // Some API responses wrap stdout in JSON { stdout, stderr, exit_code }
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed?.stdout === 'string') return parsed.stdout;
    } catch {
      // Raw stdout text
    }
    return text;
  }

  async listCheckpoints() {
    if (this.transport === 'cli') {
      const { stdout } = await execFileAsync('sprite', ['checkpoint', 'list', '-s', this.spriteName], {
        timeout: 15000,
      });
      const lines = stdout.trim().split('\n').slice(1).filter(Boolean);
      const list = lines.map((l) => {
        const parts = l.trim().split(/\s+/);
        return { id: parts[0], createdAt: parts[1] || null, comment: parts.slice(2).join(' ') };
      });
      this.state.checkpoints = list;
      return list;
    }

    const url = `${this.apiBase}/v1/sprites/${encodeURIComponent(this.spriteName)}/checkpoints`;
    const res = await this.fetchImpl(url, {
      method: 'GET',
      headers: this._authHeaders(),
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) {
      return this.state.checkpoints;
    }
    const data = await res.json();
    const list = Array.isArray(data) ? data : (data?.checkpoints || []);
    this.state.checkpoints = list.map((c) => ({
      id: c.id || c.ID,
      comment: c.comment || c.Comment || '',
      createdAt: c.create_time || c.created_at || c.createdAt || null,
    }));
    if (!this.baselineId && this.state.checkpoints.length > 0) {
      const tagged = this.state.checkpoints.find((c) => /baseline|clean/i.test(c.comment));
      this.baselineId = (tagged || this.state.checkpoints[0]).id;
    }
    return this.state.checkpoints;
  }

  async getStatus() {
    try {
      await this.listCheckpoints();
    } catch {
      // Non-fatal on initial status poll
    }
    return {
      mode: this.mode,
      spriteName: this.spriteName,
      transport: `fly-sprites-${this.transport}`,
      baselineCheckpointId: this.baselineId || null,
      connectorsAttached: 0,
      realSecretsExposed: 0,
      ...this.state,
    };
  }

  async detonate({ specimenId, gitUrl }) {
    let remoteCmd;
    let targetLabel;
    let remoteTargetDir = null;

    if (specimenId) {
      const spec = getSpecimenById(specimenId);
      if (!spec) throw new Error(`Unknown specimen: ${specimenId}`);
      targetLabel = spec.name;
      remoteTargetDir = `/home/sprite/canary-chamber/specimens/${spec.id}`;
      remoteCmd = `python3 /home/sprite/canary-chamber/detonate.py --mode linux-sprite --sandbox-home /home/sprite --target-dir ${remoteTargetDir} --timeout 25`;
    } else if (gitUrl) {
      if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(\.git)?$/.test(gitUrl)) {
        throw new Error('Invalid GitHub repository URL');
      }
      targetLabel = gitUrl.replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
      remoteCmd = `python3 /home/sprite/canary-chamber/detonate.py --mode linux-sprite --sandbox-home /home/sprite --git-url '${gitUrl}' --allow-network-install --timeout 25`;
    } else {
      throw new Error('Either specimenId or gitUrl is required');
    }

    const stdout = await this._execOnSprite(remoteCmd, 55000);
    const bundle = extractLastJsonObject(stdout);
    if (bundle.error) throw new Error(bundle.error);

    const fsDiff = bundle.telemetry?.filesystemDiff || { created: [], modified: [] };
    const dirtyCount = (fsDiff.created?.length || 0) + (fsDiff.modified?.length || 0);
    this.state.status = dirtyCount > 0 ? 'dirty' : 'clean';
    this.state.dirtyFilesCount = dirtyCount;
    this.state.lastTarget = targetLabel;

    return {
      targetLabel,
      bundle,
      probeContext: { remoteTargetDir },
    };
  }

  async inspectFile(probeContext, relPath) {
    if (!probeContext?.remoteTargetDir) {
      return { error: 'Remote file probe unavailable for ephemeral clone' };
    }
    if (!/^[A-Za-z0-9_./-]+$/.test(relPath) || relPath.includes('..')) {
      return { error: 'Invalid relative file path' };
    }
    try {
      const out = await this._execOnSprite(
        `python3 /home/sprite/canary-chamber/detonate.py --target-dir '${probeContext.remoteTargetDir}' --probe-file '${relPath}'`,
        10000,
      );
      return extractLastJsonObject(out);
    } catch (err) {
      return { error: err?.message || 'Remote probe failed' };
    }
  }

  async createCheckpoint(comment) {
    const started = performance.now();
    const safeComment = String(comment || 'Canary saved checkpoint').slice(0, 120);

    if (this.transport === 'cli') {
      const { stdout } = await execFileAsync(
        'sprite',
        ['checkpoint', 'create', '-s', this.spriteName, '--comment', safeComment],
        { timeout: 30000 },
      );
      const durationMs = Math.round(performance.now() - started);
      await this.listCheckpoints();
      return {
        created: true,
        mode: 'sprite',
        durationMs,
        checkpoint: this.state.checkpoints[this.state.checkpoints.length - 1] || { id: 'latest', comment: safeComment },
        raw: stdout.trim(),
      };
    }

    const url = `${this.apiBase}/v1/sprites/${encodeURIComponent(this.spriteName)}/checkpoint`;
    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: this._authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ comment: safeComment }),
      signal: AbortSignal.timeout(30000),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Checkpoint create HTTP ${res.status}: ${text.slice(0, 300)}`);
    }
    const events = parseNdjsonStream(text);
    const durationMs = Math.round(performance.now() - started);
    await this.listCheckpoints();
    return {
      created: true,
      mode: 'sprite',
      durationMs,
      events,
      checkpoint: this.state.checkpoints[this.state.checkpoints.length - 1] || { id: 'created', comment: safeComment },
    };
  }

  async restoreBaseline() {
    if (!this.baselineId) {
      await this.listCheckpoints();
    }
    if (!this.baselineId) {
      throw new Error('No baseline checkpoint ID configured on canary-chamber. Run scripts/setup-sprites.sh first.');
    }

    const started = performance.now();
    const wipedCount = this.state.dirtyFilesCount;

    if (this.transport === 'cli') {
      await execFileAsync('sprite', ['restore', this.baselineId, '-s', this.spriteName], { timeout: 30000 });
    } else {
      const url = `${this.apiBase}/v1/sprites/${encodeURIComponent(this.spriteName)}/checkpoints/${encodeURIComponent(this.baselineId)}/restore`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: this._authHeaders(),
        signal: AbortSignal.timeout(30000),
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`Checkpoint restore HTTP ${res.status}: ${text.slice(0, 300)}`);
      }
      parseNdjsonStream(text);
    }

    const durationMs = Math.max(1, Math.round(performance.now() - started));
    this.state.status = 'clean';
    this.state.dirtyFilesCount = 0;
    this.state.lastRestoreMs = durationMs;
    this.state.lastRestoredAt = new Date().toISOString();

    return {
      restored: true,
      mode: 'sprite',
      checkpointId: this.baselineId,
      durationMs,
      wipedCount,
      detail: `Restored Firecracker Sprite "${this.spriteName}" to checkpoint ${this.baselineId} in ${durationMs}ms (${wipedCount} dirty artifacts vaporized).`,
    };
  }
}

export function createChamber(config, fetchImpl = fetch) {
  if (config.chamberMode === 'sprite') {
    return new SpriteChamber(config, fetchImpl);
  }
  return new LocalSandboxChamber(config);
}
