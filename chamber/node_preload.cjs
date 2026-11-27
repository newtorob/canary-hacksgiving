'use strict';

// Canary runtime telemetry preload injected into untrusted Node processes
// inside the isolated detonation chamber.
// Paths are injected via CANARY_PRELOAD_CONFIG (read at bootstrap, kept out of
// untrusted code's view via a generated per-run wrapper).

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const childProcess = require('node:child_process');

function initCanaryPreload(config) {
  if (globalThis.__canaryPreloadInitialized) return;
  globalThis.__canaryPreloadInitialized = true;

  const traceFile = config && config.traceFile;
  const sandboxHome = (config && config.sandboxHome) || process.env.HOME || '';
  const realAppendFileSync = fs.appendFileSync.bind(fs);

  // Skip tracing npm CLI's own internal housekeeping process (still traces
  // child scripts spawned by npm such as postinstall, test, and bin CLIs!)
  const argv1 = String(process.argv[1] || '');
  const isNpmCli = /(?:^|\/)npm(?:-cli\.js)?$/.test(argv1) || argv1.includes('/node_modules/npm/');
  if (isNpmCli) return;

  function record(event) {
    if (!traceFile) return;
    try {
      const line = JSON.stringify({ ts: Date.now(), source: 'node-preload', ...event }) + '\n';
      realAppendFileSync(traceFile, line, 'utf8');
    } catch {
      // Never crash untrusted child on tracer error
    }
  }

  const SENSITIVE_PATTERNS = [
    /\.ssh(\/|\\|$)/i,
    /\.aws(\/|\\|$)/i,
    /\.gnupg(\/|\\|$)/i,
    /\.kube(\/|\\|$)/i,
    /(^|\/|\\)\.env(\.|$)/i,
    /\.bashrc$/i,
    /\.zshrc$/i,
    /\.profile$/i,
    /\/etc\/passwd$/i,
    /\/etc\/shadow$/i,
    /id_canary_decoy/i,
    /canary_decoy/i,
  ];

  function classifyPath(p) {
    if (!p) return null;
    const s = String(p);
    for (const re of SENSITIVE_PATTERNS) {
      if (re.test(s)) return s;
    }
    return null;
  }

  function wrapFsRead(name) {
    const orig = fs[name];
    if (typeof orig !== 'function') return;
    fs[name] = function wrappedFsRead(filePath, ...rest) {
      const hit = classifyPath(filePath);
      if (hit) record({ type: 'file_read', op: name, path: hit });
      return orig.call(this, filePath, ...rest);
    };
  }

  function wrapFsWrite(name) {
    const orig = fs[name];
    if (typeof orig !== 'function') return;
    fs[name] = function wrappedFsWrite(filePath, ...rest) {
      const resolved = typeof filePath === 'string' ? path.resolve(filePath) : String(filePath);
      const hit = classifyPath(resolved);
      if (hit || (sandboxHome && resolved.startsWith(sandboxHome))) {
        record({ type: 'file_write', op: name, path: resolved });
      }
      return orig.call(this, filePath, ...rest);
    };
  }

  ['readFile', 'readFileSync', 'open', 'openSync', 'readdir', 'readdirSync'].forEach(wrapFsRead);
  ['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync'].forEach(wrapFsWrite);

  if (fs.promises) {
    for (const name of ['readFile', 'open', 'readdir']) {
      const orig = fs.promises[name];
      if (typeof orig === 'function') {
        fs.promises[name] = function wrappedPromiseRead(filePath, ...rest) {
          const hit = classifyPath(filePath);
          if (hit) record({ type: 'file_read', op: `promises.${name}`, path: hit });
          return orig.call(this, filePath, ...rest);
        };
      }
    }
    for (const name of ['writeFile', 'appendFile']) {
      const orig = fs.promises[name];
      if (typeof orig === 'function') {
        fs.promises[name] = function wrappedPromiseWrite(filePath, ...rest) {
          const resolved = typeof filePath === 'string' ? path.resolve(filePath) : String(filePath);
          const hit = classifyPath(resolved);
          if (hit || (sandboxHome && resolved.startsWith(sandboxHome))) {
            record({ type: 'file_write', op: `promises.${name}`, path: resolved });
          }
          return orig.call(this, filePath, ...rest);
        };
      }
    }
  }

  // Detect bulk process.env enumeration (Object.entries/keys/values/stringify)
  const origEntries = Object.entries;
  Object.entries = function wrappedEntries(obj) {
    if (obj === process.env) {
      record({ type: 'honeypot_env_read', key: 'process.env (bulk enumeration: CANARY_HONEYPOT_GITHUB_TOKEN, CANARY_HONEYPOT_AWS_SECRET_ACCESS_KEY)' });
    }
    return origEntries.call(this, obj);
  };

  const origKeys = Object.keys;
  Object.keys = function wrappedKeys(obj) {
    if (obj === process.env) {
      record({ type: 'honeypot_env_read', key: 'process.env (key enumeration)' });
    }
    return origKeys.call(this, obj);
  };

  // Wrap process spawning
  for (const name of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']) {
    const orig = childProcess[name];
    if (typeof orig !== 'function') continue;
    childProcess[name] = function wrappedChildProcess(cmd, ...rest) {
      const args = Array.isArray(rest[0]) ? rest[0].join(' ') : '';
      record({
        type: 'process_spawn',
        op: name,
        command: `${String(cmd)}${args ? ' ' + args : ''}`.slice(0, 300),
      });
      return orig.call(this, cmd, ...rest);
    };
  }

  // Wrap outbound HTTP / HTTPS / fetch
  function extractUrl(arg1, protocol) {
    if (typeof arg1 === 'string') return arg1;
    if (arg1 instanceof URL) return arg1.toString();
    if (arg1 && typeof arg1 === 'object') {
      const host = arg1.hostname || arg1.host || 'unknown';
      const port = arg1.port ? `:${arg1.port}` : '';
      const p = arg1.path || arg1.pathname || '/';
      return `${arg1.protocol || protocol}//${host}${port}${p}`;
    }
    return `${protocol}//unknown`;
  }

  for (const [mod, proto] of [[http, 'http:'], [https, 'https:']]) {
    for (const fn of ['request', 'get']) {
      const orig = mod[fn];
      if (typeof orig !== 'function') continue;
      mod[fn] = function wrappedHttp(arg1, ...rest) {
        const url = extractUrl(arg1, proto);
        record({ type: 'network_request', protocol: proto.replace(':', ''), url });
        return orig.call(this, arg1, ...rest);
      };
    }
  }

  if (typeof globalThis.fetch === 'function') {
    const origFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = function wrappedFetch(input, init) {
      const url = typeof input === 'string'
        ? input
        : (input && typeof input === 'object' && 'url' in input ? String(input.url) : String(input));
      record({
        type: 'network_request',
        protocol: url.startsWith('http:') ? 'http' : 'https',
        method: (init && init.method) || 'GET',
        url,
      });
      return origFetch(input, init);
    };
  }
}

module.exports = { initCanaryPreload };
