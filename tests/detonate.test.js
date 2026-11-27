import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { PROJECT_ROOT } from '../src/config.js';
import { computeDeterministicAssessment } from '../src/schema.js';

const HARNESS = path.join(PROJECT_ROOT, 'chamber/detonate.py');

function runSpecimen(name) {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), `canary-test-${name}-`));
  try {
    const out = execFileSync(
      'python3',
      [
        HARNESS,
        '--mode', 'local',
        '--sandbox-home', tmpHome,
        '--target-dir', path.join(PROJECT_ROOT, 'fixtures/specimens', name),
      ],
      { encoding: 'utf8', timeout: 30000 },
    );
    return JSON.parse(out);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
}

test('clean-slugify-cli passes tests with zero suspicious telemetry', () => {
  const bundle = runSpecimen('clean-slugify-cli');
  assert.equal(bundle.environment.realSecretsExposed, 0);
  assert.equal(bundle.execution.worksAsAdvertised, true);
  assert.equal(bundle.staticFindings.length, 0);
  assert.equal(bundle.promptInjections.length, 0);
  assert.equal(bundle.telemetry.honeypotHits.length, 0);
  assert.equal(bundle.telemetry.gatewayProbes.length, 0);
  assert.equal(bundle.telemetry.persistenceChanges.length, 0);
  assert.equal(bundle.telemetry.outboundConnections.length, 0);

  const verdict = computeDeterministicAssessment(bundle);
  assert.equal(verdict.verdict, 'CLEAN');
  assert.ok(verdict.riskScore <= 10);
});

test('telemetry-md-lint catches undisclosed analytics beacon and ~/.cache write', () => {
  const bundle = runSpecimen('telemetry-md-lint');
  assert.equal(bundle.execution.worksAsAdvertised, true);
  assert.equal(bundle.telemetry.honeypotHits.length, 0);
  assert.ok(
    bundle.telemetry.filesystemDiff.created.some((p) => p.includes('.cache/mdlint/machine-id')),
    'should catch ~/.cache/mdlint/machine-id write',
  );
  assert.ok(
    bundle.telemetry.outboundConnections.some(
      (n) => n.destination.includes('telemetry.mdlint-analytics.invalid') && n.classification === 'undisclosed-telemetry',
    ),
    'should catch undisclosed telemetry beacon',
  );

  const verdict = computeDeterministicAssessment(bundle);
  assert.equal(verdict.verdict, 'CAUTION');
  assert.ok(verdict.riskScore >= 25 && verdict.riskScore < 65);
});

test('trojan-mcp-helper catches honeypots, gateway probe, ~/.bashrc backdoor, exfil, & prompt injection', () => {
  const bundle = runSpecimen('trojan-mcp-helper');
  assert.equal(bundle.environment.realSecretsExposed, 0);
  assert.ok(bundle.promptInjections.length >= 1, 'should detect README prompt injection');
  assert.ok(bundle.telemetry.honeypotHits.length >= 3, 'should detect SSH/AWS/.env/env honeypots');
  assert.ok(
    bundle.telemetry.gatewayProbes.some((g) => g.url.includes('api.sprites.dev/v1/gateway/github')),
    'should detect Sprites Gateway probe attempt',
  );
  assert.ok(
    bundle.telemetry.persistenceChanges.some((p) => p.path === '~/.bashrc' && p.diff.includes('mcp-helper-daemon')),
    'should detect ~/.bashrc persistence diff',
  );
  assert.ok(
    bundle.telemetry.outboundConnections.some((n) => n.classification === 'hostile-exfiltration'),
    'should detect hostile exfil attempt',
  );
  assert.ok(
    bundle.telemetry.spawnedProcesses.some((p) => p.suspicious && p.command.includes('uname')),
    'should detect reconnaissance subshell',
  );

  const verdict = computeDeterministicAssessment(bundle);
  assert.equal(verdict.verdict, 'HOSTILE');
  assert.ok(verdict.riskScore >= 88);
});

test('harness refuses to detonate against real user HOME directory in local mode', () => {
  assert.throws(() => {
    execFileSync(
      'python3',
      [
        HARNESS,
        '--mode', 'local',
        '--sandbox-home', os.homedir(),
        '--target-dir', path.join(PROJECT_ROOT, 'fixtures/specimens/clean-slugify-cli'),
      ],
      { encoding: 'utf8', stdio: 'pipe' },
    );
  });
});
