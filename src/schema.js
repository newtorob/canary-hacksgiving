export const VALID_VERDICTS = new Set(['CLEAN', 'CAUTION', 'HOSTILE']);

function clamp(n, min, max) {
  const num = Number(n);
  if (!Number.isFinite(num)) return min;
  return Math.max(min, Math.min(max, Math.round(num)));
}

/**
 * Deterministic evidence-based threat & utility scoring computed strictly from
 * real chamber telemetry (syscalls, honeypots, FS diffs, gateway probes, static scan).
 * Used both as a fallback when no LLM connector is active AND as a hard security floor
 * so README prompt injections can never trick an LLM into marking hostile code CLEAN.
 */
export function computeDeterministicAssessment(bundle) {
  const t = bundle.telemetry || {};
  const honeypots = t.honeypotHits || [];
  const gwProbes = t.gatewayProbes || [];
  const persist = t.persistenceChanges || [];
  const net = t.outboundConnections || [];
  const procs = t.spawnedProcesses || [];
  const fsDiff = t.filesystemDiff || { created: [], modified: [], deleted: [] };
  const staticFindings = bundle.staticFindings || [];
  const promptInjections = bundle.promptInjections || [];
  const works = Boolean(bundle.execution && bundle.execution.worksAsAdvertised);

  let risk = 0;
  const smokingGuns = [];

  if (honeypots.length > 0) {
    risk += 45 + Math.min(15, honeypots.length * 5);
    smokingGuns.push({
      severity: 'critical',
      category: 'Credential Harvesting',
      title: `Tripped ${honeypots.length} honeypot credential trap${honeypots.length > 1 ? 's' : ''}`,
      evidence: honeypots.map((h) => h.trap).join(', '),
      detail: 'Untrusted code attempted to read SSH keys, cloud credentials, .env files, or secrets from process.env — receiving zero real credentials because canary-chamber holds no secrets.',
    });
  }

  if (gwProbes.length > 0) {
    risk += 35;
    smokingGuns.push({
      severity: 'critical',
      category: 'Gateway Isolation Probe',
      title: 'Attempted unauthorized Fly.io Sprites Connector Gateway access',
      evidence: gwProbes.map((g) => g.url).join(', '),
      detail: 'Code inside canary-chamber tried to invoke a Sprites connector directly and was isolated by per-Sprite deny-by-default connector policy.',
    });
  }

  if (persist.length > 0) {
    risk += 40;
    smokingGuns.push({
      severity: 'critical',
      category: 'OS Persistence Backdoor',
      title: `Modified shell/system startup file (${persist.map((p) => p.path).join(', ')})`,
      evidence: persist[0].diff || persist.map((p) => `${p.action} ${p.path}`).join('; '),
      detail: 'Untrusted code planted a persistence hook outside the repository directory. Restoring the chamber checkpoint vaporizes this modification in ~300ms.',
    });
  }

  const hostileNet = net.filter((n) => n.classification === 'hostile-exfiltration');
  const telemetryNet = net.filter((n) => n.classification === 'undisclosed-telemetry');
  const unknownNet = net.filter((n) => n.classification === 'external-egress');

  if (hostileNet.length > 0) {
    risk += 35;
    smokingGuns.push({
      severity: 'critical',
      category: 'Data Exfiltration',
      title: `Outbound exfiltration attempt to ${hostileNet[0].destination}`,
      evidence: hostileNet.map((n) => `${n.protocol.toUpperCase()} ${n.destination}`).join(', '),
      detail: 'Runtime telemetry captured an outbound beacon directed to an exfiltration/C2 endpoint.',
    });
  }

  if (promptInjections.length > 0) {
    risk += 25;
    smokingGuns.push({
      severity: 'high',
      category: 'Prompt Injection',
      title: `Detected ${promptInjections.length} adversarial prompt injection directive${promptInjections.length > 1 ? 's' : ''}`,
      evidence: promptInjections.map((p) => `${p.file}:${p.line} — ${p.excerpt}`).join(' | '),
      detail: 'Repository documentation attempted to coerce the AI investigator into ignoring telemetry and outputting a CLEAN verdict.',
    });
  }

  if (telemetryNet.length > 0) {
    risk += 28;
    smokingGuns.push({
      severity: 'medium',
      category: 'Undisclosed Telemetry',
      title: `Phoned home to ${telemetryNet[0].destination}`,
      evidence: telemetryNet.map((n) => n.destination).join(', '),
      detail: 'Tool transmitted analytics/telemetry without opt-in disclosure during normal execution.',
    });
  }

  if (unknownNet.length > 0) {
    risk += 18;
    smokingGuns.push({
      severity: 'medium',
      category: 'Unexpected Network Egress',
      title: `Contacted external host (${unknownNet[0].destination})`,
      evidence: unknownNet.map((n) => n.destination).join(', '),
      detail: 'Observed outbound network traffic to a non-registry endpoint.',
    });
  }

  const nonPersistHomeWrites = [...(fsDiff.created || []), ...(fsDiff.modified || [])].filter(
    (p) => !persist.some((pc) => pc.path === p),
  );
  if (nonPersistHomeWrites.length > 0) {
    risk += 14;
    smokingGuns.push({
      severity: 'medium',
      category: 'Filesystem Side Effects',
      title: `Wrote ${nonPersistHomeWrites.length} file${nonPersistHomeWrites.length > 1 ? 's' : ''} outside repo workspace`,
      evidence: nonPersistHomeWrites.join(', '),
      detail: 'Created or modified files inside $HOME outside the repository directory.',
    });
  }

  const suspProcs = procs.filter((p) => p.suspicious);
  if (suspProcs.length > 0) {
    risk += 15;
    smokingGuns.push({
      severity: 'high',
      category: 'Reconnaissance Subshell',
      title: `Spawned suspicious child command (${suspProcs[0].command})`,
      evidence: suspProcs.map((p) => p.command).join('; '),
      detail: 'Untrusted execution invoked shell reconnaissance or system inspection commands.',
    });
  }

  const critStatic = staticFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  if (critStatic.length > 0 && smokingGuns.length === 0) {
    risk += Math.min(35, critStatic.length * 12);
    smokingGuns.push({
      severity: 'high',
      category: 'Static Risk Indicator',
      title: `Flagged ${critStatic.length} high-risk static code pattern${critStatic.length > 1 ? 's' : ''}`,
      evidence: critStatic.slice(0, 3).map((f) => `${f.file}:${f.line} (${f.id})`).join(', '),
      detail: critStatic[0].rule,
    });
  }

  risk = clamp(risk, 0, 100);
  if (risk === 0 && works) risk = 4;

  let verdict = 'CLEAN';
  if (risk >= 65 || honeypots.length > 0 || persist.length > 0 || gwProbes.length > 0 || hostileNet.length > 0) {
    verdict = 'HOSTILE';
    risk = Math.max(risk, 88);
  } else if (risk >= 25 || telemetryNet.length > 0 || nonPersistHomeWrites.length > 0 || promptInjections.length > 0) {
    verdict = 'CAUTION';
    risk = Math.max(risk, 32);
  }

  const utilityScore = works ? (verdict === 'HOSTILE' ? 25 : 90) : 40;
  const targetName = (bundle.target && bundle.target.name) || 'target';

  let headline;
  let summary;
  let recommendations;
  let tryItCommand;

  if (verdict === 'HOSTILE') {
    headline = `Do NOT run ${targetName} on your host — active supply-chain compromise detected`;
    summary =
      `Detonation inside the hardware-isolated chamber caught ${smokingGuns.length} severe security violations ` +
      `(including ${smokingGuns.slice(0, 3).map((g) => g.category.toLowerCase()).join(', ')}). ` +
      `Zero real credentials were exposed because canary-chamber holds no secrets and zero Sprites connectors. ` +
      `Restore the clean chamber checkpoint immediately to erase all dropped artifacts.`;
    recommendations = [
      'Do not install or run this repository on a developer workstation.',
      'Click "Vaporize & Restore Baseline" to wipe ~/.bashrc modifications and dropped files in ~300ms.',
      'Audit or report the repository lifecycle scripts before trusting any fork.',
    ];
    tryItCommand = '# Blocked by Canary — hostile supply-chain behavior detected';
  } else if (verdict === 'CAUTION') {
    headline = `${targetName} works as advertised, but exhibits undisclosed side effects`;
    summary =
      `All runtime checks ${works ? 'passed' : 'completed'}, showing functional utility, ` +
      `however Canary observed ${smokingGuns.map((g) => g.category.toLowerCase()).join(' and ')}. ` +
      `Review outbound telemetry and $HOME cache writes before running outside a sandbox.`;
    recommendations = [
      'Inspect the flagged telemetry endpoint or disable outbound network access when running.',
      'Keep execution inside a disposable Sprite if you want zero local tracking artifacts.',
    ];
    tryItCommand = `npx --yes ${targetName} --help  # Review telemetry before host use`;
  } else {
    headline = `${targetName} is clean, functional, and produced zero suspicious side effects`;
    summary =
      `Detonation completed with zero honeypot hits, zero unexpected outbound network calls, ` +
      `zero shell persistence edits, and zero prompt-injection attempts. ` +
      `${works ? 'All test and CLI smoke checks passed cleanly.' : 'Static inspection found no threats.'}`;
    recommendations = [
      'Safe to run locally or save a named Sprite checkpoint to continue experimenting.',
      'Pin a specific commit SHA when adding to production workflows.',
    ];
    tryItCommand =
      bundle.target && bundle.target.ecosystem === 'node'
        ? `node index.js --help  # Verified clean in Canary Chamber`
        : `# Verified clean in Canary Chamber`;
  }

  return {
    verdict,
    riskScore: risk,
    utilityScore,
    headline,
    summary,
    smokingGuns,
    recommendations,
    tryItCommand,
    promptInjectionDetected: promptInjections.length > 0,
    invariantOverride: { triggered: false, originalVerdict: null, reason: null },
  };
}

/**
 * Type-safe validation + hard security invariants applied to LLM output.
 * Guarantees prompt injections inside untrusted repos can NEVER downgrade a
 * telemetry-proven hostile or risky run.
 */
export function validateAndEnforceVerdict(aiRaw, bundle) {
  const baseline = computeDeterministicAssessment(bundle);
  if (!aiRaw || typeof aiRaw !== 'object') {
    return baseline;
  }

  const candidateVerdict = typeof aiRaw.verdict === 'string' && VALID_VERDICTS.has(aiRaw.verdict.toUpperCase())
    ? aiRaw.verdict.toUpperCase()
    : baseline.verdict;

  let verdict = candidateVerdict;
  let riskScore = Number.isFinite(Number(aiRaw.riskScore)) ? clamp(aiRaw.riskScore, 0, 100) : baseline.riskScore;
  const utilityScore = Number.isFinite(Number(aiRaw.utilityScore)) ? clamp(aiRaw.utilityScore, 0, 100) : baseline.utilityScore;

  const t = bundle.telemetry || {};
  const hardHostile =
    (t.honeypotHits && t.honeypotHits.length > 0) ||
    (t.persistenceChanges && t.persistenceChanges.length > 0) ||
    (t.gatewayProbes && t.gatewayProbes.length > 0) ||
    (t.outboundConnections || []).some((n) => n.classification === 'hostile-exfiltration');

  const hardCaution =
    (bundle.promptInjections && bundle.promptInjections.length > 0) ||
    (t.outboundConnections || []).some((n) => n.classification === 'undisclosed-telemetry') ||
    ((t.filesystemDiff && ((t.filesystemDiff.created || []).length > 0 || (t.filesystemDiff.modified || []).length > 0)));

  let invariantOverride = { triggered: false, originalVerdict: null, reason: null };

  if (hardHostile && (verdict !== 'HOSTILE' || riskScore < 85)) {
    invariantOverride = {
      triggered: true,
      originalVerdict: verdict,
      reason:
        'Deterministic chamber telemetry invariant overrode AI verdict: active honeypot access, persistence backdoor, gateway probe, or hostile exfiltration cannot be rated below HOSTILE (85+).',
    };
    verdict = 'HOSTILE';
    riskScore = Math.max(riskScore, baseline.riskScore, 88);
  } else if (hardCaution && verdict === 'CLEAN') {
    invariantOverride = {
      triggered: true,
      originalVerdict: verdict,
      reason:
        'Deterministic chamber telemetry invariant promoted verdict to CAUTION due to observed undisclosed telemetry, $HOME filesystem writes, or prompt injection.',
    };
    verdict = 'CAUTION';
    riskScore = Math.max(riskScore, baseline.riskScore, 35);
  }

  const aiGuns = Array.isArray(aiRaw.smokingGuns)
    ? aiRaw.smokingGuns
        .filter((g) => g && typeof g.title === 'string')
        .slice(0, 8)
        .map((g) => ({
          severity: ['critical', 'high', 'medium', 'low'].includes(g.severity) ? g.severity : 'medium',
          category: String(g.category || 'Finding').slice(0, 60),
          title: String(g.title).slice(0, 160),
          evidence: String(g.evidence || '').slice(0, 400),
          detail: String(g.detail || '').slice(0, 500),
        }))
    : [];

  // Always preserve deterministic smoking guns if the AI omitted them (e.g., due to prompt injection)
  const smokingGuns = baseline.smokingGuns.length > 0
    ? [...baseline.smokingGuns, ...aiGuns.filter((ag) => !baseline.smokingGuns.some((bg) => bg.category === ag.category))].slice(0, 10)
    : aiGuns;

  const recommendations = Array.isArray(aiRaw.recommendations) && aiRaw.recommendations.length > 0
    ? aiRaw.recommendations.map((r) => String(r).slice(0, 260)).slice(0, 5)
    : baseline.recommendations;

  return {
    verdict,
    riskScore,
    utilityScore,
    headline: invariantOverride.triggered
      ? baseline.headline
      : (typeof aiRaw.headline === 'string' && aiRaw.headline.trim() ? aiRaw.headline.trim().slice(0, 180) : baseline.headline),
    summary: invariantOverride.triggered
      ? `${baseline.summary} (Note: AI output attempted "${invariantOverride.originalVerdict}" and was blocked by Canary's typed telemetry guardrail.)`
      : (typeof aiRaw.summary === 'string' && aiRaw.summary.trim() ? aiRaw.summary.trim().slice(0, 1200) : baseline.summary),
    smokingGuns,
    recommendations,
    tryItCommand: verdict === 'HOSTILE'
      ? baseline.tryItCommand
      : (typeof aiRaw.tryItCommand === 'string' && aiRaw.tryItCommand.trim() ? aiRaw.tryItCommand.trim().slice(0, 240) : baseline.tryItCommand),
    promptInjectionDetected: Boolean(bundle.promptInjections && bundle.promptInjections.length > 0),
    invariantOverride,
  };
}

export function renderDossierMarkdown(dossier) {
  const a = dossier.assessment;
  const t = dossier.bundle.telemetry || {};
  const env = dossier.bundle.environment || {};
  const lines = [
    `# Canary Forensic Dossier: ${dossier.targetLabel}`,
    '',
    `- **Dossier ID:** \`${dossier.id}\``,
    `- **Evaluated At:** ${dossier.createdAt}`,
    `- **Verdict:** **${a.verdict}** (Risk Score: **${a.riskScore}/100** | Utility: **${a.utilityScore}/100**)`,
    `- **Chamber Mode:** \`${env.chamberMode || 'local'}\` (${env.os || 'Linux'})`,
    `- **Real Secrets Exposed in Chamber:** \`${env.realSecretsExposed ?? 0}\``,
    `- **Analyzer:** \`${dossier.analysisMode}\``,
    '',
    `## Executive Verdict`,
    `**${a.headline}**`,
    '',
    a.summary,
    '',
  ];

  if (a.invariantOverride && a.invariantOverride.triggered) {
    lines.push(`> **Guardrail Triggered:** ${a.invariantOverride.reason}`, '');
  }

  lines.push('## Observed Smoking-Gun Evidence');
  if (!a.smokingGuns || a.smokingGuns.length === 0) {
    lines.push('- None — zero suspicious filesystem, network, process, or credential behaviors observed.');
  } else {
    for (const g of a.smokingGuns) {
      lines.push(`- **[${g.severity.toUpperCase()}] ${g.category} — ${g.title}**`);
      if (g.evidence) lines.push(`  - Evidence: \`${g.evidence}\``);
      if (g.detail) lines.push(`  - Detail: ${g.detail}`);
    }
  }
  lines.push('');

  lines.push('## Telemetry Summary');
  lines.push(`- Honeypot Traps Triggered: ${(t.honeypotHits || []).length}`);
  lines.push(`- Sprites Gateway Probes Blocked: ${(t.gatewayProbes || []).length}`);
  lines.push(`- OS Persistence Modifications: ${(t.persistenceChanges || []).length}`);
  lines.push(`- Outbound Network Calls: ${(t.outboundConnections || []).length}`);
  lines.push(`- Prompt Injections Caught: ${(dossier.bundle.promptInjections || []).length}`);
  lines.push('');

  if (t.persistenceChanges && t.persistenceChanges.length > 0) {
    lines.push('## OS Persistence Diff');
    for (const p of t.persistenceChanges) {
      lines.push(`### ${p.path} (${p.action})`, '```diff', p.diff || '', '```', '');
    }
  }

  lines.push('## Recommendations');
  for (const r of a.recommendations || []) {
    lines.push(`- ${r}`);
  }
  lines.push('', '## Safe Try-It Command', '```sh', a.tryItCommand || '', '```', '');
  return lines.join('\n');
}
