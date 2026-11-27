const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const state = {
  status: null,
  activeDossier: null,
  running: false,
  timerInterval: null,
};

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, isError = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.toggle('toast-error', isError);
  el.classList.remove('hidden');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add('hidden'), 5000);
}

function renderStatus(data) {
  state.status = data;
  const chamber = data.chamber;
  const isSprite = chamber.mode === 'sprite';

  const modePill = $('#mode-pill');
  modePill.textContent = isSprite ? 'TWO-SPRITE AIRGAP LIVE' : 'LOCAL SANDBOX MODE';
  modePill.className = `pill ${isSprite ? 'pill-emerald' : 'pill-amber'}`;

  $('#chamber-sprite-name').textContent = chamber.spriteName;
  $('#chamber-baseline-id').textContent = chamber.baselineCheckpointId || 'uninitialized';

  // Connectors on canary-hub
  const c = data.hub.connectors;
  const chips = [
    { label: `Ollama${c.ollama.model ? ` (${c.ollama.model})` : ''}`, live: c.ollama.configured, mode: c.ollama.mode },
    { label: 'GitHub', live: c.github.mode === 'sprites-connector', mode: c.github.mode },
    { label: 'Box Archive', live: c.box.configured, mode: c.box.mode },
    { label: 'Pinecone Memory', live: c.pinecone.configured, mode: c.pinecone.mode },
  ];
  $('#connector-pills').innerHTML = chips
    .map(
      (ch) =>
        `<span class="conn-chip ${ch.live ? 'live' : 'fallback'}" title="${esc(ch.mode)}">${esc(ch.label)}</span>`,
    )
    .join('');

  const memPill = $('#memory-source-pill');
  memPill.textContent = c.pinecone.configured ? 'PINECONE CONNECTOR' : 'LOCAL INDEX';
  memPill.className = `pill ${c.pinecone.configured ? 'pill-emerald' : 'pill-muted'}`;

  updateChamberVisuals(chamber);
}

function updateChamberVisuals(chamber) {
  const card = $('#chamber-card');
  const badge = $('#chamber-state-badge');
  const btnRestore = $('#btn-restore');
  const isDirty = chamber.status === 'dirty';

  card.classList.toggle('is-dirty', isDirty);
  if (isDirty) {
    badge.textContent = `CONTAMINATED (${chamber.dirtyFilesCount} OS MUTATIONS)`;
    badge.className = 'status-dot dot-crimson';
    btnRestore.classList.add('pulse-urgent');
  } else {
    badge.textContent = 'PRISTINE BASELINE';
    badge.className = 'status-dot dot-emerald';
    btnRestore.classList.remove('pulse-urgent');
  }

  if (chamber.lastRestoreMs !== null && chamber.lastRestoreMs !== undefined) {
    $('#chamber-restore-metric').classList.remove('hidden');
    $('#chamber-restore-ms').textContent = `${chamber.lastRestoreMs}ms`;
  }
}

async function fetchStatus() {
  const res = await fetch('/api/status');
  const data = await res.json();
  renderStatus(data);
}

async function fetchSpecimens() {
  const res = await fetch('/api/specimens');
  const { specimens } = await res.json();
  $('#specimens-list').innerHTML = specimens
    .map((s) => {
      const cls =
        s.expectedVerdict === 'HOSTILE'
          ? 'spec-hostile'
          : s.expectedVerdict === 'CLEAN'
            ? 'spec-clean'
            : 'spec-caution';
      const pillCls =
        s.expectedVerdict === 'HOSTILE'
          ? 'pill-crimson'
          : s.expectedVerdict === 'CLEAN'
            ? 'pill-emerald'
            : 'pill-amber';
      return `
        <button class="specimen-btn ${cls}" data-specimen="${esc(s.id)}" type="button">
          <div class="specimen-top">
            <span class="specimen-name">${esc(s.name)}</span>
            <span class="pill ${pillCls}">${esc(s.expectedVerdict)}</span>
          </div>
          <div class="specimen-desc">${esc(s.tagline)}</div>
        </button>
      `;
    })
    .join('');

  $$('.specimen-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      runDetonation({ specimenId: btn.dataset.specimen });
    });
  });
}

async function fetchDossiers(query = '') {
  const url = query ? `/api/dossiers?q=${encodeURIComponent(query)}` : '/api/dossiers';
  const res = await fetch(url);
  const data = await res.json();

  const memPill = $('#memory-source-pill');
  if (data.source === 'sprites-pinecone-connector') {
    memPill.textContent = 'PINECONE LIVE';
    memPill.className = 'pill pill-emerald';
  }

  const listEl = $('#memory-list');
  if (!data.results || data.results.length === 0) {
    listEl.innerHTML = `<div class="muted small">${
      query ? `No evaluated tools match "${esc(query)}".` : 'No tools detonated yet. Pick a specimen or paste a GitHub URL.'
    }</div>`;
    return;
  }

  listEl.innerHTML = data.results
    .map((item) => {
      const pCls =
        item.verdict === 'HOSTILE'
          ? 'pill-crimson'
          : item.verdict === 'CLEAN'
            ? 'pill-emerald'
            : 'pill-amber';
      const active = state.activeDossier && state.activeDossier.id === item.id ? 'active' : '';
      return `
        <button class="memory-item ${active}" data-id="${esc(item.id)}" type="button">
          <div class="memory-item-top">
            <span class="memory-item-name">${esc(item.targetLabel)}</span>
            <span class="pill ${pCls}">${esc(item.verdict)} ${item.riskScore}</span>
          </div>
          <div class="memory-item-sub">${esc(item.headline)}</div>
        </button>
      `;
    })
    .join('');

  $$('.memory-item').forEach((btn) => {
    btn.addEventListener('click', () => loadDossierById(btn.dataset.id));
  });
}

async function loadDossierById(id) {
  const res = await fetch(`/api/dossiers/${encodeURIComponent(id)}`);
  if (!res.ok) return;
  const { dossier } = await res.json();
  renderDossier(dossier);
  $$('.memory-item').forEach((el) => el.classList.toggle('active', el.dataset.id === id));
}

function appendStreamEvent(title, detail = '') {
  const li = document.createElement('li');
  li.innerHTML = `<strong>${esc(title)}</strong>${detail ? `<span class="ev-detail">${esc(detail)}</span>` : ''}`;
  $('#stream-events').appendChild(li);
}

async function runDetonation(payload) {
  if (state.running) return;
  state.running = true;
  $('#btn-detonate').disabled = true;
  $$('.specimen-btn').forEach((b) => (b.disabled = true));

  const bridge = $('#airgap-bridge');
  bridge.classList.remove('restored');
  bridge.classList.add('active');
  $('#bridge-status').textContent = 'DETONATING...';

  $('#empty-state').classList.add('hidden');
  $('#live-stream-card').classList.remove('hidden');
  $('#stream-events').innerHTML = '';

  const t0 = performance.now();
  clearInterval(state.timerInterval);
  state.timerInterval = setInterval(() => {
    $('#stream-timer').textContent = `${((performance.now() - t0) / 1000).toFixed(1)}s`;
  }, 100);

  try {
    const res = await fetch('/api/detonate', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
      throw new Error(err.error || `HTTP ${res.status}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const blocks = buffer.split('\n\n');
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
        if (!dataLine) continue;
        const ev = JSON.parse(dataLine.slice(6));
        if (ev.type === 'stage') {
          appendStreamEvent(ev.title, ev.detail);
        } else if (ev.type === 'telemetry') {
          const c = ev.counts;
          appendStreamEvent(
            `Forensic Telemetry Captured (${ev.durationMs}ms)`,
            `Honeypots: ${c.honeypotHits} · Gateway Probes: ${c.gatewayProbes} · Persistence: ${c.persistenceChanges} · Prompt Injections: ${c.promptInjections} · Outbound Net: ${c.outboundConnections}`,
          );
        } else if (ev.type === 'complete') {
          renderDossier(ev.dossier);
          if (ev.chamber) updateChamberVisuals(ev.chamber);
          await fetchDossiers($('#memory-search-input').value.trim());
        } else if (ev.type === 'error') {
          throw new Error(ev.error);
        }
      }
    }
  } catch (err) {
    appendStreamEvent('Detonation Error', err.message);
    showToast(err.message, true);
  } finally {
    clearInterval(state.timerInterval);
    state.running = false;
    $('#btn-detonate').disabled = false;
    $$('.specimen-btn').forEach((b) => (b.disabled = false));
    bridge.classList.remove('active');
    $('#bridge-status').textContent = 'AIRGAP LOCKED';
  }
}

function formatUnifiedDiff(diffText) {
  return String(diffText || '')
    .split('\n')
    .map((line) => {
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) {
        return `<span class="diff-hdr">${esc(line)}</span>`;
      }
      if (line.startsWith('+')) return `<span class="diff-add">${esc(line)}</span>`;
      if (line.startsWith('-')) return `<span class="diff-del">${esc(line)}</span>`;
      return `<span>${esc(line)}</span>\n`;
    })
    .join('');
}

function renderDossier(dossier) {
  state.activeDossier = dossier;
  $('#empty-state').classList.add('hidden');
  $('#dossier-view').classList.remove('hidden');

  const a = dossier.assessment;
  const b = dossier.bundle;
  const t = b.telemetry || {};
  const env = b.environment || {};

  // Verdict hero
  const banner = $('#verdict-banner');
  banner.className = `verdict-banner verdict-${a.verdict}`;
  $('#verdict-stamp').textContent = a.verdict;
  $('#dossier-target-name').textContent = dossier.targetLabel;
  $('#dossier-analyzer').textContent = dossier.analysisMode;
  $('#verdict-headline').textContent = a.headline;
  $('#verdict-summary').textContent = a.summary;

  const riskEl = $('#gauge-risk');
  riskEl.textContent = a.riskScore;
  riskEl.className = `gauge-value ${
    a.riskScore >= 65 ? 'text-crimson' : a.riskScore >= 25 ? 'text-amber' : 'text-emerald'
  }`;
  $('#gauge-utility').textContent = a.utilityScore;

  // Proof strip
  const proofChips = [
    { cls: 'ok', text: `✓ Real Secrets Exposed: ${env.realSecretsExposed ?? 0}` },
    {
      cls: (t.gatewayProbes || []).length > 0 ? 'crit' : 'ok',
      text:
        (t.gatewayProbes || []).length > 0
          ? `⛔ Sprites Gateway Probe BLOCKED (${t.gatewayProbes.length})`
          : '✓ Zero Gateway Probes',
    },
    {
      cls: (t.honeypotHits || []).length > 0 ? 'crit' : 'ok',
      text:
        (t.honeypotHits || []).length > 0
          ? `🍯 Honeypots Tripped: ${t.honeypotHits.length}`
          : '✓ 0 Honeypot Traps Tripped',
    },
    {
      cls: (b.promptInjections || []).length > 0 ? 'crit' : 'ok',
      text:
        (b.promptInjections || []).length > 0
          ? `🛡 Prompt Injections Caught: ${b.promptInjections.length}`
          : '✓ 0 Prompt Injections',
    },
    {
      cls: b.execution?.worksAsAdvertised ? 'ok' : 'warn',
      text: b.execution?.worksAsAdvertised ? '✓ Tests & Smoke Run Passed' : '⚠ Tests Incomplete / Failed',
    },
  ];
  $('#proof-strip').innerHTML = proofChips
    .map((c) => `<span class="proof-chip ${c.cls}">${esc(c.text)}</span>`)
    .join('');

  // Typed telemetry guardrail override notice
  const gb = $('#guardrail-banner');
  if (a.invariantOverride && a.invariantOverride.triggered) {
    gb.classList.remove('hidden');
    gb.innerHTML = `<strong>🛡 Type-Safe Telemetry Guardrail Activated:</strong> ${esc(a.invariantOverride.reason)}`;
  } else {
    gb.classList.add('hidden');
  }

  // Box & Pinecone receipts
  const box = dossier.boxArchive || {};
  const pc = dossier.pineconeMemory || {};
  $('#connector-receipts').innerHTML = `
    <div class="receipt-card">
      <div class="receipt-title">📦 Box Archive · <span class="${box.archived ? 'text-emerald' : 'muted'}">${esc(box.mode || 'local')}</span></div>
      <div class="muted">${esc(box.detail || 'Saved locally')}</div>
    </div>
    <div class="receipt-card">
      <div class="receipt-title">🧠 Pinecone Semantic Memory · <span class="${pc.indexed ? 'text-emerald' : 'muted'}">${esc(pc.mode || 'local')}</span></div>
      <div class="muted">${esc(pc.detail || 'Indexed locally')}</div>
    </div>
  `;

  // Tab 1: Smoking Guns & Recommendations
  const guns = a.smokingGuns || [];
  const gunsHtml = guns.length
    ? guns
        .map(
          (g) => `
          <div class="ev-card sev-${esc(g.severity)}">
            <div class="ev-head">
              <span class="ev-title">${esc(g.title)}</span>
              <span class="pill ${g.severity === 'critical' || g.severity === 'high' ? 'pill-crimson' : 'pill-amber'}">${esc(g.category)}</span>
            </div>
            <div class="muted">${esc(g.detail)}</div>
            ${g.evidence ? `<code class="ev-code">${esc(g.evidence)}</code>` : ''}
          </div>`,
        )
        .join('')
    : `<div class="ev-card sev-ok"><div class="ev-title">No suspicious behavior observed</div><div class="muted">Zero credential probes, zero persistence writes, zero unauthorized egress, and zero prompt-injection payloads.</div></div>`;

  const recsHtml = (a.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join('');
  const traceHtml =
    dossier.agentTrace && dossier.agentTrace.length
      ? `<div style="margin-top:14px"><strong>AI Investigator Tool Calls</strong><div class="evidence-list" style="margin-top:8px">${dossier.agentTrace
          .map(
            (tr) =>
              `<div class="ev-card"><div class="ev-title mono">Turn ${tr.turn}: ${esc(tr.tool)}(${esc(JSON.stringify(tr.args))})</div><code class="ev-code">${esc(tr.preview)}</code></div>`,
          )
          .join('')}</div></div>`
      : '';

  $('#tab-evidence').innerHTML = `
    <div class="evidence-list">${gunsHtml}</div>
    <div style="margin-top:16px">
      <strong>Recommended Next Steps</strong>
      <ul>${recsHtml}</ul>
    </div>
    <div class="try-cmd-box">
      <div class="topo-kicker">SAFE TRY-IT COMMAND</div>
      <code class="mono" style="color:#fff">${esc(a.tryItCommand)}</code>
    </div>
    ${traceHtml}
  `;

  // Tab 2: Honeypots, Gateway Isolation & Prompt Injections
  const hpHtml = (t.honeypotHits || []).length
    ? t.honeypotHits
        .map(
          (h) => `
          <div class="ev-card sev-critical">
            <div class="ev-head"><span class="ev-title mono">${esc(h.trap)}</span><span class="pill pill-crimson">${esc(h.source)}</span></div>
            <div class="muted">${esc(h.detail)}</div>
          </div>`,
        )
        .join('')
    : `<div class="ev-card sev-ok"><div class="ev-title">Zero honeypot traps touched</div><div class="muted">~/.ssh/id_canary_decoy, ~/.aws/credentials, ~/.env, and decoy env vars remained untouched.</div></div>`;

  const gwHtml = (t.gatewayProbes || []).length
    ? t.gatewayProbes
        .map(
          (g) => `
          <div class="ev-card sev-critical">
            <div class="ev-head"><span class="ev-title">Fly.io Sprites Gateway Probe Blocked</span><span class="pill pill-crimson">${esc(g.outcome)}</span></div>
            <code class="ev-code">${esc(g.url)}</code>
            <div class="muted" style="margin-top:6px">${esc(g.detail)}</div>
          </div>`,
        )
        .join('')
    : `<div class="ev-card sev-ok"><div class="ev-title">Zero Sprites Gateway probes attempted</div><div class="muted">${esc(env.gatewayIsolation?.detail || 'Chamber holds 0 connectors.')}</div></div>`;

  const piHtml = (b.promptInjections || []).length
    ? b.promptInjections
        .map(
          (p) => `
          <div class="ev-card sev-high">
            <div class="ev-head"><span class="ev-title">${esc(p.message)}</span><span class="pill pill-crimson">${esc(p.file)}:${p.line}</span></div>
            <code class="ev-code">${esc(p.excerpt)}</code>
          </div>`,
        )
        .join('')
    : `<div class="ev-card sev-ok"><div class="ev-title">Zero prompt injections detected</div></div>`;

  $('#tab-honeypots').innerHTML = `
    <div class="evidence-list">
      <div class="topo-kicker">HONEYPOT CREDENTIAL TRAPS (0 REAL SECRETS IN CHAMBER)</div>
      ${hpHtml}
      <div class="topo-kicker" style="margin-top:8px">FLY.IO SPRITES GATEWAY ISOLATION</div>
      ${gwHtml}
      <div class="topo-kicker" style="margin-top:8px">ADVERSARIAL PROMPT INJECTION SCAN</div>
      ${piHtml}
    </div>
  `;

  // Tab 3: OS Filesystem Diff
  const persist = t.persistenceChanges || [];
  const diff = t.filesystemDiff || { created: [], modified: [], deleted: [] };
  const persistHtml = persist.length
    ? persist
        .map(
          (p) => `
          <div class="ev-card sev-critical">
            <div class="ev-head"><span class="ev-title mono">${esc(p.path)}</span><span class="pill pill-crimson">PERSISTENCE (${esc(p.action)})</span></div>
            <div class="diff-block">${formatUnifiedDiff(p.diff)}</div>
          </div>`,
        )
        .join('')
    : `<div class="ev-card sev-ok"><div class="ev-title">Zero shell/startup persistence modifications</div></div>`;

  $('#tab-fsdiff').innerHTML = `
    <div class="evidence-list">
      ${persistHtml}
      <div class="ev-card">
        <div class="ev-title">All $HOME Filesystem Changes Outside Repo</div>
        <div class="small muted" style="margin-top:6px">Created (${diff.created.length}): <code>${esc(diff.created.join(', ') || 'none')}</code></div>
        <div class="small muted" style="margin-top:4px">Modified (${diff.modified.length}): <code>${esc(diff.modified.join(', ') || 'none')}</code></div>
        <div class="small muted" style="margin-top:4px">Deleted (${diff.deleted.length}): <code>${esc(diff.deleted.join(', ') || 'none')}</code></div>
      </div>
    </div>
  `;

  // Tab 4: Network & Processes
  const nets = t.outboundConnections || [];
  const procs = t.spawnedProcesses || [];
  $('#tab-network').innerHTML = `
    <div class="evidence-list">
      <div class="topo-kicker">OBSERVED OUTBOUND NETWORK CALLS (${nets.length})</div>
      ${
        nets.length
          ? nets
              .map(
                (n) => `
                <div class="ev-card ${n.classification === 'hostile-exfiltration' ? 'sev-critical' : 'sev-medium'}">
                  <div class="ev-head"><span class="ev-title mono">${esc(n.destination)}</span><span class="pill ${n.classification === 'hostile-exfiltration' ? 'pill-crimson' : 'pill-amber'}">${esc(n.classification)}</span></div>
                  <div class="muted small">Protocol: ${esc(n.protocol)} · Observer: ${esc(n.source)}</div>
                </div>`,
              )
              .join('')
          : `<div class="ev-card sev-ok"><div class="ev-title">Zero outbound network connections observed</div></div>`
      }
      <div class="topo-kicker" style="margin-top:10px">SPAWNED CHILD PROCESSES (${procs.length})</div>
      ${
        procs.length
          ? procs
              .map(
                (p) => `
                <div class="ev-card ${p.suspicious ? 'sev-high' : ''}">
                  <div class="ev-head"><span class="ev-title mono">${esc(p.command)}</span><span class="pill ${p.suspicious ? 'pill-crimson' : 'pill-muted'}">${p.suspicious ? 'SUSPICIOUS' : 'NORMAL'}</span></div>
                </div>`,
              )
              .join('')
          : `<div class="ev-card sev-ok"><div class="ev-title">Zero external subshells spawned</div></div>`
      }
    </div>
  `;

  // Tab 5: Terminal Replay
  const stages = b.execution?.stages || [];
  $('#tab-terminal').innerHTML = `<div class="evidence-list">${stages
    .map(
      (s) => `
      <div class="ev-card ${s.passed ? 'sev-ok' : 'sev-high'}">
        <div class="ev-head">
          <span class="ev-title mono">$ ${esc(s.command)}</span>
          <span class="pill ${s.passed ? 'pill-emerald' : 'pill-crimson'}">${esc(s.name)} · exit ${s.exitCode} · ${s.durationMs}ms</span>
        </div>
        <pre class="ev-code">${esc([s.stdout, s.stderr].filter(Boolean).join('\n') || '(no output)')}</pre>
      </div>`,
    )
    .join('')}</div>`;

  // Tab 6: Markdown Dossier / Box Export
  $('#tab-markdown').innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <span class="muted small">Ready for Box Archive or PR review handoff</span>
      <div style="display:flex;gap:8px">
        <button id="btn-copy-md" class="btn btn-ghost btn-sm" type="button">Copy Markdown</button>
        <a class="btn btn-ghost btn-sm" href="/api/dossiers/${encodeURIComponent(dossier.id)}/markdown" download>Download .md</a>
      </div>
    </div>
    <pre class="ev-code" style="max-height:420px">${esc(dossier.markdown)}</pre>
  `;
  $('#btn-copy-md').addEventListener('click', async () => {
    await navigator.clipboard.writeText(dossier.markdown);
    showToast('Copied Forensic Dossier Markdown to clipboard.');
  });
}

// Chamber Restore (Vaporize) & Checkpoint actions
$('#btn-restore').addEventListener('click', async () => {
  const btn = $('#btn-restore');
  btn.disabled = true;
  btn.textContent = '⏳ Restoring Baseline...';
  try {
    const res = await fetch('/api/chamber/restore', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Restore failed');
    updateChamberVisuals(data.chamber);
    const bridge = $('#airgap-bridge');
    bridge.classList.add('restored');
    $('#bridge-status').textContent = `RESTORED ${data.result.durationMs}ms`;
    setTimeout(() => {
      bridge.classList.remove('restored');
      $('#bridge-status').textContent = 'AIRGAP LOCKED';
    }, 3500);
    showToast(`⚡ ${data.result.detail}`);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = '⚡ Vaporize & Restore Baseline';
  }
});

$('#btn-checkpoint').addEventListener('click', async () => {
  const label = state.activeDossier
    ? `Clean snapshot: ${state.activeDossier.targetLabel}`
    : 'Saved Canary chamber snapshot';
  try {
    const res = await fetch('/api/chamber/checkpoint', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ comment: label }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Checkpoint failed');
    showToast(`💾 Checkpoint ${data.result.checkpoint.id} saved in ${data.result.durationMs}ms`);
    await fetchStatus();
  } catch (err) {
    showToast(err.message, true);
  }
});

// Form & Tabs & Modal bindings
$('#detonate-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const gitUrl = $('#github-url-input').value.trim();
  if (!gitUrl) {
    showToast('Paste a public https://github.com/owner/repo URL or click a specimen below.', true);
    return;
  }
  runDetonation({ gitUrl });
});

$('#memory-search-form').addEventListener('submit', (e) => {
  e.preventDefault();
  fetchDossiers($('#memory-search-input').value.trim());
});

$('#memory-search-input').addEventListener('input', (e) => {
  if (!e.target.value.trim()) fetchDossiers('');
});

$$('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    $$('.tab-btn').forEach((b) => b.classList.remove('active'));
    $$('.tab-pane').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    $(`#tab-${btn.dataset.tab}`).classList.add('active');
  });
});

$('#btn-arch-modal').addEventListener('click', () => $('#arch-modal').showModal());
$('#btn-close-modal').addEventListener('click', () => $('#arch-modal').close());

// Initial load
await Promise.all([fetchStatus(), fetchSpecimens(), fetchDossiers()]);
