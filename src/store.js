import fs from 'node:fs';
import path from 'node:path';

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 2);
}

export class DossierStore {
  constructor(config) {
    this.dataDir = config.dataDir;
    this.dossiersPath = path.join(this.dataDir, 'dossiers.json');
    this.quotaPath = path.join(this.dataDir, 'daily-quota.json');
    this.dailyLimit = config.dailyLimit || 0;
    this.maxConcurrent = config.maxConcurrent || 2;
    this.activeRuns = 0;

    fs.mkdirSync(this.dataDir, { recursive: true });
    this.dossiers = this._loadDossiers();
  }

  _loadDossiers() {
    try {
      if (!fs.existsSync(this.dossiersPath)) return [];
      const parsed = JSON.parse(fs.readFileSync(this.dossiersPath, 'utf8'));
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  _saveDossiers() {
    const tmp = `${this.dossiersPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.dossiers.slice(0, 120), null, 2), 'utf8');
    fs.renameSync(tmp, this.dossiersPath);
  }

  add(dossier) {
    this.dossiers.unshift(dossier);
    if (this.dossiers.length > 120) this.dossiers.length = 120;
    this._saveDossiers();
    return dossier;
  }

  list() {
    return this.dossiers.map((d) => ({
      id: d.id,
      targetLabel: d.targetLabel,
      targetType: d.targetType,
      createdAt: d.createdAt,
      analysisMode: d.analysisMode,
      verdict: d.assessment.verdict,
      riskScore: d.assessment.riskScore,
      utilityScore: d.assessment.utilityScore,
      headline: d.assessment.headline,
      promptInjectionDetected: d.assessment.promptInjectionDetected,
      boxArchive: d.boxArchive,
      pineconeMemory: d.pineconeMemory,
    }));
  }

  getById(id) {
    return this.dossiers.find((d) => d.id === id) || null;
  }

  searchLocal(queryText, limit = 8) {
    const qTokens = tokenize(queryText);
    if (qTokens.length === 0) return this.list().slice(0, limit);

    const scored = this.dossiers.map((d) => {
      const corpus = [
        d.targetLabel,
        d.assessment.verdict,
        d.assessment.headline,
        d.assessment.summary,
        ...(d.assessment.smokingGuns || []).map((g) => `${g.category} ${g.title} ${g.evidence}`),
        ...(d.assessment.recommendations || []),
      ].join(' ');
      const docTokens = tokenize(corpus);
      const tokenSet = new Set(docTokens);
      let score = 0;
      for (const qt of qTokens) {
        if (tokenSet.has(qt)) score += 3;
        else if (docTokens.some((dt) => dt.includes(qt) || qt.includes(dt))) score += 1.5;
      }
      if (d.assessment.verdict.toLowerCase() === queryText.trim().toLowerCase()) score += 5;
      return { dossier: d, score };
    });

    return scored
      .filter((s) => s.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
      .map(({ dossier: d, score }) => ({
        id: d.id,
        targetLabel: d.targetLabel,
        verdict: d.assessment.verdict,
        riskScore: d.assessment.riskScore,
        utilityScore: d.assessment.utilityScore,
        headline: d.assessment.headline,
        createdAt: d.createdAt,
        score: Number((score / (qTokens.length * 3)).toFixed(2)),
      }));
  }

  reserveRunSlot() {
    if (this.activeRuns >= this.maxConcurrent) {
      return { ok: false, status: 429, error: 'Chamber busy — another detonation is currently in progress. Retry in a few seconds.' };
    }
    if (this.dailyLimit > 0) {
      const today = new Date().toISOString().slice(0, 10);
      let state = { date: today, count: 0 };
      try {
        if (fs.existsSync(this.quotaPath)) {
          const parsed = JSON.parse(fs.readFileSync(this.quotaPath, 'utf8'));
          if (parsed && parsed.date === today && Number.isFinite(parsed.count)) {
            state = parsed;
          }
        }
      } catch {
        return { ok: false, status: 503, error: 'Quota state unreadable — failing closed.' };
      }
      if (state.count >= this.dailyLimit) {
        return { ok: false, status: 429, error: `Daily detonation cap (${this.dailyLimit}/day UTC) reached.` };
      }
      state.count += 1;
      const tmp = `${this.quotaPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state), 'utf8');
      fs.renameSync(tmp, this.quotaPath);
    }
    this.activeRuns += 1;
    return { ok: true };
  }

  releaseRunSlot() {
    this.activeRuns = Math.max(0, this.activeRuns - 1);
  }
}
