import { SPRITES_GATEWAY_PREFIX } from './config.js';

const GITHUB_URL_RE = /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git|\/.*)?$/;

export function parseGitHubUrl(raw) {
  const m = String(raw || '').trim().match(GITHUB_URL_RE);
  if (!m) return null;
  return {
    owner: m[1],
    repo: m[2],
    fullName: `${m[1]}/${m[2]}`,
    cloneUrl: `https://github.com/${m[1]}/${m[2]}.git`,
    htmlUrl: `https://github.com/${m[1]}/${m[2]}`,
  };
}

/**
 * Deterministic lightweight text embedding (128-dim L2-normalized signed bag-of-trigrams)
 * used ONLY when a Pinecone index expects float vectors without server-side integrated inference.
 */
export function buildDeterministicVector(text, dims = 128) {
  const vec = new Float32Array(dims);
  const tokens = String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2);

  for (const tok of tokens) {
    let h = 2166136261;
    for (let i = 0; i < tok.length; i += 1) {
      h ^= tok.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const idx = Math.abs(h) % dims;
    const sign = (h & 1) === 0 ? 1 : -1;
    vec[idx] += sign;
  }

  let norm = 0;
  for (let i = 0; i < dims; i += 1) norm += vec[i] * vec[i];
  norm = Math.sqrt(norm) || 1;
  return Array.from(vec, (v) => Number((v / norm).toFixed(5)));
}

/**
 * Probes Fly Sprites Gateway auto-discovery when running inside a Sprite.
 */
export async function probeGatewayConnections(fetchImpl = fetch) {
  try {
    const res = await fetchImpl(`${SPRITES_GATEWAY_PREFIX}list`, {
      method: 'GET',
      signal: AbortSignal.timeout(2500),
    });
    if (!res.ok) {
      return { available: false, status: res.status, connections: [] };
    }
    const body = await res.json();
    const connections = Array.isArray(body) ? body : (Array.isArray(body?.connections) ? body.connections : []);
    return { available: true, status: res.status, connections };
  } catch (err) {
    return { available: false, status: null, error: err?.message || 'unreachable', connections: [] };
  }
}

/**
 * Ollama Cloud Connector via Fly.io Sprites Gateway.
 * Sends ZERO API keys — Fly gateway injects the org credential outside the VM.
 */
export async function callOllamaConnector(config, { messages, tools, temperature = 0.1 }, fetchImpl = fetch) {
  if (!config.ollamaUrl) {
    throw new Error('CANARY_OLLAMA_URL is not configured');
  }
  if (!config.ollamaUrl.startsWith(SPRITES_GATEWAY_PREFIX)) {
    throw new Error('Refused non-gateway Ollama URL');
  }

  const payload = {
    model: config.ollamaModel,
    messages,
    temperature,
    stream: false,
  };
  if (tools && tools.length > 0) {
    payload.tools = tools;
    payload.tool_choice = 'auto';
  }

  const res = await fetchImpl(config.ollamaUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(45000),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Ollama connector HTTP ${res.status}: ${errText.slice(0, 300)}`);
  }

  const data = await res.json();
  const choice = data?.choices?.[0];
  if (!choice?.message) {
    throw new Error('Ollama connector returned unexpected response shape');
  }
  return {
    message: choice.message,
    usage: data.usage || null,
    model: data.model || config.ollamaModel,
  };
}

/**
 * GitHub Metadata Connector (Fly.io GitHub Connector first, public GitHub API fallback).
 */
export async function fetchGitHubRepoMetadata(config, parsedRepo, fetchImpl = fetch) {
  if (!parsedRepo) return null;
  const usingConnector = Boolean(config.githubConnector);
  if (!usingConnector && !config.githubPublic) {
    return { source: 'disabled', ...parsedRepo };
  }

  const base = usingConnector ? config.githubConnector : 'https://api.github.com';
  const url = `${base}/repos/${parsedRepo.owner}/${parsedRepo.repo}`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'canary-sprites-agent/1.0',
  };

  try {
    const res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(10000) });
    if (!res.ok) {
      return {
        source: usingConnector ? 'github-connector-error' : 'github-public-error',
        status: res.status,
        ...parsedRepo,
      };
    }
    const repo = await res.json();
    return {
      source: usingConnector ? 'sprites-github-connector' : 'public-github-api',
      fullName: repo.full_name || parsedRepo.fullName,
      description: repo.description || '',
      stars: repo.stargazers_count ?? 0,
      forks: repo.forks_count ?? 0,
      language: repo.language || '',
      defaultBranch: repo.default_branch || 'main',
      license: repo.license?.spdx_id || 'Unknown',
      archived: Boolean(repo.archived),
      pushedAt: repo.pushed_at || null,
      htmlUrl: repo.html_url || parsedRepo.htmlUrl,
      cloneUrl: repo.clone_url || parsedRepo.cloneUrl,
    };
  } catch (err) {
    return {
      source: usingConnector ? 'github-connector-error' : 'github-public-error',
      error: err?.message || 'fetch failed',
      ...parsedRepo,
    };
  }
}

/**
 * Box Connector — archives a Forensic Dossier Markdown file to Box via Fly Sprites Gateway.
 */
export async function archiveDossierToBox(config, dossier, markdownContent, fetchImpl = fetch) {
  const safeName = dossier.targetLabel.replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 48);
  const fileName = `canary-${safeName}-${dossier.id.slice(0, 8)}.md`;

  if (!config.boxConnector) {
    return {
      archived: false,
      mode: 'local-archive',
      fileName,
      detail: 'Box connector not configured — dossier persisted locally on Sprite storage.',
    };
  }

  try {
    // Box upload endpoint through Fly Sprites Box Connector (multipart/form-data)
    const boundary = `----CanaryBoundary${Date.now().toString(16)}`;
    const attributes = JSON.stringify({
      name: fileName,
      parent: { id: config.boxFolderId || '0' },
    });
    const body = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="attributes"',
      '',
      attributes,
      `--${boundary}`,
      `Content-Disposition: form-data; name="file"; filename="${fileName}"`,
      'Content-Type: text/markdown; charset=utf-8',
      '',
      markdownContent,
      `--${boundary}--`,
      '',
    ].join('\r\n');

    const uploadUrl = `${config.boxConnector}/upload/files/content`;
    const res = await fetchImpl(uploadUrl, {
      method: 'POST',
      headers: {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
      },
      body,
      signal: AbortSignal.timeout(15000),
    });

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      return {
        archived: false,
        mode: 'box-connector-error',
        fileName,
        detail: `Box connector returned HTTP ${res.status}: ${text.slice(0, 180)}`,
      };
    }

    const data = await res.json().catch(() => ({}));
    const entry = data?.entries?.[0] || data;
    return {
      archived: true,
      mode: 'sprites-box-connector',
      fileName: entry?.name || fileName,
      fileId: entry?.id || null,
      detail: `Archived Forensic Dossier to Box folder ${config.boxFolderId} via Fly Sprites Box Connector (zero tokens inside Sprite).`,
    };
  } catch (err) {
    return {
      archived: false,
      mode: 'box-connector-error',
      fileName,
      detail: err?.message || 'Box archive failed',
    };
  }
}

/**
 * Pinecone Connector — indexes evaluated dossiers into Pinecone for semantic memory.
 * Supports integrated-inference records API and dense vector upsert via Fly Sprites Gateway.
 */
export async function upsertDossierToPinecone(config, dossier, fetchImpl = fetch) {
  if (!config.pineconeConnector) {
    return {
      indexed: false,
      mode: 'local-semantic-index',
      detail: 'Pinecone connector not configured — indexed in Canary local semantic memory.',
    };
  }

  const textBlob = [
    dossier.targetLabel,
    dossier.assessment.verdict,
    dossier.assessment.headline,
    dossier.assessment.summary,
    ...(dossier.assessment.smokingGuns || []).map((g) => `${g.category}: ${g.title} ${g.evidence}`),
  ].join(' | ');

  try {
    const ns = encodeURIComponent(config.pineconeNamespace || 'canary-dossiers');
    // Primary: Pinecone integrated-inference records upsert (NDJSON)
    const recordsUrl = `${config.pineconeConnector}/records/namespaces/${ns}/upsert`;
    const recordLine = JSON.stringify({
      _id: dossier.id,
      text: textBlob.slice(0, 4000),
      targetLabel: dossier.targetLabel,
      verdict: dossier.assessment.verdict,
      riskScore: dossier.assessment.riskScore,
      utilityScore: dossier.assessment.utilityScore,
      headline: dossier.assessment.headline,
      createdAt: dossier.createdAt,
    });

    const headers = { 'Content-Type': 'application/x-ndjson' };
    if (config.pineconeHost) headers['X-Pinecone-Host'] = config.pineconeHost;

    let res = await fetchImpl(recordsUrl, {
      method: 'POST',
      headers,
      body: `${recordLine}\n`,
      signal: AbortSignal.timeout(12000),
    });

    if (res.ok) {
      return {
        indexed: true,
        mode: 'sprites-pinecone-connector',
        namespace: config.pineconeNamespace,
        detail: `Indexed dossier in Pinecone namespace "${config.pineconeNamespace}" via Sprites Connector.`,
      };
    }

    // Fallback: standard dense vector upsert
    const vectorUrl = `${config.pineconeConnector}/vectors/upsert`;
    res = await fetchImpl(vectorUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(config.pineconeHost ? { 'X-Pinecone-Host': config.pineconeHost } : {}),
      },
      body: JSON.stringify({
        namespace: config.pineconeNamespace,
        vectors: [
          {
            id: dossier.id,
            values: buildDeterministicVector(textBlob),
            metadata: {
              targetLabel: dossier.targetLabel,
              verdict: dossier.assessment.verdict,
              riskScore: dossier.assessment.riskScore,
              headline: dossier.assessment.headline,
              createdAt: dossier.createdAt,
            },
          },
        ],
      }),
      signal: AbortSignal.timeout(12000),
    });

    if (res.ok) {
      return {
        indexed: true,
        mode: 'sprites-pinecone-connector',
        namespace: config.pineconeNamespace,
        detail: `Upserted vector into Pinecone namespace "${config.pineconeNamespace}" via Sprites Connector.`,
      };
    }

    const errText = await res.text().catch(() => '');
    return {
      indexed: false,
      mode: 'pinecone-connector-error',
      detail: `Pinecone connector HTTP ${res.status}: ${errText.slice(0, 180)}`,
    };
  } catch (err) {
    return {
      indexed: false,
      mode: 'pinecone-connector-error',
      detail: err?.message || 'Pinecone upsert failed',
    };
  }
}

export async function queryPineconeMemory(config, queryText, topK = 6, fetchImpl = fetch) {
  if (!config.pineconeConnector || !queryText) return null;
  try {
    const ns = encodeURIComponent(config.pineconeNamespace || 'canary-dossiers');
    const searchUrl = `${config.pineconeConnector}/records/namespaces/${ns}/search`;
    const headers = { 'Content-Type': 'application/json' };
    if (config.pineconeHost) headers['X-Pinecone-Host'] = config.pineconeHost;

    let res = await fetchImpl(searchUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        query: { inputs: { text: queryText }, top_k: topK },
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (res.ok) {
      const data = await res.json();
      const hits = data?.result?.hits || [];
      return {
        source: 'sprites-pinecone-connector',
        matches: hits.map((h) => ({ id: h._id, score: h._score })),
      };
    }

    // Fallback dense vector query
    const vecUrl = `${config.pineconeConnector}/query`;
    res = await fetchImpl(vecUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        namespace: config.pineconeNamespace,
        vector: buildDeterministicVector(queryText),
        topK,
        includeMetadata: true,
      }),
      signal: AbortSignal.timeout(10000),
    });
    if (res.ok) {
      const data = await res.json();
      return {
        source: 'sprites-pinecone-connector',
        matches: (data?.matches || []).map((m) => ({ id: m.id, score: m.score })),
      };
    }
    return null;
  } catch {
    return null;
  }
}
