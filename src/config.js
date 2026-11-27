import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, '..');
export const SPRITES_GATEWAY_PREFIX = 'https://api.sprites.dev/v1/gateway/';

export function validateGatewayUrl(raw, label) {
  if (!raw || !String(raw).trim()) return '';
  const trimmed = String(raw).trim().replace(/\/+$/, '');
  if (!trimmed.startsWith(SPRITES_GATEWAY_PREFIX)) {
    throw new Error(
      `${label} must be a Fly.io Sprites Connector URL starting with ${SPRITES_GATEWAY_PREFIX} (raw provider URLs & API keys are refused by design).`,
    );
  }
  return trimmed;
}

export function maskGatewayUrl(url) {
  if (!url) return null;
  try {
    const rest = url.slice(SPRITES_GATEWAY_PREFIX.length);
    const parts = rest.split('/');
    if (parts.length >= 2) {
      const conn = parts[1];
      const masked = conn.length > 6 ? `${conn.slice(0, 3)}…${conn.slice(-3)}` : '***';
      return `${SPRITES_GATEWAY_PREFIX}${parts[0]}/${masked}${parts.length > 2 ? '/' + parts.slice(2).join('/') : ''}`;
    }
  } catch {
    // ignore
  }
  return `${SPRITES_GATEWAY_PREFIX}***`;
}

export function loadConfig(env = process.env) {
  const chamberMode = (env.CANARY_CHAMBER_MODE || 'local').trim().toLowerCase();
  if (!['local', 'sprite'].includes(chamberMode)) {
    throw new Error(`Invalid CANARY_CHAMBER_MODE="${chamberMode}" (expected "local" or "sprite")`);
  }

  const chamberTransport = (env.CANARY_CHAMBER_TRANSPORT || 'api').trim().toLowerCase();
  const dataDir = path.resolve(env.CANARY_DATA_DIR || path.join(PROJECT_ROOT, 'data'));

  const ollamaUrl = validateGatewayUrl(env.CANARY_OLLAMA_URL, 'CANARY_OLLAMA_URL');
  const githubConnector = validateGatewayUrl(env.CANARY_GITHUB_CONNECTOR, 'CANARY_GITHUB_CONNECTOR');
  const boxConnector = validateGatewayUrl(env.CANARY_BOX_CONNECTOR, 'CANARY_BOX_CONNECTOR');
  const pineconeConnector = validateGatewayUrl(env.CANARY_PINECONE_CONNECTOR, 'CANARY_PINECONE_CONNECTOR');

  const dailyLimitRaw = Number.parseInt(env.CANARY_DAILY_LIMIT || '0', 10);
  const maxConcurrentRaw = Number.parseInt(env.CANARY_MAX_CONCURRENT || '2', 10);

  return {
    host: env.HOST || '127.0.0.1',
    port: Number.parseInt(env.PORT || '8080', 10) || 8080,
    chamberMode,
    chamberSprite: (env.CANARY_CHAMBER_SPRITE || 'canary-chamber').trim(),
    chamberBaseline: (env.CANARY_CHAMBER_BASELINE || '').trim(),
    chamberTransport: ['api', 'cli'].includes(chamberTransport) ? chamberTransport : 'api',
    spritesApiBase: (env.CANARY_SPRITES_API_BASE || 'https://api.sprites.dev').trim().replace(/\/+$/, ''),
    spritesToken: (env.CANARY_SPRITES_TOKEN || '').trim(),
    ollamaUrl,
    ollamaModel: (env.CANARY_OLLAMA_MODEL || 'kimi-k2.5').trim(),
    githubConnector,
    githubPublic: env.CANARY_GITHUB_PUBLIC !== '0',
    boxConnector,
    boxFolderId: (env.CANARY_BOX_FOLDER_ID || '0').trim(),
    pineconeConnector,
    pineconeHost: (env.CANARY_PINECONE_HOST || '').trim(),
    pineconeNamespace: (env.CANARY_PINECONE_NAMESPACE || 'canary-dossiers').trim(),
    dataDir,
    dailyLimit: Number.isFinite(dailyLimitRaw) && dailyLimitRaw > 0 ? dailyLimitRaw : 0,
    maxConcurrent: Number.isFinite(maxConcurrentRaw) && maxConcurrentRaw > 0 ? maxConcurrentRaw : 2,
  };
}

export function getPublicConnectorSummary(config) {
  return {
    ollama: {
      configured: Boolean(config.ollamaUrl),
      mode: config.ollamaUrl ? 'sprites-connector' : 'deterministic-fallback',
      model: config.ollamaUrl ? config.ollamaModel : null,
      endpoint: maskGatewayUrl(config.ollamaUrl),
    },
    github: {
      configured: Boolean(config.githubConnector || config.githubPublic),
      mode: config.githubConnector ? 'sprites-connector' : (config.githubPublic ? 'public-api' : 'disabled'),
      endpoint: maskGatewayUrl(config.githubConnector),
    },
    box: {
      configured: Boolean(config.boxConnector),
      mode: config.boxConnector ? 'sprites-connector' : 'local-archive',
      endpoint: maskGatewayUrl(config.boxConnector),
    },
    pinecone: {
      configured: Boolean(config.pineconeConnector),
      mode: config.pineconeConnector ? 'sprites-connector' : 'local-semantic-index',
      namespace: config.pineconeNamespace,
      endpoint: maskGatewayUrl(config.pineconeConnector),
    },
  };
}
