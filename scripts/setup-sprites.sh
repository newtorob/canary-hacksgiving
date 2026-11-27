#!/usr/bin/env bash
# ==============================================================================
# Canary Two-Sprite Air-Gapped Provisioning Script
# Creates & bootstraps:
#   1. canary-chamber (zero-connector Firecracker detonation microVM + golden baseline checkpoint)
#   2. canary-hub     (control UI + Sprites Connectors: Ollama, GitHub, Box, Pinecone)
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HUB_SPRITE="${CANARY_HUB_SPRITE:-canary-hub}"
CHAMBER_SPRITE="${CANARY_CHAMBER_SPRITE:-canary-chamber}"

if ! command -v sprite >/dev/null 2>&1; then
  echo "Error: 'sprite' CLI not found. Install it first:"
  echo "  curl -fsSL https://sprites.dev/install.sh | sh"
  echo "  sprite login"
  exit 1
fi

echo "==> 1/5 Ensuring Sprites exist (${HUB_SPRITE} & ${CHAMBER_SPRITE})..."
sprite create --skip-console "${CHAMBER_SPRITE}" 2>/dev/null || echo "    ${CHAMBER_SPRITE} already exists"
sprite create --skip-console "${HUB_SPRITE}" 2>/dev/null || echo "    ${HUB_SPRITE} already exists"

echo "==> 2/5 Uploading forensic harness & specimens to ${CHAMBER_SPRITE}..."
sprite exec -s "${CHAMBER_SPRITE}" -- mkdir -p /home/sprite/canary-chamber/specimens
tar -C "${ROOT_DIR}/chamber" -cf - detonate.py node_preload.cjs \
  | sprite exec -s "${CHAMBER_SPRITE}" --stdin -- tar -C /home/sprite/canary-chamber -xf -
tar -C "${ROOT_DIR}/fixtures/specimens" -cf - . \
  | sprite exec -s "${CHAMBER_SPRITE}" --stdin -- tar -C /home/sprite/canary-chamber/specimens -xf -
sprite exec -s "${CHAMBER_SPRITE}" -- sh -lc 'chmod +x /home/sprite/canary-chamber/detonate.py && (which strace >/dev/null 2>&1 || (sudo -n apt-get update -qq && sudo -n apt-get install -y -qq strace))' || true

echo "==> 3/5 Capturing golden clean baseline checkpoint on ${CHAMBER_SPRITE}..."
sprite checkpoint create -s "${CHAMBER_SPRITE}" --comment "v1-clean-baseline"
echo "    Current checkpoints on ${CHAMBER_SPRITE}:"
sprite checkpoint list -s "${CHAMBER_SPRITE}"

echo "==> 4/5 Uploading Canary Hub app to ${HUB_SPRITE}..."
sprite exec -s "${HUB_SPRITE}" -- mkdir -p /home/sprite/canary/data
tar -C "${ROOT_DIR}" \
  --exclude='.git' \
  --exclude='node_modules' \
  --exclude='data' \
  --exclude='.env.sprite' \
  -cf - package.json .env.sprite.example src public chamber fixtures scripts README.md \
  | sprite exec -s "${HUB_SPRITE}" -- tar -C /home/sprite/canary -xf -
sprite exec -s "${HUB_SPRITE}" -- chmod +x /home/sprite/canary/scripts/start-hub.sh

echo "==> 5/5 Registering persistent wake-on-request HTTP service on ${HUB_SPRITE} (port 8080)..."
sprite exec -s "${HUB_SPRITE}" -- \
  sprite-env services create canary-hub \
  --cmd /bin/sh \
  --args "/home/sprite/canary/scripts/start-hub.sh" \
  --http-port 8080 || true

cat <<EOF

==============================================================================
Canary Two-Sprite setup complete!

Next 3 steps (takes ~2 minutes):
  1. In Fly Sprites Dashboard -> Connectors, attach connectors ONLY to '${HUB_SPRITE}':
     - Ollama Cloud Connector  (required for AI forensic investigator)
     - GitHub Connector        (optional; public GitHub works out of the box)
     - Box Connector           (optional; archives Markdown Dossiers to Box)
     - Pinecone Connector      (optional; semantic memory of evaluated tools)
     IMPORTANT: Leave '${CHAMBER_SPRITE}' with ZERO connectors attached!

  2. Create /home/sprite/canary/.env.sprite on '${HUB_SPRITE}' from .env.sprite.example,
     setting CANARY_CHAMBER_BASELINE to the checkpoint ID printed above,
     CANARY_SPRITES_TOKEN, and your connector gateway URLs.

  3. Open your '${HUB_SPRITE}' Sprite URL (https://${HUB_SPRITE}-<org>.sprites.app)
     and detonate 'trojan-mcp-helper' to test live airgap + ~300ms restore!
==============================================================================
EOF
