#!/usr/bin/env bash
# Syncs local /Users/rob/canary code to the live canary-hub Sprite and restarts the HTTP service.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HUB_SPRITE="${CANARY_HUB_SPRITE:-canary-hub}"
SPRITE_BIN="${SPRITE_BIN:-$(command -v sprite || echo "$HOME/.local/bin/sprite")}"

echo "==> Syncing ${ROOT_DIR} -> ${HUB_SPRITE}:/home/sprite/canary ..."
tar -C "${ROOT_DIR}" \
  --exclude='.git' \
  --exclude='node_modules' \
  --exclude='data' \
  --exclude='.env.sprite' \
  -cf - package.json .env.sprite.example src public chamber fixtures scripts README.md SUBMISSION.md \
  | "${SPRITE_BIN}" exec -s "${HUB_SPRITE}" --stdin -- tar -C /home/sprite/canary -xf -

echo "==> Restarting ${HUB_SPRITE} service..."
"${SPRITE_BIN}" exec -s "${HUB_SPRITE}" -- sprite-env services restart canary-hub
sleep 1
"${SPRITE_BIN}" exec -s "${HUB_SPRITE}" -- curl -sf http://127.0.0.1:8080/api/status >/dev/null
echo "✓ Deployed and healthy on ${HUB_SPRITE}!"
