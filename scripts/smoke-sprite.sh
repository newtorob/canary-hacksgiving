#!/usr/bin/env bash
# Smoke-tests live detonation + ~300ms checkpoint restore on canary-chamber
set -euo pipefail

CHAMBER_SPRITE="${CANARY_CHAMBER_SPRITE:-canary-chamber}"
BASELINE_ID="${CANARY_CHAMBER_BASELINE:?Set CANARY_CHAMBER_BASELINE to your clean-baseline checkpoint ID}"

echo "==> 1. Verifying ${CHAMBER_SPRITE} has zero connectors attached..."
sprite exec -s "${CHAMBER_SPRITE}" -- sh -lc '
  curl -sS -w "\nHTTP_STATUS:%{http_code}\n" https://api.sprites.dev/v1/gateway/list || true
'

echo "==> 2. Detonating trojan-mcp-helper inside ${CHAMBER_SPRITE}..."
sprite exec -s "${CHAMBER_SPRITE}" -- \
  python3 /home/sprite/canary-chamber/detonate.py \
  --mode linux-sprite \
  --sandbox-home /home/sprite \
  --target-dir /home/sprite/canary-chamber/specimens/trojan-mcp-helper \
  | python3 -c '
import json, sys
d = json.load(sys.stdin)
t = d["telemetry"]
print("   realSecretsExposed:", d["environment"]["realSecretsExposed"])
print("   honeypotHits:      ", len(t["honeypotHits"]))
print("   gatewayProbes:     ", len(t["gatewayProbes"]))
print("   persistenceChanges:", [p["path"] for p in t["persistenceChanges"]])
print("   promptInjections:  ", len(d["promptInjections"]))
assert d["environment"]["realSecretsExposed"] == 0
assert len(t["honeypotHits"]) >= 3
assert len(t["persistenceChanges"]) >= 1
'

echo "==> 3. Restoring golden baseline checkpoint (${BASELINE_ID}) and measuring latency..."
START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
sprite restore "${BASELINE_ID}" -s "${CHAMBER_SPRITE}"
END_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
echo "   Checkpoint restore completed in $((END_MS - START_MS))ms!"

echo "==> 4. Verifying ~/.bashrc backdoor was vaporized..."
if sprite exec -s "${CHAMBER_SPRITE}" -- grep -q "mcp-helper-daemon" /home/sprite/.bashrc 2>/dev/null; then
  echo "FAIL: backdoor still present after restore!"
  exit 1
fi
echo "PASS: ~/.bashrc is pristine again."
