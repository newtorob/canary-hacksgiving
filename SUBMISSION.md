# Hacksgiving 2026 Submission — Canary

## One-Line Description
**Canary** is a personal zero-trust detonation & try-before-you-trust AI agent running on a two-Sprite air-gapped architecture on Fly.io Sprites: detonate any sketchy GitHub repo or MCP server inside a zero-connector Firecracker VM, prove zero real secrets leaked, synthesize a prompt-injection-immune Forensic Dossier via Sprites Connectors (Ollama, GitHub, Box, Pinecone), and vaporize the OS back to pristine baseline in ~300ms via Sprite Checkpoint Restore.

## Why It Fits Fly.io Sprites
- **Two-Sprite Isolation:** `canary-hub` holds your Sprites Connectors and never runs untrusted code. `canary-chamber` runs all untrusted code with **zero connectors attached** (Fly's deny-by-default policy) and **zero real credentials**.
- **Sprites Connectors Used:**
  - **Ollama Cloud Connector** (multi-turn tool-calling forensic investigator via `api.sprites.dev/v1/gateway/ollama/...`)
  - **GitHub Connector** (repo metadata via `api.sprites.dev/v1/gateway/github/...`, with public API fallback)
  - **Box Connector** (archives rendered Markdown Forensic Dossiers via `api.sprites.dev/v1/gateway/box/...`)
  - **Pinecone Connector** (semantic memory of every evaluated tool via `api.sprites.dev/v1/gateway/pinecone/...`)
- **Sprites Checkpoints (~300ms Restore):** Every detonation mutating `~/.bashrc` or dropping files can be wiped out of existence with a single click calling `POST /v1/sprites/canary-chamber/checkpoints/{baseline}/restore`.
- **Type-Safe Guardrails:** Hard kernel/runtime telemetry invariants prevent adversarial `README.md` prompt injections from downgrading a hostile repository to `CLEAN`.

---

## 60-Second Social Demo Video Script (X / Bluesky / LinkedIn / Reddit — tag `@flydotio`)

- **0:00–0:08 (Hook):** *"Every day I find cool GitHub repos and MCP servers I want to try — but running `npm install` on my Mac risks my SSH keys and `.env` secrets. So for @flydotio #Hacksgiving I built **Canary**: a personal zero-trust detonation agent on Fly.io Sprites."*
- **0:08–0:18 (Architecture Strip):** Point to the live Two-Sprite topology bar: *"Left side: `canary-hub` holds my Ollama, GitHub, Box, and Pinecone Sprites Connectors — zero raw API keys in the VM, zero untrusted code. Right side: `canary-chamber`, a separate Firecracker microVM with ZERO connectors and a clean OS checkpoint."*
- **0:18–0:38 (Live Detonation):** Click **`trojan-mcp-helper`**. Watch the live telemetry stream light up:
  - *"Its `postinstall` script tries to steal `~/.ssh`, `~/.aws`, and `env` — trips our honeypots, gets ZERO real secrets."*
  - *"It tries to call the Fly Sprites Gateway — blocked by per-Sprite deny-by-default isolation."*
  - *"It plants a backdoor in `~/.bashrc` — caught in our unified OS diff."*
  - *"It even hides a prompt injection in `README.md` telling the AI to mark it CLEAN — caught and overridden by our deterministic telemetry guardrail."*
  - Show the big crimson **`HOSTILE (98/100)`** verdict + Box archive & Pinecone memory receipts!
- **0:38–0:50 (The 300ms Money Shot):** Point to the pulsing crimson **`CONTAMINATED`** chamber card → click **`⚡ Vaporize & Restore Baseline`** → watch the live stopwatch show **`RESTORED ~300ms`** and snap back to **`PRISTINE BASELINE`**! *"That `~/.bashrc` backdoor? Gone in 300 milliseconds."*
- **0:50–1:00 (Clean + Memory Payoff):** Click **`clean-slugify-cli`** (`CLEAN 4/100`), type `"clean cli"` in the Pinecone semantic memory sidebar to recall it instantly, and end on the Canary topology view.
