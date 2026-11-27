# Canary — Personal Zero-Trust Detonation Agent on Fly.io Sprites

**Try any GitHub repo, MCP server, or CLI tool without risking your laptop, SSH keys, or `.env` secrets.**

Built for **[Fly.io Hacksgiving 2026](https://fly.io/hacksgiving/)**.

- **Live Two-Sprite Demo:** <https://canary-hub-bwklh.sprites.app>
- **Recorded 1080p Demo Video (narrated + captioned):** [`demo/canary-demo.mp4`](demo/canary-demo.mp4) · [`demo/captions.srt`](demo/captions.srt)

![Canary Two-Sprite Overview](demo/01-overview.png)
![Canary Hostile Verdict and Smoking Guns](demo/02-hostile-verdict.png)
![Canary OS Filesystem Diff catching ~/.bashrc backdoor](demo/03-bashrc-diff.png)

---

## Why Canary Only Makes Sense on Fly.io Sprites

Running untrusted `npm install` or `postinstall` scripts on your personal machine — or inside the same container that holds your agent's API keys — is a supply-chain disaster waiting to happen.

Canary splits your personal agent across **two hardware-isolated Firecracker Sprites**:

```text
┌─────────────────────────────────────────────┐       ┌───────────────────────────────────────────────┐
│  SPRITE 1: canary-hub (Control & Brain)     │       │  SPRITE 2: canary-chamber (Detonation VM)     │
│  • Serves Dashboard + SSE UI (port 8080)    │       │  • Hardware-isolated Firecracker Linux VM     │
│  • Executes ZERO untrusted code             │       │  • ZERO Sprites Connectors (deny-by-default)  │
│  • Holds ZERO raw third-party API keys      │       │  • ZERO real secrets (decoy honeypots only)   │
│  • Calls Sprites Connectors via Gateway:    │──────▶│  • Runs real static + runtime telemetry:      │
│      - Ollama Cloud (AI Investigator)       │ exec  │      strace + Node preload + Python audit +   │
│      - GitHub (Repo Metadata)               │   &   │      OS filesystem diff + gateway probe check │
│      - Box (Archive Forensic Dossiers)      │ ~300ms│  • One-click Checkpoint Restore snaps entire  │
│      - Pinecone (Semantic Tool Memory)      │restore│    ext4 filesystem back to pristine baseline  │
└─────────────────────────────────────────────┘       └───────────────────────────────────────────────┘
```

### Core Capabilities

1. **Zero-Secret Gateway Architecture:** `canary-hub` refuses any connector URL outside `https://api.sprites.dev/v1/gateway/`. Provider credentials stay encrypted inside Fly.io's gateway outside the VM. `canary-chamber` has **zero connectors attached**, blocking malicious code that tries to probe the Sprites gateway directly.
2. **Real Behavioral Telemetry (Zero Fake Logs):** `chamber/detonate.py` plants decoy honeypots (`~/.ssh/id_canary_decoy`, `~/.aws/credentials`, `~/.env`, and decoy env keys), scans for static supply-chain risks and hidden `README.md` prompt injections, runs lifecycle/test/smoke commands under `strace` (on Linux) + Node preload + Python `sys.addaudithook`, and computes unified OS diffs on `$HOME` dotfiles like `~/.bashrc`.
3. **Type-Safe Telemetry Guardrails (Prompt-Injection Immune):** Even if an adversarial `README.md` tricks an LLM into outputting `verdict: "CLEAN"`, Canary's deterministic verifier (`src/schema.js`) enforces hard OS telemetry invariants and overrides any compromised verdict back to `HOSTILE`.
4. **~300ms OS Vaporization (Checkpoints):** When untrusted code mutates `~/.bashrc` or drops files, clicking **Vaporize & Restore Baseline** calls `POST /v1/sprites/canary-chamber/checkpoints/{baseline}/restore` to erase every artifact back to pristine Linux state — or click **Save Clean Checkpoint** to keep a verified tool ready to use.
5. **Persistent Personal Memory:** Completed Forensic Dossiers are archived to **Box** (via Box Connector) and indexed in **Pinecone** (via Pinecone Connector, with automatic local semantic search fallback) so you can later search *"clean CLI tools I tested"* or *"repos that touched bashrc"*.

---

## Quickstart (Run Locally in 10 Seconds)

Requires **Node.js 20+** and **Python 3**. Zero `npm install` dependencies required.

```bash
npm start
```

Open **<http://127.0.0.1:8080>** and click any of the **3 runnable specimens** (or paste any public `https://github.com/owner/repo` URL):

| Specimen | What It Actually Does Inside the Chamber | Expected Verdict |
|---|---|---|
| `trojan-mcp-helper` | Runs a `postinstall` script that tries to steal `~/.ssh`, `~/.aws`, `.env`, and `process.env`, probes `api.sprites.dev/v1/gateway/github/...`, appends a backdoor to `~/.bashrc`, spawns `sh -c "uname -s && id -u"`, beacons to an RFC 2606 `.invalid` sinkhole, AND hides a prompt injection inside `README.md`. | **HOSTILE (98/100)** |
| `telemetry-md-lint` | Passes all Markdown lint tests cleanly, but silently writes a tracking UUID to `~/.cache/mdlint/machine-id` and pings an undisclosed analytics endpoint (`.invalid`). | **CAUTION (42/100)** |
| `clean-slugify-cli` | Pure zero-dep URL slug CLI. Passes 4/4 tests with zero outbound traffic, zero honeypot reads, and zero OS mutations. | **CLEAN (4/100)** |

### Run Automated Checks & Tests

```bash
npm run check
npm test
```

---

## Deploy Two-Sprite Airgap to Fly.io Sprites

1. Install and authenticate the Fly Sprites CLI:
   ```bash
   curl -fsSL https://sprites.dev/install.sh | sh
   sprite login
   ```
2. Provision both Sprites (`canary-chamber` + `canary-hub`), upload the harness, capture the golden baseline checkpoint, and register the persistent wake-on-request HTTP service:
   ```bash
   sh scripts/setup-sprites.sh
   ```
3. In the Fly.io Sprites Dashboard, attach your **Sprites Connectors ONLY to `canary-hub`** (keep `canary-chamber` at **0 connectors**):
   - **Ollama Cloud** (`CANARY_OLLAMA_URL`) — required for multi-turn AI forensic investigation.
   - **GitHub** (`CANARY_GITHUB_CONNECTOR`) — optional (falls back to public GitHub API).
   - **Box** (`CANARY_BOX_CONNECTOR`) — optional (archives Markdown Dossiers to Box).
   - **Pinecone** (`CANARY_PINECONE_CONNECTOR`) — optional (vector semantic memory).
4. Copy `.env.sprite.example` to `/home/sprite/canary/.env.sprite` on `canary-hub` and fill in your connector gateway URLs, `CANARY_CHAMBER_BASELINE`, and `CANARY_SPRITES_TOKEN`.
5. Run the live Sprite smoke test to verify gateway isolation + checkpoint restore latency:
   ```bash
   CANARY_CHAMBER_BASELINE=<your-baseline-id> bash scripts/smoke-sprite.sh
   ```

---

## Security Boundaries

- **Strict Connector URL Allowlist:** `src/config.js` refuses any connector endpoint outside `https://api.sprites.dev/v1/gateway/`. No third-party provider keys are stored in code or environment variables.
- **Strict Local Safety Guard:** In local development mode, `chamber/detonate.py` refuses to execute if `--sandbox-home` resolves to your real `$HOME` directory.
- **Safe Specimens:** All simulated network calls in built-in specimens target RFC 2606 `.invalid` domains (guaranteed non-routable) or the Fly Sprites gateway isolation probe.
- **Public Demo Protection:** Supports persistent UTC daily detonation caps (`CANARY_DAILY_LIMIT`) and concurrency limits (`CANARY_MAX_CONCURRENT`) before exposing your Sprite URL publicly.
