#!/usr/bin/env node
/**
 * Records a continuous 1080p live-browser demo video of Canary at
 * https://canary-hub-bwklh.sprites.app with synchronized narration voiceover,
 * crisp burned-in captions, animated cursor feedback, and embedded .srt track.
 */

import '../src/load-env.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { synthesizeVoiceoverBeat, DEFAULT_VOICE_ID, DEFAULT_MODEL_ID } from '../src/voiceover.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const DEMO_DIR = path.join(PROJECT_ROOT, 'demo');
const TARGET_URL = process.env.CANARY_DEMO_URL || 'https://canary-hub-bwklh.sprites.app';
const TTS_PROVIDER = (process.env.CANARY_DEMO_TTS || (process.env.ELEVENLABS_API_KEY ? 'elevenlabs' : 'say')).toLowerCase();
const VOICE = process.env.CANARY_DEMO_VOICE || 'Samantha';
const VOICE_RATE = process.env.CANARY_DEMO_RATE || '186';
const CHROME_BIN = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const VIEWPORT = { width: 1440, height: 810, dpr: 2 };

const BEATS = [
  {
    id: 'b1_intro',
    spoken:
      'Every day I see cool GitHub repos and MCP servers I want to try, without risking my SSH keys or dot-env secrets. So for Fly dot io Hacksgiving, I built Canary: a personal zero-trust detonation agent split across two Fly Sprites.',
    caption:
      'Canary — personal zero-trust repo detonation agent built across two Fly.io Sprites.',
  },
  {
    id: 'b2_airgap',
    spoken:
      'Canary Hub holds my Ollama Cloud and GitHub Sprites Connectors with zero raw API keys inside the VM. Canary Chamber is a separate Firecracker Linux micro-VM with zero connectors attached.',
    caption:
      'canary-hub holds Connectors (0 raw keys in VM) · canary-chamber is a zero-connector Firecracker VM.',
  },
  {
    id: 'b3_detonate_trojan',
    spoken:
      'Let us detonate a sketchy MCP helper repo. Inside Canary Chamber, its post-install script runs under Linux strace and runtime hooks, immediately trying to steal SSH keys, AWS credentials, and probe the Sprites Gateway.',
    caption:
      'Detonating trojan-mcp-helper live on canary-chamber (Linux 6.12 + strace) → Ollama gpt-oss:120b.',
  },
  {
    id: 'b4_honeypots',
    spoken:
      'Canary catches every attack. Zero real secrets leaked, the gateway probe was blocked by per-Sprite policy, and even a hidden prompt injection in the README telling the model to rate it clean was caught.',
    caption:
      'HOSTILE verdict: 0 real secrets exposed · Gateway probe BLOCKED · 3 README prompt injections caught.',
  },
  {
    id: 'b5_fsdiff',
    spoken:
      'The OS filesystem diff also caught a persistence backdoor appended to bash-rc. Notice Canary Chamber is now flagged contaminated.',
    caption:
      'OS diff catches ~/.bashrc persistence backdoor — canary-chamber flagged CONTAMINATED.',
  },
  {
    id: 'b6_vaporize',
    spoken:
      'One click triggers a real Fly Sprites checkpoint restore on Canary Chamber, snapping the entire Linux filesystem back to baseline v3 and erasing the backdoor.',
    caption:
      'One-click Fly Sprites Checkpoint Restore (v3) wipes ~/.bashrc backdoor back to PRISTINE BASELINE.',
  },
  {
    id: 'b7_clean_memory',
    spoken:
      'Clean tools pass with a verified try-it command, and every evaluation is saved to searchable personal memory. That is Canary: zero-trust repo testing built natively on Fly dot io Sprites.',
    caption:
      'Clean repos verify cleanly & index into searchable memory — live at canary-hub-bwklh.sprites.app.',
  },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function synthVoiceClips(workDir) {
  const clips = {};
  for (let i = 0; i < BEATS.length; i += 1) {
    const beat = BEATS[i];
    const wav = path.join(workDir, `${beat.id}.wav`);
    let rawAudio;

    if (TTS_PROVIDER === 'elevenlabs') {
      rawAudio = path.join(workDir, `${beat.id}.mp3`);
      await synthesizeVoiceoverBeat({
        text: beat.spoken,
        outputPath: rawAudio,
        voiceId: DEFAULT_VOICE_ID,
        modelId: DEFAULT_MODEL_ID,
        previousText: i > 0 ? BEATS[i - 1].spoken : undefined,
        nextText: i + 1 < BEATS.length ? BEATS[i + 1].spoken : undefined,
      });
    } else {
      rawAudio = path.join(workDir, `${beat.id}.aiff`);
      execFileSync('/usr/bin/say', ['-v', VOICE, '-r', VOICE_RATE, '-o', rawAudio, beat.spoken]);
    }

    execFileSync('ffmpeg', [
      '-y', '-loglevel', 'error',
      '-i', rawAudio,
      '-ar', '48000', '-ac', '2',
      '-af', 'silenceremove=start_periods=1:start_silence=0.05:start_threshold=-45dB,apad=pad_dur=0.15',
      wav,
    ]);
    const durStr = execFileSync(
      'ffprobe',
      ['-v', 'error', '-show_entries', 'format=duration', '-of', 'default=noprint_wrappers=1:nokey=1', wav],
      { encoding: 'utf8' },
    ).trim();
    clips[beat.id] = { wav, durationMs: Math.ceil(Number(durStr) * 1000) };
  }
  return clips;
}

function fmtSrtTime(ms) {
  const clamped = Math.max(0, Math.round(ms));
  const hrs = String(Math.floor(clamped / 3600000)).padStart(2, '0');
  const mins = String(Math.floor((clamped % 3600000) / 60000)).padStart(2, '0');
  const secs = String(Math.floor((clamped % 60000) / 1000)).padStart(2, '0');
  const frac = String(clamped % 1000).padStart(3, '0');
  return `${hrs}:${mins}:${secs},${frac}`;
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method && this.listeners.has(msg.method)) {
        for (const fn of this.listeners.get(msg.method)) fn(msg.params);
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page eval error: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function waitForChromeWs(port) {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await res.json();
      const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(150);
  }
  throw new Error('Timed out waiting for Chrome DevTools endpoint');
}

async function main() {
  fs.mkdirSync(DEMO_DIR, { recursive: true });
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-demo-rec-'));
  const framesDir = path.join(workDir, 'frames');
  const profileDir = path.join(workDir, 'chrome-profile');
  fs.mkdirSync(framesDir, { recursive: true });

  console.log(`1/5 Synthesizing voiceover clips (${TTS_PROVIDER === 'elevenlabs' ? `ElevenLabs ${DEFAULT_MODEL_ID} · ${DEFAULT_VOICE_ID}` : `macOS say · ${VOICE}`})...`);
  const clips = await synthVoiceClips(workDir);
  for (const b of BEATS) {
    console.log(`    ${b.id}: ${(clips[b.id].durationMs / 1000).toFixed(2)}s`);
  }

  // Ensure live canary-chamber starts pristine before recording
  console.log('2/5 Ensuring live canary-chamber starts at clean baseline...');
  await fetch(`${TARGET_URL}/api/chamber/restore`, { method: 'POST' }).catch(() => {});

  const debugPort = 9333 + Math.floor(Math.random() * 400);
  console.log(`3/5 Launching headless Google Chrome on CDP port ${debugPort}...`);
  const chrome = spawn(
    CHROME_BIN,
    [
      '--headless=new',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${profileDir}`,
      `--window-size=${VIEWPORT.width},${VIEWPORT.height}`,
      `--force-device-scale-factor=${VIEWPORT.dpr}`,
      '--hide-scrollbars',
      '--disable-gpu-sandbox',
      '--no-first-run',
      '--no-default-browser-check',
      'about:blank',
    ],
    { stdio: 'ignore' },
  );

  const cdp = new CdpClient(await waitForChromeWs(debugPort));
  const capturedFrames = [];
  const audioEvents = [];
  let recStart = 0;
  let recording = false;
  let frameCounter = 0;

  try {
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: VIEWPORT.width,
      height: VIEWPORT.height,
      deviceScaleFactor: VIEWPORT.dpr,
      mobile: false,
    });

    await cdp.send('Page.navigate', { url: TARGET_URL });
    await sleep(2200);

    // Wait for status & specimens to hydrate
    await cdp.evalJs(`(async () => {
      for (let i = 0; i < 60; i++) {
        if (document.querySelectorAll('.specimen-btn').length === 3 &&
            document.getElementById('mode-pill')?.textContent?.includes('AIRGAP')) return true;
        await new Promise(r => setTimeout(r, 150));
      }
      return false;
    })()`);

    // Inject crisp visual demo overlay (smooth pointer dot + click pulse + Swiss cleanroom caption pill)
    await cdp.evalJs(`(() => {
      const style = document.createElement('style');
      style.textContent = \`
        #demo-cursor {
          position: fixed; left: -40px; top: -40px; width: 22px; height: 22px;
          border-radius: 50%; border: 2.5px solid #1d4ed8; background: rgba(29, 78, 216, 0.22);
          box-shadow: 0 2px 10px rgba(29, 78, 216, 0.38); pointer-events: none; z-index: 99999;
          transform: translate(-50%, -50%); transition: left 0.45s cubic-bezier(0.22,1,0.36,1), top 0.45s cubic-bezier(0.22,1,0.36,1), transform 0.14s ease;
        }
        #demo-cursor.clicking { transform: translate(-50%, -50%) scale(0.72); background: rgba(29,78,216,0.52); }
        #demo-caption {
          position: fixed; left: 50%; bottom: 12px; transform: translateX(-50%);
          max-width: 1120px; padding: 7px 18px; border-radius: 999px;
          background: rgba(20, 22, 25, 0.92); color: #f8fafc;
          border: 1px solid rgba(255,255,255,0.14);
          box-shadow: 0 8px 22px rgba(0, 0, 0, 0.26);
          font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif;
          font-size: 14.5px; font-weight: 600; letter-spacing: 0.01em; text-align: center;
          white-space: nowrap;
          z-index: 99998; pointer-events: none; opacity: 0; transition: opacity 0.2s ease;
        }
        #demo-caption.visible { opacity: 1; }
      \`;
      document.head.appendChild(style);
      const cur = document.createElement('div'); cur.id = 'demo-cursor'; document.body.appendChild(cur);
      const cap = document.createElement('div'); cap.id = 'demo-caption'; document.body.appendChild(cap);

      window.__demoMoveTo = async (selector, offsetX = 0, offsetY = 0) => {
        const el = document.querySelector(selector);
        if (!el) return;
        const r = el.getBoundingClientRect();
        cur.style.left = (r.left + r.width / 2 + offsetX) + 'px';
        cur.style.top = (r.top + r.height / 2 + offsetY) + 'px';
        await new Promise(res => setTimeout(res, 480));
      };
      window.__demoClick = async (selector) => {
        await window.__demoMoveTo(selector);
        cur.classList.add('clicking');
        await new Promise(res => setTimeout(res, 140));
        const el = document.querySelector(selector);
        if (el) el.click();
        cur.classList.remove('clicking');
        await new Promise(res => setTimeout(res, 180));
      };
      window.__demoCaption = (text) => {
        if (!text) { cap.classList.remove('visible'); return; }
        cap.textContent = text;
        cap.classList.add('visible');
      };
      window.__demoScroll = (y) => window.scrollTo({ top: y, behavior: 'smooth' });
      window.__demoScrollToEl = async (selector, topPad = 18) => {
        const el = document.querySelector(selector);
        if (!el) return;
        const y = Math.max(0, window.scrollY + el.getBoundingClientRect().top - topPad);
        window.scrollTo({ top: y, behavior: 'smooth' });
        await new Promise(res => setTimeout(res, 520));
      };
      window.__demoType = async (selector, text) => {
        await window.__demoClick(selector);
        const el = document.querySelector(selector);
        if (!el) return;
        el.focus();
        el.value = '';
        for (const ch of text) {
          el.value += ch;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          await new Promise(res => setTimeout(res, 75));
        }
        el.form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      };
    })()`);

    async function saveStill(filename) {
      await cdp.evalJs(`(() => {
        const c = document.getElementById('demo-caption');
        const p = document.getElementById('demo-cursor');
        if (c) c.style.visibility = 'hidden';
        if (p) p.style.visibility = 'hidden';
      })()`);
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' });
      fs.writeFileSync(path.join(DEMO_DIR, filename), Buffer.from(data, 'base64'));
      await cdp.evalJs(`(() => {
        const c = document.getElementById('demo-caption');
        const p = document.getElementById('demo-cursor');
        if (c) c.style.visibility = '';
        if (p) p.style.visibility = '';
      })()`);
    }

    // Save crisp hero overview screenshot (without cursor/caption)
    await saveStill('01-overview.png');

    // Start live continuous screencast capture
    cdp.on('Page.screencastFrame', async ({ data, sessionId }) => {
      cdp.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
      if (!recording) return;
      const tMs = performance.now() - recStart;
      const file = path.join(framesDir, `f_${String(++frameCounter).padStart(6, '0')}.jpg`);
      fs.writeFileSync(file, Buffer.from(data, 'base64'));
      capturedFrames.push({ file, tMs });
    });

    recording = true;
    recStart = performance.now();
    await cdp.send('Page.startScreencast', {
      format: 'jpeg',
      quality: 94,
      maxWidth: 1920,
      maxHeight: 1080,
      everyNthFrame: 1,
    });

    // Helper: start a voiceover beat, display caption, run choreography, wait until narration finishes
    async function playBeat(beatId, actionFn) {
      const beat = BEATS.find((b) => b.id === beatId);
      const clip = clips[beatId];
      const startMs = performance.now() - recStart;
      await cdp.evalJs(`window.__demoCaption(${JSON.stringify(beat.caption)})`);
      if (actionFn) await actionFn();
      const elapsed = (performance.now() - recStart) - startMs;
      const remaining = clip.durationMs + 250 - elapsed;
      if (remaining > 0) await sleep(remaining);
      const endMs = performance.now() - recStart;
      audioEvents.push({ id: beatId, wav: clip.wav, caption: beat.caption, startMs, endMs: Math.max(endMs, startMs + clip.durationMs) });
    }

    // Subtle heartbeat tick during static waits so screencast always emits fresh frames
    const keepalive = setInterval(() => {
      cdp.evalJs(`document.documentElement.dataset.recTick = String(Date.now())`).catch(() => {});
    }, 350);

    console.log('4/5 Recording live Two-Sprite choreography...');

    // Beat 1: Intro sweep across hero + topology
    await playBeat('b1_intro', async () => {
      await sleep(700);
      await cdp.evalJs(`window.__demoMoveTo('.brand-title')`);
      await sleep(900);
      await cdp.evalJs(`window.__demoMoveTo('#mode-pill')`);
      await sleep(1100);
      await cdp.evalJs(`window.__demoMoveTo('.topo-hub')`);
      await sleep(1200);
      await cdp.evalJs(`window.__demoMoveTo('.topo-chamber')`);
    });

    // Beat 2: Two-Sprite Airgap callout
    await playBeat('b2_airgap', async () => {
      await cdp.evalJs(`window.__demoMoveTo('#connector-pills')`);
      await sleep(1800);
      await cdp.evalJs(`window.__demoMoveTo('#airgap-bridge')`);
      await sleep(1600);
      await cdp.evalJs(`window.__demoMoveTo('#chamber-state-badge')`);
    });

    // Beat 3: Detonate trojan-mcp-helper live on canary-chamber + Ollama gpt-oss:120b!
    await playBeat('b3_detonate_trojan', async () => {
      await cdp.evalJs(`window.__demoClick('[data-specimen="trojan-mcp-helper"]')`);
      await sleep(900);
      await cdp.evalJs(`window.__demoScrollToEl('#live-stream-card', 16)`);
      // Wait for real live SSE detonation + Ollama synthesis to finish
      await cdp.evalJs(`(async () => {
        for (let i = 0; i < 180; i++) {
          const btn = document.getElementById('btn-detonate');
          const stamp = document.getElementById('verdict-stamp')?.textContent;
          if (btn && !btn.disabled && stamp === 'HOSTILE') return true;
          await new Promise(r => setTimeout(r, 250));
        }
        return false;
      })()`);
      await cdp.evalJs(`window.__demoScrollToEl('#verdict-banner', 18)`);
      await sleep(300);
    });

    await saveStill('02-hostile-verdict.png');

    // Beat 4: Show Verdict banner + scroll cleanly into Honeypots & Prompt Injection tab
    await playBeat('b4_honeypots', async () => {
      await sleep(1400);
      await cdp.evalJs(`window.__demoScrollToEl('.tabs-card', 18)`);
      await cdp.evalJs(`window.__demoClick('[data-tab="honeypots"]')`);
      await sleep(1600);
      await cdp.evalJs(`window.__demoScroll(window.scrollY + 260)`);
    });

    // Beat 5: Show OS Filesystem Diff (~/.bashrc backdoor unified diff!) centered cleanly!
    await playBeat('b5_fsdiff', async () => {
      await cdp.evalJs(`window.__demoScrollToEl('.tabs-card', 18)`);
      await cdp.evalJs(`window.__demoClick('[data-tab="fsdiff"]')`);
      await sleep(450);
      await saveStill('03-bashrc-diff.png');
      await sleep(2200);
    });

    // Beat 6: Scroll up & click Vaporize & Restore Baseline (real Firecracker v3 restore!)
    await playBeat('b6_vaporize', async () => {
      await cdp.evalJs(`window.__demoScroll(0)`);
      await sleep(850);
      await cdp.evalJs(`window.__demoClick('#btn-restore')`);
      // Wait for real Firecracker restore to complete
      await cdp.evalJs(`(async () => {
        for (let i = 0; i < 80; i++) {
          const badge = document.getElementById('chamber-state-badge')?.textContent || '';
          const btn = document.getElementById('btn-restore');
          if (btn && !btn.disabled && badge.includes('PRISTINE')) return true;
          await new Promise(r => setTimeout(r, 200));
        }
        return false;
      })()`);
      await sleep(1000);
    });

    // Beat 7: Detonate clean-slugify-cli + Semantic Memory search finale
    await playBeat('b7_clean_memory', async () => {
      await cdp.evalJs(`window.__demoClick('[data-specimen="clean-slugify-cli"]')`);
      await cdp.evalJs(`(async () => {
        for (let i = 0; i < 180; i++) {
          const btn = document.getElementById('btn-detonate');
          const stamp = document.getElementById('verdict-stamp')?.textContent;
          if (btn && !btn.disabled && stamp === 'CLEAN') return true;
          await new Promise(r => setTimeout(r, 250));
        }
        return false;
      })()`);
      await cdp.evalJs(`window.__demoScrollToEl('#verdict-banner', 18)`);
      await sleep(450);
      await saveStill('04-clean-verified.png');
      await cdp.evalJs(`window.__demoScrollToEl('.memory-card', 18)`);
      await cdp.evalJs(`window.__demoType('#memory-search-input', 'bashrc')`);
      await sleep(1200);
      await cdp.evalJs(`window.__demoType('#memory-search-input', 'clean')`);
      await sleep(1000);
    });

    await cdp.evalJs(`window.__demoCaption('')`);
    await sleep(600);

    clearInterval(keepalive);
    recording = false;
    const totalMs = performance.now() - recStart;
    await cdp.send('Page.stopScreencast');

    console.log(`5/5 Assembling 1080p MP4 from ${capturedFrames.length} live frames (${(totalMs / 1000).toFixed(1)}s)...`);
    if (capturedFrames.length < 5) {
      throw new Error(`Too few frames captured (${capturedFrames.length})`);
    }

    // Build ffmpeg concat file with exact real-world timestamps
    const concatPath = path.join(workDir, 'frames.txt');
    const lines = [];
    for (let i = 0; i < capturedFrames.length; i += 1) {
      const cur = capturedFrames[i];
      const nextT = i + 1 < capturedFrames.length ? capturedFrames[i + 1].tMs : totalMs;
      const durSec = Math.max(0.02, (nextT - cur.tMs) / 1000);
      lines.push(`file '${cur.file}'`);
      lines.push(`duration ${durSec.toFixed(4)}`);
    }
    lines.push(`file '${capturedFrames[capturedFrames.length - 1].file}'`);
    fs.writeFileSync(concatPath, lines.join('\n') + '\n', 'utf8');

    // Write SRT captions file
    const srtPath = path.join(DEMO_DIR, 'captions.srt');
    const srtBlocks = audioEvents.map(
      (ev, idx) => `${idx + 1}\n${fmtSrtTime(ev.startMs)} --> ${fmtSrtTime(ev.endMs)}\n${ev.caption}\n`,
    );
    fs.writeFileSync(srtPath, srtBlocks.join('\n'), 'utf8');

    // Render video track (CFR 30fps, 1920x1080, crisp lanczos scaling)
    const videoOnly = path.join(workDir, 'video.mp4');
    execFileSync('ffmpeg', [
      '-y', '-loglevel', 'error',
      '-f', 'concat', '-safe', '0', '-i', concatPath,
      '-vf', 'scale=1920:1080:flags=lanczos,fps=30,format=yuv420p',
      '-c:v', 'libx264', '-preset', 'medium', '-crf', '18',
      '-movflags', '+faststart',
      videoOnly,
    ]);

    // Mix timed narration clips into one clean stereo audio track
    const audioMixed = path.join(workDir, 'narration.m4a');
    const ffmpegAudioArgs = ['-y', '-loglevel', 'error'];
    const filterParts = [];
    audioEvents.forEach((ev, idx) => {
      ffmpegAudioArgs.push('-i', ev.wav);
      const delay = Math.max(0, Math.round(ev.startMs));
      filterParts.push(`[${idx}:a]adelay=${delay}|${delay},volume=1.15[a${idx}]`);
    });
    const mixInputs = audioEvents.map((_, idx) => `[a${idx}]`).join('');
    filterParts.push(`${mixInputs}amix=inputs=${audioEvents.length}:duration=longest:normalize=0,apad,atrim=0:${(totalMs / 1000).toFixed(3)}[aout]`);
    ffmpegAudioArgs.push(
      '-filter_complex', filterParts.join(';'),
      '-map', '[aout]',
      '-c:a', 'aac', '-b:a', '192k', '-ar', '48000',
      audioMixed,
    );
    execFileSync('ffmpeg', ffmpegAudioArgs);

    // Final mux: video + voiceover audio + selectable SRT captions
    const finalOut = path.join(DEMO_DIR, 'canary-demo.mp4');
    execFileSync('ffmpeg', [
      '-y', '-loglevel', 'error',
      '-i', videoOnly,
      '-i', audioMixed,
      '-i', srtPath,
      '-map', '0:v:0', '-map', '1:a:0', '-map', '2:s:0',
      '-c:v', 'copy',
      '-c:a', 'copy',
      '-c:s', 'mov_text',
      '-metadata:s:s:0', 'language=eng',
      '-movflags', '+faststart',
      finalOut,
    ]);

    const stat = fs.statSync(finalOut);
    console.log(`✓ Saved ${finalOut} (${(stat.size / (1024 * 1024)).toFixed(2)} MB, ${(totalMs / 1000).toFixed(1)}s)`);
    console.log(`✓ Saved ${srtPath} and 4 Retina PNG screenshots in ${DEMO_DIR}`);
  } finally {
    cdp.close();
    chrome.kill('SIGTERM');
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('Demo recording failed:', err);
  process.exit(1);
});
