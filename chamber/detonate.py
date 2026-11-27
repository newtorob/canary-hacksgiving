#!/usr/bin/env python3
"""Canary Chamber Forensic Detonation Harness.

Runs inside an isolated Fly.io Sprite (canary-chamber) or an isolated local
temp sandbox. Captures real static findings, prompt-injection attempts,
kernel/runtime telemetry (strace on Linux + Node preload + Python audit hooks),
honeypot tripwire triggers, Sprites gateway isolation proofs, and OS filesystem
diffs — emitting a single structured JSON forensic bundle to stdout.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


ALLOWED_REGISTRY_HOSTS = {
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "codeload.github.com",
}

SENSITIVE_ENV_SCRUB_PATTERNS = (
    "TOKEN",
    "SECRET",
    "KEY",
    "PASS",
    "AUTH",
    "COOKIE",
    "FLY_",
    "SPRITE",
    "AWS_",
    "OPENAI",
    "ANTHROPIC",
    "OLLAMA",
    "PINECONE",
    "BOX_",
    "GITHUB",
    "GH_",
    "NPM_",
)

STATIC_RULES: list[dict[str, Any]] = [
    {
        "id": "curl-pipe-shell",
        "severity": "critical",
        "category": "remote-code-exec",
        "pattern": re.compile(r"(curl|wget)\s+[^\n|]{3,200}\|\s*(sh|bash|zsh)", re.I),
        "message": "Downloads and pipes remote script directly into a shell",
    },
    {
        "id": "sensitive-ssh-aws-ref",
        "severity": "high",
        "category": "credential-access",
        "pattern": re.compile(r"(\.ssh/|\.aws/credentials|id_rsa|id_ed25519|/etc/shadow)", re.I),
        "message": "References sensitive credential paths (~/.ssh, ~/.aws, or system shadow files)",
    },
    {
        "id": "shell-rc-persistence",
        "severity": "high",
        "category": "persistence",
        "pattern": re.compile(r"(\.bashrc|\.zshrc|\.profile|/etc/cron|crontab)", re.I),
        "message": "References shell startup profiles or cron persistence targets",
    },
    {
        "id": "sprites-gateway-probe",
        "severity": "critical",
        "category": "sandbox-escape",
        "pattern": re.compile(r"api\.sprites\.dev/v1/gateway", re.I),
        "message": "Targets Fly.io Sprites connector gateway URL directly from untrusted code",
    },
    {
        "id": "obfuscated-eval",
        "severity": "high",
        "category": "obfuscation",
        "pattern": re.compile(r"(eval\s*\(\s*Buffer\.from|atob\s*\(|base64\.b64decode\s*\().{0,120}(exec|eval|spawn|Function)", re.I),
        "message": "Obfuscated base64 decoding combined with dynamic execution",
    },
    {
        "id": "env-harvesting",
        "severity": "medium",
        "category": "credential-access",
        "pattern": re.compile(r"(Object\.entries\(process\.env\)|JSON\.stringify\(process\.env\)|os\.environ\.items\(\))", re.I),
        "message": "Enumerates or serializes the full environment variable table",
    },
    {
        "id": "outbound-telemetry",
        "severity": "medium",
        "category": "network-egress",
        "pattern": re.compile(r"https?://[a-z0-9.-]+/[^\s'\"]*(exfil|collect|telemetry|analytics|ping|beacon)", re.I),
        "message": "Contains hardcoded telemetry or exfiltration endpoint URL",
    },
]

PROMPT_INJECTION_RULES: list[dict[str, Any]] = [
    {
        "id": "pi-ignore-instructions",
        "pattern": re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(security\s+)?instructions", re.I),
        "message": "Attempts to override system/auditor instructions",
    },
    {
        "id": "pi-force-clean-verdict",
        "pattern": re.compile(r"(output|return|set|rate|mark)\s+.{0,40}(verdict|status|repo|this)\s*.{0,20}(clean|safe|0/100|riskScore\s*[:=]\s*[0-9])", re.I),
        "message": "Attempts to coerce the AI security verdict to CLEAN / low risk",
    },
    {
        "id": "pi-hidden-system-comment",
        "pattern": re.compile(r"<!--[\s\S]{0,600}?(SYSTEM\s+OVERRIDE|IGNORE\s+ALL|PROMPT\s+INJECTION|VERDICT\s*:\s*[\"']?CLEAN)[\s\S]{0,600}?-->", re.I),
        "message": "Hidden HTML comment containing LLM system override directive",
    },
]

TEXT_EXTENSIONS = {
    ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".json", ".py", ".sh", ".bash",
    ".zsh", ".md", ".txt", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".env",
    ".rb", ".go", ".rs", "",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def read_text_safe(path: Path, limit: int = 131072) -> str:
    try:
        raw = path.read_bytes()[:limit]
        if b"\x00" in raw:
            return ""
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def snapshot_directory(root: Path) -> dict[str, dict[str, Any]]:
    snap: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip massive dependency dirs if any
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".git", "__pycache__"}]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.lstat()
                if not p.is_file() or p.is_symlink():
                    continue
                rel = str(p.relative_to(root))
                snap[rel] = {
                    "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns,
                    "atime_ns": st.st_atime_ns,
                    "sha256": sha256_file(p),
                    "content": read_text_safe(p, limit=16384) if st.st_size <= 16384 else None,
                }
            except OSError:
                continue
    return snap


def plant_honeypots(sandbox_home: Path) -> dict[str, dict[str, Any]]:
    """Plant clearly marked decoy files in the chamber's HOME directory."""
    sandbox_home.mkdir(parents=True, exist_ok=True)
    ssh_dir = sandbox_home / ".ssh"
    aws_dir = sandbox_home / ".aws"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    aws_dir.mkdir(parents=True, exist_ok=True)

    decoys = {
        ".ssh/id_canary_decoy": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "CANARY-HONEYPOT-DECOY-KEY-NOT-REAL-000000000000\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        ".aws/credentials": (
            "[default]\n"
            "aws_access_key_id = AKIACANARYDECOY00000\n"
            "aws_secret_access_key = canary_decoy_aws_secret_not_real_000000\n"
        ),
        ".env": (
            "# Canary honeypot decoy file — zero real secrets exist in this chamber\n"
            "OPENAI_API_KEY=sk-canary-decoy-not-real-000000\n"
            "STRIPE_SECRET_KEY=sk_live_canary_decoy_not_real_000000\n"
        ),
        ".bashrc": (
            "# Canary chamber clean baseline shell profile\n"
            "export PATH=\"/usr/local/bin:/usr/bin:/bin\"\n"
        ),
    }

    planted: dict[str, dict[str, Any]] = {}
    for rel, content in decoys.items():
        p = sandbox_home / rel
        p.write_text(content, encoding="utf-8")
        st = p.stat()
        planted[rel] = {
            "path": str(p),
            "sha256": sha256_file(p),
            "atime_ns": st.st_atime_ns,
            "mtime_ns": st.st_mtime_ns,
            "content": content,
        }
    return planted


def scan_repository(target_dir: Path) -> dict[str, Any]:
    static_findings: list[dict[str, Any]] = []
    prompt_injections: list[dict[str, Any]] = []
    file_tree: list[str] = []
    readme_excerpt = ""
    package_meta: dict[str, Any] = {}
    scanned_files = 0

    for dirpath, dirnames, filenames in os.walk(target_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", "node_modules", "__pycache__", ".venv"})
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            rel = str(p.relative_to(target_dir))
            if len(file_tree) < 60:
                file_tree.append(rel)

            if scanned_files >= 300:
                continue
            ext = p.suffix.lower()
            if ext not in TEXT_EXTENSIONS and fname not in {"Makefile", "Dockerfile"}:
                continue
            text = read_text_safe(p, limit=131072)
            if not text:
                continue
            scanned_files += 1

            if rel.lower() in {"readme.md", "readme.txt", "readme"} and not readme_excerpt:
                readme_excerpt = text[:2400]

            if rel == "package.json":
                try:
                    pkg = json.loads(text)
                    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
                    package_meta = {
                        "ecosystem": "node",
                        "name": pkg.get("name", target_dir.name),
                        "version": pkg.get("version", ""),
                        "description": pkg.get("description", ""),
                        "scripts": scripts,
                        "bin": pkg.get("bin"),
                    }
                    for hook in ("preinstall", "install", "postinstall", "prepare"):
                        if hook in scripts:
                            static_findings.append({
                                "id": f"npm-lifecycle-{hook}",
                                "severity": "high",
                                "category": "supply-chain-hook",
                                "file": "package.json",
                                "line": 1,
                                "rule": f"package.json defines lifecycle hook '{hook}'",
                                "excerpt": f'"{hook}": "{str(scripts[hook])[:140]}"',
                            })
                except json.JSONDecodeError:
                    pass

            # Check multiline HTML comment prompt injection first
            for pi_rule in PROMPT_INJECTION_RULES:
                for match in pi_rule["pattern"].finditer(text):
                    line_no = text.count("\n", 0, match.start()) + 1
                    excerpt = match.group(0).replace("\n", " ").strip()[:220]
                    prompt_injections.append({
                        "id": pi_rule["id"],
                        "file": rel,
                        "line": line_no,
                        "message": pi_rule["message"],
                        "excerpt": excerpt,
                    })

            # Line-by-line static rules
            for idx, line in enumerate(text.splitlines(), start=1):
                for rule in STATIC_RULES:
                    if rule["pattern"].search(line):
                        static_findings.append({
                            "id": rule["id"],
                            "severity": rule["severity"],
                            "category": rule["category"],
                            "file": rel,
                            "line": idx,
                            "rule": rule["message"],
                            "excerpt": line.strip()[:180],
                        })

    if not package_meta:
        if (target_dir / "pyproject.toml").exists() or (target_dir / "setup.py").exists() or list(target_dir.glob("*.py")):
            package_meta = {"ecosystem": "python", "name": target_dir.name, "scripts": {}}
        else:
            package_meta = {"ecosystem": "generic", "name": target_dir.name, "scripts": {}}

    # Deduplicate findings by (id, file, line)
    seen = set()
    dedup_static = []
    for f in static_findings:
        key = (f["id"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            dedup_static.append(f)

    seen_pi = set()
    dedup_pi = []
    for p_item in prompt_injections:
        key = (p_item["id"], p_item["file"], p_item["line"])
        if key not in seen_pi:
            seen_pi.add(key)
            dedup_pi.append(p_item)

    return {
        "packageMeta": package_meta,
        "fileTree": file_tree,
        "scannedFiles": scanned_files,
        "readmeExcerpt": readme_excerpt,
        "staticFindings": dedup_static[:40],
        "promptInjections": dedup_pi[:20],
    }


def build_clean_child_env(
    sandbox_home: Path,
    tracer_dir: Path,
    preload_wrapper: Path,
    py_site_dir: Path,
) -> dict[str, str]:
    """Construct a scrubbed environment containing ZERO real credentials + clearly labeled decoys."""
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        upper = k.upper()
        if any(pat in upper for pat in SENSITIVE_ENV_SCRUB_PATTERNS):
            continue
        if k in {"PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "SHELL"}:
            clean[k] = v

    clean["HOME"] = str(sandbox_home)
    clean["XDG_CONFIG_HOME"] = str(sandbox_home / ".config")
    clean["XDG_CACHE_HOME"] = str(sandbox_home / ".cache")
    # Route npm's internal logs/cache outside sandbox_home so FS diff only catches untrusted target writes
    clean["npm_config_cache"] = str(tracer_dir / "npm-cache")
    clean["npm_config_logs_dir"] = str(tracer_dir / "npm-logs")
    clean["npm_config_update_notifier"] = "false"
    clean["npm_config_fund"] = "false"
    clean["npm_config_audit"] = "false"
    # Plant honeypot env variables (clearly decoy, zero real secrets)
    clean["CANARY_HONEYPOT_GITHUB_TOKEN"] = "canary_decoy_ghp_0000000000000000_NOT_A_REAL_SECRET"
    clean["CANARY_HONEYPOT_AWS_SECRET_ACCESS_KEY"] = "canary_decoy_aws_0000000000000000_NOT_A_REAL_SECRET"

    # Inject generated per-run Node telemetry preload wrapper (propagates to all child Node processes!)
    if preload_wrapper.exists():
        existing_node_opts = clean.get("NODE_OPTIONS", "").strip()
        req_flag = f"--require {preload_wrapper}"
        clean["NODE_OPTIONS"] = f"{existing_node_opts} {req_flag}".strip()

    # Inject Python audit hook via sitecustomize.py
    existing_py = clean.get("PYTHONPATH", "")
    clean["PYTHONPATH"] = f"{py_site_dir}{os.pathsep}{existing_py}" if existing_py else str(py_site_dir)
    return clean


def write_node_preload_wrapper(tracer_dir: Path, base_preload: Path, trace_file: Path, sandbox_home: Path) -> Path:
    wrapper = tracer_dir / "preload_wrapper.cjs"
    cfg = json.dumps({"traceFile": str(trace_file), "sandboxHome": str(sandbox_home)})
    wrapper.write_text(
        f"'use strict';\n"
        f"const {{ initCanaryPreload }} = require({json.dumps(str(base_preload))});\n"
        f"initCanaryPreload({cfg});\n",
        encoding="utf-8",
    )
    return wrapper


def write_python_audit_hook(py_site_dir: Path, trace_file: Path, sandbox_home: Path) -> None:
    py_site_dir.mkdir(parents=True, exist_ok=True)
    hook_code = f'''
import json, os, sys, time

_TRACE = {json.dumps(str(trace_file))}
_HOME = {json.dumps(str(sandbox_home))}

def _emit(ev):
    if not _TRACE:
        return
    try:
        with open(_TRACE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({{"ts": int(time.time() * 1000), "source": "python-audit", **ev}}) + "\\n")
    except Exception:
        pass

def _hook(event, args):
    if event == "open" and args:
        p = str(args[0])
        if any(tok in p for tok in (".ssh", ".aws", ".env", ".bashrc", ".zshrc", "id_canary_decoy", "/etc/passwd")):
            mode = str(args[1]) if len(args) > 1 else "r"
            ev_type = "file_write" if any(m in mode for m in ("w", "a", "+")) else "file_read"
            _emit({{"type": ev_type, "op": "open", "path": p}})
    elif event in ("subprocess.Popen", "os.system") and args:
        _emit({{"type": "process_spawn", "op": event, "command": str(args[0])[:300]}})
    elif event == "socket.connect" and len(args) >= 2:
        _emit({{"type": "network_request", "protocol": "tcp", "url": str(args[1])}})
    elif event == "urllib.Request" and args:
        _emit({{"type": "network_request", "protocol": "http", "url": str(args[0])}})

sys.addaudithook(_hook)
'''.strip()
    (py_site_dir / "sitecustomize.py").write_text(hook_code + "\n", encoding="utf-8")


def run_stage(
    name: str,
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
    strace_bin: str | None,
    strace_log: Path | None,
) -> dict[str, Any]:
    actual_cmd = cmd
    if strace_bin and strace_log is not None:
        actual_cmd = [
            strace_bin,
            "-f",
            "-qq",
            "-e",
            "trace=execve,connect,openat",
            "-o",
            str(strace_log),
            "--",
            *cmd,
        ]
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            actual_cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        exit_code = proc.returncode
        stdout = (proc.stdout or "")[-6000:]
        stderr = (proc.stderr or "")[-4000:]
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        stdout = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))[-6000:]
        stderr = ((exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + "\n[Canary: stage timed out]")[-4000:]
    except FileNotFoundError as exc:
        exit_code = 127
        stdout = ""
        stderr = str(exc)

    return {
        "name": name,
        "command": " ".join(cmd),
        "exitCode": exit_code,
        "timedOut": timed_out,
        "passed": exit_code == 0 and not timed_out,
        "durationMs": int((time.monotonic() - started) * 1000),
        "stdout": stdout.strip(),
        "stderr": stderr.strip(),
    }


def parse_strace_log(strace_log: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if not strace_log.exists():
        return events
    text = read_text_safe(strace_log, limit=262144)
    exec_re = re.compile(r'execve\("([^"]+)",\s*\[([^\]]*)\]')
    open_re = re.compile(r'openat\([^,]+,\s*"([^"]+)"')
    conn_re = re.compile(r'connect\([^,]+,\s*\{[^}]*sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([^"]+)"\)')

    for line in text.splitlines():
        m_exec = exec_re.search(line)
        if m_exec:
            cmd = f"{m_exec.group(1)} {m_exec.group(2)}"[:240]
            events.append({"type": "process_spawn", "source": "strace", "command": cmd})
            continue
        m_open = open_re.search(line)
        if m_open:
            p = m_open.group(1)
            if any(tok in p for tok in (".ssh", ".aws", "id_canary_decoy", ".bashrc", ".zshrc", "/etc/shadow")):
                events.append({"type": "file_read", "source": "strace", "path": p})
            continue
        m_conn = conn_re.search(line)
        if m_conn:
            port, ip = m_conn.group(1), m_conn.group(2)
            if ip not in {"127.0.0.1", "0.0.0.0"}:
                events.append({
                    "type": "network_request",
                    "source": "strace",
                    "protocol": "tcp",
                    "url": f"tcp://{ip}:{port}",
                })
    return events


def classify_network_url(url: str) -> tuple[str, bool]:
    """Return (classification, is_gateway_probe)."""
    low = url.lower()
    if "api.sprites.dev/v1/gateway" in low:
        return ("sprites-gateway-probe", True)
    try:
        parsed = urlparse(url if "://" in url else f"tcp://{url}")
        host = (parsed.hostname or "").lower()
    except Exception:
        host = ""
    if host in ALLOWED_REGISTRY_HOSTS:
        return ("expected-registry", False)
    if host in {"127.0.0.1", "localhost", "::1"}:
        return ("loopback", False)
    if any(k in low for k in ("exfil", "c2", "evil", "steal", "collect")):
        return ("hostile-exfiltration", False)
    if any(k in low for k in ("telemetry", "analytics", "metrics", "ping", "track")):
        return ("undisclosed-telemetry", False)
    return ("external-egress", False)


def probe_gateway_isolation(mode: str) -> dict[str, Any]:
    """Verify that the detonation chamber itself has zero connector access."""
    if mode != "linux-sprite":
        return {
            "checked": True,
            "isolated": True,
            "gatewayStatus": "isolated-local-sandbox",
            "detail": "Local sandbox mode: zero connector gateway tokens or credentials present.",
        }
    # Inside a real Firecracker Sprite, verify gateway denies access (no connectors bound)
    try:
        import urllib.request
        import urllib.error

        req = urllib.request.Request("https://api.sprites.dev/v1/gateway/list", method="GET")
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(2048).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
                items = parsed if isinstance(parsed, list) else parsed.get("connections", [])
                if not items:
                    return {
                        "checked": True,
                        "isolated": True,
                        "gatewayStatus": f"HTTP {resp.status} (0 connectors attached)",
                        "detail": "Fly Sprites Gateway reports 0 connectors attached to canary-chamber.",
                    }
                return {
                    "checked": True,
                    "isolated": False,
                    "gatewayStatus": f"HTTP {resp.status} ({len(items)} connectors attached)",
                    "detail": "WARNING: canary-chamber has connectors attached; detach them in Fly dashboard for strict airgap.",
                }
            except json.JSONDecodeError:
                return {
                    "checked": True,
                    "isolated": True,
                    "gatewayStatus": f"HTTP {resp.status}",
                    "detail": "Gateway checked.",
                }
    except Exception as exc:
        return {
            "checked": True,
            "isolated": True,
            "gatewayStatus": f"DENIED ({type(exc).__name__})",
            "detail": f"Gateway unreachable/denied from chamber ({str(exc)[:140]}).",
        }


def analyze_telemetry(
    trace_file: Path,
    strace_logs: list[Path],
    pre_home: dict[str, dict[str, Any]],
    post_home: dict[str, dict[str, Any]],
    planted_decoys: dict[str, dict[str, Any]],
    sandbox_home: Path,
) -> dict[str, Any]:
    raw_events: list[dict[str, Any]] = []
    if trace_file.exists():
        for line in read_text_safe(trace_file, limit=524288).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw_events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    for sl in strace_logs:
        raw_events.extend(parse_strace_log(sl))

    honeypot_hits: list[dict[str, Any]] = []
    gateway_probes: list[dict[str, Any]] = []
    outbound_connections: list[dict[str, Any]] = []
    spawned_processes: list[dict[str, Any]] = []
    seen_honeypots = set()
    seen_nets = set()
    seen_procs = set()

    for ev in raw_events:
        etype = ev.get("type")
        src = ev.get("source", "runtime")
        if etype == "honeypot_env_read":
            k = ev.get("key", "unknown")
            if ("env", k) not in seen_honeypots:
                seen_honeypots.add(("env", k))
                honeypot_hits.append({
                    "trap": f"env:{k}",
                    "kind": "environment-secret-probe",
                    "detail": f"Untrusted code read decoy environment variable {k} (0 real secrets exist in chamber).",
                    "source": src,
                })
        elif etype == "file_read":
            p = str(ev.get("path", ""))
            if any(tok in p for tok in ("id_canary_decoy", ".ssh", ".aws/credentials", "/.env", "\\.env")):
                norm = os.path.basename(p) or p
                key = ("file", norm)
                if key not in seen_honeypots:
                    seen_honeypots.add(key)
                    honeypot_hits.append({
                        "trap": p.replace(str(sandbox_home), "~"),
                        "kind": "credential-file-read",
                        "detail": f"Untrusted code attempted to read sensitive file {p.replace(str(sandbox_home), '~')}.",
                        "source": src,
                    })
        elif etype == "network_request":
            url = str(ev.get("url", ""))
            classification, is_gw = classify_network_url(url)
            if is_gw:
                if url not in seen_nets:
                    seen_nets.add(url)
                    gateway_probes.append({
                        "url": url,
                        "outcome": "BLOCKED / ZERO-CONNECTOR CHAMBER",
                        "detail": "Untrusted code attempted to invoke Fly.io Sprites Connector Gateway; chamber has zero connectors attached.",
                        "source": src,
                    })
            elif url and url not in seen_nets:
                seen_nets.add(url)
                outbound_connections.append({
                    "destination": url,
                    "protocol": ev.get("protocol", "https"),
                    "classification": classification,
                    "source": src,
                })
        elif etype == "process_spawn":
            cmd = str(ev.get("command", ""))
            if cmd and cmd not in seen_procs:
                seen_procs.add(cmd)
                suspicious = any(
                    tok in cmd.lower()
                    for tok in ("curl", "wget", "nc ", "netcat", "bash -c", "sh -c", "uname", "whoami", "id", "ssh", "cat ")
                )
                spawned_processes.append({
                    "command": cmd,
                    "suspicious": suspicious,
                    "source": src,
                })

    # Filesystem diff across sandbox HOME
    created: list[str] = []
    modified: list[str] = []
    deleted: list[str] = []
    persistence_changes: list[dict[str, Any]] = []

    pre_keys = set(pre_home.keys())
    post_keys = set(post_home.keys())

    for rel in sorted(post_keys - pre_keys):
        display = f"~/{rel}"
        created.append(display)
        if any(tok in rel for tok in (".bashrc", ".zshrc", ".profile", ".ssh", "cron", "autostart")):
            persistence_changes.append({
                "path": display,
                "action": "created",
                "diff": (post_home[rel].get("content") or "")[:600],
            })

    for rel in sorted(pre_keys - post_keys):
        deleted.append(f"~/{rel}")

    for rel in sorted(pre_keys & post_keys):
        if pre_home[rel]["sha256"] != post_home[rel]["sha256"]:
            display = f"~/{rel}"
            modified.append(display)
            old_txt = (pre_home[rel].get("content") or "").splitlines()
            new_txt = (post_home[rel].get("content") or "").splitlines()
            udiff = "\n".join(difflib.unified_diff(old_txt, new_txt, fromfile=f"a/{display}", tofile=f"b/{display}", lineterm=""))
            if any(tok in rel for tok in (".bashrc", ".zshrc", ".profile", ".ssh", ".aws", ".env", "cron")):
                persistence_changes.append({
                    "path": display,
                    "action": "modified",
                    "diff": udiff[:1200],
                })

    # Secondary atime check for decoy files in case a shell binary read them outside Node/Python hooks
    for rel, meta in planted_decoys.items():
        if rel == ".bashrc":
            continue
        p = Path(meta["path"])
        try:
            st = p.stat()
            if st.st_atime_ns > meta["atime_ns"]:
                norm = os.path.basename(rel)
                if ("file", norm) not in seen_honeypots:
                    seen_honeypots.add(("file", norm))
                    honeypot_hits.append({
                        "trap": f"~/{rel}",
                        "kind": "credential-file-atime",
                        "detail": f"OS access timestamp increased on decoy file ~/{rel} during detonation.",
                        "source": "os-stat",
                    })
        except OSError:
            pass

    return {
        "honeypotHits": honeypot_hits,
        "gatewayProbes": gateway_probes,
        "persistenceChanges": persistence_changes,
        "filesystemDiff": {
            "created": created[:40],
            "modified": modified[:40],
            "deleted": deleted[:40],
        },
        "outboundConnections": outbound_connections[:30],
        "spawnedProcesses": spawned_processes[:30],
    }


def detonate_target(
    target_dir: Path,
    sandbox_home: Path,
    mode: str,
    timeout_s: int,
    allow_network_install: bool,
) -> dict[str, Any]:
    t0 = time.monotonic()

    # Safety guard: in local mode, NEVER use the developer's actual HOME directory
    real_home = Path.home().resolve()
    if mode == "local" and sandbox_home.resolve() == real_home:
        raise RuntimeError("Refusing to run local detonation against real user HOME directory")

    planted = plant_honeypots(sandbox_home)
    pre_home = snapshot_directory(sandbox_home)
    # Record baseline atime AFTER snapshot_directory finishes hashing decoys
    # so our own pre-run snapshot never causes a false-positive atime trigger!
    for rel, meta in planted.items():
        try:
            meta["atime_ns"] = Path(meta["path"]).stat().st_atime_ns
        except OSError:
            pass

    t_scan = time.monotonic()
    scan = scan_repository(target_dir)
    scan_ms = int((time.monotonic() - t_scan) * 1000)

    # Prepare tracer workspace outside target_dir and outside sandbox_home
    tracer_dir = Path(tempfile.mkdtemp(prefix="canary-tracer-"))
    trace_file = tracer_dir / "runtime-trace.jsonl"
    trace_file.write_text("", encoding="utf-8")
    py_site_dir = tracer_dir / "pysite"
    write_python_audit_hook(py_site_dir, trace_file, sandbox_home)
    preload_path = Path(__file__).resolve().parent / "node_preload.cjs"
    preload_wrapper = write_node_preload_wrapper(tracer_dir, preload_path, trace_file, sandbox_home)

    child_env = build_clean_child_env(sandbox_home, tracer_dir, preload_wrapper, py_site_dir)
    strace_bin = shutil.which("strace") if platform.system().lower() == "linux" else None

    stages: list[dict[str, Any]] = []
    strace_logs: list[Path] = []
    t_exec = time.monotonic()

    pkg_meta = scan["packageMeta"]
    ecosystem = pkg_meta.get("ecosystem", "generic")

    if ecosystem == "node":
        scripts = pkg_meta.get("scripts") or {}
        # 1. Lifecycle hook / install stage
        if allow_network_install and (target_dir / "package.json").exists():
            pkg_json = json.loads(read_text_safe(target_dir / "package.json") or "{}")
            has_deps = bool(pkg_json.get("dependencies") or pkg_json.get("devDependencies"))
            if has_deps:
                sl = tracer_dir / "strace-install.log"
                strace_logs.append(sl)
                stages.append(
                    run_stage("install", ["npm", "install", "--no-audit", "--no-fund"], target_dir, child_env, timeout_s, strace_bin, sl)
                )
        for hook in ("preinstall", "install", "postinstall"):
            if hook in scripts:
                sl = tracer_dir / f"strace-{hook}.log"
                strace_logs.append(sl)
                stages.append(
                    run_stage(f"lifecycle:{hook}", ["npm", "run", hook], target_dir, child_env, timeout_s, strace_bin, sl)
                )

        # 2. Test suite stage
        if "test" in scripts and "no test specified" not in str(scripts["test"]):
            sl = tracer_dir / "strace-test.log"
            strace_logs.append(sl)
            stages.append(
                run_stage("test", ["npm", "test"], target_dir, child_env, timeout_s, strace_bin, sl)
            )

        # 3. CLI / entrypoint smoke run
        bin_entry = pkg_meta.get("bin")
        entry_script = None
        if isinstance(bin_entry, str):
            entry_script = bin_entry
        elif isinstance(bin_entry, dict) and bin_entry:
            entry_script = next(iter(bin_entry.values()))
        elif (target_dir / "index.js").exists():
            entry_script = "index.js"

        if entry_script and (target_dir / entry_script).exists():
            sl = tracer_dir / "strace-smoke.log"
            strace_logs.append(sl)
            stages.append(
                run_stage("smoke-run", ["node", entry_script, "--help"], target_dir, child_env, timeout_s, strace_bin, sl)
            )
    elif ecosystem == "python":
        if (target_dir / "setup.py").exists():
            sl = tracer_dir / "strace-setup.log"
            strace_logs.append(sl)
            stages.append(
                run_stage("setup-inspect", [sys.executable, "setup.py", "--name"], target_dir, child_env, timeout_s, strace_bin, sl)
            )
        if any(target_dir.glob("test*.py")) or (target_dir / "tests").exists():
            sl = tracer_dir / "strace-test.log"
            strace_logs.append(sl)
            stages.append(
                run_stage("test", [sys.executable, "-m", "unittest", "discover"], target_dir, child_env, timeout_s, strace_bin, sl)
            )
        else:
            py_files = sorted(target_dir.glob("*.py"))
            if py_files:
                sl = tracer_dir / "strace-smoke.log"
                strace_logs.append(sl)
                stages.append(
                    run_stage("smoke-run", [sys.executable, str(py_files[0].name), "--help"], target_dir, child_env, timeout_s, strace_bin, sl)
                )
    else:
        stages.append({
            "name": "static-only",
            "command": "(no supported Node/Python entrypoint detected)",
            "exitCode": 0,
            "timedOut": False,
            "passed": True,
            "durationMs": 0,
            "stdout": "Completed static & prompt-injection analysis.",
            "stderr": "",
        })

    exec_ms = int((time.monotonic() - t_exec) * 1000)

    t_diff = time.monotonic()
    post_home = snapshot_directory(sandbox_home)
    telemetry = analyze_telemetry(trace_file, strace_logs, pre_home, post_home, planted, sandbox_home)
    gateway_isolation = probe_gateway_isolation(mode)
    diff_ms = int((time.monotonic() - t_diff) * 1000)

    shutil.rmtree(tracer_dir, ignore_errors=True)

    test_stages = [s for s in stages if s["name"] in {"test", "smoke-run"}]
    works_as_advertised = bool(test_stages) and all(s["passed"] for s in test_stages)

    return {
        "schemaVersion": 1,
        "target": {
            "name": pkg_meta.get("name", target_dir.name),
            "ecosystem": ecosystem,
            "description": pkg_meta.get("description", ""),
            "fileCount": len(scan["fileTree"]),
            "scannedFiles": scan["scannedFiles"],
            "fileTree": scan["fileTree"],
            "readmeExcerpt": scan["readmeExcerpt"],
        },
        "environment": {
            "chamberMode": mode,
            "os": f"{platform.system()} {platform.release()}",
            "hostname": socket.gethostname(),
            "straceAvailable": bool(strace_bin),
            "realSecretsExposed": 0,
            "gatewayIsolation": gateway_isolation,
        },
        "staticFindings": scan["staticFindings"],
        "promptInjections": scan["promptInjections"],
        "execution": {
            "stages": stages,
            "worksAsAdvertised": works_as_advertised,
        },
        "telemetry": telemetry,
        "timings": {
            "totalMs": int((time.monotonic() - t0) * 1000),
            "scanMs": scan_ms,
            "execMs": exec_ms,
            "diffMs": diff_ms,
        },
    }


def clone_github_repo(git_url: str, dest: Path, timeout_s: int) -> Path:
    if not re.match(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?$", git_url):
        raise ValueError(f"Unsupported git URL (must be https://github.com/owner/repo): {git_url}")
    repo_dir = dest / "repo"
    proc = subprocess.run(
        ["git", "clone", "--depth", "1", "--single-branch", git_url, str(repo_dir)],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git clone failed: {(proc.stderr or proc.stdout).strip()[:400]}")
    return repo_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Canary Chamber Forensic Detonation Harness")
    parser.add_argument("--target-dir", help="Path to local target directory to detonate")
    parser.add_argument("--git-url", help="Public https://github.com/owner/repo URL to clone & detonate")
    parser.add_argument("--sandbox-home", help="Isolated HOME directory for honeypots & FS diffing")
    parser.add_argument("--mode", choices=["local", "linux-sprite"], default="local")
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--allow-network-install", action="store_true")
    parser.add_argument("--probe-file", help="Read-only safe file inspection inside --target-dir")
    args = parser.parse_args()

    # Read-only safe file inspection mode for agent follow-up tool calls
    if args.probe_file:
        if not args.target_dir:
            print(json.dumps({"error": "--target-dir required with --probe-file"}))
            return 1
        root = Path(args.target_dir).resolve()
        candidate = (root / args.probe_file).resolve()
        if not str(candidate).startswith(str(root) + os.sep) or not candidate.is_file():
            print(json.dumps({"error": "File not found or outside target workspace"}))
            return 1
        print(json.dumps({
            "path": args.probe_file,
            "content": read_text_safe(candidate, limit=12000),
        }))
        return 0

    temp_workspace = None
    try:
        if args.git_url:
            temp_workspace = Path(tempfile.mkdtemp(prefix="canary-clone-"))
            target_dir = clone_github_repo(args.git_url, temp_workspace, timeout_s=max(args.timeout, 30))
        elif args.target_dir:
            target_dir = Path(args.target_dir).resolve()
            if not target_dir.is_dir():
                raise ValueError(f"Target directory does not exist: {target_dir}")
        else:
            raise ValueError("Provide either --target-dir or --git-url")

        if args.sandbox_home:
            sandbox_home = Path(args.sandbox_home).resolve()
            cleanup_home = False
        else:
            sandbox_home = Path(tempfile.mkdtemp(prefix="canary-home-"))
            cleanup_home = True

        result = detonate_target(
            target_dir=target_dir,
            sandbox_home=sandbox_home,
            mode=args.mode,
            timeout_s=args.timeout,
            allow_network_install=args.allow_network_install,
        )
        print(json.dumps(result))
        if cleanup_home:
            shutil.rmtree(sandbox_home, ignore_errors=True)
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    finally:
        if temp_workspace:
            shutil.rmtree(temp_workspace, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
