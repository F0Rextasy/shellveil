<p align="center">
  <img src="assets/logo.svg" alt="shellveil Phosphor-Green Zero-Trust Vault logo" width="248" />
</p>

<p align="center">
  <strong>YOLO mode without the heart attack.</strong><br/>
  Run coding agents without ever exposing your real <code>.env</code> secrets or running destructive shell commands. Single 1.71 MB Rust binary, zero Docker or VM overhead.
</p>

<p align="center">
  <a href="https://github.com/F0Rextasy/shellveil/actions/workflows/ci.yml"><img src="https://github.com/F0Rextasy/shellveil/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://crates.io/crates/shellveil"><img src="https://img.shields.io/crates/v/shellveil.svg" alt="crates.io" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.87%2B-orange?logo=rust" alt="Rust 1.87+" /></a>
  <a href="https://t.me/BigBull_App"><img src="https://img.shields.io/badge/Telegram-Community-26A5E4?logo=telegram&logoColor=white" alt="Telegram Community" /></a>
  <a href="https://kreosus.com/f0rextasy"><img src="https://img.shields.io/badge/Kreosus-Support-E91E63" alt="Support on Kreosus" /></a>
</p>

---

## Live Capture (Real `shellveil.exe` Execution)

Unedited Windows console capture of `shellveil.exe` hiding `OPENAI_API_KEY` behind `SV_PLACEHOLDER_*`, injecting the real key only on an allowlisted host (`200 OK` with echoed secret redacted), blocking exfiltration to `evil.example.com` (`403 Forbidden`), gating `rm -rf / && git push --force` (`exit 126`), and logging every event to `audit.jsonl`:

![Real Windows terminal capture of shellveil.exe blocking exfiltration, redacting stdout, gating destructive commands, and printing audit log](assets/demo.gif)

<details>
<summary>View still capture of live proxy injection, 403 exfiltration block, and stdout redaction</summary>

![Real Windows terminal capture of shellveil.exe secret veil and 403 exfiltration block](assets/demo-vault.png)

</details>

## Two-Layer Zero-Trust Vault Architecture

![shellveil Phosphor-Green Zero-Trust Vault architecture: .env vault to placeholder env to allowlist proxy and policy gate](assets/architecture.svg)

| Metric | Docker / MicroVM Sandbox | Raw YOLO Mode | `shellveil` (`v0.1.0`) |
|---|---:|---:|---:|
| Release Binary Size (`x86_64-pc-windows-msvc`) | 500 MB-2 GB image | 0 | **1.71 MB (1,750 KB)** |
| Startup Overhead | 2-15 seconds | 0 ms | **<5 ms (no VM)** |
| Real Secrets Inside Agent Env | Usually mounted `.env` | Fully exposed | **Never exposed (`SV_PLACEHOLDER_*` only)** |
| Unknown-Host Secret Exfiltration (Raw + Base64) | Depends on egress rules | Unblocked | **403 Forbidden + JSONL audit** |
| Accidental Stdout/Stderr Secret Leak | Visible in logs | Visible in logs | **Masked in real time (`[REDACTED BY SHELLVEIL]`)** |
| Destructive Commands (`rm -rf`, `push --force`, `~/.ssh`) | Host-safe, repo-unsafe | Unblocked | **Blocked / gated before execution (`exit 126`)** |

## Honest Threat Model (What Shellveil IS and is NOT)

- **What if a wrapped process ignores `HTTP_PROXY` and tries to bypass the proxy?** Even if a process bypasses the proxy completely, **it never holds your real secret in its environment** (it only sees `SV_PLACEHOLDER_*`), so direct exfiltration sends a useless fake token.
- **What `shellveil` v0.1 DOES:** Keeps real `.env`/env credentials out of child process memory, injects real secrets in-flight over HTTP proxy only to configured `allowed_hosts`, blocks raw/header/query/Base64 placeholder exfiltration with `403`, redacts real secrets from stdout/stderr/responses via `aho-corasick`, and gates destructive commands (`rm -rf`, `git push --force`, `DROP TABLE`, `curl|sh`, `~/.ssh/*`).
- **What `shellveil` v0.1 is NOT:** It is **not** a kernel/OS sandbox or VM. If you run untrusted third-party malware that can read arbitrary files on your host disk (including `.env` directly), use a container or microVM. In v0.1, `HTTPS CONNECT` tunnels transparently without a local MITM CA (local CA header swap for direct HTTPS is planned for v0.2).

## Install

```bash
# Install from crates.io (Rust 1.87+)
cargo install shellveil

# Optional: install the companion agent skill (Claude Code, Codex, Cursor, Antigravity)
npx skills add F0Rextasy/shellveil

# Prebuilt binaries for Windows, macOS, and Linux:
# https://github.com/F0Rextasy/shellveil/releases
```

## Quick Start

```bash
# 1. Generate shellveil.toml from your .env key names (values are never copied)
shellveil init

# 2. Wrap any coding agent behind the secret veil + allowlist proxy + redactor
shellveil -- claude --dangerously-skip-permissions

# 3. Wire Claude Code PreToolUse Bash policy hook automatically (creates settings.json.bak)
shellveil hook install claude

# 4. Test destructive command policy directly
shellveil check-cmd "git push --force origin main"

# 5. Inspect recent blocked exfiltrations, injections, redactions, and blocked commands
shellveil audit --last 20
```

## Who is this NOT for?

- If you need full filesystem/kernel isolation to execute hostile unknown binaries, use Docker, Firecracker, or a VM.
- If you never give coding agents access to `.env` keys or shell execution, you do not need `shellveil`.

## Community & Support

- **Telegram Community:** https://t.me/BigBull_App
- **Support on Kreosus:** https://kreosus.com/f0rextasy
- **Issues & Feature Requests:** https://github.com/F0Rextasy/shellveil/issues

## Star History

<a href="https://star-history.com/#F0Rextasy/shellveil&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=F0Rextasy/shellveil&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=F0Rextasy/shellveil&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=F0Rextasy/shellveil&type=Date" />
  </picture>
</a>

## License

MIT © 2026 F0Rextasy.
