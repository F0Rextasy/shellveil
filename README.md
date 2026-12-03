<p align="center">
  <img src="https://raw.githubusercontent.com/F0Rextasy/shellveil/main/assets/logo.svg" alt="shellveil Phosphor-Green Zero-Trust Vault logo" width="248" />
</p>

<h1 align="center">shellveil</h1>

<p align="center">
  <strong>YOLO mode without the heart attack.</strong><br/>
  Run coding agents behind a real PTY redactor, selective HTTPS MITM secret-injection proxy, and destructive command policy gate. Single Rust binary, zero Docker or VM overhead.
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

Unedited Windows console capture of `shellveil.exe` hiding `OPENAI_API_KEY` behind a 128-bit `SV_PLACEHOLDER_*`, injecting the real key only on an allowlisted host (`200 OK` with echoed secret redacted), blocking exfiltration to `evil.example.com` (`403 Forbidden`), gating destructive commands, and logging every event to `audit.jsonl`:

![Real Windows terminal capture of shellveil.exe blocking exfiltration, redacting stdout, gating destructive commands, and printing audit log](https://raw.githubusercontent.com/F0Rextasy/shellveil/main/assets/demo.gif)

<details>
<summary>View still capture of live proxy injection, 403 exfiltration block, and stdout redaction</summary>

![Real Windows terminal capture of shellveil.exe secret veil and 403 exfiltration block](https://raw.githubusercontent.com/F0Rextasy/shellveil/main/assets/demo-vault.png)

</details>

## Zero-Trust Vault Architecture (`v0.2.0`)

![shellveil Phosphor-Green Zero-Trust Vault architecture: .env vault to placeholder env to allowlist proxy and policy gate](https://raw.githubusercontent.com/F0Rextasy/shellveil/main/assets/architecture.svg)

| Capability | Docker / MicroVM Sandbox | Raw YOLO Mode | `shellveil` (`v0.2.0`) |
|---|---|---|---|
| Startup Overhead | 2 to 15 seconds | 0 ms | **Native Rust binary, zero VM** |
| Real Secrets Inside Agent Env | Usually mounted `.env` | Fully exposed | **128-bit CSPRNG `SV_PLACEHOLDER_*` only** |
| HTTPS Secret Injection (`api.openai.com`, `api.anthropic.com`) | Requires manual proxy setup | Direct | **Selective HTTPS MITM via `~/.shellveil/ca.pem`** |
| Unknown-Host Exfiltration (Placeholder + Real Secret) | Depends on egress rules | Unblocked | **403 Forbidden + JSONL audit (raw, b64, url, hex, Basic Auth)** |
| Interactive TUI & Stdout/Stderr Redaction | Visible in logs | Visible in logs | **Real PTY (`portable-pty`) + `LeftmostLongest` streaming redactor** |
| Claude Code `PreToolUse` Hook | Manual | Unblocked | **Structured `permissionDecision: "deny"` JSON + exit code `2`** |
| Repo-Local `shellveil.toml` Trust | N/A | N/A | **SHA-256 TOFU (`shellveil trust`) + non-weakening global policy floor** |

## Honest Threat Model (What `shellveil` IS and is NOT)

- **What `shellveil` v0.2 DOES:**
  - Keeps real `.env` / shell credentials out of wrapped child environments (replaces them with 128-bit `getrandom` placeholders and zeroizes secrets in memory on drop).
  - Runs a per-session authenticated (`Proxy-Authorization`) async HTTP/1.1 + selective HTTPS MITM proxy (`tokio` + `tokio-rustls` + `rcgen`) that injects `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `DENO_CERT` into child processes while clearing `ALL_PROXY`/`NO_PROXY`.
  - Scans outbound URI, headers, HTTP Basic Auth, and binary/chunked bodies for both placeholders and real secrets (raw, Base64, URL-safe Base64, URL-encoded, hex); blocks unauthorized hosts with `403 Forbidden` and logs `BLOCKED_EXFIL`.
  - Runs interactive agents (`claude`, `codex`, TUIs) inside a real PTY (`portable-pty`) with a bounded sliding-window byte-safe redactor that preserves non-UTF-8 bytes, `\r`, and prompts without `\n`.
  - Gates destructive Unix and Windows commands (`rm -r -f /`, `rm --recursive --force /`, `git -C . push --force`, `git push origin +main`, `curl|sudo /bin/bash`, `Remove-Item -Recurse -Force`, `rmdir /s /q`, `del /f /s /q`, `iex (irm ...)`, `~/.ssh/`, `.env*`).
  - Protects against untrusted repo configs via `shellveil trust` (SHA-256 stored in `~/.shellveil/trusted.json`) and a non-weakening `~/.shellveil/policy.toml` floor.
- **What `shellveil` v0.2 is NOT:** It is **not** a kernel/OS sandbox or VM. If you execute hostile third-party malware that reads `.env` from disk and opens raw TCP sockets ignoring `HTTP_PROXY`/`HTTPS_PROXY`, use a container or microVM.

## Install

```bash
# Install from crates.io (Rust 1.87+)
cargo install shellveil

# Or install prebuilt binaries via cargo-binstall
cargo binstall shellveil

# Optional: install the companion agent skill (Claude Code, Codex, Cursor, Antigravity)
npx skills add F0Rextasy/shellveil

# Prebuilt binaries for Windows, macOS (arm64 + x64), and Linux (gnu + musl):
# https://github.com/F0Rextasy/shellveil/releases
```

## Quick Start

```bash
# 1. Generate shellveil.toml from your .env key names (values are never copied)
shellveil init

# 2. Review shellveil.toml and record its SHA-256 trust hash
shellveil trust

# 3. Verify proxy exfil blocking, redaction, and Claude hook exit code live
shellveil test-leak

# 4. Wrap any coding agent behind the PTY redactor + HTTPS MITM allowlist proxy
shellveil -- claude --dangerously-skip-permissions

# 5. Wire Claude Code PreToolUse Bash policy hook automatically (creates settings.json.bak)
shellveil hook install claude

# 6. Inspect local CA, config trust, global policy, and hook health
shellveil doctor

# 7. Inspect recent blocked exfiltrations, injections, redactions, and blocked commands
shellveil audit --last 20
```

## Who is this NOT for?

- If you need full filesystem or kernel isolation to execute hostile unknown binaries, use Docker, Firecracker, or a VM.
- If you never give coding agents access to `.env` keys or shell execution, you do not need `shellveil`.

## More Lightweight Tools by F0Rextasy

| Project | What it does |
|---|---|
| [`bigbullui`](https://github.com/F0Rextasy/bigbullui) | 634 accessible React + Tailwind UI components with a local MCP catalog |
| [`mcpdiet`](https://github.com/F0Rextasy/mcpdiet) | Audit and trim bloated MCP server tool schemas to cut LLM context waste |
| [`hudpill`](https://github.com/F0Rextasy/hudpill) | Native floating status pill and approval HUD for coding agents |
| [`slopgate`](https://github.com/F0Rextasy/slopgate) | Fast Rust pre-commit & Claude hook gate that catches AI code slop and secret leaks |
| [`readmeclip`](https://github.com/F0Rextasy/readmeclip) | Zero-FFmpeg terminal and window recorder that exports compact auto-zoom README GIFs |

## Community & Support

- **Telegram Community:** https://t.me/BigBull_App
- **Support on Kreosus:** https://kreosus.com/f0rextasy
- **Security Policy:** [SECURITY.md](SECURITY.md)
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
