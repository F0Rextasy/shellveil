---
name: shellveil
description: VM-less Rust zero-trust wrapper for coding agents that replaces .env secrets with safe placeholders, injects real credentials only to allowlisted hosts via a local proxy, redacts stdout/stderr in real time, and gates destructive shell commands.
license: MIT
---

# shellveil

Use `shellveil` to run coding agents and shell commands with zero-VM secret protection and destructive-command guardrails.

## Core Commands

```bash
# Generate shellveil.toml from .env key names (values are never copied)
shellveil init

# Wrap any coding agent or command behind the secret veil + allowlist proxy
shellveil -- claude --dangerously-skip-permissions

# Check a shell command before running (exit 0 allowed, exit 126 blocked)
shellveil check-cmd "git push --force origin main"

# Wire Claude Code PreToolUse Bash hook automatically (.bak backup saved first)
shellveil hook install claude

# Inspect blocked exfiltrations, secret injections, redactions, and blocked commands
shellveil audit --last 20
```

## Security Guarantees

1. Child processes only receive `SV_PLACEHOLDER_<KEY>_<HEX>` in their environment; real credentials stay in host memory.
2. Outbound HTTP requests carrying placeholders (raw or Base64) to non-allowlisted hosts are blocked with `403 Forbidden` and logged to `~/.shellveil/audit.jsonl`.
3. Accidental echoes of real secrets on stdout/stderr are masked in real time to `[REDACTED BY SHELLVEIL]`.
