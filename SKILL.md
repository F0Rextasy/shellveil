---
name: shellveil
description: VM-less Rust zero-trust wrapper for coding agents that replaces .env secrets with 128-bit placeholders, injects real credentials only to allowlisted HTTP/HTTPS hosts via a selective MITM proxy, redacts PTY stdout in real time, and gates destructive Unix and Windows shell commands.
license: MIT
---

# shellveil

Use `shellveil` (`v0.2.0`) to run coding agents and shell commands with zero-VM secret protection, selective HTTPS MITM allowlisting, real PTY redaction, and destructive-command guardrails.

## Core Commands

```bash
# Generate shellveil.toml from .env key names (values are never copied)
shellveil init

# Approve a repo-local shellveil.toml by SHA-256 (required before auto-discovery)
shellveil trust

# Run the built-in self-test (exfil block, allowlist injection, streaming redaction, Claude hook)
shellveil test-leak

# Wrap any coding agent or command behind the PTY redactor + HTTPS MITM allowlist proxy
shellveil -- claude --dangerously-skip-permissions

# Fail closed if no shellveil.toml is present
shellveil --strict -- claude

# Check a shell command before running (exit 0 allowed, exit 126 blocked; --from-claude-hook emits JSON deny + exit 2)
shellveil check-cmd "git push --force origin main"

# Wire Claude Code PreToolUse Bash hook automatically (.bak backup saved first)
shellveil hook install claude

# Check local CA, trust status, global policy floor, and Claude hook health
shellveil doctor

# Inspect blocked exfiltrations, secret injections, redactions, and blocked commands
shellveil audit --last 20
```

## Security Guarantees

1. Child processes only receive 128-bit CSPRNG `SV_PLACEHOLDER_<KEY>_<HEX>` in their environment; real credentials stay in zeroized host memory.
2. Outbound HTTP and selectively MITM-inspected HTTPS requests carrying placeholders or real secrets (raw, Base64, URL-safe Base64, URL-encoded, hex, HTTP Basic Auth) to non-allowlisted hosts are blocked with `403 Forbidden` and logged to `~/.shellveil/audit.jsonl` (`0600` on Unix).
3. Accidental echoes of real secrets on PTY output or HTTP responses are masked in real time to `[REDACTED BY SHELLVEIL]` using `LeftmostLongest` matching across chunk boundaries.
4. Repo-local `shellveil.toml` files require explicit SHA-256 approval via `shellveil trust` and cannot weaken the built-in or `~/.shellveil/policy.toml` floor.
5. Claude Code `PreToolUse` hooks return silent exit `0` on `Allow` and structured `hookSpecificOutput` JSON (`permissionDecision: "deny"`) + exit code `2` on `Deny`/`Ask`.
