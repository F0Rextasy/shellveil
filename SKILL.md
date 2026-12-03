---
name: shellveil
description: VM-less Rust zero-trust wrapper for coding agents with a diskless OS keyring / AES-256-GCM vault, selective HTTPS MITM secret-injection proxy, real-time PTY stdout redaction, child PATH policy shim, and Claude/Cursor/Codex hooks.
license: MIT
---

# shellveil

Use `shellveil` (`v0.3.0`) to run coding agents and shell commands with diskless secret storage, selective HTTPS MITM allowlisting, real PTY redaction, child `PATH` policy shims, and multi-agent guardrails.

## Core Commands

```bash
# Migrate .env into the diskless OS keyring / AES-256-GCM vault and rewrite shellveil.toml to source = "keyring"
shellveil vault migrate-dotenv --file .env --delete-dotenv

# Manage individual vault secrets (values are never printed by list)
shellveil vault set OPENAI_API_KEY
shellveil vault list
shellveil vault delete OLD_KEY

# Generate shellveil.toml from .env key names (values are never copied)
shellveil init

# Approve a repo-local shellveil.toml by SHA-256 (required before auto-discovery)
shellveil trust

# Run the built-in self-test (exfil block, allowlist injection, streaming redaction, Claude hook)
shellveil test-leak

# Wrap any coding agent behind PTY redaction, HTTPS MITM proxy, and child PATH policy shim
shellveil --policy-shim -- claude --dangerously-skip-permissions

# Fail closed if no shellveil.toml is present
shellveil --strict -- claude

# Check a command or hook payload (exit 0 allowed, exit 126 CLI blocked; hooks emit JSON deny + exit 2)
shellveil check-cmd "git push --force origin main"

# Wire multi-agent hooks (.bak backup saved first)
shellveil hook install claude
shellveil hook install cursor
shellveil hook install codex

# Check local CA, vault backend, trust status, global policy floor, and multi-agent hooks
shellveil doctor

# Inspect blocked exfiltrations, secret injections, redactions, and blocked commands
shellveil audit --last 20
```

## Security Guarantees

1. Diskless secrets (`source = "keyring"`) live in Windows Credential Manager, macOS Keychain (`/usr/bin/security`), or an AES-256-GCM encrypted local vault (`~/.shellveil/vault.enc`, `0600` on Unix; forceable via `SHELLVEIL_VAULT_BACKEND=file`) with zeroized plaintext in memory.
2. Child processes only receive 128-bit CSPRNG `SV_PLACEHOLDER_<KEY>_<HEX>` in their environment; real credentials stay in zeroized host memory.
3. Outbound HTTP and selectively MITM-inspected HTTPS requests carrying placeholders or real secrets (raw, Base64, URL-safe Base64, URL-encoded, hex, HTTP Basic Auth) to non-allowlisted hosts are blocked with `403 Forbidden` and logged to `~/.shellveil/audit.jsonl` (`0600` on Unix).
4. Accidental echoes of real secrets on PTY output or HTTP responses are masked in real time to `[REDACTED BY SHELLVEIL]` using `LeftmostLongest` matching across chunk boundaries.
5. `--policy-shim` prepends a session-scoped temporary PATH directory wrapping `rm`, `git`, `curl`, `wget`, `chmod`, `kubectl`, and `terraform` through `shellveil check-cmd --quiet`, cleaning up on exit.
6. Repo-local `shellveil.toml` files require explicit SHA-256 approval via `shellveil trust` and cannot weaken the built-in or `~/.shellveil/policy.toml` floor.
7. Multi-agent hooks (`claude` `Bash|Read|Grep|Glob`, `cursor` `beforeShellExecution`/`beforeReadFile`, `codex` `PreToolUse`) block destructive commands and reads/greps of `.env`, `.env.*`, `~/.ssh`, `~/.aws/credentials`, or custom `deny_paths` with structured JSON deny + exit code `2`.
