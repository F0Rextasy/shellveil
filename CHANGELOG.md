# Changelog

All notable changes to `shellveil` are documented in this file.

## [0.3.0] - 2026-12-03

### Added
- **Diskless OS Keyring & AES-256-GCM Vault (`source = "keyring"`):**
  - Windows native Win32 Credential Manager backend (`CredWriteW` / `CredReadW` / `CredDeleteW` / `CredEnumerateW` via `windows-sys`, prefix `shellveil:<KEY>`).
  - macOS native `/usr/bin/security` Keychain CLI backend (service `shellveil`, zero C dependencies).
  - Linux & deterministic fallback (`SHELLVEIL_VAULT_BACKEND=file` on all OSes): pure-Rust AES-256-GCM encrypted vault (`~/.shellveil/vault.enc`, `0600` on Unix) via `ring` with a random 32-byte key in `~/.shellveil/vault.key` (`0600`) or `SHELLVEIL_VAULT_KEY`, zeroizing plaintext in memory and rejecting tampered ciphertext.
  - Zero C-linked Linux D-Bus/OpenSSL dependencies so static `x86_64-unknown-linux-musl` builds stay self-contained.
- **`shellveil vault` CLI Subcommands:**
  - `shellveil vault set <KEY> [--value ... | stdin]`
  - `shellveil vault delete <KEY>`
  - `shellveil vault list` (displays key names only; never prints secret values)
  - `shellveil vault migrate-dotenv [--file .env] [--config shellveil.toml] [--delete-dotenv]` (imports `.env` secrets into the diskless vault, rewrites `shellveil.toml` entries to `source = "keyring"`, and optionally shreds and deletes plaintext `.env`).
- **Child-Process `PATH` Policy Shim (`--policy-shim`):**
  - Passing `--policy-shim` to `shellveil run` or `shellveil --policy-shim -- <cmd>` creates a session-scoped temporary shim directory prepended to child `PATH` for high-risk commands (`rm`, `git`, `curl`, `wget`, `chmod`, `kubectl`, `terraform`).
  - Each shim gates invocations through `shellveil check-cmd --quiet` before delegating to the real binary via `SHELLVEIL_ORIG_PATH`, and cleans up the temporary directory automatically on exit.
- **Multi-Agent Hooks (`claude` Bash|Read|Grep|Glob, `cursor`, `codex`):**
  - Extended `shellveil check-cmd --from-claude-hook` so `Read`, `Grep`, and `Glob` targeting `.env`, `.env.*`, `~/.ssh`, `~/.aws/credentials`, `~/.gnupg/`, or custom `deny_paths` block with structured `hookSpecificOutput` JSON (`permissionDecision: "deny"`) + stderr + exit code `2`.
  - Upgraded `shellveil hook install claude` to register `Bash|Read|Grep|Glob` (automatically upgrading older `Bash`-only hooks).
  - Added `shellveil hook install/uninstall cursor` (`~/.cursor/hooks.json`: `beforeShellExecution` + `beforeReadFile`) with `--from-cursor-hook`, and `shellveil hook install/uninstall codex` (`~/.codex/hooks.json`: `PreToolUse`) with `--from-codex-hook`.
  - Updated `shellveil doctor` to report the active vault backend plus Claude, Cursor, and Codex hook status.
- **Packaging, Distribution & Open Graph Asset:**
  - Added `install.sh` (SHA-256 verified one-line installer for Linux musl and macOS arm64/x86_64), `packaging/homebrew/shellveil.rb`, `packaging/scoop/shellveil.json`, and `assets/og-social.png` (`1280x640` Phosphor-Green CRT Vault card).

## [0.2.1] - 2026-12-03

### Fixed
- Avoided Windows ConPTY `ClosePseudoConsole` teardown hangs in headless `--non-interactive` pipelines by streaming via OS pipes when neither stdin nor stdout is a TTY, and bounded the interactive PTY reader drain wait on exit.

## [0.2.0] - 2026-12-03

### Security & Breaking Fixes
- **Claude Code `PreToolUse` Hook (Fail-Open Fix):** `check-cmd --from-claude-hook` now returns silent exit `0` on `Allow`, and emits structured `hookSpecificOutput` JSON (`permissionDecision: "deny"`) plus stderr and exit code `2` (never `126`) on `Deny`/`Ask`.
- **Corrupt `settings.json` Protection:** `shellveil hook install/uninstall claude` now fails closed on invalid JSON instead of overwriting with `{}`, preserves `.bak` backups, and only removes shellveil hook entries while keeping sibling hooks intact.
- **Selective HTTPS MITM Proxy + Local CA:** Rebuilt `src/proxy.rs` on `tokio` + `tokio-rustls` + `rcgen` with a persistent local CA (`~/.shellveil/ca.pem`, `0600` key on Unix). Automatically injects `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `DENO_CERT` into wrapped child environments so HTTPS tools (`curl`, `claude`, `node`, `python`) work with in-flight placeholder-to-secret injection and exfil blocking.
- **Real-Secret Outbound Exfiltration Scanning:** Outbound URI, headers, HTTP Basic Auth, and body bytes are now scanned for BOTH placeholders and real secrets (raw, standard Base64, URL-safe Base64, URL-encoded, hex). Unauthorized exfiltration returns `403 Forbidden` with safe `serde_json` output and a `BLOCKED_EXFIL` audit entry.
- **Allowlist & Protocol Hardening:** Fixed IPv6 `[addr]:port` parsing (prevents `"[" == "["` allowlist bypass), rejected `@` userinfo and duplicate/conflicting `Host` headers, normalized outbound `Host`, enforced per-session `Proxy-Authorization`, supported `Transfer-Encoding: chunked`, preserved binary request/response bodies, rejected CR/LF in injected header secrets, bounded concurrency, and removed the 10-second idle timeout on active tunnels and SSE streams.
- **Real PTY Runner (`portable-pty`):** Replaced piped `BufReader::lines()` with `portable-pty` (ConPTY on Windows + Unix PTY) and a bounded sliding-window `LeftmostLongest` Aho-Corasick byte redactor that preserves non-UTF-8 bytes, `\r`, and interactive prompts without `\n`. Added Windows `.cmd`/`.bat` `PATHEXT` resolution, `ALL_PROXY`/`NO_PROXY` clearing, `STDERR` VT enablement, and `--strict` fail-closed mode.
- **Repo-Config TOFU & Policy Engine:** Added `shellveil trust` (SHA-256 verification in `~/.shellveil/trusted.json`), non-weakening global `~/.shellveil/policy.toml` floor, `..`/absolute path traversal rejection in `rule.source`, eager regex validation (fail-closed), Unix + Windows destructive command patterns (`rm -r -f /`, `git -C . push --force`, `git push origin +main`, `curl|sudo /bin/bash`, `Remove-Item -Recurse -Force`, `rmdir /s /q`, `del /f /s /q`, `iex (irm ...)`), normalized `/` vs `\` `deny_paths` including `.env`/`.env.*`, and synced `shellveil init` defaults.
- **Vault & Audit Hygiene:** Upgraded placeholders to 128-bit OS CSPRNG (`getrandom`), enabled `zeroize` on secret strings, switched redactor to `MatchKind::LeftmostLongest`, initialized `Vault` before policy evaluation so blocked commands are redacted in logs/stderr, enforced `0700`/`0600` Unix permissions on `~/.shellveil`, and stripped ANSI/control characters from untrusted log/terminal text.

### Added
- `shellveil trust [path]`: approve repo-local `shellveil.toml` via SHA-256.
- `shellveil test-leak`: live self-test verifying proxy exfil block, allowlist injection, streaming redaction, and Claude hook exit code `2`.
- `shellveil doctor`: inspect local CA, config trust, global policy, Claude hook, and loopback proxy health.
- `[package.metadata.binstall]` and upgraded multi-target release workflow with `x86_64-unknown-linux-musl`, `x86_64-apple-darwin`, `SHA256SUMS.txt`, and build provenance attestations.

## [0.1.0] - 2026-03-01
- Initial release with HTTP placeholder proxy, stdout redactor, and destructive command policy gate.
