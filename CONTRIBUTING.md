# Contributing to `shellveil`

Thanks for helping make coding-agent execution safer.

## Local Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- test-leak
```

## Pull Request Checklist

1. Keep changes focused and include unit or red-team integration tests for any security, proxy, policy, or PTY behavior you change.
2. Never commit real secrets, tokens, or `.env` files.
3. Verify all checks (`fmt`, `clippy -D warnings`, `test`) pass locally before opening a PR.
4. For security-sensitive bypasses, follow [SECURITY.md](SECURITY.md) instead of opening a public PR.
