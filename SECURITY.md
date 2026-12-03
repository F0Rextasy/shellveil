# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | No (upgrade to `0.2.0`+) |

## Reporting a Vulnerability

If you discover a security vulnerability in `shellveil` (such as a proxy allowlist bypass, secret exfiltration leak, policy gate bypass, CA key exposure, or PTY redaction escape), please do **not** open a public issue.

Instead, report it privately via GitHub Security Advisories:

- https://github.com/F0Rextasy/shellveil/security/advisories/new

Include:
1. Affected `shellveil` version (`shellveil --version`) and OS.
2. Minimal reproduction command or HTTP payload.
3. Expected vs. actual behavior.

We aim to acknowledge reports within 48 hours and ship a fix with a regression test as soon as possible.
