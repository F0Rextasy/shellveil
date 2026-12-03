use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use zeroize::Zeroizing;

use crate::config::{validate_secret_source, Config, PolicyConfig};

pub const REDACTED_MARKER: &str = "[REDACTED BY SHELLVEIL]";
pub const REDACTED_MARKER_BYTES: &[u8] = b"[REDACTED BY SHELLVEIL]";

#[derive(Clone)]
pub struct SecretEntry {
    pub key: String,
    pub placeholder: String,
    pub placeholder_b64: String,
    pub placeholder_b64_url: String,
    pub placeholder_url: String,
    pub placeholder_hex: String,
    pub real_value: Zeroizing<String>,
    pub real_b64: Zeroizing<String>,
    pub real_b64_url: Zeroizing<String>,
    pub real_url: Zeroizing<String>,
    pub real_hex: Zeroizing<String>,
    pub allowed_hosts: Vec<String>,
}

impl std::fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretEntry")
            .field("key", &self.key)
            .field("placeholder", &self.placeholder)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("real_value", &"<REDACTED>")
            .finish()
    }
}

pub struct Vault {
    entries: Vec<SecretEntry>,
    redactor: Option<AhoCorasick>,
    max_pattern_len: usize,
}

impl Vault {
    pub fn from_config(cfg: &Config, workdir: &Path) -> Self {
        let dotenv_map = load_dotenv(&workdir.join(".env"));
        let mut entries = Vec::new();

        for (key, rule) in &cfg.secrets {
            if validate_secret_source(key, &rule.source).is_err() {
                continue;
            }
            let val = if rule.source == "env" {
                std::env::var(key).ok()
            } else if rule.source == "keyring" {
                crate::keyring_store::get_secret(key)
                    .ok()
                    .flatten()
                    .map(|z| z.to_string())
            } else if rule.source == ".env" {
                dotenv_map
                    .get(key)
                    .cloned()
                    .or_else(|| std::env::var(key).ok())
            } else {
                load_dotenv(&workdir.join(&rule.source))
                    .get(key)
                    .cloned()
                    .or_else(|| std::env::var(key).ok())
            };

            let Some(real_raw) = val.filter(|v| !v.is_empty()) else {
                continue;
            };

            let placeholder = generate_placeholder(key);
            let placeholder_b64 = STANDARD.encode(&placeholder);
            let placeholder_b64_url = URL_SAFE_NO_PAD.encode(&placeholder);
            let placeholder_url = percent_encode_str(&placeholder);
            let placeholder_hex = hex_encode_lower(placeholder.as_bytes());

            let real_b64 = STANDARD.encode(&real_raw);
            let real_b64_url = URL_SAFE_NO_PAD.encode(&real_raw);
            let real_url = percent_encode_str(&real_raw);
            let real_hex = hex_encode_lower(real_raw.as_bytes());

            entries.push(SecretEntry {
                key: key.clone(),
                placeholder,
                placeholder_b64,
                placeholder_b64_url,
                placeholder_url,
                placeholder_hex,
                real_value: Zeroizing::new(real_raw),
                real_b64: Zeroizing::new(real_b64),
                real_b64_url: Zeroizing::new(real_b64_url),
                real_url: Zeroizing::new(real_url),
                real_hex: Zeroizing::new(real_hex),
                allowed_hosts: rule.allowed_hosts.clone(),
            });
        }

        let mut patterns: Vec<Vec<u8>> = Vec::new();
        for e in &entries {
            if e.real_value.len() >= 6 {
                patterns.push(e.real_value.as_bytes().to_vec());
                patterns.push(e.real_b64.as_bytes().to_vec());
                patterns.push(e.real_b64_url.as_bytes().to_vec());
                if e.real_url.as_str() != e.real_value.as_str() {
                    patterns.push(e.real_url.as_bytes().to_vec());
                }
                patterns.push(e.real_hex.as_bytes().to_vec());
                patterns.push(e.real_hex.to_ascii_uppercase().into_bytes());
            }
        }
        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let redactor = if patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&patterns)
                .ok()
        };

        Self {
            entries,
            redactor,
            max_pattern_len,
        }
    }

    pub fn entries(&self) -> &[SecretEntry] {
        &self.entries
    }

    pub fn child_env_overrides(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .map(|e| (e.key.clone(), e.placeholder.clone()))
            .collect()
    }

    /// Mask any raw, base64, URL-encoded, or hex-encoded real secret appearing in text.
    pub fn redact_text(&self, input: &str) -> (String, usize) {
        let Some(ac) = &self.redactor else {
            return (input.to_string(), 0);
        };
        let mut count = 0usize;
        let mut out = String::with_capacity(input.len());
        let mut last = 0;
        for m in ac.find_iter(input) {
            out.push_str(&input[last..m.start()]);
            out.push_str(REDACTED_MARKER);
            last = m.end();
            count += 1;
        }
        if count == 0 {
            return (input.to_string(), 0);
        }
        out.push_str(&input[last..]);
        (out, count)
    }

    /// Byte-safe redaction that preserves arbitrary binary / non-UTF-8 sequences.
    pub fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.redactor else {
            return (input.to_vec(), 0);
        };
        let mut count = 0usize;
        let mut out = Vec::with_capacity(input.len());
        let mut last = 0;
        for m in ac.find_iter(input) {
            out.extend_from_slice(&input[last..m.start()]);
            out.extend_from_slice(REDACTED_MARKER_BYTES);
            last = m.end();
            count += 1;
        }
        if count == 0 {
            return (input.to_vec(), 0);
        }
        out.extend_from_slice(&input[last..]);
        (out, count)
    }

    /// Check whether `target_host` matches any entry in `allowed_hosts` (exact or `*.domain`).
    /// Properly handles IPv6 bracketed literals like `[::1]:8080` and `[2001:db8::1]`.
    pub fn host_allowed(allowed_hosts: &[String], target_host: &str) -> bool {
        let Some(host) = normalize_host_only(target_host) else {
            return false;
        };
        allowed_hosts.iter().any(|allowed| {
            let Some(pat) = normalize_host_only(allowed) else {
                return false;
            };
            if let Some(suffix) = pat.strip_prefix("*.") {
                !suffix.is_empty() && (host == suffix || host.ends_with(&format!(".{}", suffix)))
            } else {
                host == pat
            }
        })
    }

    /// Return whether `host` matches any secret's `allowed_hosts`.
    pub fn is_any_secret_host(&self, target_host: &str) -> bool {
        self.entries
            .iter()
            .any(|e| Self::host_allowed(&e.allowed_hosts, target_host))
    }

    /// Create a bounded sliding-window byte-safe streaming redactor.
    pub fn streaming_redactor(&self) -> StreamingRedactor<'_> {
        StreamingRedactor {
            vault: self,
            pending: Vec::new(),
        }
    }
}

/// Bounded sliding-window byte-safe redactor for PTY and piped streams.
/// Handles secrets split across read() chunks, preserves non-UTF-8 bytes and `\r`,
/// and flushes interactive prompts without requiring `\n`.
pub struct StreamingRedactor<'a> {
    vault: &'a Vault,
    pending: Vec<u8>,
}

impl<'a> StreamingRedactor<'a> {
    /// Push a chunk of bytes and return `(safe_to_emit_bytes, redaction_count)`.
    pub fn push(&mut self, chunk: &[u8]) -> (Vec<u8>, usize) {
        if self.vault.redactor.is_none() || self.vault.max_pattern_len == 0 {
            return (chunk.to_vec(), 0);
        }
        self.pending.extend_from_slice(chunk);
        let (redacted, count) = self.vault.redact_bytes(&self.pending);
        let keep = self.vault.max_pattern_len.saturating_sub(1);
        if redacted.len() <= keep {
            self.pending = redacted;
            return (Vec::new(), count);
        }
        let split_at = redacted.len() - keep;
        let tail = redacted[split_at..].to_vec();
        let emit = redacted[..split_at].to_vec();
        self.pending = tail;
        (emit, count)
    }

    /// Flush all remaining buffered bytes (e.g. on EOF or idle prompt timeout).
    pub fn flush(&mut self) -> (Vec<u8>, usize) {
        if self.pending.is_empty() {
            return (Vec::new(), 0);
        }
        let buf = std::mem::take(&mut self.pending);
        self.vault.redact_bytes(&buf)
    }
}

/// Extract a normalized lowercase hostname or IPv6 literal (without brackets or port).
/// Rejects malformed IPv6 brackets, whitespace, or `@` userinfo.
pub fn normalize_host_only(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    // Bracketed IPv6 literal: `[::1]` or `[::1]:8080`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let ipv6 = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        if ipv6.is_empty() || !ipv6.contains(':') {
            return None;
        }
        return Some(ipv6.to_ascii_lowercase());
    }

    // Unbracketed IPv6 literal (contains more than one ':')
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return Some(trimmed.to_ascii_lowercase());
    }

    // Hostname or IPv4 with optional `:port`
    let host = if let Some((h, port_str)) = trimmed.split_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        trimmed
    };

    if host.is_empty() || host.contains('[') || host.contains(']') {
        return None;
    }
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Generate a 128-bit CSPRNG random token as 32 uppercase hex characters.
pub fn random_hex_128() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        // Extremely unlikely OS CSPRNG failure: fall back to panic-free process entropy
        let pid = std::process::id().to_le_bytes();
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = pid[i % pid.len()] ^ ((i as u8).wrapping_mul(37));
        }
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{:02X}", b);
    }
    hex
}

fn generate_placeholder(key: &str) -> String {
    let hex = random_hex_128();
    let clean_key: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("SV_PLACEHOLDER_{}_{}", clean_key, hex)
}

pub fn percent_encode_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{:02X}", b);
        }
    }
    out
}

pub fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn load_dotenv(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = cleaned.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim().to_string();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = val[1..val.len() - 1].to_string();
        }
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

pub fn parse_dotenv_keys_only(path: &Path) -> Vec<String> {
    let mut keys: Vec<String> = load_dotenv(path).into_keys().collect();
    keys.sort();
    keys
}

pub fn default_allowed_host_for_key(key: &str) -> String {
    let upper = key.to_ascii_uppercase();
    if upper.contains("OPENAI") {
        "api.openai.com".into()
    } else if upper.contains("ANTHROPIC") || upper.contains("CLAUDE") {
        "api.anthropic.com".into()
    } else if upper.contains("GITHUB") {
        "api.github.com".into()
    } else if upper.contains("STRIPE") {
        "api.stripe.com".into()
    } else {
        "api.example.com".into()
    }
}

pub fn generate_starter_toml(env_path: &Path) -> String {
    let keys = parse_dotenv_keys_only(env_path);
    let mut out = String::from(
        "# shellveil.toml: real secrets stay in .env or shell env and are never written here.\n\
         # Review this file and run `shellveil trust` to approve it for auto-discovery.\n\n",
    );
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    if keys.is_empty() {
        map.insert("OPENAI_API_KEY".into(), "api.openai.com".into());
    } else {
        for k in keys {
            map.insert(k.clone(), default_allowed_host_for_key(&k));
        }
    }
    for (k, host) in map {
        out.push_str(&format!(
            "[secrets.{}]\nsource = \".env\"\nallowed_hosts = [\"{}\"]\n\n",
            k, host
        ));
    }

    // Sync policy defaults directly from PolicyConfig::default() so init never weakens protection.
    let policy = PolicyConfig::default();
    if let Ok(policy_toml) = toml::to_string_pretty(&policy) {
        out.push_str("[policy]\n");
        out.push_str(&policy_toml);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretRule;

    #[test]
    fn placeholder_hides_real_secret_and_redactor_catches_raw_and_base64() {
        let dir = std::env::temp_dir().join(format!("shellveil_vault_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".env"),
            "OPENAI_API_KEY=\"sk-proj-supersecret999888\"\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.secrets.insert(
            "OPENAI_API_KEY".into(),
            SecretRule {
                source: ".env".into(),
                allowed_hosts: vec!["api.openai.com".into()],
            },
        );

        let vault = Vault::from_config(&cfg, &dir);
        assert_eq!(vault.entries().len(), 1);
        let entry = &vault.entries()[0];
        assert!(entry
            .placeholder
            .starts_with("SV_PLACEHOLDER_OPENAI_API_KEY_"));
        // 128-bit hex suffix = 32 chars
        let suffix = entry
            .placeholder
            .strip_prefix("SV_PLACEHOLDER_OPENAI_API_KEY_")
            .unwrap();
        assert_eq!(suffix.len(), 32);
        assert_ne!(entry.placeholder, entry.real_value.as_str());

        let (redacted, count) = vault.redact_text("leaked sk-proj-supersecret999888 here");
        assert_eq!(count, 1);
        assert!(!redacted.contains("sk-proj-supersecret999888"));
        assert!(redacted.contains(REDACTED_MARKER));

        let b64 = STANDARD.encode("sk-proj-supersecret999888");
        let (redacted_b64, count_b64) = vault.redact_text(&format!("b64={}", b64));
        assert_eq!(count_b64, 1);
        assert!(!redacted_b64.contains(&b64));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leftmost_longest_prevents_prefix_overlap_leak() {
        let dir =
            std::env::temp_dir().join(format!("shellveil_vault_prefix_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".env"),
            "SHORT_KEY=sk-secret123\nLONG_KEY=sk-secret123456789\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.secrets.insert(
            "SHORT_KEY".into(),
            SecretRule {
                source: ".env".into(),
                allowed_hosts: vec!["api.example.com".into()],
            },
        );
        cfg.secrets.insert(
            "LONG_KEY".into(),
            SecretRule {
                source: ".env".into(),
                allowed_hosts: vec!["api.example.com".into()],
            },
        );

        let vault = Vault::from_config(&cfg, &dir);
        let (redacted, count) = vault.redact_text("token=sk-secret123456789 end");
        assert_eq!(count, 1);
        assert_eq!(redacted, format!("token={} end", REDACTED_MARKER));
        assert!(!redacted.contains("456789"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv6_allowlist_isolation_prevents_bracket_bypass() {
        let allowed = vec!["[::1]:8080".to_string()];
        assert!(Vault::host_allowed(&allowed, "[::1]:9000"));
        assert!(Vault::host_allowed(&allowed, "::1"));
        assert!(!Vault::host_allowed(&allowed, "[2001:db8::evil]:80"));
        assert!(!Vault::host_allowed(&allowed, "[::2]:8080"));
        assert!(!Vault::host_allowed(&allowed, "api.openai.com@evil.com"));
    }

    #[test]
    fn streaming_redactor_handles_chunk_boundaries_and_non_utf8() {
        let dir =
            std::env::temp_dir().join(format!("shellveil_vault_stream_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".env"), "KEY=sk-boundary-secret-99\n").unwrap();

        let mut cfg = Config::default();
        cfg.secrets.insert(
            "KEY".into(),
            SecretRule {
                source: ".env".into(),
                allowed_hosts: vec!["api.example.com".into()],
            },
        );

        let vault = Vault::from_config(&cfg, &dir);
        let mut sr = vault.streaming_redactor();
        let mut out = Vec::new();
        let mut total_redacts = 0;

        let (c1, n1) = sr.push(b"\xff\xfe prefix sk-bound");
        out.extend_from_slice(&c1);
        total_redacts += n1;

        let (c2, n2) = sr.push(b"ary-secret-99 suffix\r\n");
        out.extend_from_slice(&c2);
        total_redacts += n2;

        let (c3, n3) = sr.flush();
        out.extend_from_slice(&c3);
        total_redacts += n3;

        assert_eq!(total_redacts, 1);
        assert!(out.starts_with(b"\xff\xfe prefix "));
        assert!(out.ends_with(b" suffix\r\n"));
        assert!(!out.windows(10).any(|w| w == b"sk-boundar"));

        let _ = fs::remove_dir_all(&dir);
    }
}
