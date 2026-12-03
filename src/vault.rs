use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use aho_corasick::AhoCorasick;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::config::Config;

pub const REDACTED_MARKER: &str = "[REDACTED BY SHELLVEIL]";
static COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct SecretEntry {
    pub key: String,
    pub placeholder: String,
    pub placeholder_b64: String,
    pub real_value: String,
    pub allowed_hosts: Vec<String>,
}

pub struct Vault {
    entries: Vec<SecretEntry>,
    redactor: Option<AhoCorasick>,
}

impl Vault {
    pub fn from_config(cfg: &Config, workdir: &Path) -> Self {
        let dotenv_map = load_dotenv(&workdir.join(".env"));
        let mut entries = Vec::new();

        for (key, rule) in &cfg.secrets {
            let val = if rule.source == "env" {
                std::env::var(key).ok()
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

            let Some(real_value) = val.filter(|v| !v.is_empty()) else {
                continue;
            };

            let placeholder = generate_placeholder(key);
            let placeholder_b64 = STANDARD.encode(&placeholder);
            entries.push(SecretEntry {
                key: key.clone(),
                placeholder,
                placeholder_b64,
                real_value,
                allowed_hosts: rule.allowed_hosts.clone(),
            });
        }

        let mut patterns: Vec<String> = Vec::new();
        for e in &entries {
            if e.real_value.len() >= 6 {
                patterns.push(e.real_value.clone());
                patterns.push(STANDARD.encode(&e.real_value));
                patterns.push(URL_SAFE_NO_PAD.encode(&e.real_value));
            }
        }
        let redactor = if patterns.is_empty() {
            None
        } else {
            AhoCorasick::new(&patterns).ok()
        };

        Self { entries, redactor }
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

    /// Mask any raw or base64-encoded real secret appearing in text.
    pub fn redact_text(&self, input: &str) -> (String, usize) {
        let Some(ac) = &self.redactor else {
            return (input.to_string(), 0);
        };
        let count = ac.find_iter(input).count();
        if count == 0 {
            return (input.to_string(), 0);
        }
        let mut out = String::with_capacity(input.len());
        let mut last = 0;
        for m in ac.find_iter(input) {
            out.push_str(&input[last..m.start()]);
            out.push_str(REDACTED_MARKER);
            last = m.end();
        }
        out.push_str(&input[last..]);
        (out, count)
    }

    /// Check whether `target_host` matches any entry in `allowed_hosts` (exact or `*.domain`).
    pub fn host_allowed(allowed_hosts: &[String], target_host: &str) -> bool {
        let host = strip_port(target_host).to_ascii_lowercase();
        allowed_hosts.iter().any(|allowed| {
            let pat = strip_port(allowed).to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                host == suffix || host.ends_with(&format!(".{}", suffix))
            } else {
                host == pat
            }
        })
    }
}

fn strip_port(host: &str) -> &str {
    host.split(':').next().unwrap_or(host).trim()
}

fn generate_placeholder(key: &str) -> String {
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write(key.as_bytes());
    let hex = format!("{:012X}", h.finish() & 0xFFFF_FFFF_FFFF);
    let clean_key: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("SV_PLACEHOLDER_{}_{}", clean_key, hex)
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
        "# shellveil.toml — real secrets stay in .env or shell env and are never written here.\n\n",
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
    out.push_str(
        "[policy]\n\
deny_patterns = [\n\
  \"rm\\\\s+-rf\\\\s+(/|~|\\\\$HOME|\\\\*)\",\n\
  \"curl\\\\s+[^|]+\\\\|\\\\s*(?:sh|bash|zsh)\",\n\
]\n\
ask_patterns = [\n\
  \"git\\\\s+push.*(?:--force|-f\\\\b)\",\n\
  \"rm\\\\s+-(?:rf|fr)\\\\b\",\n\
  \"(?i)DROP\\\\s+(?:TABLE|DATABASE)\",\n\
]\n\
deny_paths = [\"~/.ssh/\", \"~/.aws/credentials\", \"~/.gnupg/\"]\n",
    );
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
        assert!(!entry.placeholder.contains("supersecret"));

        let b64 = STANDARD.encode("sk-proj-supersecret999888");
        let leaked = format!("raw=sk-proj-supersecret999888 b64={}", b64);
        let (redacted, count) = vault.redact_text(&leaked);
        assert_eq!(count, 2);
        assert!(!redacted.contains("supersecret"));
        assert!(!redacted.contains(&b64));
        assert!(redacted.contains(REDACTED_MARKER));

        assert!(Vault::host_allowed(
            &entry.allowed_hosts,
            "api.openai.com:443"
        ));
        assert!(!Vault::host_allowed(
            &entry.allowed_hosts,
            "evil.example.com"
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
