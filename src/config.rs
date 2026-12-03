use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::trust::{global_policy_path, verify_trusted, TrustStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRule {
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

fn default_source() -> String {
    ".env".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// When true, perform HTTPS MITM inspection for all CONNECT hosts (except `bypass_hosts`).
    /// When false (default), selectively MITM allowlisted secret hosts and `inspect_hosts`.
    pub mitm_all: bool,
    /// Additional HTTPS host patterns (exact or `*.domain`) to MITM-inspect.
    pub inspect_hosts: Vec<String>,
    /// HTTPS host patterns that should never be MITM-inspected.
    pub bypass_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub deny_patterns: Vec<String>,
    pub ask_patterns: Vec<String>,
    pub deny_paths: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            deny_patterns: vec![
                // Unix destructive rm variants (combined, split, or long flags) targeting root/home/glob
                r"(?:^|\s)rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|(?:-r|--recursive)\s+(?:-f|--force)|(?:-f|--force)\s+(?:-r|--recursive))\s+(?:/\s*$|/\*|~|\$HOME|\*|\$\{HOME\})".into(),
                // Pipe-to-shell (with optional sudo and full shell path)
                r"curl\s+[^|]+\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|ksh)\b".into(),
                r"wget\s+[^|]+\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|ksh)\b".into(),
                r"chmod\s+-R\s+777\s+/".into(),
                // Windows destructive PowerShell / cmd commands
                r"(?i)\b(?:Remove-Item|ri)\b.*(?:-Recurse|-r\b).*(?:-Force|-fo\b)".into(),
                r"(?i)\b(?:Remove-Item|ri)\b.*(?:-Force|-fo\b).*(?:-Recurse|-r\b)".into(),
                r"(?i)\b(?:rmdir|rd)\b.*/s.*/q".into(),
                r"(?i)\b(?:rmdir|rd)\b.*/q.*/s".into(),
                r"(?i)\bdel\b.*/[fqs]\b.*/[fqs]\b.*/[fqs]\b".into(),
                r"(?i)\b(?:iex|Invoke-Expression)\b.*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)".into(),
                r"(?i)\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b.*\|\s*(?:iex|Invoke-Expression)\b".into(),
            ],
            ask_patterns: vec![
                // git push --force / -f / +refspec, including `git -C <dir> push ...`
                r"\bgit\b(?:\s+-[Cc]\s+\S+|\s+--git-dir(?:=|\s+)\S+|\s+--work-tree(?:=|\s+)\S+)*\s+push\b.*(?:--force(?:-with-lease)?\b|-f\b|\s\+[A-Za-z0-9_./-]+)".into(),
                r"(?:^|\s)rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|(?:-r|--recursive)\s+(?:-f|--force)|(?:-f|--force)\s+(?:-r|--recursive))\b".into(),
                r"(?i)DROP\s+(?:TABLE|DATABASE)".into(),
                r"terraform\s+(?:apply|destroy)".into(),
                r"kubectl\s+delete".into(),
            ],
            deny_paths: vec![
                "~/.ssh/".into(),
                "~/.aws/credentials".into(),
                "~/.gnupg/".into(),
                ".env".into(),
                ".env.".into(),
            ],
        }
    }
}

impl PolicyConfig {
    /// Merge `floor` into `self` without allowing `self` to remove any floor rules.
    pub fn merge_floor(&mut self, floor: &PolicyConfig) {
        for p in &floor.deny_patterns {
            if !self.deny_patterns.contains(p) {
                self.deny_patterns.push(p.clone());
            }
        }
        for p in &floor.ask_patterns {
            if !self.ask_patterns.contains(p) {
                self.ask_patterns.push(p.clone());
            }
        }
        for p in &floor.deny_paths {
            if !self.deny_paths.contains(p) {
                self.deny_paths.push(p.clone());
            }
        }
    }

    /// Eagerly compile and validate all regexes (fails closed on invalid regex).
    pub fn compile(&self) -> Result<CompiledPolicy> {
        let mut deny_regexes = Vec::with_capacity(self.deny_patterns.len());
        for pat in &self.deny_patterns {
            let re = Regex::new(pat)
                .with_context(|| format!("invalid regex in policy.deny_patterns: `{}`", pat))?;
            deny_regexes.push((pat.clone(), re));
        }

        let mut ask_regexes = Vec::with_capacity(self.ask_patterns.len());
        for pat in &self.ask_patterns {
            let re = Regex::new(pat)
                .with_context(|| format!("invalid regex in policy.ask_patterns: `{}`", pat))?;
            ask_regexes.push((pat.clone(), re));
        }

        Ok(CompiledPolicy {
            deny_regexes,
            ask_regexes,
            deny_paths: self.deny_paths.clone(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub deny_regexes: Vec<(String, Regex)>,
    pub ask_regexes: Vec<(String, Regex)>,
    pub deny_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub secrets: BTreeMap<String, SecretRule>,
    pub policy: PolicyConfig,
    pub proxy: ProxyConfig,
    #[serde(skip)]
    pub loaded_from: Option<PathBuf>,
    #[serde(skip)]
    pub compiled_policy: Option<CompiledPolicy>,
}

/// Validate that `rule.source` is `"env"`, `"keyring"`, or a safe relative path inside the
/// workspace (no `..` parent traversal, no absolute root, no Windows drive/UNC prefix).
pub fn validate_secret_source(key: &str, source: &str) -> Result<()> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        bail!("secret `{}` has empty source", key);
    }
    if trimmed == "env" || trimmed == "keyring" {
        return Ok(());
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        bail!(
            "secret `{}` source `{}` must not be an absolute path",
            key,
            source
        );
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                bail!(
                    "secret `{}` source `{}` must not contain `..` path traversal",
                    key,
                    source
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "secret `{}` source `{}` must be a workspace-relative path",
                    key,
                    source
                );
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

impl Config {
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        Self::load_with_options(explicit, false)
    }

    pub fn load_with_options(explicit: Option<&Path>, strict: bool) -> Result<Self> {
        let mut cfg = match explicit {
            Some(path) => {
                let raw = fs::read_to_string(path)
                    .with_context(|| format!("failed to read config {}", path.display()))?;
                let mut parsed: Config = toml::from_str(&raw)
                    .with_context(|| format!("failed to parse TOML in {}", path.display()))?;
                parsed.loaded_from = Some(path.to_path_buf());
                parsed
            }
            None => {
                let local = Path::new("shellveil.toml");
                if local.exists() {
                    match verify_trusted(local)? {
                        TrustStatus::Trusted => {}
                        TrustStatus::Untrusted { current_hash } => {
                            bail!(
                                "refusing to load untrusted repo-local {} (sha256: {}). Inspect the file and run `shellveil trust` to approve it.",
                                local.display(),
                                &current_hash[..12]
                            );
                        }
                        TrustStatus::Modified {
                            expected_hash,
                            current_hash,
                        } => {
                            bail!(
                                "repo-local {} changed since it was trusted (expected {}, got {}). Review changes and run `shellveil trust` to re-approve.",
                                local.display(),
                                &expected_hash[..12],
                                &current_hash[..12]
                            );
                        }
                    }
                    let raw = fs::read_to_string(local)
                        .with_context(|| format!("failed to read config {}", local.display()))?;
                    let mut parsed: Config = toml::from_str(&raw)
                        .with_context(|| format!("failed to parse TOML in {}", local.display()))?;
                    parsed.loaded_from = Some(local.to_path_buf());
                    parsed
                } else {
                    if strict {
                        bail!("--strict enabled and no shellveil.toml found in current directory");
                    }
                    Self::default()
                }
            }
        };

        // Always enforce built-in baseline floor so repo configs can never strip core protections.
        cfg.policy.merge_floor(&PolicyConfig::default());

        // Enforce non-weakening global policy floor from `~/.shellveil/policy.toml` if present.
        let global_path = global_policy_path();
        if global_path.exists() {
            let raw = fs::read_to_string(&global_path).with_context(|| {
                format!("failed to read global policy {}", global_path.display())
            })?;
            let global_policy: PolicyConfig = toml::from_str(&raw).with_context(|| {
                format!("failed to parse global policy {}", global_path.display())
            })?;
            cfg.policy.merge_floor(&global_policy);
        }

        // Validate every secret source (reject `..` and absolute paths).
        for (key, rule) in &cfg.secrets {
            validate_secret_source(key, &rule.source)?;
        }

        // Eagerly compile all regexes (fail closed on bad regex).
        cfg.compiled_policy = Some(cfg.policy.compile()?);

        Ok(cfg)
    }

    pub fn compiled_policy(&self) -> Result<CompiledPolicy> {
        if let Some(compiled) = &self.compiled_policy {
            return Ok(compiled.clone());
        }
        self.policy.compile()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_secret_source_accepts_keyring_env_relative_and_rejects_traversal() {
        assert!(validate_secret_source("OPENAI_API_KEY", "keyring").is_ok());
        assert!(validate_secret_source("OPENAI_API_KEY", "env").is_ok());
        assert!(validate_secret_source("OPENAI_API_KEY", ".env").is_ok());
        assert!(validate_secret_source("OPENAI_API_KEY", "config/.env.dev").is_ok());
        assert!(validate_secret_source("OPENAI_API_KEY", "").is_err());
        assert!(validate_secret_source("OPENAI_API_KEY", "../.env").is_err());
        assert!(validate_secret_source("OPENAI_API_KEY", "/etc/passwd").is_err());
    }
}
