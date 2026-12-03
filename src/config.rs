use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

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
                r"rm\s+-rf\s+(/|~|\$HOME|\*)".into(),
                r"curl\s+[^|]+\|\s*(?:sh|bash|zsh)".into(),
                r"wget\s+[^|]+\|\s*(?:sh|bash|zsh)".into(),
                r"chmod\s+-R\s+777\s+/".into(),
            ],
            ask_patterns: vec![
                r"git\s+push.*(?:--force|-f\b)".into(),
                r"rm\s+-(?:rf|fr)\b".into(),
                r"(?i)DROP\s+(?:TABLE|DATABASE)".into(),
                r"terraform\s+(?:apply|destroy)".into(),
                r"kubectl\s+delete".into(),
            ],
            deny_paths: vec![
                "~/.ssh/".into(),
                "~/.aws/credentials".into(),
                "~/.gnupg/".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub secrets: BTreeMap<String, SecretRule>,
    pub policy: PolicyConfig,
}

impl Config {
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        let candidate = match explicit {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let local = Path::new("shellveil.toml");
                if local.exists() {
                    Some(local.to_path_buf())
                } else {
                    None
                }
            }
        };

        let Some(path) = candidate else {
            return Ok(Self::default());
        };

        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML in {}", path.display()))?;
        Ok(cfg)
    }
}
