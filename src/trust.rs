use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::audit::{ensure_private_dir, restrict_private_file};

pub fn shellveil_home_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("SHELLVEIL_HOME") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".shellveil")
}

pub fn trusted_store_path() -> PathBuf {
    shellveil_home_dir().join("trusted.json")
}

pub fn global_policy_path() -> PathBuf {
    shellveil_home_dir().join("policy.toml")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustStatus {
    Trusted,
    Untrusted {
        current_hash: String,
    },
    Modified {
        expected_hash: String,
        current_hash: String,
    },
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read {} for SHA-256 verification", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    Ok(hex)
}

fn canonical_key(path: &Path) -> Result<String> {
    let canon = fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize {}", path.display()))?;
    Ok(canon.to_string_lossy().into_owned())
}

fn load_store(store_path: &Path) -> Result<BTreeMap<String, String>> {
    if !store_path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(store_path)
        .with_context(|| format!("failed to read {}", store_path.display()))?;
    let map: BTreeMap<String, String> = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {}", store_path.display()))?;
    Ok(map)
}

fn save_store(store_path: &Path, map: &BTreeMap<String, String>) -> Result<()> {
    if let Some(parent) = store_path.parent() {
        ensure_private_dir(parent)?;
    }
    let json = serde_json::to_string_pretty(map)?;
    fs::write(store_path, json)
        .with_context(|| format!("failed to write {}", store_path.display()))?;
    restrict_private_file(store_path);
    Ok(())
}

/// Record SHA-256 trust for a repo-local `shellveil.toml` in `~/.shellveil/trusted.json`.
pub fn trust_config(path: &Path) -> Result<(PathBuf, String)> {
    let canon = fs::canonicalize(path)
        .with_context(|| format!("config file not found: {}", path.display()))?;
    let hash = sha256_file(&canon)?;
    let store_path = trusted_store_path();
    let mut map = load_store(&store_path)?;
    map.insert(canon.to_string_lossy().into_owned(), hash.clone());
    save_store(&store_path, &map)?;
    Ok((canon, hash))
}

/// Verify whether a repo-local `shellveil.toml` matches the SHA-256 hash stored in `trusted.json`.
pub fn verify_trusted(path: &Path) -> Result<TrustStatus> {
    let key = canonical_key(path)?;
    let current_hash = sha256_file(path)?;
    let store_path = trusted_store_path();
    let map = load_store(&store_path)?;
    match map.get(&key) {
        None => Ok(TrustStatus::Untrusted { current_hash }),
        Some(expected) if expected == &current_hash => Ok(TrustStatus::Trusted),
        Some(expected) => Ok(TrustStatus::Modified {
            expected_hash: expected.clone(),
            current_hash,
        }),
    }
}
