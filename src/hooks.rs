use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

const CLAUDE_HOOK_CMD: &str = "shellveil check-cmd --from-claude-hook";

pub fn default_claude_settings_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".claude")
        .join("settings.json")
}

/// Idempotently install a Claude Code `PreToolUse` Bash hook (backs up `.bak` first).
pub fn install_claude_hook(path: &Path) -> Result<bool> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: Value = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let bak = path.with_extension("json.bak");
        fs::write(&bak, &raw)
            .with_context(|| format!("failed to write backup {}", bak.display()))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let obj = root
        .as_object_mut()
        .context("Claude settings.json root must be a JSON object")?;
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("hooks must be a JSON object")?;
    let pre = hooks
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("PreToolUse must be a JSON array")?;

    let exists = pre.iter().any(|entry| {
        entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains("shellveil"))
                })
            })
    });

    if exists {
        return Ok(false);
    }

    pre.push(json!({
        "matcher": "Bash",
        "hooks": [{
            "type": "command",
            "command": CLAUDE_HOOK_CMD
        }]
    }));

    fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(true)
}

pub fn uninstall_claude_hook(path: &Path) -> Result<usize> {
    if !path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(path)?;
    let mut root: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    let mut removed = 0;

    if let Some(pre) = root
        .get_mut("hooks")
        .and_then(Value::as_object_mut)
        .and_then(|h| h.get_mut("PreToolUse"))
        .and_then(Value::as_array_mut)
    {
        let before = pre.len();
        pre.retain(|entry| {
            !entry
                .get("hooks")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|h| {
                        h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(|c| c.contains("shellveil"))
                    })
                })
        });
        removed = before - pre.len();
    }

    if removed > 0 {
        fs::write(path, serde_json::to_string_pretty(&root)?)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_pretool_hook_install_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("shellveil_hook_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        fs::write(
            &settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"echo keep"}]}]}}"#,
        )
        .unwrap();

        assert!(install_claude_hook(&settings).unwrap());
        assert!(!install_claude_hook(&settings).unwrap());
        assert!(settings.with_extension("json.bak").exists());

        let text = fs::read_to_string(&settings).unwrap();
        assert!(text.contains("echo keep"));
        assert!(text.contains("shellveil check-cmd --from-claude-hook"));

        assert_eq!(uninstall_claude_hook(&settings).unwrap(), 1);
        let after = fs::read_to_string(&settings).unwrap();
        assert!(after.contains("echo keep"));
        assert!(!after.contains("shellveil"));

        let _ = fs::remove_dir_all(&dir);
    }
}
