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
/// Fails closed if `settings.json` contains invalid JSON instead of overwriting it.
pub fn install_claude_hook(path: &Path) -> Result<bool> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: Value = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: Value = serde_json::from_str(&raw).with_context(|| {
            format!(
                "refusing to modify {}: invalid JSON (fix syntax before installing hook)",
                path.display()
            )
        })?;
        let bak = path.with_extension("json.bak");
        fs::write(&bak, &raw)
            .with_context(|| format!("failed to write backup {}", bak.display()))?;
        parsed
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
                        .is_some_and(is_shellveil_hook_cmd)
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

/// Remove only shellveil hook entries from Claude Code `settings.json`.
/// Preserves sibling hooks inside the same matcher entry and fails closed on corrupt JSON.
pub fn uninstall_claude_hook(path: &Path) -> Result<usize> {
    if !path.exists() {
        return Ok(0);
    }
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut root: Value = serde_json::from_str(&raw).with_context(|| {
        format!(
            "refusing to modify {}: invalid JSON (fix syntax before uninstalling hook)",
            path.display()
        )
    })?;
    let mut removed = 0usize;

    if let Some(pre) = root
        .get_mut("hooks")
        .and_then(Value::as_object_mut)
        .and_then(|h| h.get_mut("PreToolUse"))
        .and_then(Value::as_array_mut)
    {
        for entry in pre.iter_mut() {
            if let Some(arr) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = arr.len();
                arr.retain(|h| {
                    !h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(is_shellveil_hook_cmd)
                });
                removed += before - arr.len();
            }
        }
        // Only drop matcher containers whose `hooks` array was emptied by removal.
        pre.retain(|entry| {
            entry
                .get("hooks")
                .and_then(Value::as_array)
                .is_none_or(|arr| !arr.is_empty())
        });
    }

    if removed > 0 {
        let bak = path.with_extension("json.bak");
        fs::write(&bak, &raw)
            .with_context(|| format!("failed to write backup {}", bak.display()))?;
        fs::write(path, serde_json::to_string_pretty(&root)?)?;
    }
    Ok(removed)
}

pub fn is_claude_hook_installed(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    root.get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(Value::as_array)
        .is_some_and(|pre| {
            pre.iter().any(|entry| {
                entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|h| {
                            h.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_shellveil_hook_cmd)
                        })
                    })
            })
        })
}

/// Build the structured Claude Code `PreToolUse` blocking JSON output.
pub fn claude_deny_json(reason: &str) -> String {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }
    })
    .to_string()
}

fn is_shellveil_hook_cmd(cmd: &str) -> bool {
    cmd.contains("shellveil") && cmd.contains("check-cmd")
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
        assert!(is_claude_hook_installed(&settings));

        let text = fs::read_to_string(&settings).unwrap();
        assert!(text.contains("echo keep"));
        assert!(text.contains("shellveil check-cmd --from-claude-hook"));

        assert_eq!(uninstall_claude_hook(&settings).unwrap(), 1);
        let after = fs::read_to_string(&settings).unwrap();
        assert!(after.contains("echo keep"));
        assert!(!after.contains("shellveil"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_settings_json_fails_closed_without_wiping() {
        let dir =
            std::env::temp_dir().join(format!("shellveil_hook_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        let corrupt = r#"{"hooks": { invalid json"#;
        fs::write(&settings, corrupt).unwrap();

        assert!(install_claude_hook(&settings).is_err());
        assert!(uninstall_claude_hook(&settings).is_err());
        assert_eq!(fs::read_to_string(&settings).unwrap(), corrupt);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstall_preserves_sibling_hooks_in_same_matcher() {
        let dir =
            std::env::temp_dir().join(format!("shellveil_hook_sibling_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        fs::write(
            &settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo other-guard"},{"type":"command","command":"shellveil check-cmd --from-claude-hook"}]}]}}"#,
        )
        .unwrap();

        assert_eq!(uninstall_claude_hook(&settings).unwrap(), 1);
        let after = fs::read_to_string(&settings).unwrap();
        assert!(after.contains("echo other-guard"));
        assert!(!after.contains("shellveil"));

        let _ = fs::remove_dir_all(&dir);
    }
}
