use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

const CLAUDE_HOOK_CMD: &str = "shellveil check-cmd --from-claude-hook";
const CLAUDE_HOOK_MATCHER: &str = "Bash|Read|Grep|Glob";

const CURSOR_HOOK_CMD: &str = "shellveil check-cmd --from-cursor-hook";

const CODEX_HOOK_CMD: &str = "shellveil check-cmd --from-codex-hook";
const CODEX_HOOK_MATCHER: &str = "Bash|Read|Grep|Glob";

pub fn default_claude_settings_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".claude")
        .join("settings.json")
}

pub fn default_cursor_hooks_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cursor")
        .join("hooks.json")
}

pub fn default_codex_hooks_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".codex")
        .join("hooks.json")
}

/// Idempotently install a Claude Code `PreToolUse` (`Bash|Read|Grep|Glob`) hook (backs up `.bak` first).
/// Upgrades an older `Bash`-only shellveil hook matcher to `Bash|Read|Grep|Glob`.
/// Fails closed if `settings.json` contains invalid JSON instead of overwriting it.
pub fn install_claude_hook(path: &Path) -> Result<bool> {
    install_pretool_hook(path, CLAUDE_HOOK_MATCHER, CLAUDE_HOOK_CMD, "Claude")
}

/// Remove only shellveil hook entries from Claude Code `settings.json`.
/// Preserves sibling hooks inside the same matcher entry and fails closed on corrupt JSON.
pub fn uninstall_claude_hook(path: &Path) -> Result<usize> {
    uninstall_pretool_hook(path)
}

pub fn is_claude_hook_installed(path: &Path) -> bool {
    is_pretool_hook_installed(path)
}

/// Idempotently install Codex CLI `PreToolUse` (`Bash|Read|Grep|Glob`) hook in `~/.codex/hooks.json`.
pub fn install_codex_hook(path: &Path) -> Result<bool> {
    install_pretool_hook(path, CODEX_HOOK_MATCHER, CODEX_HOOK_CMD, "Codex")
}

pub fn uninstall_codex_hook(path: &Path) -> Result<usize> {
    uninstall_pretool_hook(path)
}

pub fn is_codex_hook_installed(path: &Path) -> bool {
    is_pretool_hook_installed(path)
}

/// Idempotently install Cursor `beforeShellExecution` and `beforeReadFile` hooks in `~/.cursor/hooks.json`.
pub fn install_cursor_hook(path: &Path) -> Result<bool> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let (mut root, orig_raw) = read_json_or_empty(path, "Cursor hooks.json")?;
    let obj = root
        .as_object_mut()
        .context("Cursor hooks.json root must be a JSON object")?;
    obj.entry("version").or_insert_with(|| json!(1));
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("hooks must be a JSON object")?;

    let mut changed = false;
    for event_key in ["beforeShellExecution", "beforeReadFile"] {
        let arr = hooks
            .entry(event_key)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .with_context(|| format!("{} must be a JSON array", event_key))?;
        let exists = arr.iter().any(|h| {
            h.get("command")
                .and_then(Value::as_str)
                .is_some_and(is_shellveil_hook_cmd)
        });
        if !exists {
            arr.push(json!({ "command": CURSOR_HOOK_CMD }));
            changed = true;
        }
    }

    if !changed {
        return Ok(false);
    }

    if let Some(raw) = orig_raw {
        write_backup(path, &raw)?;
    }
    fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(true)
}

pub fn uninstall_cursor_hook(path: &Path) -> Result<usize> {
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
    if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        for event_key in ["beforeShellExecution", "beforeReadFile"] {
            if let Some(arr) = hooks.get_mut(event_key).and_then(Value::as_array_mut) {
                let before = arr.len();
                arr.retain(|h| {
                    !h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(is_shellveil_hook_cmd)
                });
                removed += before - arr.len();
            }
        }
    }

    if removed > 0 {
        write_backup(path, &raw)?;
        fs::write(path, serde_json::to_string_pretty(&root)?)?;
    }
    Ok(removed)
}

pub fn is_cursor_hook_installed(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
        return false;
    };
    ["beforeShellExecution", "beforeReadFile"]
        .iter()
        .any(|event_key| {
            hooks
                .get(*event_key)
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|h| {
                        h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(is_shellveil_hook_cmd)
                    })
                })
        })
}

fn read_json_or_empty(path: &Path, label: &str) -> Result<(Value, Option<String>)> {
    if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: Value = serde_json::from_str(&raw).with_context(|| {
            format!(
                "refusing to modify {} ({}): invalid JSON (fix syntax before installing hook)",
                path.display(),
                label
            )
        })?;
        Ok((parsed, Some(raw)))
    } else {
        Ok((json!({}), None))
    }
}

fn write_backup(path: &Path, raw: &str) -> Result<()> {
    let bak = path.with_extension("json.bak");
    fs::write(&bak, raw).with_context(|| format!("failed to write backup {}", bak.display()))?;
    Ok(())
}

fn install_pretool_hook(path: &Path, matcher: &str, cmd: &str, label: &str) -> Result<bool> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let (mut root, orig_raw) = read_json_or_empty(path, label)?;

    let obj = root
        .as_object_mut()
        .with_context(|| format!("{} settings root must be a JSON object", label))?;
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

    let mut found_idx = None;
    for (idx, entry) in pre.iter().enumerate() {
        let has_sv = entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(is_shellveil_hook_cmd)
                })
            });
        if has_sv {
            found_idx = Some(idx);
            break;
        }
    }

    if let Some(idx) = found_idx {
        let cur_matcher = pre[idx]
            .get("matcher")
            .and_then(Value::as_str)
            .unwrap_or("");
        if cur_matcher == matcher {
            return Ok(false);
        }
        // Upgrade older `Bash`-only matcher to `Bash|Read|Grep|Glob`.
        if let Some(entry_obj) = pre[idx].as_object_mut() {
            entry_obj.insert("matcher".to_string(), json!(matcher));
        }
        if let Some(raw) = orig_raw {
            write_backup(path, &raw)?;
        }
        fs::write(path, serde_json::to_string_pretty(&root)?)?;
        return Ok(true);
    }

    pre.push(json!({
        "matcher": matcher,
        "hooks": [{
            "type": "command",
            "command": cmd
        }]
    }));

    if let Some(raw) = orig_raw {
        write_backup(path, &raw)?;
    }
    fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(true)
}

fn uninstall_pretool_hook(path: &Path) -> Result<usize> {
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
        write_backup(path, &raw)?;
        fs::write(path, serde_json::to_string_pretty(&root)?)?;
    }
    Ok(removed)
}

fn is_pretool_hook_installed(path: &Path) -> bool {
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

/// Build the structured Claude Code / Codex `PreToolUse` blocking JSON output.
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

/// Build the Cursor `beforeShellExecution` / `beforeReadFile` allow JSON output.
pub fn cursor_allow_json() -> String {
    json!({ "permission": "allow" }).to_string()
}

/// Build the Cursor `beforeShellExecution` / `beforeReadFile` deny JSON output.
pub fn cursor_deny_json(reason: &str) -> String {
    json!({
        "permission": "deny",
        "userMessage": reason,
        "agentMessage": reason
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
    fn claude_pretool_hook_install_is_idempotent_and_registers_read_grep_glob() {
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
        assert!(text.contains("Bash|Read|Grep|Glob"));
        assert!(text.contains("shellveil check-cmd --from-claude-hook"));

        assert_eq!(uninstall_claude_hook(&settings).unwrap(), 1);
        let after = fs::read_to_string(&settings).unwrap();
        assert!(after.contains("echo keep"));
        assert!(!after.contains("shellveil"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_hook_upgrades_legacy_bash_only_matcher() {
        let dir =
            std::env::temp_dir().join(format!("shellveil_hook_upgrade_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        fs::write(
            &settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"shellveil check-cmd --from-claude-hook"}]}]}}"#,
        )
        .unwrap();

        assert!(install_claude_hook(&settings).unwrap());
        assert!(!install_claude_hook(&settings).unwrap());
        let text = fs::read_to_string(&settings).unwrap();
        assert!(text.contains("Bash|Read|Grep|Glob"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cursor_and_codex_hook_install_and_uninstall_preserve_siblings() {
        let dir = std::env::temp_dir().join(format!("shellveil_multi_hook_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cursor_path = dir.join("cursor_hooks.json");
        fs::write(
            &cursor_path,
            r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo keep-cursor"}]}}"#,
        )
        .unwrap();
        assert!(install_cursor_hook(&cursor_path).unwrap());
        assert!(!install_cursor_hook(&cursor_path).unwrap());
        assert!(is_cursor_hook_installed(&cursor_path));
        let cursor_text = fs::read_to_string(&cursor_path).unwrap();
        assert!(cursor_text.contains("echo keep-cursor"));
        assert!(cursor_text.contains("beforeReadFile"));
        assert!(cursor_text.contains("--from-cursor-hook"));
        assert_eq!(uninstall_cursor_hook(&cursor_path).unwrap(), 2);
        let cursor_after = fs::read_to_string(&cursor_path).unwrap();
        assert!(cursor_after.contains("echo keep-cursor"));
        assert!(!cursor_after.contains("shellveil"));

        let codex_path = dir.join("codex_hooks.json");
        assert!(install_codex_hook(&codex_path).unwrap());
        assert!(!install_codex_hook(&codex_path).unwrap());
        assert!(is_codex_hook_installed(&codex_path));
        let codex_text = fs::read_to_string(&codex_path).unwrap();
        assert!(codex_text.contains("Bash|Read|Grep|Glob"));
        assert!(codex_text.contains("--from-codex-hook"));
        assert_eq!(uninstall_codex_hook(&codex_path).unwrap(), 1);
        assert!(!is_codex_hook_installed(&codex_path));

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
        assert!(install_cursor_hook(&settings).is_err());
        assert!(install_codex_hook(&settings).is_err());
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
