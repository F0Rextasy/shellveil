use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::trust::shellveil_home_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_epoch: u64,
    pub kind: String,
    pub action: String,
    pub host: Option<String>,
    pub secret: Option<String>,
    pub detail: String,
}

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

/// Ensure a directory exists with owner-only permissions (`0700` on Unix).
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Restrict an existing file to owner-only permissions (`0600` on Unix).
pub fn restrict_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Strip ANSI escape sequences and ASCII control characters from untrusted text
/// before printing to a terminal or recording into audit logs.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... BEL or ST (ESC \)
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() {
            if matches!(c, '\t' | '\n' | '\r') {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}

impl AuditLog {
    pub fn default_path() -> PathBuf {
        shellveil_home_dir().join("audit.jsonl")
    }

    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(
        &self,
        kind: &str,
        action: &str,
        host: Option<String>,
        secret: Option<String>,
        detail: impl Into<String>,
    ) {
        let _guard = self.lock.lock().ok();
        if let Some(parent) = self.path.parent() {
            let _ = ensure_private_dir(parent);
        }
        let ev = AuditEvent {
            timestamp_epoch: now_epoch(),
            kind: sanitize_terminal_text(kind),
            action: sanitize_terminal_text(action),
            host: host.map(|h| sanitize_terminal_text(&h)),
            secret: secret.map(|s| sanitize_terminal_text(&s)),
            detail: sanitize_terminal_text(&detail.into()),
        };
        if let Ok(line) = serde_json::to_string(&ev) {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(&self.path) {
                restrict_private_file(&self.path);
                let _ = writeln!(f, "{}", line);
            }
        }
    }

    pub fn read_last(path: &Path, limit: usize) -> Result<Vec<AuditEvent>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path)?;
        let mut events: Vec<AuditEvent> = raw
            .lines()
            .filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
            .collect();
        if events.len() > limit {
            events = events.split_off(events.len() - limit);
        }
        Ok(events)
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_and_control_chars() {
        let dirty = "\x1b[31mevil\x1b[0m\r\nfake\x1b]0;title\x07\x08ok";
        let clean = sanitize_terminal_text(dirty);
        assert_eq!(clean, "evil  fakeok");
    }
}
