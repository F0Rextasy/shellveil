use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::audit::ensure_private_dir;
use crate::vault::random_hex_128;

/// High-risk commands wrapped by `--policy-shim` in a session-scoped prepended PATH directory.
pub const SHIMMED_COMMANDS: &[&str] =
    &["rm", "git", "curl", "wget", "chmod", "kubectl", "terraform"];

/// Session-scoped temporary directory holding PATH policy shims.
/// Automatically cleaned up on `Drop`.
pub struct PolicyShimGuard {
    dir: PathBuf,
    env_pairs: Vec<(String, String)>,
}

impl PolicyShimGuard {
    pub fn create(
        shellveil_exe: &Path,
        config_path: Option<&Path>,
        audit_log: Option<&Path>,
    ) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "shellveil_shim_{}_{}",
            std::process::id(),
            &random_hex_128()[..16]
        ));
        ensure_private_dir(&dir)?;

        let orig_path = std::env::var_os("PATH").unwrap_or_default();
        let mut new_paths = vec![dir.clone()];
        new_paths.extend(std::env::split_paths(&orig_path));
        let joined_path: OsString =
            std::env::join_paths(&new_paths).context("failed to build shimmed PATH")?;

        for &cmd_name in SHIMMED_COMMANDS {
            write_shim_script(&dir, cmd_name)?;
        }

        let mut env_pairs = vec![
            (
                "PATH".to_string(),
                joined_path.to_string_lossy().into_owned(),
            ),
            (
                "SHELLVEIL_ORIG_PATH".to_string(),
                orig_path.to_string_lossy().into_owned(),
            ),
            (
                "SHELLVEIL_BIN".to_string(),
                shellveil_exe.to_string_lossy().into_owned(),
            ),
            (
                "SHELLVEIL_SHIM_DIR".to_string(),
                dir.to_string_lossy().into_owned(),
            ),
        ];

        if let Some(cfg) = config_path {
            let abs = fs::canonicalize(cfg).unwrap_or_else(|_| cfg.to_path_buf());
            env_pairs.push((
                "SHELLVEIL_SHIM_CONFIG".to_string(),
                abs.to_string_lossy().into_owned(),
            ));
        }
        if let Some(audit) = audit_log {
            env_pairs.push((
                "SHELLVEIL_SHIM_AUDIT_LOG".to_string(),
                audit.to_string_lossy().into_owned(),
            ));
        }

        Ok(Self { dir, env_pairs })
    }

    #[allow(dead_code)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn env_pairs(&self) -> &[(String, String)] {
        &self.env_pairs
    }
}

impl Drop for PolicyShimGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn write_shim_script(dir: &Path, cmd_name: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join(cmd_name);
    let script = format!(
        "#!/bin/sh\n\
         CMD_NAME=\"{cmd}\"\n\
         if [ -n \"$SHELLVEIL_SHIM_CONFIG\" ] && [ -n \"$SHELLVEIL_SHIM_AUDIT_LOG\" ]; then\n\
           \"$SHELLVEIL_BIN\" check-cmd --quiet --config \"$SHELLVEIL_SHIM_CONFIG\" --audit-log \"$SHELLVEIL_SHIM_AUDIT_LOG\" -- \"$CMD_NAME\" \"$@\"\n\
         elif [ -n \"$SHELLVEIL_SHIM_CONFIG\" ]; then\n\
           \"$SHELLVEIL_BIN\" check-cmd --quiet --config \"$SHELLVEIL_SHIM_CONFIG\" -- \"$CMD_NAME\" \"$@\"\n\
         elif [ -n \"$SHELLVEIL_SHIM_AUDIT_LOG\" ]; then\n\
           \"$SHELLVEIL_BIN\" check-cmd --quiet --audit-log \"$SHELLVEIL_SHIM_AUDIT_LOG\" -- \"$CMD_NAME\" \"$@\"\n\
         else\n\
           \"$SHELLVEIL_BIN\" check-cmd --quiet -- \"$CMD_NAME\" \"$@\"\n\
         fi\n\
         RC=$?\n\
         if [ \"$RC\" -ne 0 ]; then\n\
           exit \"$RC\"\n\
         fi\n\
         PATH=\"$SHELLVEIL_ORIG_PATH\" exec \"$CMD_NAME\" \"$@\"\n",
        cmd = cmd_name
    );
    fs::write(&path, script)
        .with_context(|| format!("failed to write POSIX policy shim {}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("failed to chmod 0755 {}", path.display()))?;
    Ok(())
}

#[cfg(windows)]
fn write_shim_script(dir: &Path, cmd_name: &str) -> Result<()> {
    let path = dir.join(format!("{}.cmd", cmd_name));
    let script = format!(
        "@echo off\r\n\
         setlocal\r\n\
         if defined SHELLVEIL_SHIM_CONFIG (\r\n\
           if defined SHELLVEIL_SHIM_AUDIT_LOG (\r\n\
             \"%SHELLVEIL_BIN%\" check-cmd --quiet --config \"%SHELLVEIL_SHIM_CONFIG%\" --audit-log \"%SHELLVEIL_SHIM_AUDIT_LOG%\" -- {cmd} %*\r\n\
           ) else (\r\n\
             \"%SHELLVEIL_BIN%\" check-cmd --quiet --config \"%SHELLVEIL_SHIM_CONFIG%\" -- {cmd} %*\r\n\
           )\r\n\
         ) else (\r\n\
           if defined SHELLVEIL_SHIM_AUDIT_LOG (\r\n\
             \"%SHELLVEIL_BIN%\" check-cmd --quiet --audit-log \"%SHELLVEIL_SHIM_AUDIT_LOG%\" -- {cmd} %*\r\n\
           ) else (\r\n\
             \"%SHELLVEIL_BIN%\" check-cmd --quiet -- {cmd} %*\r\n\
           )\r\n\
         )\r\n\
         if errorlevel 1 exit /b %errorlevel%\r\n\
         set \"PATH=%SHELLVEIL_ORIG_PATH%\"\r\n\
         {cmd} %*\r\n\
         exit /b %errorlevel%\r\n",
        cmd = cmd_name
    );
    fs::write(&path, script)
        .with_context(|| format!("failed to write Windows policy shim {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_shim_guard_creates_all_shims_and_cleans_up_on_drop() {
        let exe = std::env::current_exe().unwrap();
        let shim_dir_path;
        {
            let guard = PolicyShimGuard::create(&exe, None, None).unwrap();
            shim_dir_path = guard.dir().to_path_buf();
            assert!(shim_dir_path.is_dir());

            for &cmd in SHIMMED_COMMANDS {
                #[cfg(windows)]
                let p = shim_dir_path.join(format!("{}.cmd", cmd));
                #[cfg(unix)]
                let p = shim_dir_path.join(cmd);
                assert!(p.is_file(), "missing shim for {}", cmd);
                let body = fs::read_to_string(&p).unwrap();
                assert!(body.contains("check-cmd"));
                assert!(body.contains("SHELLVEIL_ORIG_PATH"));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = fs::metadata(&p).unwrap().permissions().mode();
                    assert_eq!(mode & 0o111, 0o111, "shim {} is not executable", cmd);
                }
            }

            let env_map: std::collections::HashMap<&str, &str> = guard
                .env_pairs()
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            assert!(env_map["PATH"].starts_with(&shim_dir_path.to_string_lossy().to_string()));
            assert!(env_map.contains_key("SHELLVEIL_ORIG_PATH"));
            assert!(env_map.contains_key("SHELLVEIL_BIN"));
        }
        assert!(
            !shim_dir_path.exists(),
            "temp shim directory was not cleaned up on drop"
        );
    }
}
