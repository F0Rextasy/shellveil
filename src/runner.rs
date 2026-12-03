use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use anyhow::{bail, Context, Result};

use crate::audit::AuditLog;
use crate::config::Config;
use crate::policy::{evaluate_command, PolicyDecision};
use crate::proxy::ProxyServer;
use crate::vault::Vault;

#[cfg(windows)]
pub fn enable_windows_vt() {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, SetConsoleOutputCP,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
    };

    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if !handle.is_null() {
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) != 0 {
                let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn enable_windows_vt() {}

pub fn run_wrapped(
    cmd_args: &[String],
    cfg: &Config,
    audit: Arc<AuditLog>,
    non_interactive: bool,
) -> Result<i32> {
    if cmd_args.is_empty() {
        bail!("no command provided (usage: shellveil -- <command> [args...])");
    }

    let joined = cmd_args.join(" ");
    match evaluate_command(&joined, &cfg.policy) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } => {
            audit.record(
                "BLOCKED_CMD",
                "DENY",
                None,
                None,
                format!("{} ({})", joined, reason),
            );
            eprintln!(
                "\x1b[1;41;97m SHELLVEIL BLOCKED \x1b[0m command denied ({}): {}",
                reason, joined
            );
            return Ok(126);
        }
        PolicyDecision::Ask { reason } => {
            if non_interactive || !io::IsTerminal::is_terminal(&io::stdin()) {
                audit.record(
                    "BLOCKED_CMD",
                    "DENY",
                    None,
                    None,
                    format!("{} ({})", joined, reason),
                );
                eprintln!(
                    "\x1b[1;43;30m SHELLVEIL POLICY GATE \x1b[0m blocked in non-interactive mode ({}): {}",
                    reason, joined
                );
                return Ok(126);
            }
            eprint!(
                "\x1b[1;43;30m SHELLVEIL CONFIRM \x1b[0m {} — allow once? [y/N]: ",
                reason
            );
            let _ = io::stderr().flush();
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                audit.record(
                    "BLOCKED_CMD",
                    "DENY",
                    None,
                    None,
                    format!("user denied: {}", joined),
                );
                return Ok(126);
            }
            audit.record("ALLOWED_CMD", "ALLOW_ONCE", None, None, joined.clone());
        }
    }

    let workdir = std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf());
    let vault = Arc::new(Vault::from_config(cfg, &workdir));
    let proxy = ProxyServer::start(Arc::clone(&vault), Arc::clone(&audit))?;
    let proxy_url = proxy.url();

    let mut command = Command::new(&cmd_args[0]);
    if cmd_args.len() > 1 {
        command.args(&cmd_args[1..]);
    }

    // Strip real secrets and inject safe placeholders + local allowlist proxy env vars
    for (key, placeholder) in vault.child_env_overrides() {
        command.env(&key, &placeholder);
    }
    command.env("HTTP_PROXY", &proxy_url);
    command.env("HTTPS_PROXY", &proxy_url);
    command.env("http_proxy", &proxy_url);
    command.env("https_proxy", &proxy_url);
    command.env("SHELLVEIL_PROXY", &proxy_url);
    command.env("SHELLVEIL_ACTIVE", "1");

    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", cmd_args[0]))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let v_out = Arc::clone(&vault);
    let a_out = Arc::clone(&audit);
    let t_out = thread::spawn(move || {
        if let Some(pipe) = stdout_pipe {
            let reader = BufReader::new(pipe);
            let mut out = io::stdout();
            for line in reader.lines().map_while(Result::ok) {
                let (clean, count) = v_out.redact_text(&line);
                if count > 0 {
                    a_out.record(
                        "REDACTED_OUTPUT",
                        "REDACT",
                        None,
                        None,
                        format!("redacted {} secret occurrence(s) on stdout", count),
                    );
                }
                let _ = writeln!(out, "{}", clean);
                let _ = out.flush();
            }
        }
    });

    let v_err = Arc::clone(&vault);
    let a_err = Arc::clone(&audit);
    let t_err = thread::spawn(move || {
        if let Some(pipe) = stderr_pipe {
            let reader = BufReader::new(pipe);
            let mut err = io::stderr();
            for line in reader.lines().map_while(Result::ok) {
                let (clean, count) = v_err.redact_text(&line);
                if count > 0 {
                    a_err.record(
                        "REDACTED_OUTPUT",
                        "REDACT",
                        None,
                        None,
                        format!("redacted {} secret occurrence(s) on stderr", count),
                    );
                }
                let _ = writeln!(err, "{}", clean);
                let _ = err.flush();
            }
        }
    });

    let status = child.wait()?;
    let _ = t_out.join();
    let _ = t_err.join();
    drop(proxy);

    Ok(status.code().unwrap_or(1))
}
