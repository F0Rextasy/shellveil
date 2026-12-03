mod audit;
mod cli;
mod config;
mod hooks;
mod policy;
mod proxy;
mod runner;
mod vault;

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::Parser;

use crate::audit::AuditLog;
use crate::cli::{Cli, Command, HookAction, HookTarget};
use crate::config::Config;
use crate::hooks::{default_claude_settings_path, install_claude_hook, uninstall_claude_hook};
use crate::policy::{evaluate_command, parse_claude_pretool_command, PolicyDecision};
use crate::runner::{enable_windows_vt, run_wrapped};
use crate::vault::generate_starter_toml;

fn main() {
    enable_windows_vt();
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("shellveil error: {:#}", err);
            std::process::exit(2);
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();

    match cli.command {
        None => {
            if cli.trailing_cmd.is_empty() {
                bail!("no command provided (try `shellveil -- <cmd>` or `shellveil --help`)");
            }
            let cfg = Config::load(cli.config.as_deref())?;
            let audit = Arc::new(AuditLog::new(
                cli.audit_log.unwrap_or_else(AuditLog::default_path),
            ));
            run_wrapped(&cli.trailing_cmd, &cfg, audit, cli.non_interactive)
        }
        Some(Command::Run {
            config,
            audit_log,
            non_interactive,
            cmd,
        }) => {
            let cfg = Config::load(config.as_deref())?;
            let audit = Arc::new(AuditLog::new(
                audit_log.unwrap_or_else(AuditLog::default_path),
            ));
            run_wrapped(&cmd, &cfg, audit, non_interactive)
        }
        Some(Command::Init { force }) => {
            let target = Path::new("shellveil.toml");
            if target.exists() && !force {
                bail!("shellveil.toml already exists (pass --force to overwrite)");
            }
            let toml_text = generate_starter_toml(Path::new(".env"));
            fs::write(target, toml_text)?;
            println!("\x1b[1;32mCreated shellveil.toml\x1b[0m (secret values were NOT copied)");
            Ok(0)
        }
        Some(Command::CheckCmd {
            from_claude_hook,
            config,
            audit_log,
            command,
        }) => {
            let cfg = Config::load(config.as_deref())?;
            let audit = AuditLog::new(audit_log.unwrap_or_else(AuditLog::default_path));

            let cmd_str = if from_claude_hook {
                let mut raw = String::new();
                io::stdin().read_to_string(&mut raw)?;
                match parse_claude_pretool_command(&raw)? {
                    Some(c) => c,
                    None => return Ok(0),
                }
            } else {
                command.join(" ")
            };

            match evaluate_command(&cmd_str, &cfg.policy) {
                PolicyDecision::Allow => {
                    println!("\x1b[1;42;30m ALLOWED \x1b[0m {}", cmd_str);
                    Ok(0)
                }
                PolicyDecision::Deny { reason } | PolicyDecision::Ask { reason } => {
                    audit.record(
                        "BLOCKED_CMD",
                        "DENY",
                        None,
                        None,
                        format!("{} ({})", cmd_str, reason),
                    );
                    eprintln!("\x1b[1;41;97m BLOCKED \x1b[0m {} ({})", cmd_str, reason);
                    Ok(126)
                }
            }
        }
        Some(Command::Audit {
            last,
            json,
            audit_log,
        }) => {
            let path = audit_log.unwrap_or_else(AuditLog::default_path);
            let events = AuditLog::read_last(&path, last)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
                return Ok(0);
            }
            if events.is_empty() {
                println!(
                    "No shellveil audit events recorded yet ({}).",
                    path.display()
                );
                return Ok(0);
            }
            println!(
                "\x1b[1;32mSHELLVEIL AUDIT LOG\x1b[0m ({} recent events)\n",
                events.len()
            );
            println!("{:<16} {:<8} {:<20} DETAIL", "EVENT", "ACTION", "HOST");
            println!("{}", "-".repeat(78));
            for ev in events {
                let color = match ev.action.as_str() {
                    "DENY" => "\x1b[1;31m",
                    "REDACT" => "\x1b[1;33m",
                    _ => "\x1b[1;32m",
                };
                println!(
                    "{}{:<16}\x1b[0m {:<8} {:<20} {}",
                    color,
                    ev.kind,
                    ev.action,
                    ev.host.as_deref().unwrap_or("-"),
                    ev.detail
                );
            }
            Ok(0)
        }
        Some(Command::Hook { action }) => match action {
            HookAction::Install { target, path } => match target {
                HookTarget::Claude => {
                    let p = path.unwrap_or_else(default_claude_settings_path);
                    let added = install_claude_hook(&p)?;
                    if added {
                        println!(
                            "Installed Claude Code PreToolUse Bash hook in {} (backup saved as .bak)",
                            p.display()
                        );
                    } else {
                        println!(
                            "Claude Code shellveil hook already installed in {}",
                            p.display()
                        );
                    }
                    Ok(0)
                }
            },
            HookAction::Uninstall { target, path } => match target {
                HookTarget::Claude => {
                    let p = path.unwrap_or_else(default_claude_settings_path);
                    let removed = uninstall_claude_hook(&p)?;
                    println!("Removed {} shellveil hook(s) from {}", removed, p.display());
                    Ok(0)
                }
            },
        },
    }
}
