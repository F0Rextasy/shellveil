use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "shellveil",
    version,
    about = "VM-less Rust zero-trust wrapper for coding agents: placeholder secrets, selective HTTPS MITM allowlist proxy, PTY stdout redaction, and destructive command gate.",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Path to shellveil.toml when wrapping directly via `shellveil -- <cmd>`.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Optional custom JSONL audit log path.
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Fail closed on ask-policy commands without prompting on stdin.
    #[arg(long)]
    pub non_interactive: bool,

    /// Fail closed if no shellveil.toml is found in the current directory.
    #[arg(long)]
    pub strict: bool,

    /// Command and arguments to run behind the shellveil shield (`shellveil -- claude`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub trailing_cmd: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookTarget {
    Claude,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a command behind the secret veil, allowlist proxy, and PTY redactor.
    Run {
        #[arg(long)]
        config: Option<PathBuf>,

        #[arg(long)]
        audit_log: Option<PathBuf>,

        #[arg(long)]
        non_interactive: bool,

        /// Fail closed if no shellveil.toml is found in the current directory.
        #[arg(long)]
        strict: bool,

        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Generate a shellveil.toml starter (auto-detects key names from .env without copying values).
    Init {
        #[arg(long)]
        force: bool,
    },

    /// Approve a repo-local shellveil.toml by recording its SHA-256 hash in ~/.shellveil/trusted.json.
    Trust {
        /// Path to shellveil.toml (defaults to ./shellveil.toml).
        path: Option<PathBuf>,
    },

    /// Check a shell command (or Claude Code PreToolUse Bash JSON) against destructive-command policy.
    CheckCmd {
        /// Read Claude Code PreToolUse JSON payload from stdin.
        #[arg(long)]
        from_claude_hook: bool,

        #[arg(long)]
        config: Option<PathBuf>,

        #[arg(long)]
        audit_log: Option<PathBuf>,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Inspect recent blocked exfiltrations, secret injections, redactions, and blocked commands.
    Audit {
        #[arg(long, default_value_t = 20)]
        last: usize,

        #[arg(long)]
        json: bool,

        #[arg(long)]
        audit_log: Option<PathBuf>,
    },

    /// Install or uninstall Claude Code PreToolUse Bash policy hook.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Run a live self-test verifying proxy exfil blocking, secret injection, redaction, and Claude hook exit code.
    TestLeak,

    /// Check local CA, ~/.shellveil permissions, config trust, global policy, and Claude hook status.
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    Install {
        #[arg(value_enum)]
        target: HookTarget,

        #[arg(long)]
        path: Option<PathBuf>,
    },
    Uninstall {
        #[arg(value_enum)]
        target: HookTarget,

        #[arg(long)]
        path: Option<PathBuf>,
    },
}
