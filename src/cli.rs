use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "shellveil",
    version,
    about = "VM-less Rust zero-trust wrapper for coding agents: diskless OS keyring vault, selective HTTPS MITM allowlist proxy, PTY stdout redaction, PATH policy shim, and multi-agent hooks.",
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

    /// Prepend a session-scoped PATH policy shim directory to gate child sub-commands.
    #[arg(long)]
    pub policy_shim: bool,

    /// Command and arguments to run behind the shellveil shield (`shellveil -- claude`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub trailing_cmd: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookTarget {
    Claude,
    Cursor,
    Codex,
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

        /// Prepend a session-scoped PATH policy shim directory to gate child sub-commands.
        #[arg(long)]
        policy_shim: bool,

        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Manage diskless secrets in the OS keyring or encrypted local vault (~/.shellveil/vault.enc).
    Vault {
        #[command(subcommand)]
        action: VaultAction,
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

    /// Check a shell command (or Claude/Cursor/Codex hook JSON) against destructive-command and deny-path policy.
    CheckCmd {
        /// Read Claude Code PreToolUse JSON payload (Bash/Read/Grep/Glob) from stdin.
        #[arg(long)]
        from_claude_hook: bool,

        /// Read Cursor hook JSON payload (beforeShellExecution/beforeReadFile) from stdin.
        #[arg(long)]
        from_cursor_hook: bool,

        /// Read Codex CLI PreToolUse JSON payload from stdin.
        #[arg(long)]
        from_codex_hook: bool,

        /// Suppress ALLOWED output on stdout (used internally by --policy-shim wrappers).
        #[arg(long, short)]
        quiet: bool,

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

    /// Install or uninstall Claude Code, Cursor, or Codex CLI policy hooks.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Run a live self-test verifying proxy exfil blocking, secret injection, redaction, and Claude hook exit code.
    TestLeak,

    /// Check local CA, vault backend, config trust, global policy, and multi-agent hook status.
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    /// Store or update a secret in the OS keyring / encrypted vault (reads from --value or stdin).
    Set {
        /// Secret key name (e.g. OPENAI_API_KEY).
        key: String,

        /// Secret value (if omitted, read from stdin).
        #[arg(long)]
        value: Option<String>,
    },

    /// Delete a secret from the OS keyring / encrypted vault.
    Delete {
        /// Secret key name to remove.
        key: String,
    },

    /// List stored secret key names only (secret values are never printed).
    List,

    /// Import .env keys into the diskless vault and rewrite shellveil.toml entries to source = "keyring".
    MigrateDotenv {
        /// Path to the plaintext .env file to import.
        #[arg(long, default_value = ".env")]
        file: PathBuf,

        /// Path to shellveil.toml to update (created if missing).
        #[arg(long, default_value = "shellveil.toml")]
        config: PathBuf,

        /// Shred and delete the plaintext .env file after importing all keys into the vault.
        #[arg(long)]
        delete_dotenv: bool,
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
