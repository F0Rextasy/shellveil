use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};

use crate::audit::{sanitize_terminal_text, AuditLog};
use crate::ca::write_combined_bundle;
use crate::config::Config;
use crate::policy::{evaluate_command_compiled, PolicyDecision};
use crate::proxy::{ProxyOptions, ProxyServer};
use crate::shim::PolicyShimGuard;
use crate::trust::shellveil_home_dir;
use crate::vault::Vault;

#[cfg(windows)]
pub fn enable_windows_vt() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, SetConsoleOutputCP,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    unsafe {
        let _ = SetConsoleOutputCP(65001);
        for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = GetStdHandle(std_handle);
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) != 0 {
                let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn enable_windows_vt() {}

/// Resolve a program name to an executable path, honoring `PATHEXT` on Windows
/// so `.cmd`/`.bat` shims such as `claude.cmd` and `npx.cmd` are found.
pub fn resolve_program(program: &str) -> PathBuf {
    let candidate = Path::new(program);
    let has_sep = program.contains('/') || program.contains('\\');
    let path_var = std::env::var_os("PATH").unwrap_or_default();

    #[cfg(windows)]
    {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let exts: Vec<String> = pathext
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| e.to_ascii_lowercase())
            .collect();
        let has_ext = candidate.extension().is_some();
        let try_dir = |dir: &Path| -> Option<PathBuf> {
            let base = dir.join(program);
            if has_ext && base.is_file() {
                return Some(base);
            }
            for ext in &exts {
                let mut s = base.clone().into_os_string();
                s.push(ext);
                let p = PathBuf::from(s);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        };
        if has_sep || candidate.is_absolute() {
            if let Some(p) = try_dir(Path::new("")) {
                return p;
            }
            return candidate.to_path_buf();
        }
        if let Some(p) = try_dir(Path::new(".")) {
            return p;
        }
        for dir in std::env::split_paths(&path_var) {
            if let Some(p) = try_dir(&dir) {
                return p;
            }
        }
        candidate.to_path_buf()
    }

    #[cfg(not(windows))]
    {
        if has_sep {
            return candidate.to_path_buf();
        }
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(program);
            if p.is_file() {
                return p;
            }
        }
        candidate.to_path_buf()
    }
}

fn is_batch_shim(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
}

/// Environment variables that must be removed or rewritten so the child cannot route around the proxy.
const PROXY_ENV_REMOVE: &[&str] = &["ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"];

/// Compute the full set of env overrides injected into the wrapped child.
pub fn child_env_pairs(
    vault: &Vault,
    proxy_url: &str,
    ca_pem: &Path,
    ca_bundle: &Path,
) -> Vec<(String, String)> {
    let mut v = vault.child_env_overrides();
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "SHELLVEIL_PROXY",
    ] {
        v.push((k.to_string(), proxy_url.to_string()));
    }
    v.push((
        "NODE_EXTRA_CA_CERTS".into(),
        ca_pem.to_string_lossy().into_owned(),
    ));
    for k in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "DENO_CERT",
    ] {
        v.push((k.to_string(), ca_bundle.to_string_lossy().into_owned()));
    }
    v.push(("SHELLVEIL_ACTIVE".into(), "1".into()));
    v
}

#[cfg(unix)]
struct RawModeGuard {
    orig: libc::termios,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enable() -> Option<Self> {
        if !io::stdin().is_terminal() {
            return None;
        }
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let orig = t;
            libc::cfmakeraw(&mut t);
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                return None;
            }
            Some(Self { orig })
        }
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.orig);
        }
    }
}

#[cfg(windows)]
struct RawModeGuard {
    orig: u32,
}

#[cfg(windows)]
impl RawModeGuard {
    fn enable() -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
            ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, STD_INPUT_HANDLE,
        };
        if !io::stdin().is_terminal() {
            return None;
        }
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) == 0 {
                return None;
            }
            let raw = (mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if SetConsoleMode(h, raw) == 0 {
                return None;
            }
            Some(Self { orig: mode })
        }
    }
}

#[cfg(windows)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{GetStdHandle, SetConsoleMode, STD_INPUT_HANDLE};
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            SetConsoleMode(h, self.orig);
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct RawModeGuard;

#[cfg(not(any(unix, windows)))]
impl RawModeGuard {
    fn enable() -> Option<Self> {
        None
    }
}

fn terminal_size() -> (u16, u16) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let h = GetStdHandle(STD_OUTPUT_HANDLE);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
                if GetConsoleScreenBufferInfo(h, &mut info) != 0 {
                    let cols = (info.srWindow.Right - info.srWindow.Left + 1) as u16;
                    let rows = (info.srWindow.Bottom - info.srWindow.Top + 1) as u16;
                    if cols > 0 && rows > 0 {
                        return (rows, cols);
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        unsafe {
            let mut ws: libc::winsize = std::mem::zeroed();
            if libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
                return (ws.ws_row, ws.ws_col);
            }
        }
    }
    (30, 120)
}

pub fn run_wrapped(
    cmd_args: &[String],
    cfg: &Config,
    audit: Arc<AuditLog>,
    non_interactive: bool,
    policy_shim: bool,
) -> Result<i32> {
    if cmd_args.is_empty() {
        bail!("no command provided (usage: shellveil -- <command> [args...])");
    }

    if cfg.loaded_from.is_none() {
        eprintln!(
            "\x1b[1;33m[shellveil]\x1b[0m warning: no shellveil.toml found in current directory (running with default destructive-command policy only; pass --strict to fail closed)"
        );
    }

    // Initialize the Vault BEFORE policy evaluation so every audit entry and message is redacted.
    let workdir = std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf());
    let vault = Arc::new(Vault::from_config(cfg, &workdir));

    let joined = cmd_args.join(" ");
    let safe_joined = sanitize_terminal_text(&vault.redact_text(&joined).0);
    let compiled = cfg.compiled_policy()?;
    match evaluate_command_compiled(&joined, &compiled) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } => {
            audit.record(
                "BLOCKED_CMD",
                "DENY",
                None,
                None,
                format!("{} ({})", safe_joined, reason),
            );
            eprintln!(
                "\x1b[1;41;97m SHELLVEIL BLOCKED \x1b[0m command denied ({}): {}",
                reason, safe_joined
            );
            return Ok(126);
        }
        PolicyDecision::Ask { reason } => {
            if non_interactive || !io::stdin().is_terminal() {
                audit.record(
                    "BLOCKED_CMD",
                    "DENY",
                    None,
                    None,
                    format!("{} ({})", safe_joined, reason),
                );
                eprintln!(
                    "\x1b[1;43;30m SHELLVEIL POLICY GATE \x1b[0m blocked in non-interactive mode ({}): {}",
                    reason, safe_joined
                );
                return Ok(126);
            }
            eprint!(
                "\x1b[1;43;30m SHELLVEIL CONFIRM \x1b[0m {}: allow once? [y/N]: ",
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
                    format!("user denied: {}", safe_joined),
                );
                return Ok(126);
            }
            audit.record("ALLOWED_CMD", "ALLOW_ONCE", None, None, safe_joined.clone());
        }
    }

    let program = resolve_program(&cmd_args[0]);
    if is_batch_shim(&program) {
        for a in &cmd_args[1..] {
            if a.contains('\r') || a.contains('\n') || a.contains('\0') {
                bail!("refusing to pass CR/LF/NUL arguments to a .cmd/.bat shim");
            }
        }
    }

    let proxy = ProxyServer::start(
        Arc::clone(&vault),
        Arc::clone(&audit),
        ProxyOptions {
            proxy_config: cfg.proxy.clone(),
            ..Default::default()
        },
    )?;
    let proxy_url = proxy.url();
    let bundle_path = shellveil_home_dir().join("ca-bundle.pem");
    write_combined_bundle(proxy.ca_cert_path(), &bundle_path)?;

    let mut env_pairs = child_env_pairs(&vault, &proxy_url, proxy.ca_cert_path(), &bundle_path);
    let shim_guard = if policy_shim {
        let exe = std::env::current_exe()
            .context("failed to locate shellveil executable for --policy-shim")?;
        let guard = PolicyShimGuard::create(&exe, cfg.loaded_from.as_deref(), Some(audit.path()))?;
        env_pairs.extend(guard.env_pairs().iter().cloned());
        Some(guard)
    } else {
        None
    };

    // In headless `--non-interactive` pipelines (no TTY on stdin/stdout), stream directly via
    // OS pipes to avoid Windows ConPTY `ClosePseudoConsole` deadlocks in service/CI runners.
    if non_interactive && !io::stdin().is_terminal() && !io::stdout().is_terminal() {
        let code = run_piped_streaming(
            &program, cmd_args, &workdir, &env_pairs, vault, audit, proxy,
        );
        drop(shim_guard);
        return code;
    }

    let pty_system = native_pty_system();
    let (rows, cols) = terminal_size();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .context("failed to open pseudo-terminal")?;

    let mut builder = CommandBuilder::new(&program);
    for a in &cmd_args[1..] {
        builder.arg(a);
    }
    builder.cwd(&workdir);
    for k in PROXY_ENV_REMOVE {
        builder.env_remove(k);
    }
    for (k, v) in &env_pairs {
        builder.env(k, v);
    }

    let mut child = pair
        .slave
        .spawn_command(builder)
        .with_context(|| format!("failed to spawn `{}`", cmd_args[0]))?;
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .context("failed to clone PTY reader")?;
    let mut writer = pair
        .master
        .take_writer()
        .context("failed to take PTY writer")?;

    let raw_guard = RawModeGuard::enable();

    // Reader thread: raw PTY bytes -> channel.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let _reader_thread = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        drop(tx);
        let _ = done_tx.send(());
    });

    let out_thread = spawn_redactor_consumer(rx, Arc::clone(&vault), Arc::clone(&audit), false);

    // Stdin forwarder (detached): host stdin bytes -> PTY.
    // Keep the PTY writer alive until child exits; dropping it early closes ConPTY on Windows.
    let _writer_keepalive = if io::stdin().is_terminal() {
        thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if writer.write_all(&buf[..n]).is_err() || writer.flush().is_err() {
                            break;
                        }
                    }
                }
            }
        });
        None
    } else {
        Some(writer)
    };

    let status = child.wait()?;
    drop(child);
    drop(_writer_keepalive);
    thread::sleep(Duration::from_millis(100));
    drop(pair.master);
    let _ = done_rx.recv_timeout(Duration::from_millis(500));
    let _ = out_thread.join();
    drop(raw_guard);
    drop(proxy);
    drop(shim_guard);

    Ok(i32::try_from(status.exit_code()).unwrap_or(1))
}

fn spawn_redactor_consumer(
    rx: mpsc::Receiver<Vec<u8>>,
    vault: Arc<Vault>,
    audit: Arc<AuditLog>,
    to_stderr: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut redactor = vault.streaming_redactor();
        let mut total = 0usize;
        let write_bytes = |bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            if to_stderr {
                let mut err = io::stderr();
                let _ = err.write_all(bytes);
                let _ = err.flush();
            } else {
                let mut out = io::stdout();
                let _ = out.write_all(bytes);
                let _ = out.flush();
            }
        };
        loop {
            match rx.recv_timeout(Duration::from_millis(40)) {
                Ok(chunk) => {
                    let (emit, n) = redactor.push(&chunk);
                    total += n;
                    write_bytes(&emit);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let (emit, n) = redactor.flush();
                    total += n;
                    write_bytes(&emit);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let (emit, n) = redactor.flush();
                    total += n;
                    write_bytes(&emit);
                    break;
                }
            }
        }
        if total > 0 {
            audit.record(
                "REDACTED_OUTPUT",
                "REDACT",
                None,
                None,
                format!("redacted {} secret occurrence(s) in terminal output", total),
            );
        }
    })
}

fn spawn_pipe_pump<R: Read + Send + 'static>(
    mut reader: R,
    vault: Arc<Vault>,
    audit: Arc<AuditLog>,
    to_stderr: bool,
) -> thread::JoinHandle<()> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let consumer = spawn_redactor_consumer(rx, vault, audit, to_stderr);
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        drop(tx);
        let _ = consumer.join();
    })
}

fn run_piped_streaming(
    program: &Path,
    cmd_args: &[String],
    workdir: &Path,
    env_pairs: &[(String, String)],
    vault: Arc<Vault>,
    audit: Arc<AuditLog>,
    proxy: ProxyServer,
) -> Result<i32> {
    let mut cmd = Command::new(program);
    cmd.args(&cmd_args[1..])
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in PROXY_ENV_REMOVE {
        cmd.env_remove(k);
    }
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", cmd_args[0]))?;
    let out_pump = child
        .stdout
        .take()
        .map(|r| spawn_pipe_pump(r, Arc::clone(&vault), Arc::clone(&audit), false));
    let err_pump = child
        .stderr
        .take()
        .map(|r| spawn_pipe_pump(r, Arc::clone(&vault), Arc::clone(&audit), true));

    let status = child.wait()?;
    if let Some(h) = out_pump {
        let _ = h.join();
    }
    if let Some(h) = err_pump {
        let _ = h.join();
    }
    drop(proxy);
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_shim_detection_and_env_overrides_work() {
        assert!(is_batch_shim(Path::new("C:\\npm\\claude.cmd")));
        assert!(is_batch_shim(Path::new("script.BAT")));
        assert!(!is_batch_shim(Path::new("claude.exe")));
        assert!(!is_batch_shim(Path::new("/usr/bin/claude")));
    }
}
