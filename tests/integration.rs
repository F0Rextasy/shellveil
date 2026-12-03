use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

fn shellveil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shellveil")
}

#[test]
fn end_to_end_env_veil_stdout_redaction_and_policy_gate() {
    let dir = std::env::temp_dir().join(format!("shellveil_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let real_secret = "sk-proj-realsecret987654321";
    fs::write(
        dir.join(".env"),
        format!("OPENAI_API_KEY={}\n", real_secret),
    )
    .unwrap();
    fs::write(
        dir.join("shellveil.toml"),
        "[secrets.OPENAI_API_KEY]\nsource = \".env\"\nallowed_hosts = [\"api.openai.com\"]\n",
    )
    .unwrap();
    let audit_path = dir.join("audit.jsonl");

    // 1. Wrap a real child shell: verify env ONLY has SV_PLACEHOLDER_* and stdout redacts real secret
    let mut cmd = Command::new(shellveil_bin());
    cmd.current_dir(&dir).args([
        "run",
        "--config",
        "shellveil.toml",
        "--audit-log",
        audit_path.to_str().unwrap(),
        "--non-interactive",
        "--",
    ]);

    #[cfg(windows)]
    cmd.args([
        "cmd",
        "/C",
        &format!(
            "echo ENV=%OPENAI_API_KEY% & echo PROXY=%SHELLVEIL_PROXY% & echo LEAK={}",
            real_secret
        ),
    ]);
    #[cfg(not(windows))]
    cmd.args([
        "sh",
        "-c",
        &format!(
            "echo ENV=$OPENAI_API_KEY; echo PROXY=$SHELLVEIL_PROXY; echo LEAK={}",
            real_secret
        ),
    ]);

    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ENV=SV_PLACEHOLDER_OPENAI_API_KEY_"),
        "stdout={}",
        stdout
    );
    assert!(
        stdout.contains("PROXY=http://127.0.0.1:"),
        "stdout={}",
        stdout
    );
    assert!(
        !stdout.contains(real_secret),
        "real secret leaked to stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("[REDACTED BY SHELLVEIL]"),
        "stdout={}",
        stdout
    );

    // 2. Destructive command policy gate blocks `git push --force` (exit 126) and allows `cargo test` (exit 0)
    let blocked = Command::new(shellveil_bin())
        .args([
            "check-cmd",
            "--audit-log",
            audit_path.to_str().unwrap(),
            "git push --force origin main",
        ])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(126));

    let allowed = Command::new(shellveil_bin())
        .args(["check-cmd", "cargo test --all-targets"])
        .output()
        .unwrap();
    assert_eq!(allowed.status.code(), Some(0));

    // 3. Claude Code PreToolUse Bash JSON hook blocks `rm -rf /tmp/prod`
    let mut hook_child = Command::new(shellveil_bin())
        .args([
            "check-cmd",
            "--from-claude-hook",
            "--audit-log",
            audit_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    hook_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/prod"}}"#)
        .unwrap();
    let hook_out = hook_child.wait_with_output().unwrap();
    assert_eq!(hook_out.status.code(), Some(126));

    // 4. Audit command returns recorded JSON events
    let audit_out = Command::new(shellveil_bin())
        .args([
            "audit",
            "--json",
            "--audit-log",
            audit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(audit_out.status.code(), Some(0));
    let events: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert!(events.as_array().unwrap().len() >= 3);

    let _ = fs::remove_dir_all(&dir);
}
