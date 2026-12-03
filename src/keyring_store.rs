use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{ensure_private_dir, restrict_private_file};
use crate::trust::shellveil_home_dir;

const VAULT_MAGIC: &[u8; 4] = b"SVV1";
const VAULT_AAD: &[u8] = b"shellveil-vault-v1";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[cfg(any(windows, target_os = "macos"))]
const SERVICE_NAME: &str = "shellveil";

#[cfg(windows)]
const WIN_TARGET_PREFIX: &str = "shellveil:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultBackendKind {
    #[cfg(windows)]
    WindowsCredentialManager,
    #[cfg(target_os = "macos")]
    MacOsKeychain,
    EncryptedFile,
}

/// Validate a secret key name before storing/reading from OS keyring or encrypted vault.
pub fn validate_secret_key(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed != key {
        bail!("secret key must be non-empty without leading or trailing whitespace");
    }
    if trimmed.len() > 128 {
        bail!("secret key exceeds 128 characters");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!(
            "secret key `{}` contains invalid characters (allowed: A-Z, a-z, 0-9, _, -, .)",
            key
        );
    }
    if trimmed.contains("..") {
        bail!("secret key `{}` must not contain `..`", key);
    }
    Ok(())
}

/// Resolve the active vault backend, honoring `SHELLVEIL_VAULT_BACKEND=file` on every OS
/// for deterministic CI testing and headless/container environments.
pub fn active_backend() -> VaultBackendKind {
    if let Ok(val) = std::env::var("SHELLVEIL_VAULT_BACKEND") {
        if val.trim().eq_ignore_ascii_case("file") {
            return VaultBackendKind::EncryptedFile;
        }
    }
    #[cfg(windows)]
    {
        VaultBackendKind::WindowsCredentialManager
    }
    #[cfg(target_os = "macos")]
    {
        VaultBackendKind::MacOsKeychain
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        VaultBackendKind::EncryptedFile
    }
}

pub fn backend_name() -> &'static str {
    match active_backend() {
        #[cfg(windows)]
        VaultBackendKind::WindowsCredentialManager => "windows-credential-manager",
        #[cfg(target_os = "macos")]
        VaultBackendKind::MacOsKeychain => "macos-keychain",
        VaultBackendKind::EncryptedFile => "encrypted-file-aes256gcm",
    }
}

pub fn set_secret(key: &str, value: &str) -> Result<()> {
    validate_secret_key(key)?;
    if value.is_empty() {
        bail!("secret value for `{}` must not be empty", key);
    }
    match active_backend() {
        #[cfg(windows)]
        VaultBackendKind::WindowsCredentialManager => win_set_secret(key, value),
        #[cfg(target_os = "macos")]
        VaultBackendKind::MacOsKeychain => macos_set_secret(key, value),
        VaultBackendKind::EncryptedFile => {
            FileVault::new(shellveil_home_dir()).set_secret(key, value)
        }
    }
}

pub fn get_secret(key: &str) -> Result<Option<Zeroizing<String>>> {
    validate_secret_key(key)?;
    match active_backend() {
        #[cfg(windows)]
        VaultBackendKind::WindowsCredentialManager => win_get_secret(key),
        #[cfg(target_os = "macos")]
        VaultBackendKind::MacOsKeychain => macos_get_secret(key),
        VaultBackendKind::EncryptedFile => FileVault::new(shellveil_home_dir()).get_secret(key),
    }
}

pub fn delete_secret(key: &str) -> Result<bool> {
    validate_secret_key(key)?;
    match active_backend() {
        #[cfg(windows)]
        VaultBackendKind::WindowsCredentialManager => win_delete_secret(key),
        #[cfg(target_os = "macos")]
        VaultBackendKind::MacOsKeychain => macos_delete_secret(key),
        VaultBackendKind::EncryptedFile => FileVault::new(shellveil_home_dir()).delete_secret(key),
    }
}

/// Return sorted secret key names ONLY (never secret values).
pub fn list_secrets() -> Result<Vec<String>> {
    match active_backend() {
        #[cfg(windows)]
        VaultBackendKind::WindowsCredentialManager => win_list_secrets(),
        #[cfg(target_os = "macos")]
        VaultBackendKind::MacOsKeychain => macos_list_secrets(),
        VaultBackendKind::EncryptedFile => FileVault::new(shellveil_home_dir()).list_secrets(),
    }
}

/// Overwrite a plaintext file (such as `.env`) with zeroes, flush to disk, and remove it.
pub fn shred_and_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to inspect {} before shredding", path.display()))?;
    let len = meta.len() as usize;
    if len > 0 {
        let mut f = OpenOptions::new()
            .write(true)
            .open(path)
            .with_context(|| format!("failed to open {} for shredding", path.display()))?;
        let zeros = vec![0u8; len.min(65536)];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            f.write_all(&zeros[..chunk])?;
            remaining -= chunk;
        }
        let _ = f.sync_all();
    }
    fs::remove_file(path)
        .with_context(|| format!("failed to delete {} after shredding", path.display()))?;
    Ok(())
}

/// Pure-Rust AES-256-GCM encrypted local vault (`~/.shellveil/vault.enc` + `vault.key` or `SHELLVEIL_VAULT_KEY`).
/// Zero C/D-Bus dependencies so static `x86_64-unknown-linux-musl` builds stay self-contained.
pub struct FileVault {
    home_dir: PathBuf,
    key_override: Option<Zeroizing<String>>,
}

impl FileVault {
    pub fn new(home_dir: PathBuf) -> Self {
        let key_override = std::env::var("SHELLVEIL_VAULT_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new);
        Self {
            home_dir,
            key_override,
        }
    }

    #[cfg(test)]
    pub fn with_key(home_dir: PathBuf, key: impl Into<String>) -> Self {
        Self {
            home_dir,
            key_override: Some(Zeroizing::new(key.into())),
        }
    }

    pub fn vault_path(&self) -> PathBuf {
        self.home_dir.join("vault.enc")
    }

    pub fn key_path(&self) -> PathBuf {
        self.home_dir.join("vault.key")
    }

    fn load_or_create_key(&self, create_if_missing: bool) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(env_key) = &self.key_override {
            return Ok(derive_key_bytes(env_key.as_str()));
        }

        let kp = self.key_path();
        if kp.exists() {
            let raw = Zeroizing::new(
                fs::read_to_string(&kp)
                    .with_context(|| format!("failed to read vault key {}", kp.display()))?,
            );
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("vault key file {} is empty", kp.display());
            }
            return Ok(derive_key_bytes(trimmed));
        }

        if !create_if_missing {
            bail!(
                "encrypted vault exists at {} but key file {} is missing (set SHELLVEIL_VAULT_KEY or restore vault.key)",
                self.vault_path().display(),
                kp.display()
            );
        }

        ensure_private_dir(&self.home_dir)?;
        let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(raw_key.as_mut())
            .map_err(|e| anyhow!("OS CSPRNG failure generating vault key: {}", e))?;

        let mut hex = Zeroizing::new(String::with_capacity(KEY_LEN * 2));
        for b in raw_key.iter() {
            use std::fmt::Write as _;
            let _ = write!(hex, "{:02x}", b);
        }

        write_private_bytes(&kp, hex.as_bytes())?;
        Ok(raw_key)
    }

    fn read_map(&self) -> Result<BTreeMap<String, Zeroizing<String>>> {
        let vp = self.vault_path();
        if !vp.exists() {
            return Ok(BTreeMap::new());
        }
        let blob = fs::read(&vp)
            .with_context(|| format!("failed to read encrypted vault {}", vp.display()))?;
        let key_bytes = self.load_or_create_key(false)?;
        let plaintext = decrypt_blob(&blob, &key_bytes)?;
        let mut raw_map: BTreeMap<String, String> =
            serde_json::from_slice(&plaintext).context("failed to decode decrypted vault JSON")?;
        let mut out = BTreeMap::new();
        for (k, mut v) in std::mem::take(&mut raw_map) {
            let wrapped = Zeroizing::new(v.clone());
            v.zeroize();
            out.insert(k, wrapped);
        }
        Ok(out)
    }

    fn write_map(&self, map: &BTreeMap<String, Zeroizing<String>>) -> Result<()> {
        ensure_private_dir(&self.home_dir)?;
        let key_bytes = self.load_or_create_key(true)?;
        let plain_ref: BTreeMap<&str, &str> =
            map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&plain_ref).context("failed to serialize vault payload")?,
        );
        let encrypted = encrypt_blob(&plaintext, &key_bytes)?;
        write_private_bytes(&self.vault_path(), &encrypted)?;
        Ok(())
    }

    pub fn set_secret(&self, key: &str, value: &str) -> Result<()> {
        validate_secret_key(key)?;
        let mut map = self.read_map()?;
        map.insert(key.to_string(), Zeroizing::new(value.to_string()));
        self.write_map(&map)
    }

    pub fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        validate_secret_key(key)?;
        let map = self.read_map()?;
        Ok(map.get(key).cloned())
    }

    pub fn delete_secret(&self, key: &str) -> Result<bool> {
        validate_secret_key(key)?;
        let mut map = self.read_map()?;
        let removed = map.remove(key).is_some();
        if removed {
            self.write_map(&map)?;
        }
        Ok(removed)
    }

    pub fn list_secrets(&self) -> Result<Vec<String>> {
        let map = self.read_map()?;
        Ok(map.keys().cloned().collect())
    }
}

fn derive_key_bytes(spec: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let trimmed = spec.trim();
    if trimmed.len() == KEY_LEN * 2 {
        if let Some(decoded) = decode_hex_32(trimmed) {
            return Zeroizing::new(decoded);
        }
    }
    if let Ok(bytes) = STANDARD.decode(trimmed) {
        if bytes.len() == KEY_LEN {
            let mut arr = [0u8; KEY_LEN];
            arr.copy_from_slice(&bytes);
            return Zeroizing::new(arr);
        }
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut arr = [0u8; KEY_LEN];
    arr.copy_from_slice(&digest);
    Zeroizing::new(arr)
}

fn decode_hex_32(s: &str) -> Option<[u8; KEY_LEN]> {
    if s.len() != KEY_LEN * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; KEY_LEN];
    for i in 0..KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encrypt_blob(plaintext: &[u8], key_bytes: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| anyhow!("failed to initialize AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| anyhow!("OS CSPRNG failure generating AES-GCM nonce: {}", e))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(nonce, Aad::from(VAULT_AAD), &mut *in_out)
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    let mut out = Vec::with_capacity(VAULT_MAGIC.len() + NONCE_LEN + in_out.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn decrypt_blob(blob: &[u8], key_bytes: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>> {
    let min_len = VAULT_MAGIC.len() + NONCE_LEN + AES_256_GCM.tag_len();
    if blob.len() < min_len {
        bail!("encrypted vault is corrupted or truncated");
    }
    if &blob[..VAULT_MAGIC.len()] != VAULT_MAGIC {
        bail!("encrypted vault has invalid format header");
    }
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[VAULT_MAGIC.len()..VAULT_MAGIC.len() + NONCE_LEN]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| anyhow!("failed to initialize AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let mut buf = Zeroizing::new(blob[VAULT_MAGIC.len() + NONCE_LEN..].to_vec());
    let plain_len = key
        .open_in_place(nonce, Aad::from(VAULT_AAD), &mut buf)
        .map_err(|_| {
            anyhow!("encrypted vault authentication failed (wrong key or tampered ciphertext)")
        })?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("failed to open {} for writing", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    let _ = f.sync_all();
    restrict_private_file(path);
    Ok(())
}

// ============================================================================
// Windows Credential Manager backend (pure windows-sys, zero C crates)
// ============================================================================

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn win_set_secret(key: &str, value: &str) -> Result<()> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let mut target_w = to_wide_null(&format!("{}{}", WIN_TARGET_PREFIX, key));
    let mut user_w = to_wide_null(SERVICE_NAME);
    let mut blob = Zeroizing::new(value.as_bytes().to_vec());
    let blob_len = u32::try_from(blob.len()).context("secret value too large for Win32 keyring")?;

    let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = target_w.as_mut_ptr();
    cred.CredentialBlobSize = blob_len;
    cred.CredentialBlob = blob.as_mut_ptr();
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = user_w.as_mut_ptr();

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        bail!(
            "Windows Credential Manager CredWriteW failed for `{}` (Win32 error {})",
            key,
            code
        );
    }
    Ok(())
}

#[cfg(windows)]
fn win_get_secret(key: &str) -> Result<Option<Zeroizing<String>>> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = to_wide_null(&format!("{}{}", WIN_TARGET_PREFIX, key));
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            return Ok(None);
        }
        bail!(
            "Windows Credential Manager CredReadW failed for `{}` (Win32 error {})",
            key,
            code
        );
    }
    if cred_ptr.is_null() {
        return Ok(None);
    }

    let result = unsafe {
        let cred = &*cred_ptr;
        if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            Ok(None)
        } else {
            let slice =
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            let mut copy = Zeroizing::new(slice.to_vec());
            let decoded = String::from_utf8(std::mem::take(&mut *copy))
                .context("credential value in Windows Credential Manager is not valid UTF-8")?;
            Ok(Some(Zeroizing::new(decoded)))
        }
    };
    unsafe {
        CredFree(cred_ptr as *const core::ffi::c_void);
    }
    result
}

#[cfg(windows)]
fn win_delete_secret(key: &str) -> Result<bool> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target_w = to_wide_null(&format!("{}{}", WIN_TARGET_PREFIX, key));
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            return Ok(false);
        }
        bail!(
            "Windows Credential Manager CredDeleteW failed for `{}` (Win32 error {})",
            key,
            code
        );
    }
    Ok(true)
}

#[cfg(windows)]
fn win_list_secrets() -> Result<Vec<String>> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{CredEnumerateW, CredFree, CREDENTIALW};

    let filter = to_wide_null(&format!("{}*", WIN_TARGET_PREFIX));
    let mut count: u32 = 0;
    let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();
    let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds_ptr) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            return Ok(Vec::new());
        }
        bail!(
            "Windows Credential Manager CredEnumerateW failed (Win32 error {})",
            code
        );
    }
    if creds_ptr.is_null() || count == 0 {
        return Ok(Vec::new());
    }

    let mut names = Vec::new();
    unsafe {
        let slice = std::slice::from_raw_parts(creds_ptr, count as usize);
        for &ptr in slice {
            if ptr.is_null() {
                continue;
            }
            let target_ptr = (*ptr).TargetName;
            if target_ptr.is_null() {
                continue;
            }
            let mut len = 0usize;
            while *target_ptr.add(len) != 0 {
                len += 1;
            }
            let raw = std::slice::from_raw_parts(target_ptr, len);
            let target_str = String::from_utf16_lossy(raw);
            if let Some(name) = target_str.strip_prefix(WIN_TARGET_PREFIX) {
                names.push(name.to_string());
            }
        }
        CredFree(creds_ptr as *const core::ffi::c_void);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

// ============================================================================
// macOS Keychain backend (native /usr/bin/security CLI, zero C crates)
// ============================================================================

#[cfg(target_os = "macos")]
fn macos_set_secret(key: &str, value: &str) -> Result<()> {
    use std::process::{Command, Stdio};

    let out = Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            SERVICE_NAME,
            "-a",
            key,
            "-w",
            value,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed to execute /usr/bin/security add-generic-password")?;

    if !out.status.success() {
        bail!(
            "macOS Keychain add-generic-password failed for `{}`: {}",
            key,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_get_secret(key: &str) -> Result<Option<Zeroizing<String>>> {
    use std::process::{Command, Stdio};

    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", SERVICE_NAME, "-a", key, "-w"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed to execute /usr/bin/security find-generic-password")?;

    if !out.status.success() {
        // Exit code 44 is errSecItemNotFound on macOS security CLI.
        if out.status.code() == Some(44) {
            return Ok(None);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("could not be found") {
            return Ok(None);
        }
        bail!(
            "macOS Keychain find-generic-password failed for `{}`: {}",
            key,
            err.trim()
        );
    }
    let raw =
        String::from_utf8(out.stdout).context("macOS Keychain returned non-UTF-8 secret value")?;
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
    Ok(Some(Zeroizing::new(trimmed)))
}

#[cfg(target_os = "macos")]
fn macos_delete_secret(key: &str) -> Result<bool> {
    use std::process::{Command, Stdio};

    let out = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", SERVICE_NAME, "-a", key])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed to execute /usr/bin/security delete-generic-password")?;

    if !out.status.success() {
        if out.status.code() == Some(44) {
            return Ok(false);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("could not be found") {
            return Ok(false);
        }
        bail!(
            "macOS Keychain delete-generic-password failed for `{}`: {}",
            key,
            err.trim()
        );
    }
    Ok(true)
}

#[cfg(target_os = "macos")]
fn macos_list_secrets() -> Result<Vec<String>> {
    use std::process::{Command, Stdio};

    let out = Command::new("/usr/bin/security")
        .args(["dump-keychain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed to execute /usr/bin/security dump-keychain")?;

    if !out.status.success() {
        bail!(
            "macOS Keychain dump-keychain failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let dump = String::from_utf8_lossy(&out.stdout);
    Ok(parse_macos_dump_keychain(&dump, SERVICE_NAME))
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_dump_keychain(dump: &str, service: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut cur_acct: Option<String> = None;
    let mut cur_svce: Option<String> = None;

    let flush = |acct: &mut Option<String>, svce: &mut Option<String>, out: &mut Vec<String>| {
        if svce.as_deref() == Some(service) {
            if let Some(a) = acct.take() {
                if !a.is_empty() {
                    out.push(a);
                }
            }
        }
        *acct = None;
        *svce = None;
    };

    for line in dump.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("keychain:") || trimmed.starts_with("class:") {
            if trimmed.starts_with("keychain:") {
                flush(&mut cur_acct, &mut cur_svce, &mut names);
            }
            continue;
        }
        if let Some(val) = extract_keychain_blob(trimmed, "\"acct\"") {
            cur_acct = Some(val);
        } else if let Some(val) = extract_keychain_blob(trimmed, "\"svce\"") {
            cur_svce = Some(val);
        }
    }
    flush(&mut cur_acct, &mut cur_svce, &mut names);
    names.sort();
    names.dedup();
    names
}

#[cfg(any(target_os = "macos", test))]
fn extract_keychain_blob(line: &str, attr: &str) -> Option<String> {
    if !line.starts_with(attr) {
        return None;
    }
    let eq = line.find('=')?;
    let val = line[eq + 1..].trim();
    let inner = val.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_home(label: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "shellveil_kv_{}_{}_{}",
            label,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypted_file_vault_roundtrip_list_and_delete() {
        let home = temp_home("roundtrip");
        let fv = FileVault::new(home.clone());

        assert!(fv.list_secrets().unwrap().is_empty());
        fv.set_secret("OPENAI_API_KEY", "sk-vault-secret-111")
            .unwrap();
        fv.set_secret("ANTHROPIC_API_KEY", "sk-ant-secret-222")
            .unwrap();

        assert!(fv.vault_path().exists());
        assert!(fv.key_path().exists());

        // Plaintext secret MUST NOT appear anywhere inside encrypted vault.enc
        let raw_enc = fs::read(fv.vault_path()).unwrap();
        assert!(!raw_enc.windows(16).any(|w| w == b"sk-vault-secret-"));
        assert!(!raw_enc.windows(14).any(|w| w == b"sk-ant-secret-"));

        let got = fv.get_secret("OPENAI_API_KEY").unwrap().unwrap();
        assert_eq!(got.as_str(), "sk-vault-secret-111");
        assert!(fv.get_secret("MISSING_KEY").unwrap().is_none());

        let names = fv.list_secrets().unwrap();
        assert_eq!(
            names,
            vec![
                "ANTHROPIC_API_KEY".to_string(),
                "OPENAI_API_KEY".to_string()
            ]
        );

        assert!(fv.delete_secret("OPENAI_API_KEY").unwrap());
        assert!(!fv.delete_secret("OPENAI_API_KEY").unwrap());
        assert!(fv.get_secret("OPENAI_API_KEY").unwrap().is_none());
        assert_eq!(
            fv.list_secrets().unwrap(),
            vec!["ANTHROPIC_API_KEY".to_string()]
        );

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn encrypted_file_vault_rejects_tampering_and_wrong_key() {
        let home = temp_home("tamper");
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let fv = FileVault::with_key(home.clone(), hex_key);
        fv.set_secret("STRIPE_KEY", "sk_live_tamper_test_999")
            .unwrap();

        // Wrong key must fail authentication
        let wrong = FileVault::with_key(
            home.clone(),
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        );
        assert!(wrong.get_secret("STRIPE_KEY").is_err());

        // Flipping a ciphertext/tag byte must fail GCM authentication
        let mut bytes = fs::read(fv.vault_path()).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(fv.vault_path(), &bytes).unwrap();
        assert!(fv.get_secret("STRIPE_KEY").is_err());

        // Truncated file must also fail
        fs::write(fv.vault_path(), b"SVV1short").unwrap();
        assert!(fv.get_secret("STRIPE_KEY").is_err());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn key_validation_blocks_unsafe_names() {
        assert!(validate_secret_key("OPENAI_API_KEY").is_ok());
        assert!(validate_secret_key("my-service.token_1").is_ok());
        assert!(validate_secret_key("").is_err());
        assert!(validate_secret_key(" BAD").is_err());
        assert!(validate_secret_key("../escape").is_err());
        assert!(validate_secret_key("key:with:colon").is_err());
        assert!(validate_secret_key("key\nnewline").is_err());
    }

    #[test]
    fn macos_dump_keychain_parser_extracts_only_shellveil_keys() {
        let sample = r#"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="OPENAI_API_KEY"
    "svce"<blob>="shellveil"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="OTHER_APP_KEY"
    "svce"<blob>="other-app"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="ANTHROPIC_API_KEY"
    "svce"<blob>="shellveil"
"#;
        let keys = parse_macos_dump_keychain(sample, "shellveil");
        assert_eq!(
            keys,
            vec![
                "ANTHROPIC_API_KEY".to_string(),
                "OPENAI_API_KEY".to_string()
            ]
        );
    }

    #[test]
    fn shred_and_delete_file_removes_plaintext() {
        let home = temp_home("shred");
        let p = home.join(".env");
        fs::write(&p, "SECRET=super-secret-value\n").unwrap();
        assert!(p.exists());
        shred_and_delete_file(&p).unwrap();
        assert!(!p.exists());
        let _ = fs::remove_dir_all(&home);
    }
}
