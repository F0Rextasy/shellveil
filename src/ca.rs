use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

use crate::audit::{ensure_private_dir, restrict_private_file};
use crate::trust::shellveil_home_dir;

pub struct LocalCa {
    ca_cert_path: PathBuf,
    ca_cert_der: Vec<u8>,
    ca_cert: Certificate,
    ca_key: KeyPair,
    cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl LocalCa {
    pub fn default_dir() -> PathBuf {
        shellveil_home_dir()
    }

    pub fn load_or_create_default() -> Result<Self> {
        Self::load_or_create(&Self::default_dir())
    }

    pub fn load_or_create(dir: &Path) -> Result<Self> {
        ensure_private_dir(dir)?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("failed to read CA cert {}", cert_path.display()))?;
            let key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read CA key {}", key_path.display()))?;
            restrict_private_file(&key_path);

            let ca_key =
                KeyPair::from_pem(&key_pem).context("failed to parse local CA private key PEM")?;
            let ca_cert = default_ca_params()
                .self_signed(&ca_key)
                .context("failed to reconstruct local CA issuer")?;

            let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
            let ca_cert_der = rustls_pemfile::certs(&mut reader)
                .next()
                .transpose()
                .context("failed to decode CA cert DER from PEM")?
                .map(|c| c.to_vec())
                .unwrap_or_else(|| ca_cert.der().to_vec());

            return Ok(Self {
                ca_cert_path: cert_path,
                ca_cert_der,
                ca_cert,
                ca_key,
                cache: RwLock::new(HashMap::new()),
            });
        }

        let params = default_ca_params();

        let ca_key = KeyPair::generate().context("failed to generate local CA keypair")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to self-sign local CA certificate")?;

        let cert_pem = ca_cert.pem();
        let key_pem = ca_key.serialize_pem();
        let ca_cert_der = ca_cert.der().to_vec();

        fs::write(&cert_path, cert_pem)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        fs::write(&key_path, key_pem)
            .with_context(|| format!("failed to write {}", key_path.display()))?;
        restrict_private_file(&key_path);

        Ok(Self {
            ca_cert_path: cert_path,
            ca_cert_der,
            ca_cert,
            ca_key,
            cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.ca_cert_der.clone())
    }

    /// Mint (or return cached) TLS `ServerConfig` for `host` (DNS name or IP literal).
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.to_ascii_lowercase();
        if let Ok(guard) = self.cache.read() {
            if let Some(cfg) = guard.get(&key) {
                return Ok(Arc::clone(cfg));
            }
        }

        let mut leaf_params = CertificateParams::new(vec![key.clone()])
            .with_context(|| format!("failed to create leaf cert params for `{}`", key))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, key.clone());
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_key = KeyPair::generate().context("failed to generate leaf keypair")?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for `{}`", key))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            self.cert_der(),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .context("failed to configure TLS versions")?
                .with_no_client_auth()
                .with_single_cert(cert_chain, priv_key)
                .context("failed to build leaf rustls ServerConfig")?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(cfg);
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&arc));
        }
        Ok(arc)
    }
}

fn default_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, "shellveil Local MITM CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "shellveil");
    params
}

/// Write a CA bundle PEM containing system root CAs (when available) plus our local MITM CA.
pub fn write_combined_bundle(ca_pem_path: &Path, bundle_path: &Path) -> Result<()> {
    if let Some(parent) = bundle_path.parent() {
        ensure_private_dir(parent)?;
    }
    let ca_pem = fs::read_to_string(ca_pem_path)
        .with_context(|| format!("failed to read {}", ca_pem_path.display()))?;

    let mut combined = String::new();
    for sys_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(sys_pem) = fs::read_to_string(sys_path) {
            combined.push_str(&sys_pem);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            break;
        }
    }
    combined.push_str(&ca_pem);
    fs::write(bundle_path, combined)
        .with_context(|| format!("failed to write CA bundle {}", bundle_path.display()))?;
    Ok(())
}
