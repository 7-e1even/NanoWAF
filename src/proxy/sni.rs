use crate::config::{strip_host_port, SslCertConfig};
use anyhow::{anyhow, Result};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::rustls::crypto::ring::sign::any_supported_type;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;

#[derive(Default)]
struct CertStoreInner {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
    default_key: Option<Arc<CertifiedKey>>,
}

/// Hot-reloadable multi-domain SNI certificate resolver for rustls.
#[derive(Debug, Default)]
pub struct DynamicCertResolver {
    inner: RwLock<CertStoreInner>,
}

impl std::fmt::Debug for CertStoreInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStoreInner")
            .field("exact_count", &self.exact.len())
            .field("wildcard_count", &self.wildcards.len())
            .field("has_default", &self.default_key.is_some())
            .finish()
    }
}

impl DynamicCertResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn has_any_cert(&self) -> bool {
        let g = self.inner.read();
        g.default_key.is_some() || !g.exact.is_empty() || !g.wildcards.is_empty()
    }

    pub fn reload_from_config(
        &self,
        default_cert_path: Option<&str>,
        default_key_path: Option<&str>,
        certs: &[SslCertConfig],
    ) -> Result<usize> {
        let mut next = CertStoreInner::default();
        let mut loaded = 0usize;

        if let (Some(cp), Some(kp)) = (default_cert_path, default_key_path) {
            if !cp.trim().is_empty() && !kp.trim().is_empty() {
                let ck = load_certified_key(cp, kp)?;
                next.default_key = Some(ck);
                loaded += 1;
            }
        }

        for c in certs {
            if c.cert_path.trim().is_empty() || c.key_path.trim().is_empty() {
                continue;
            }
            if !Path::new(&c.cert_path).exists() || !Path::new(&c.key_path).exists() {
                continue;
            }
            let Ok(ck) = load_certified_key(&c.cert_path, &c.key_path) else {
                continue;
            };
            if next.default_key.is_none() {
                next.default_key = Some(Arc::clone(&ck));
            }
            for dom in &c.domains {
                let d = strip_host_port(dom);
                if d.is_empty() || d == "*" {
                    next.default_key = Some(Arc::clone(&ck));
                } else if let Some(suffix) = d.strip_prefix("*.") {
                    next.wildcards.push((suffix.to_string(), Arc::clone(&ck)));
                } else {
                    next.exact.insert(d, Arc::clone(&ck));
                }
            }
            loaded += 1;
        }

        *self.inner.write() = next;
        Ok(loaded)
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let g = self.inner.read();
        if let Some(sni) = client_hello.server_name() {
            let host = strip_host_port(sni);
            if let Some(ck) = g.exact.get(&host) {
                return Some(Arc::clone(ck));
            }
            for (suffix, ck) in &g.wildcards {
                if host.ends_with(suffix.as_str())
                    && host.len() > suffix.len()
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                {
                    return Some(Arc::clone(ck));
                }
            }
        }
        g.default_key.as_ref().map(Arc::clone)
    }
}

pub fn load_certified_key(cert_path: &str, key_path: &str) -> Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("certificate file `{cert_path}` contains no PEM certs"));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    let signing_key = any_supported_type(&key)
        .map_err(|e| anyhow!("unsupported private key in `{key_path}`: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

pub fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> Result<()> {
    let mut cert_slice = cert_pem.as_bytes();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_slice)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("invalid certificate PEM: no certificate block found"));
    }
    let mut key_slice = key_pem.as_bytes();
    let key = PrivateKeyDer::from_pem_reader(&mut key_slice)
        .map_err(|e| anyhow!("invalid private key PEM: {e}"))?;
    any_supported_type(&key).map_err(|e| anyhow!("unsupported private key algorithm: {e}"))?;
    Ok(())
}

/// Generate a pure-Rust self-signed X.509 certificate for one or more SAN domains (SafeLine parity).
pub fn generate_self_signed_cert(
    certs_dir: &str,
    name: &str,
    domains: &[String],
) -> Result<SslCertConfig> {
    let clean_domains: Vec<String> = domains
        .iter()
        .map(|d| strip_host_port(d))
        .filter(|d| !d.is_empty())
        .collect();
    if clean_domains.is_empty() {
        return Err(anyhow!("at least one hostname is required"));
    }

    let cert = rcgen::generate_simple_self_signed(clean_domains.clone())
        .map_err(|e| anyhow!("failed to generate self-signed certificate: {e}"))?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();

    save_cert_files(certs_dir, name, clean_domains, &cert_pem, &key_pem, true)
}

/// Validate and store an uploaded PEM cert/key pair cleanly with 0600 private key permissions.
pub fn save_uploaded_cert(
    certs_dir: &str,
    name: &str,
    domains: Vec<String>,
    cert_pem: &str,
    key_pem: &str,
) -> Result<SslCertConfig> {
    validate_pem_pair(cert_pem, key_pem)?;
    let clean_domains: Vec<String> = domains
        .into_iter()
        .map(|d| strip_host_port(&d))
        .filter(|d| !d.is_empty())
        .collect();
    save_cert_files(certs_dir, name, clean_domains, cert_pem, key_pem, false)
}

fn save_cert_files(
    certs_dir: &str,
    name: &str,
    domains: Vec<String>,
    cert_pem: &str,
    key_pem: &str,
    self_signed: bool,
) -> Result<SslCertConfig> {
    let dir = Path::new(certs_dir);
    std::fs::create_dir_all(dir)?;

    let id = format!("cert-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let cert_path = dir.join(format!("{id}.crt"));
    let key_path = dir.join(format!("{id}.key"));

    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    let now = chrono::Utc::now();
    let expires = if self_signed {
        Some((now + chrono::Duration::days(3650)).to_rfc3339())
    } else {
        None
    };

    Ok(SslCertConfig {
        id,
        name: if name.trim().is_empty() {
            domains
                .first()
                .cloned()
                .unwrap_or_else(|| "certificate".to_string())
        } else {
            name.trim().to_string()
        },
        domains,
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        self_signed,
        created_at: now.to_rfc3339(),
        expires_at: expires,
    })
}
