use crate::config::{bytes_to_hex, strip_host_port, SslCertConfig};
use anyhow::{anyhow, Result};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::rustls::crypto::ring::sign::any_supported_type;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use x509_parser::prelude::*;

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

#[derive(Debug, Clone, Default)]
pub struct ParsedCertMetadata {
    pub domains: Vec<String>,
    pub issuer: String,
    pub key_algorithm: String,
    pub expires_at: Option<String>,
    pub fingerprint_sha256: String,
}

/// Extract real X.509 metadata (SAN domains, issuer, RSA/ECDSA algorithm, expiry, SHA-256 fingerprint) from PEM.
pub fn inspect_cert_pem(cert_pem: &str) -> Result<ParsedCertMetadata> {
    let mut slice = cert_pem.as_bytes();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut slice)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("no certificate found in PEM"))?;

    let mut hasher = Sha256::new();
    hasher.update(leaf.as_ref());
    let fingerprint_sha256 = bytes_to_hex(&hasher.finalize());

    let (_, x509) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| anyhow!("invalid X.509 DER certificate: {e}"))?;

    let mut domains = Vec::new();
    if let Ok(Some(san)) = x509.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                let d = strip_host_port(dns);
                if !d.is_empty() && !domains.contains(&d) {
                    domains.push(d);
                }
            }
        }
    }
    if domains.is_empty() {
        for cn in x509.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                let d = strip_host_port(s);
                if !d.is_empty() && !domains.contains(&d) {
                    domains.push(d);
                }
            }
        }
    }

    let issuer = x509
        .issuer()
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok())
        .or_else(|| {
            x509.issuer()
                .iter_common_name()
                .next()
                .and_then(|a| a.as_str().ok())
        })
        .unwrap_or("Unknown")
        .to_string();

    let spki = x509.public_key();
    let oid_str = spki.algorithm.algorithm.to_id_string();
    let key_algorithm = match oid_str.as_str() {
        "1.2.840.113549.1.1.1" => {
            let bits = spki
                .parsed()
                .ok()
                .map(|pk| pk.key_size())
                .unwrap_or(2048);
            format!("RSA {bits}")
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| match o.to_id_string().as_str() {
                    "1.2.840.10045.3.1.7" => "P-256",
                    "1.3.132.0.34" => "P-384",
                    "1.3.132.0.35" => "P-521",
                    _ => "EC",
                })
                .unwrap_or("P-256");
            format!("ECDSA {curve}")
        }
        "1.3.101.112" => "Ed25519".to_string(),
        other => format!("OID {other}"),
    };

    let not_after_ts = x509.validity().not_after.timestamp();
    let expires_at = chrono::DateTime::from_timestamp(not_after_ts, 0).map(|dt| dt.to_rfc3339());

    Ok(ParsedCertMetadata {
        domains,
        issuer,
        key_algorithm,
        expires_at,
        fingerprint_sha256,
    })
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

/// Generate a pure-Rust private key pair (`"ECDSA"` P-256 or `"RSA"` 2048) as `rcgen::KeyPair`.
pub fn generate_key_pair_for_alg(alg: &str) -> Result<(rcgen::KeyPair, String)> {
    if alg.to_ascii_uppercase().contains("RSA") {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rsa::rand_core::OsRng;
        let rsa_key = rsa::RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| anyhow!("RSA-2048 key generation failed: {e}"))?;
        let pem = rsa_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|e| anyhow!("RSA PKCS#8 PEM encoding failed: {e}"))?;
        let kp = rcgen::KeyPair::from_pem(&pem)
            .map_err(|e| anyhow!("rcgen RSA key load failed: {e}"))?;
        Ok((kp, "RSA 2048".to_string()))
    } else {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("ECDSA P-256 key generation failed: {e}"))?;
        Ok((kp, "ECDSA P-256".to_string()))
    }
}

/// Generate a pure-Rust self-signed X.509 certificate for one or more SAN domains (ECDSA P-256 or RSA 2048).
pub fn generate_self_signed_cert(
    certs_dir: &str,
    name: &str,
    domains: &[String],
) -> Result<SslCertConfig> {
    generate_self_signed_cert_with_alg(certs_dir, name, domains, "ECDSA")
}

pub fn generate_self_signed_cert_with_alg(
    certs_dir: &str,
    name: &str,
    domains: &[String],
    key_algorithm: &str,
) -> Result<SslCertConfig> {
    let clean_domains: Vec<String> = domains
        .iter()
        .map(|d| strip_host_port(d))
        .filter(|d| !d.is_empty())
        .collect();
    if clean_domains.is_empty() {
        return Err(anyhow!("at least one hostname is required"));
    }

    let (kp, _alg_label) = generate_key_pair_for_alg(key_algorithm)?;
    let params = rcgen::CertificateParams::new(clean_domains.clone())
        .map_err(|e| anyhow!("invalid cert SAN domains: {e}"))?;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| anyhow!("failed to sign self-signed cert: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = kp.serialize_pem();

    save_cert_files(
        certs_dir,
        None,
        name,
        clean_domains,
        &cert_pem,
        &key_pem,
        true,
        "self_signed",
    )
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
    save_cert_files(
        certs_dir,
        None,
        name,
        clean_domains,
        cert_pem,
        key_pem,
        false,
        "upload",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_cert_files(
    certs_dir: &str,
    existing_id: Option<&str>,
    name: &str,
    domains: Vec<String>,
    cert_pem: &str,
    key_pem: &str,
    self_signed: bool,
    source: &str,
) -> Result<SslCertConfig> {
    let dir = Path::new(certs_dir);
    std::fs::create_dir_all(dir)?;

    let id = existing_id
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("cert-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]));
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

    let meta = inspect_cert_pem(cert_pem).unwrap_or_default();
    let final_domains = if domains.is_empty() {
        meta.domains
    } else {
        domains
    };
    let now = chrono::Utc::now();

    Ok(SslCertConfig {
        id,
        name: if name.trim().is_empty() {
            final_domains
                .first()
                .cloned()
                .unwrap_or_else(|| "certificate".to_string())
        } else {
            name.trim().to_string()
        },
        domains: final_domains,
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        self_signed,
        source: source.to_string(),
        key_algorithm: meta.key_algorithm,
        issuer: meta.issuer,
        fingerprint_sha256: meta.fingerprint_sha256,
        acme_directory: None,
        acme_email: None,
        challenge_type: None,
        dns_provider_id: None,
        auto_renew: false,
        last_renew_error: None,
        created_at: now.to_rfc3339(),
        expires_at: meta.expires_at,
    })
}
