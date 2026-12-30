//! Pure-Rust RFC 8555 ACME v2 Certificate Automation (HTTP-01 & DNS-01 Wildcard).
//!
//! Features:
//! - Full ACME v2 JWS (ES256 via `ring`) state machine: directory, nonce, account, order, authz, finalize, cert download
//! - Supports Let's Encrypt Production/Staging and any custom RFC 8555 ACME directory (ZeroSSL, Pebble)
//! - HTTP-01 challenge responder served natively at `/.well-known/acme-challenge/{token}` before all WAF/HTTPS gates
//! - DNS-01 wildcard issuance & renewal with native Cloudflare, Alibaba Cloud DNS (Alidns), and Tencent Cloud DNSPod providers
//! - Choice of ECDSA P-256 or RSA 2048 keys, plus private-key reuse during renewal for stable public key fingerprints
//! - Automatic background renewal scheduler (renews certs <= 30 days before expiry without altering site forwarding rules)

use crate::alerts::AlertMessage;
use crate::config::{bytes_to_hex, strip_host_port, DnsProviderConfig, SslCertConfig};
use crate::pipeline::NanoWafCore;
use crate::proxy::sni::{generate_key_pair_for_alg, save_cert_files};
use anyhow::{anyhow, Result};
use base64::Engine;
use chrono::Utc;
use dashmap::DashMap;
use http::{HeaderMap, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

pub const LETS_ENCRYPT_PROD: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// In-memory HTTP-01 challenge table (`token -> key_authorization`).
#[derive(Default)]
pub struct AcmeChallengeStore {
    tokens: DashMap<String, String>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_auth: String) {
        self.tokens.insert(token, key_auth);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.get(token).map(|v| v.clone())
    }

    pub fn remove(&self, token: &str) {
        self.tokens.remove(token);
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeOrderRequest {
    #[serde(default)]
    pub name: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub email: String,
    /// "http-01" | "dns-01"
    #[serde(default = "default_http01")]
    pub challenge_type: String,
    #[serde(default)]
    pub dns_provider_id: Option<String>,
    /// "ECDSA" | "RSA"
    #[serde(default = "default_ecdsa")]
    pub key_algorithm: String,
    #[serde(default)]
    pub directory_url: Option<String>,
    #[serde(default = "default_true")]
    pub auto_renew: bool,
}

fn default_http01() -> String {
    "http-01".to_string()
}

fn default_ecdsa() -> String {
    "ECDSA".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Compute RFC 8555 DNS-01 TXT record value: `BASE64URL(SHA256(key_authorization))`.
pub fn dns01_txt_value(key_authorization: &str) -> String {
    let mut h = Sha256::new();
    h.update(key_authorization.as_bytes());
    b64url(&h.finalize())
}

/// Compute JWK thumbprint (RFC 7638) for an ES256 P-256 public key.
fn jwk_and_thumbprint(kp: &EcdsaKeyPair) -> Result<(Value, String)> {
    let pub_bytes = kp.public_key().as_ref();
    // Uncompressed SEC1 EC point: 0x04 || X (32B) || Y (32B)
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(anyhow!("unexpected P-256 public key encoding"));
    }
    let x = b64url(&pub_bytes[1..33]);
    let y = b64url(&pub_bytes[33..65]);
    // Canonical RFC 7638 lexicographical order: crv, kty, x, y
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    let thumb = b64url(&h.finalize());
    let jwk = json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    });
    Ok((jwk, thumb))
}

fn sign_jws(
    kp: &EcdsaKeyPair,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    jwk: Option<&Value>,
    payload: Option<&Value>,
) -> Result<String> {
    let mut protected = json!({
        "alg": "ES256",
        "nonce": nonce,
        "url": url,
    });
    if let Some(k) = kid {
        protected["kid"] = json!(k);
    } else if let Some(j) = jwk {
        protected["jwk"] = j.clone();
    }
    let protected_b64 = b64url(protected.to_string().as_bytes());
    let payload_b64 = match payload {
        Some(v) => b64url(v.to_string().as_bytes()),
        None => String::new(), // POST-as-GET
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let sig = kp
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| anyhow!("ES256 JWS signing failed"))?;
    let sig_b64 = b64url(sig.as_ref());
    Ok(json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    })
    .to_string())
}

fn load_or_create_account_key(certs_dir: &str) -> Result<EcdsaKeyPair> {
    let dir = Path::new(certs_dir);
    std::fs::create_dir_all(dir)?;
    let key_file = dir.join(".acme-account-p256.pk8");
    let rng = SystemRandom::new();
    if key_file.exists() {
        let pkcs8 = std::fs::read(&key_file)?;
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng) {
            return Ok(kp);
        }
    }
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| anyhow!("failed to generate ACME account key"))?;
    std::fs::write(&key_file, doc.as_ref())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600));
    }
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
        .map_err(|_| anyhow!("failed to load generated ACME account key"))
}

/// Issue a new certificate or renew an existing certificate via ACME v2 (HTTP-01 or DNS-01).
/// When `existing_cert` is provided, its private key is reused to preserve public key fingerprint stability.
pub async fn issue_or_renew_acme_cert(
    core: &Arc<NanoWafCore>,
    req: &AcmeOrderRequest,
    existing_cert: Option<&SslCertConfig>,
) -> Result<SslCertConfig> {
    let clean_domains: Vec<String> = req
        .domains
        .iter()
        .map(|d| strip_host_port(d))
        .filter(|d| !d.is_empty())
        .collect();
    if clean_domains.is_empty() {
        return Err(anyhow!("at least one domain is required for ACME issuance"));
    }

    let is_dns01 = req.challenge_type.eq_ignore_ascii_case("dns-01");
    if clean_domains.iter().any(|d| d.starts_with("*.")) && !is_dns01 {
        return Err(anyhow!(
            "wildcard domains (`*.example.com`) require DNS-01 validation"
        ));
    }

    let dns_provider: Option<DnsProviderConfig> = if is_dns01 {
        let pid = req
            .dns_provider_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("DNS-01 validation requires selecting a DNS Provider"))?;
        let found = core
            .get_config()
            .dns_providers
            .into_iter()
            .find(|p| p.id == pid)
            .ok_or_else(|| anyhow!("DNS provider `{pid}` not found"))?;
        Some(found)
    } else {
        None
    };

    let certs_dir = core.get_config().server.certs_dir;
    let dir_url = req
        .directory_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(LETS_ENCRYPT_PROD)
        .to_string();

    let acct_kp = load_or_create_account_key(&certs_dir)?;
    let (jwk, thumbprint) = jwk_and_thumbprint(&acct_kp)?;

    // 1. Fetch ACME directory
    let (dir_st, _, dir_body) = http_request_simple(Method::GET, &dir_url, &[], None).await?;
    if !(200..300).contains(&dir_st) {
        return Err(anyhow!("ACME directory returned HTTP {dir_st}: {dir_body}"));
    }
    let directory: AcmeDirectory = serde_json::from_str(&dir_body)
        .map_err(|e| anyhow!("invalid ACME directory JSON: {e}"))?;

    // 2. Fetch initial Replay-Nonce
    let (_, nonce_hdrs, _) =
        http_request_simple(Method::HEAD, &directory.new_nonce, &[], None).await?;
    let mut nonce = extract_replay_nonce(&nonce_hdrs)
        .ok_or_else(|| anyhow!("ACME newNonce missing Replay-Nonce header"))?;

    // 3. Register / lookup account
    let contact = if req.email.trim().is_empty() {
        Vec::<String>::new()
    } else {
        vec![format!("mailto:{}", req.email.trim())]
    };
    let acct_payload = json!({
        "termsOfServiceAgreed": true,
        "contact": contact,
    });
    let jws_acct = sign_jws(
        &acct_kp,
        &directory.new_account,
        &nonce,
        None,
        Some(&jwk),
        Some(&acct_payload),
    )?;
    let (acct_st, acct_hdrs, acct_body) = http_request_simple(
        Method::POST,
        &directory.new_account,
        &[("Content-Type", "application/jose+json")],
        Some(jws_acct),
    )
    .await?;
    if let Some(n) = extract_replay_nonce(&acct_hdrs) {
        nonce = n;
    }
    if !(200..300).contains(&acct_st) {
        return Err(anyhow!("ACME newAccount failed (HTTP {acct_st}): {acct_body}"));
    }
    let kid = acct_hdrs
        .get("location")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("ACME newAccount missing Location (kid) header"))?
        .to_string();

    // 4. Create new order
    let identifiers: Vec<Value> = clean_domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    let order_payload = json!({ "identifiers": identifiers });
    let jws_order = sign_jws(
        &acct_kp,
        &directory.new_order,
        &nonce,
        Some(&kid),
        None,
        Some(&order_payload),
    )?;
    let (ord_st, ord_hdrs, ord_body) = http_request_simple(
        Method::POST,
        &directory.new_order,
        &[("Content-Type", "application/jose+json")],
        Some(jws_order),
    )
    .await?;
    if let Some(n) = extract_replay_nonce(&ord_hdrs) {
        nonce = n;
    }
    if !(200..300).contains(&ord_st) {
        return Err(anyhow!("ACME newOrder failed (HTTP {ord_st}): {ord_body}"));
    }
    let order_url = ord_hdrs
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let order_val: Value = serde_json::from_str(&ord_body)?;
    let finalize_url = order_val["finalize"]
        .as_str()
        .ok_or_else(|| anyhow!("ACME order missing finalize URL"))?
        .to_string();
    let authz_urls: Vec<String> = order_val["authorizations"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    // Track placed HTTP-01 tokens & DNS-01 records for guaranteed cleanup
    let mut http01_cleanup: Vec<String> = Vec::new();
    let mut dns01_cleanup: Vec<(DnsProviderConfig, String, String)> = Vec::new();

    // 5. Process each authorization
    let want_type = if is_dns01 { "dns-01" } else { "http-01" };
    let auth_res: Result<()> = async {
        for authz_url in &authz_urls {
            let jws_get = sign_jws(&acct_kp, authz_url, &nonce, Some(&kid), None, None)?;
            let (ast, ahdrs, abody) = http_request_simple(
                Method::POST,
                authz_url,
                &[("Content-Type", "application/jose+json")],
                Some(jws_get),
            )
            .await?;
            if let Some(n) = extract_replay_nonce(&ahdrs) {
                nonce = n;
            }
            if !(200..300).contains(&ast) {
                return Err(anyhow!("ACME authz fetch failed (HTTP {ast}): {abody}"));
            }
            let authz: Value = serde_json::from_str(&abody)?;
            if authz["status"].as_str() == Some("valid") {
                continue;
            }
            let domain = authz["identifier"]["value"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let chal = authz["challenges"]
                .as_array()
                .and_then(|arr| arr.iter().find(|c| c["type"].as_str() == Some(want_type)))
                .ok_or_else(|| anyhow!("ACME authz for `{domain}` missing `{want_type}` challenge"))?;
            let chal_url = chal["url"]
                .as_str()
                .ok_or_else(|| anyhow!("challenge missing url"))?
                .to_string();
            let token = chal["token"]
                .as_str()
                .ok_or_else(|| anyhow!("challenge missing token"))?
                .to_string();
            let key_auth = format!("{token}.{thumbprint}");

            if is_dns01 {
                let prov = dns_provider.as_ref().unwrap();
                let txt_val = dns01_txt_value(&key_auth);
                let rec_id = create_dns01_txt_record(prov, &domain, &txt_val).await?;
                dns01_cleanup.push((prov.clone(), domain.clone(), rec_id));
                // Allow brief DNS propagation before notifying ACME CA
                tokio::time::sleep(Duration::from_secs(3)).await;
            } else {
                core.acme_challenges.insert(token.clone(), key_auth);
                http01_cleanup.push(token.clone());
            }

            // Trigger challenge validation
            let jws_trig = sign_jws(
                &acct_kp,
                &chal_url,
                &nonce,
                Some(&kid),
                None,
                Some(&json!({})),
            )?;
            let (cst, chdrs, cbody) = http_request_simple(
                Method::POST,
                &chal_url,
                &[("Content-Type", "application/jose+json")],
                Some(jws_trig),
            )
            .await?;
            if let Some(n) = extract_replay_nonce(&chdrs) {
                nonce = n;
            }
            if !(200..300).contains(&cst) {
                return Err(anyhow!("ACME challenge trigger failed (HTTP {cst}): {cbody}"));
            }

            // Poll authz until valid or invalid (up to 30 attempts)
            let mut valid = false;
            for _ in 0..30 {
                let jws_poll = sign_jws(&acct_kp, authz_url, &nonce, Some(&kid), None, None)?;
                let (pst, phdrs, pbody) = http_request_simple(
                    Method::POST,
                    authz_url,
                    &[("Content-Type", "application/jose+json")],
                    Some(jws_poll),
                )
                .await?;
                if let Some(n) = extract_replay_nonce(&phdrs) {
                    nonce = n;
                }
                if (200..300).contains(&pst) {
                    let pv: Value = serde_json::from_str(&pbody).unwrap_or_default();
                    match pv["status"].as_str() {
                        Some("valid") => {
                            valid = true;
                            break;
                        }
                        Some("invalid") => {
                            return Err(anyhow!("ACME authorization invalid for `{domain}`: {pbody}"));
                        }
                        _ => {}
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if !valid {
                return Err(anyhow!("ACME authorization timed out for `{domain}`"));
            }
        }
        Ok(())
    }
    .await;

    // Always clean up HTTP-01 tokens & DNS-01 TXT records
    for tok in http01_cleanup {
        core.acme_challenges.remove(&tok);
    }
    for (prov, dom, rec_id) in dns01_cleanup {
        if let Err(e) = delete_dns01_txt_record(&prov, &dom, &rec_id).await {
            warn!("Failed to clean up DNS-01 TXT record `{rec_id}` for `{dom}`: {e}");
        }
    }
    auth_res?;

    // 6. Generate or reuse domain private key (fingerprint stability on renewal!) and build DER CSR
    let domain_kp = if let Some(prev) = existing_cert {
        if !prev.key_path.is_empty() && Path::new(&prev.key_path).exists() {
            let existing_key_pem = std::fs::read_to_string(&prev.key_path)?;
            rcgen::KeyPair::from_pem(&existing_key_pem)
                .unwrap_or_else(|_| generate_key_pair_for_alg(&req.key_algorithm).unwrap().0)
        } else {
            generate_key_pair_for_alg(&req.key_algorithm)?.0
        }
    } else {
        generate_key_pair_for_alg(&req.key_algorithm)?.0
    };
    let csr_params = rcgen::CertificateParams::new(clean_domains.clone())
        .map_err(|e| anyhow!("invalid CSR domains: {e}"))?;
    let csr = csr_params
        .serialize_request(&domain_kp)
        .map_err(|e| anyhow!("CSR generation failed: {e}"))?;
    let csr_b64 = b64url(csr.der());

    let jws_fin = sign_jws(
        &acct_kp,
        &finalize_url,
        &nonce,
        Some(&kid),
        None,
        Some(&json!({ "csr": csr_b64 })),
    )?;
    let (fst, fhdrs, fbody) = http_request_simple(
        Method::POST,
        &finalize_url,
        &[("Content-Type", "application/jose+json")],
        Some(jws_fin),
    )
    .await?;
    if let Some(n) = extract_replay_nonce(&fhdrs) {
        nonce = n;
    }
    if !(200..300).contains(&fst) {
        return Err(anyhow!("ACME finalize failed (HTTP {fst}): {fbody}"));
    }

    let mut fin_val: Value = serde_json::from_str(&fbody)?;
    let mut cert_url = fin_val["certificate"].as_str().map(|s| s.to_string());
    if cert_url.is_none() {
        if let Some(ref ourl) = order_url {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let jws_o = sign_jws(&acct_kp, ourl, &nonce, Some(&kid), None, None)?;
                let (ost, ohdrs, obody) = http_request_simple(
                    Method::POST,
                    ourl,
                    &[("Content-Type", "application/jose+json")],
                    Some(jws_o),
                )
                .await?;
                if let Some(n) = extract_replay_nonce(&ohdrs) {
                    nonce = n;
                }
                if (200..300).contains(&ost) {
                    fin_val = serde_json::from_str(&obody).unwrap_or_default();
                    if let Some(cu) = fin_val["certificate"].as_str() {
                        cert_url = Some(cu.to_string());
                        break;
                    }
                    if fin_val["status"].as_str() == Some("invalid") {
                        return Err(anyhow!("ACME order became invalid: {obody}"));
                    }
                }
            }
        }
    }
    let cert_url = cert_url.ok_or_else(|| anyhow!("ACME order completed without certificate URL"))?;

    // 7. Download full certificate PEM chain
    let jws_dl = sign_jws(&acct_kp, &cert_url, &nonce, Some(&kid), None, None)?;
    let (dl_st, _, cert_pem) = http_request_simple(
        Method::POST,
        &cert_url,
        &[
            ("Content-Type", "application/jose+json"),
            ("Accept", "application/pem-certificate-chain"),
        ],
        Some(jws_dl),
    )
    .await?;
    if !(200..300).contains(&dl_st) || !cert_pem.contains("BEGIN CERTIFICATE") {
        return Err(anyhow!("ACME cert download failed (HTTP {dl_st}): {cert_pem}"));
    }

    let key_pem = domain_kp.serialize_pem();
    let existing_id = existing_cert.map(|c| c.id.as_str());
    let mut saved = save_cert_files(
        &certs_dir,
        existing_id,
        &req.name,
        clean_domains,
        &cert_pem,
        &key_pem,
        false,
        "acme",
    )?;
    saved.acme_directory = Some(dir_url);
    saved.acme_email = if req.email.trim().is_empty() {
        None
    } else {
        Some(req.email.trim().to_string())
    };
    saved.challenge_type = Some(want_type.to_string());
    saved.dns_provider_id = req.dns_provider_id.clone();
    saved.auto_renew = req.auto_renew;
    saved.last_renew_error = None;

    core.add_cert(saved.clone());
    info!(
        "ACME certificate `{}` issued/renewed for {:?} (alg={}, expires={:?})",
        saved.id, saved.domains, saved.key_algorithm, saved.expires_at
    );
    Ok(saved)
}

/// Spawn background auto-renewal loop (checks every 6h; renews ACME certs expiring within 30 days).
pub fn spawn_acme_renewal_loop(core: Arc<NanoWafCore>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate tick at startup to avoid slowing down cold boot
        tick.tick().await;
        loop {
            tick.tick().await;
            let certs = core.get_config().certs;
            let now = Utc::now();
            for cert in certs {
                if !cert.auto_renew || cert.source != "acme" {
                    continue;
                }
                let needs_renew = cert
                    .expires_at
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|exp| (exp.with_timezone(&Utc) - now).num_days() <= 30)
                    .unwrap_or(false);
                if !needs_renew {
                    continue;
                }
                let order = AcmeOrderRequest {
                    name: cert.name.clone(),
                    domains: cert.domains.clone(),
                    email: cert.acme_email.clone().unwrap_or_default(),
                    challenge_type: cert
                        .challenge_type
                        .clone()
                        .unwrap_or_else(|| "http-01".to_string()),
                    dns_provider_id: cert.dns_provider_id.clone(),
                    key_algorithm: if cert.key_algorithm.contains("RSA") {
                        "RSA".to_string()
                    } else {
                        "ECDSA".to_string()
                    },
                    directory_url: cert.acme_directory.clone(),
                    auto_renew: true,
                };
                if let Err(e) = issue_or_renew_acme_cert(&core, &order, Some(&cert)).await {
                    warn!("Auto-renewal failed for cert `{}`: {e}", cert.id);
                    core.update_config(|cfg| {
                        if let Some(c) = cfg.certs.iter_mut().find(|x| x.id == cert.id) {
                            c.last_renew_error = Some(e.to_string());
                        }
                    });
                    core.notify_alert(AlertMessage {
                        category: "system".into(),
                        severity: "high".into(),
                        title: format!("SSL Certificate Auto-Renewal Failed · {}", cert.name),
                        site: cert.domains.join(", "),
                        client_ip: "system".into(),
                        path: format!("/api/certs/{}/renew", cert.id),
                        reason: "ACME-RENEW-FAILED".into(),
                        details: e.to_string(),
                    });
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Native DNS-01 Providers (Cloudflare, Aliyun Alidns, Tencent Cloud DNSPod)
// ---------------------------------------------------------------------------

fn split_apex_and_rr(domain: &str) -> (String, String) {
    let clean = domain
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() <= 2 {
        (clean, "_acme-challenge".to_string())
    } else {
        let apex = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        let sub = parts[..parts.len() - 2].join(".");
        (apex, format!("_acme-challenge.{sub}"))
    }
}

async fn create_dns01_txt_record(
    prov: &DnsProviderConfig,
    domain: &str,
    txt_value: &str,
) -> Result<String> {
    let (apex, rr) = split_apex_and_rr(domain);
    let fqdn = format!("{rr}.{apex}");
    match prov.provider.to_ascii_lowercase().as_str() {
        "cloudflare" => cloudflare_create_txt(&prov.api_token, &apex, &fqdn, txt_value).await,
        "aliyun" | "alidns" => {
            aliyun_create_txt(
                &prov.access_key_id,
                &prov.access_key_secret,
                &apex,
                &rr,
                txt_value,
            )
            .await
        }
        "dnspod" | "tencent" => {
            dnspod_create_txt(
                &prov.access_key_id,
                &prov.access_key_secret,
                &apex,
                &rr,
                txt_value,
            )
            .await
        }
        other => Err(anyhow!("unsupported DNS-01 provider `{other}`")),
    }
}

async fn delete_dns01_txt_record(
    prov: &DnsProviderConfig,
    domain: &str,
    record_id: &str,
) -> Result<()> {
    let (apex, _) = split_apex_and_rr(domain);
    match prov.provider.to_ascii_lowercase().as_str() {
        "cloudflare" => cloudflare_delete_txt(&prov.api_token, &apex, record_id).await,
        "aliyun" | "alidns" => {
            aliyun_delete_txt(&prov.access_key_id, &prov.access_key_secret, record_id).await
        }
        "dnspod" | "tencent" => {
            dnspod_delete_txt(&prov.access_key_id, &prov.access_key_secret, &apex, record_id).await
        }
        _ => Ok(()),
    }
}

async fn cloudflare_zone_id(api_token: &str, apex: &str) -> Result<String> {
    let auth = format!("Bearer {}", api_token.trim());
    let url = format!("https://api.cloudflare.com/client/v4/zones?name={apex}");
    let (st, _, body) = http_request_simple(
        Method::GET,
        &url,
        &[("Authorization", &auth)],
        None,
    )
    .await?;
    if !(200..300).contains(&st) {
        return Err(anyhow!("Cloudflare zones lookup HTTP {st}: {body}"));
    }
    let v: Value = serde_json::from_str(&body)?;
    v["result"][0]["id"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("Cloudflare zone not found for `{apex}`"))
}

async fn cloudflare_create_txt(
    api_token: &str,
    apex: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<String> {
    let zone_id = cloudflare_zone_id(api_token, apex).await?;
    let auth = format!("Bearer {}", api_token.trim());
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
    let payload = json!({
        "type": "TXT",
        "name": fqdn,
        "content": txt_value,
        "ttl": 120
    })
    .to_string();
    let (st, _, body) = http_request_simple(
        Method::POST,
        &url,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        Some(payload),
    )
    .await?;
    if !(200..300).contains(&st) {
        return Err(anyhow!("Cloudflare create TXT HTTP {st}: {body}"));
    }
    let v: Value = serde_json::from_str(&body)?;
    let rec_id = v["result"]["id"]
        .as_str()
        .ok_or_else(|| anyhow!("Cloudflare create TXT missing record id: {body}"))?;
    Ok(format!("{zone_id}:{rec_id}"))
}

async fn cloudflare_delete_txt(api_token: &str, _apex: &str, composite_id: &str) -> Result<()> {
    let Some((zone_id, rec_id)) = composite_id.split_once(':') else {
        return Ok(());
    };
    let auth = format!("Bearer {}", api_token.trim());
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}");
    let _ = http_request_simple(Method::DELETE, &url, &[("Authorization", &auth)], None).await?;
    Ok(())
}

/// Aliyun Alidns RPC signature (HMAC-SHA1 + RFC 3986 percent encoding).
pub fn aliyun_signed_query(
    access_key_id: &str,
    access_key_secret: &str,
    extra: &[(&str, &str)],
) -> String {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    params.insert("Format".into(), "JSON".into());
    params.insert("Version".into(), "2015-01-09".into());
    params.insert("AccessKeyId".into(), access_key_id.trim().to_string());
    params.insert("SignatureMethod".into(), "HMAC-SHA1".into());
    params.insert(
        "Timestamp".into(),
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    );
    params.insert("SignatureVersion".into(), "1.0".into());
    params.insert("SignatureNonce".into(), uuid::Uuid::new_v4().to_string());
    for (k, v) in extra {
        params.insert((*k).to_string(), (*v).to_string());
    }

    let canonical_qs: String = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode_rfc3986(k), percent_encode_rfc3986(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode_rfc3986(&canonical_qs));
    let key_material = format!("{}&", access_key_secret.trim());
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_material.as_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD
        .encode(hmac::sign(&key, string_to_sign.as_bytes()).as_ref());
    format!("{canonical_qs}&Signature={}", percent_encode_rfc3986(&sig_b64))
}

async fn aliyun_create_txt(
    ak: &str,
    sk: &str,
    apex: &str,
    rr: &str,
    txt_value: &str,
) -> Result<String> {
    let qs = aliyun_signed_query(
        ak,
        sk,
        &[
            ("Action", "AddDomainRecord"),
            ("DomainName", apex),
            ("RR", rr),
            ("Type", "TXT"),
            ("Value", txt_value),
        ],
    );
    let url = format!("https://alidns.aliyuncs.com/?{qs}");
    let (st, _, body) = http_request_simple(Method::GET, &url, &[], None).await?;
    if !(200..300).contains(&st) {
        return Err(anyhow!("Aliyun DNS AddDomainRecord HTTP {st}: {body}"));
    }
    let v: Value = serde_json::from_str(&body)?;
    v["RecordId"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("Aliyun DNS missing RecordId: {body}"))
}

async fn aliyun_delete_txt(ak: &str, sk: &str, record_id: &str) -> Result<()> {
    let qs = aliyun_signed_query(
        ak,
        sk,
        &[("Action", "DeleteDomainRecord"), ("RecordId", record_id)],
    );
    let url = format!("https://alidns.aliyuncs.com/?{qs}");
    let _ = http_request_simple(Method::GET, &url, &[], None).await?;
    Ok(())
}

/// Tencent Cloud TC3-HMAC-SHA256 Authorization header builder for DNSPod API v3.
pub fn tencent_tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    payload: &str,
    timestamp: i64,
) -> String {
    let date = chrono::DateTime::from_timestamp(timestamp, 0)
        .unwrap_or_else(Utc::now)
        .format("%Y-%m-%d")
        .to_string();
    let payload_hash = {
        let mut h = Sha256::new();
        h.update(payload.as_bytes());
        bytes_to_hex(&h.finalize())
    };
    let canonical_headers = format!("content-type:application/json; charset=utf-8\nhost:{host}\n");
    let signed_headers = "content-type;host";
    let canonical_req = format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let hashed_canonical = {
        let mut h = Sha256::new();
        h.update(canonical_req.as_bytes());
        bytes_to_hex(&h.finalize())
    };
    let cred_scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!("TC3-HMAC-SHA256\n{timestamp}\n{cred_scope}\n{hashed_canonical}");

    let k_date = hmac::sign(
        &hmac::Key::new(
            hmac::HMAC_SHA256,
            format!("TC3{}", secret_key.trim()).as_bytes(),
        ),
        date.as_bytes(),
    );
    let k_service = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_date.as_ref()),
        service.as_bytes(),
    );
    let k_signing = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_service.as_ref()),
        b"tc3_request",
    );
    let signature = bytes_to_hex(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref()),
            string_to_sign.as_bytes(),
        )
        .as_ref(),
    );
    format!(
        "TC3-HMAC-SHA256 Credential={}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        secret_id.trim()
    )
}

async fn dnspod_create_txt(
    secret_id: &str,
    secret_key: &str,
    apex: &str,
    rr: &str,
    txt_value: &str,
) -> Result<String> {
    let host = "dnspod.tencentcloudapi.com";
    let payload = json!({
        "Domain": apex,
        "SubDomain": rr,
        "RecordType": "TXT",
        "RecordLine": "默认",
        "Value": txt_value,
        "TTL": 600
    })
    .to_string();
    let ts = Utc::now().timestamp();
    let auth = tencent_tc3_authorization(secret_id, secret_key, "dnspod", host, &payload, ts);
    let ts_s = ts.to_string();
    let (st, _, body) = http_request_simple(
        Method::POST,
        &format!("https://{host}/"),
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("Authorization", &auth),
            ("X-TC-Action", "CreateRecord"),
            ("X-TC-Version", "2021-03-23"),
            ("X-TC-Timestamp", &ts_s),
        ],
        Some(payload),
    )
    .await?;
    if !(200..300).contains(&st) {
        return Err(anyhow!("DNSPod CreateRecord HTTP {st}: {body}"));
    }
    let v: Value = serde_json::from_str(&body)?;
    if let Some(err) = v["Response"]["Error"].as_object() {
        return Err(anyhow!("DNSPod API error: {err:?}"));
    }
    v["Response"]["RecordId"]
        .as_u64()
        .map(|id| id.to_string())
        .ok_or_else(|| anyhow!("DNSPod missing RecordId: {body}"))
}

async fn dnspod_delete_txt(
    secret_id: &str,
    secret_key: &str,
    apex: &str,
    record_id: &str,
) -> Result<()> {
    let host = "dnspod.tencentcloudapi.com";
    let rid: u64 = record_id.parse().unwrap_or(0);
    let payload = json!({ "Domain": apex, "RecordId": rid }).to_string();
    let ts = Utc::now().timestamp();
    let auth = tencent_tc3_authorization(secret_id, secret_key, "dnspod", host, &payload, ts);
    let ts_s = ts.to_string();
    let _ = http_request_simple(
        Method::POST,
        &format!("https://{host}/"),
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("Authorization", &auth),
            ("X-TC-Action", "DeleteRecord"),
            ("X-TC-Version", "2021-03-23"),
            ("X-TC-Timestamp", &ts_s),
        ],
        Some(payload),
    )
    .await?;
    Ok(())
}

fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn extract_replay_nonce(headers: &HeaderMap) -> Option<String> {
    headers
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

async fn http_request_simple(
    method: Method,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Result<(u16, HeaderMap, String)> {
    let uri: Uri = raw_url
        .parse()
        .map_err(|e| anyhow!("invalid URL `{raw_url}`: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("URL `{raw_url}` missing host"))?
        .to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let pq = uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/")
        .to_string();
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let body_bytes = body.map(Bytes::from).unwrap_or_default();
    let mut req_b = Request::builder()
        .method(method)
        .uri(&pq)
        .header("Host", host_hdr)
        .header("User-Agent", "NanoWAF-ACME/1.0")
        .header("Content-Length", body_bytes.len().to_string());
    for (k, v) in headers {
        req_b = req_b.header(*k, *v);
    }
    let req = req_b.body(Full::new(body_bytes))?;

    let timeout = Duration::from_secs(15);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("connect timeout for `{host}:{port}`"))??;

    let resp = if scheme == "https" {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS SNI host `{host}`"))?;
        let tls = tokio::time::timeout(timeout, connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("TLS connect timeout"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(timeout, sender.send_request(req))
            .await
            .map_err(|_| anyhow!("HTTPS request timeout"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(timeout, sender.send_request(req))
            .await
            .map_err(|_| anyhow!("HTTP request timeout"))??
    };

    let status = resp.status().as_u16();
    let resp_hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, resp_hdrs, String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::sni::{generate_self_signed_cert_with_alg, inspect_cert_pem};

    #[test]
    fn test_dns01_digest_and_provider_signatures() {
        // RFC 8555 Section 8.4 check
        let txt = dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.thumbprint");
        assert_eq!(txt.len(), 43);

        let (apex, rr) = split_apex_and_rr("*.api.example.com");
        assert_eq!(apex, "example.com");
        assert_eq!(rr, "_acme-challenge.api");

        let (apex2, rr2) = split_apex_and_rr("*.example.com");
        assert_eq!(apex2, "example.com");
        assert_eq!(rr2, "_acme-challenge");

        let ali_qs = aliyun_signed_query("ak123", "sk456", &[("Action", "AddDomainRecord")]);
        assert!(ali_qs.contains("Signature=") && ali_qs.contains("SignatureMethod=HMAC-SHA1"));

        let tc_auth = tencent_tc3_authorization(
            "sid123",
            "skey456",
            "dnspod",
            "dnspod.tencentcloudapi.com",
            r#"{"Domain":"example.com"}"#,
            1700000000,
        );
        assert!(tc_auth.starts_with("TC3-HMAC-SHA256 Credential=sid123/2023-11-14/dnspod/tc3_request"));
    }

    #[test]
    fn test_rsa_and_ecdsa_x509_metadata_inspection() {
        let dir = std::env::temp_dir().join(format!(
            "nanowaf_x509_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let c_ec = generate_self_signed_cert_with_alg(
            dir.to_str().unwrap(),
            "ec-cert",
            &["ec.example.com".into()],
            "ECDSA",
        )
        .unwrap();
        assert!(c_ec.key_algorithm.contains("ECDSA"), "alg={}", c_ec.key_algorithm);
        assert!(!c_ec.fingerprint_sha256.is_empty());
        assert!(c_ec.expires_at.is_some());

        let c_rsa = generate_self_signed_cert_with_alg(
            dir.to_str().unwrap(),
            "rsa-cert",
            &["rsa.example.com".into()],
            "RSA",
        )
        .unwrap();
        assert!(c_rsa.key_algorithm.contains("RSA"), "alg={}", c_rsa.key_algorithm);
        let pem = std::fs::read_to_string(&c_rsa.cert_path).unwrap();
        let meta = inspect_cert_pem(&pem).unwrap();
        assert_eq!(meta.domains, vec!["rsa.example.com"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
