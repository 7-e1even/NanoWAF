//! External Identity Provider Integrations for Console & Business Unified SSO:
//! - OIDC / OAuth2 (Keycloak, Okta, Azure AD, Authing, GitHub, WeCom, DingTalk)
//! - CAS 2.0 / 3.0 Ticket Validation (`/serviceValidate`)
//! - Pure-Rust LDAP v3 Simple Bind over TCP/LDAPS (ASN.1 BER BindRequest / BindResponse)

use crate::config::ExternalAuthProvider;
use anyhow::{anyhow, Result};
use http::Uri;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub struct ExternalIdentity {
    pub username: String,
    pub email: String,
    pub display_name: String,
}

/// Build the third-party OAuth2 / OIDC / CAS authorize redirect URL.
pub fn build_authorize_url(
    kind: &str,
    auth_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
) -> String {
    let enc_redir = url_encode(redirect_uri);
    let enc_state = url_encode(state);
    match kind {
        "cas" => {
            let base = auth_url.trim_end_matches('/');
            format!("{base}/login?service={enc_redir}")
        }
        "wecom" => format!(
            "https://open.work.weixin.qq.com/wwopen/sso/qrConnect?appid={}&redirect_uri={enc_redir}&state={enc_state}",
            url_encode(client_id)
        ),
        "dingtalk" => format!(
            "https://login.dingtalk.com/oauth2/auth?redirect_uri={enc_redir}&response_type=code&client_id={}&scope=openid&state={enc_state}&prompt=consent",
            url_encode(client_id)
        ),
        "github" => {
            let base = if auth_url.trim().is_empty() {
                "https://github.com/login/oauth/authorize"
            } else {
                auth_url.trim()
            };
            format!(
                "{base}?client_id={}&redirect_uri={enc_redir}&scope={}&state={enc_state}",
                url_encode(client_id),
                url_encode(if scopes.trim().is_empty() { "read:user user:email" } else { scopes.trim() }),
            )
        }
        _ => {
            let sep = if auth_url.contains('?') { '&' } else { '?' };
            format!(
                "{auth_url}{sep}response_type=code&client_id={}&redirect_uri={enc_redir}&scope={}&state={enc_state}",
                url_encode(client_id),
                url_encode(if scopes.trim().is_empty() { "openid profile email" } else { scopes.trim() }),
            )
        }
    }
}

/// Exchange an OAuth2 / OIDC authorization code for an access token and resolve user identity.
pub async fn exchange_oauth2_code(
    kind: &str,
    token_url: &str,
    userinfo_url: &str,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    code: &str,
) -> Result<ExternalIdentity> {
    let eff_token_url = if token_url.trim().is_empty() && kind == "github" {
        "https://github.com/login/oauth/access_token"
    } else {
        token_url.trim()
    };
    let eff_userinfo_url = if userinfo_url.trim().is_empty() && kind == "github" {
        "https://api.github.com/user"
    } else {
        userinfo_url.trim()
    };
    if eff_token_url.is_empty() {
        return Err(anyhow!("OAuth2/OIDC token_url is not configured"));
    }

    let form_body = format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret={}&redirect_uri={}",
        url_encode(code),
        url_encode(client_id),
        url_encode(client_secret),
        url_encode(redirect_uri),
    );
    let (status, tok_text) = http_request_simple(
        "POST",
        eff_token_url,
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        form_body.into_bytes(),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!("Token endpoint returned HTTP {status}: {tok_text}"));
    }
    let tok_json: Value = serde_json::from_str(&tok_text)
        .map_err(|_| anyhow!("Invalid JSON from token endpoint"))?;
    let access_token = tok_json
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Token response missing access_token"))?;

    if eff_userinfo_url.is_empty() {
        // Fallback: try decoding JWT `id_token` payload if present (validating exp & aud)
        if let Some(id_tok) = tok_json.get("id_token").and_then(Value::as_str) {
            if let Some(ident) = parse_jwt_identity(id_tok, client_id) {
                return Ok(ident);
            }
        }
        return Err(anyhow!("userinfo_url is not configured and no valid id_token claims found"));
    }

    let auth_val = format!("Bearer {access_token}");
    let (u_status, u_text) = http_request_simple(
        "GET",
        eff_userinfo_url,
        &[
            ("Authorization", &auth_val),
            ("Accept", "application/json"),
            ("User-Agent", "NanoWAF-SSO/1.0"),
        ],
        Vec::new(),
    )
    .await?;
    if !(200..300).contains(&u_status) {
        return Err(anyhow!("Userinfo endpoint returned HTTP {u_status}"));
    }
    let u_json: Value = serde_json::from_str(&u_text)
        .map_err(|_| anyhow!("Invalid JSON from userinfo endpoint"))?;
    let username = u_json
        .get("preferred_username")
        .or_else(|| u_json.get("login"))
        .or_else(|| u_json.get("username"))
        .or_else(|| u_json.get("userid"))
        .or_else(|| u_json.get("sub"))
        .or_else(|| u_json.get("email"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if username.is_empty() {
        return Err(anyhow!("Identity provider returned no username claim"));
    }
    let email = u_json
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let display_name = u_json
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&username)
        .to_string();
    Ok(ExternalIdentity {
        username,
        email,
        display_name,
    })
}

/// Validate a CAS 2.0/3.0 service ticket via `/serviceValidate`.
pub async fn validate_cas_ticket(
    cas_server_url: &str,
    service_url: &str,
    ticket: &str,
) -> Result<ExternalIdentity> {
    let base = cas_server_url.trim_end_matches('/');
    let url = format!(
        "{base}/serviceValidate?service={}&ticket={}",
        url_encode(service_url),
        url_encode(ticket)
    );
    let (status, body) = http_request_simple("GET", &url, &[], Vec::new()).await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!("CAS server returned HTTP {status}"));
    }
    parse_cas_validate_xml(&body)
}

pub fn parse_cas_validate_xml(xml: &str) -> Result<ExternalIdentity> {
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<cas:authenticationfailure") || lower.contains("<authenticationfailure") {
        return Err(anyhow!("CAS authentication failed"));
    }
    let success_body = extract_xml_block(xml, "cas:authenticationSuccess")
        .or_else(|| extract_xml_block(xml, "authenticationSuccess"))
        .ok_or_else(|| anyhow!("CAS authentication failed: missing authenticationSuccess element"))?;
    let user = extract_xml_tag(success_body, "cas:user")
        .or_else(|| extract_xml_tag(success_body, "user"))
        .ok_or_else(|| anyhow!("CAS XML missing <cas:user>"))?;
    if user.chars().any(|c| matches!(c, '<' | '>' | '&' | '"' | '\'') || c.is_control() || c.is_whitespace()) {
        return Err(anyhow!("CAS XML contains invalid characters in username"));
    }
    let email = extract_xml_tag(success_body, "cas:mail")
        .or_else(|| extract_xml_tag(success_body, "cas:email"))
        .unwrap_or_default();
    Ok(ExternalIdentity {
        username: user.clone(),
        email,
        display_name: user,
    })
}

fn extract_xml_block<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let start_pos = xml.find(&open_prefix)?;
    let after_name = &xml[start_pos + open_prefix.len()..];
    // Next character after tag name must be '>' or whitespace (attributes)
    let first = after_name.chars().next()?;
    if first != '>' && !first.is_ascii_whitespace() {
        return None;
    }
    let gt_rel = after_name.find('>')?;
    let body_start = start_pos + open_prefix.len() + gt_rel + 1;
    let end_rel = xml[body_start..].find(&close_tag)?;
    Some(&xml[body_start..body_start + end_rel])
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_jwt_identity(jwt: &str, expected_aud: &str) -> Option<ExternalIdentity> {
    use base64::Engine;
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut segs = jwt.split('.');
    let _hdr = segs.next()?;
    let payload_b64 = segs.next()?;
    let _sig = segs.next()?;
    if segs.next().is_some() {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(exp) = v.get("exp").and_then(Value::as_u64) {
        if now > exp + 60 {
            return None;
        }
    }
    if !expected_aud.trim().is_empty() {
        if let Some(aud_val) = v.get("aud") {
            let aud_ok = match aud_val {
                Value::String(s) => s == expected_aud.trim(),
                Value::Array(arr) => arr
                    .iter()
                    .any(|item| item.as_str() == Some(expected_aud.trim())),
                _ => false,
            };
            if !aud_ok {
                return None;
            }
        }
    }
    let username = v
        .get("preferred_username")
        .or_else(|| v.get("email"))
        .or_else(|| v.get("sub"))
        .and_then(Value::as_str)?
        .trim()
        .to_string();
    if username.is_empty() {
        return None;
    }
    let email = v
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Some(ExternalIdentity {
        display_name: v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&username)
            .to_string(),
        username,
        email,
    })
}

// ---------------------------------------------------------------------------
// Pure-Rust LDAP v3 Simple Bind (RFC 4511 ASN.1 BER)
// ---------------------------------------------------------------------------

/// Authenticate `username` / `password` against an LDAP v3 server via Simple Bind.
/// Supports `ldap://host:389` and `ldaps://host:636`.
pub async fn ldap_simple_bind_authenticate(
    prov: &ExternalAuthProvider,
    username: &str,
    password: &str,
) -> Result<ExternalIdentity> {
    if username.trim().is_empty() || password.is_empty() {
        return Err(anyhow!("LDAP username and password are required"));
    }
    let raw_url = prov.ldap_url.trim();
    if raw_url.is_empty() {
        return Err(anyhow!("LDAP server URL is not configured"));
    }
    let is_ldaps = raw_url.to_ascii_lowercase().starts_with("ldaps://");
    let host_port = raw_url
        .trim_start_matches("ldaps://")
        .trim_start_matches("ldap://")
        .split('/')
        .next()
        .unwrap_or("");
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(if is_ldaps { 636 } else { 389 })),
        None => (host_port.to_string(), if is_ldaps { 636 } else { 389 }),
    };
    if host.is_empty() {
        return Err(anyhow!("Invalid LDAP host"));
    }

    // Build Bind DN: if `ldap_bind_dn` contains `{username}`, substitute directly; else `uid={username},{base_dn}`
    let safe_user = escape_ldap_dn_value(username.trim());
    let bind_dn = if prov.ldap_bind_dn.contains("{username}") {
        prov.ldap_bind_dn.replace("{username}", &safe_user)
    } else if !prov.ldap_base_dn.trim().is_empty() {
        format!("uid={safe_user},{}", prov.ldap_base_dn.trim())
    } else {
        safe_user.clone()
    };

    let packet = encode_ldap_bind_request(1, &bind_dn, password);
    let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("LDAP connect timed out"))??;

    let mut resp_buf = [0u8; 512];
    let n = if is_ldaps {
        let connector = build_tls_connector()?;
        let sni = ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid LDAPS host"))?;
        let mut tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("LDAPS handshake timed out"))??;
        tls.write_all(&packet).await?;
        tokio::time::timeout(Duration::from_secs(6), tls.read(&mut resp_buf))
            .await
            .map_err(|_| anyhow!("LDAPS read timed out"))??
    } else {
        let mut stream = tcp;
        stream.write_all(&packet).await?;
        tokio::time::timeout(Duration::from_secs(6), stream.read(&mut resp_buf))
            .await
            .map_err(|_| anyhow!("LDAP read timed out"))??
    };

    let result_code = parse_ldap_bind_response_code(&resp_buf[..n])?;
    if result_code == 0 {
        Ok(ExternalIdentity {
            username: username.trim().to_string(),
            email: String::new(),
            display_name: username.trim().to_string(),
        })
    } else {
        Err(anyhow!("LDAP bind rejected (resultCode={result_code})"))
    }
}

fn escape_ldap_dn_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8]
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + val.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(val.len()));
    out.extend_from_slice(val);
    out
}

/// Encode an RFC 4511 LDAP v3 Simple BindRequest message.
pub fn encode_ldap_bind_request(msg_id: u8, bind_dn: &str, password: &str) -> Vec<u8> {
    let mut bind_body = Vec::new();
    // version = INTEGER 3
    bind_body.extend_from_slice(&ber_tlv(0x02, &[3]));
    // name = OCTET STRING bind_dn
    bind_body.extend_from_slice(&ber_tlv(0x04, bind_dn.as_bytes()));
    // authentication = [0] IMPLICIT OCTET STRING password (Simple Auth tag 0x80)
    bind_body.extend_from_slice(&ber_tlv(0x80, password.as_bytes()));

    let bind_req = ber_tlv(0x60, &bind_body);
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_tlv(0x02, &[msg_id]));
    msg.extend_from_slice(&bind_req);
    ber_tlv(0x30, &msg)
}

/// Parse the LDAP resultCode from an RFC 4511 BindResponse (`0` = success).
pub fn parse_ldap_bind_response_code(buf: &[u8]) -> Result<u8> {
    // Sequence 0x30 -> msg_id 0x02 -> BindResponse [APPLICATION 1] 0x61 -> ENUMERATED 0x0A len 1 val
    let (tag, content, _) = read_ber_tlv(buf)?;
    if tag != 0x30 {
        return Err(anyhow!("unexpected LDAP response tag 0x{tag:02x}"));
    }
    let (_, _, rest) = read_ber_tlv(content)?; // skip messageID
    let (app_tag, app_body, _) = read_ber_tlv(rest)?;
    if app_tag != 0x61 {
        return Err(anyhow!("expected BindResponse (0x61), got 0x{app_tag:02x}"));
    }
    let (enum_tag, code_bytes, _) = read_ber_tlv(app_body)?;
    if enum_tag != 0x0a || code_bytes.is_empty() {
        return Err(anyhow!("malformed LDAP BindResponse resultCode"));
    }
    Ok(code_bytes[0])
}

fn read_ber_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if buf.len() < 2 {
        return Err(anyhow!("truncated BER TLV"));
    }
    let tag = buf[0];
    let (len, hdr_len) = if buf[1] < 0x80 {
        (buf[1] as usize, 2usize)
    } else {
        let num_octets = (buf[1] & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || buf.len() < 2 + num_octets {
            return Err(anyhow!("invalid BER length"));
        }
        let mut l = 0usize;
        for i in 0..num_octets {
            l = (l << 8) | (buf[2 + i] as usize);
        }
        (l, 2 + num_octets)
    };
    if buf.len() < hdr_len + len {
        return Err(anyhow!("truncated BER value"));
    }
    Ok((tag, &buf[hdr_len..hdr_len + len], &buf[hdr_len + len..]))
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[allow(deprecated)]
fn build_tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}

async fn http_request_simple(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(u16, String)> {
    let uri: Uri = raw_url.parse().map_err(|e| anyhow!("invalid URL `{raw_url}`: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri.host().ok_or_else(|| anyhow!("URL missing host"))?.to_string();
    let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let mut b = Request::builder()
        .method(method)
        .uri(path_q)
        .header("Host", host_hdr);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Full::new(Bytes::from(body)))?;
    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("connect timed out"))??;

    let resp = if scheme == "https" {
        let connector = build_tls_connector()?;
        let sni = ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid TLS host"))?;
        let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake timed out"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("request timed out"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("request timed out"))??
    };

    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ldap_ber_bind_encode_and_parse_and_cas_xml() {
        let pkt = encode_ldap_bind_request(1, "uid=alice,dc=example,dc=com", "secret");
        assert_eq!(pkt[0], 0x30);
        // Synthetic LDAP BindResponse with resultCode = 0 (success)
        let ok_resp = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
        assert_eq!(parse_ldap_bind_response_code(&ok_resp).unwrap(), 0);
        // resultCode = 49 (invalidCredentials)
        let fail_resp = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00];
        assert_eq!(parse_ldap_bind_response_code(&fail_resp).unwrap(), 49);

        let xml = r#"<cas:serviceResponse><cas:authenticationSuccess><cas:user>bob</cas:user><cas:mail>bob@corp.local</cas:mail></cas:authenticationSuccess></cas:serviceResponse>"#;
        let id = parse_cas_validate_xml(xml).unwrap();
        assert_eq!(id.username, "bob");
        assert_eq!(id.email, "bob@corp.local");

        // CAS failure response echoing spoofed success string MUST be rejected
        let spoofed_fail = r#"<cas:serviceResponse><cas:authenticationFailure code="INVALID_TICKET">Ticket 'authenticationSuccess<cas:user>admin</cas:user>' not recognized</cas:authenticationFailure></cas:serviceResponse>"#;
        assert!(parse_cas_validate_xml(spoofed_fail).is_err());

        // Missing closing authenticationSuccess element MUST be rejected
        let malformed = r#"<cas:serviceResponse>authenticationSuccess<cas:user>admin</cas:user></cas:serviceResponse>"#;
        assert!(parse_cas_validate_xml(malformed).is_err());

        // JWT exp & aud validation
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes());
        let hdr = b64(r#"{"alg":"RS256","typ":"JWT"}"#);
        let expired_jwt = format!(
            "{hdr}.{}.sig",
            b64(r#"{"sub":"alice","aud":"my-client","exp":1000}"#)
        );
        assert!(parse_jwt_identity(&expired_jwt, "my-client").is_none());

        let wrong_aud_jwt = format!(
            "{hdr}.{}.sig",
            b64(r#"{"sub":"alice","aud":"other-client","exp":4102444800}"#)
        );
        assert!(parse_jwt_identity(&wrong_aud_jwt, "my-client").is_none());

        let valid_jwt = format!(
            "{hdr}.{}.sig",
            b64(r#"{"preferred_username":"alice","aud":"my-client","exp":4102444800}"#)
        );
        assert_eq!(
            parse_jwt_identity(&valid_jwt, "my-client")
                .unwrap()
                .username,
            "alice"
        );
    }
}
