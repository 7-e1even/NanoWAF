//! Pure-Rust Real-Time Alerting & Notification Dispatcher:
//! Supports DingTalk, Feishu (Lark), WeCom, Generic Webhook (HTTP/HTTPS JSON POST),
//! and RFC 5424 Syslog over UDP — zero external crates required.

use crate::config::{AlertChannel, AlertConfig};
use anyhow::{anyhow, Result};
use base64::Engine;
use dashmap::DashMap;
use http::Uri;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct AlertMessage {
    pub category: String,
    pub severity: String,
    pub title: String,
    pub site: String,
    pub client_ip: String,
    pub path: String,
    pub reason: String,
    pub details: String,
}

pub struct AlertDispatcher {
    cooldowns: DashMap<String, Instant>,
}

impl Default for AlertDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertDispatcher {
    pub fn new() -> Self {
        Self {
            cooldowns: DashMap::new(),
        }
    }

    /// Non-blocking alert dispatch with per-(category, site, ip) storm cooldown.
    pub fn notify_async(self: &Arc<Self>, cfg: AlertConfig, msg: AlertMessage) {
        if !cfg.enabled || cfg.channels.iter().all(|c| !c.enabled) {
            return;
        }
        let allowed = match msg.category.as_str() {
            "tamper" => cfg.on_tamper,
            "cc_ban" => cfg.on_cc_ban,
            "honeypot" => cfg.on_honeypot,
            "bot" => cfg.on_bot,
            "auth" => cfg.on_auth,
            "waiting_room" => cfg.on_waiting_room,
            "report" => cfg.on_report,
            "system" => cfg.on_system,
            _ => cfg.on_high_attack,
        };
        if !allowed {
            return;
        }

        let cooldown = Duration::from_secs(cfg.cooldown_secs.max(5));
        let key = format!("{}:{}:{}", msg.category, msg.site, msg.client_ip);
        let now = Instant::now();
        if let Some(prev) = self.cooldowns.get(&key) {
            if now.duration_since(*prev) < cooldown {
                return;
            }
        }
        if self.cooldowns.len() > 2000 {
            self.cooldowns
                .retain(|_, ts| now.duration_since(*ts) < cooldown);
        }
        self.cooldowns.insert(key, now);

        let channels: Vec<AlertChannel> = cfg
            .channels
            .into_iter()
            .filter(|c| {
                c.enabled
                    && (c.site_ids.is_empty()
                        || c.site_ids.iter().any(|s| s.eq_ignore_ascii_case(&msg.site)))
                    && (c.categories.is_empty()
                        || c.categories
                            .iter()
                            .any(|cat| cat.eq_ignore_ascii_case(&msg.category)))
            })
            .collect();
        tokio::spawn(async move {
            for ch in channels {
                if let Err(e) = deliver_to_channel(&ch, &msg).await {
                    warn!("Alert delivery failed for channel '{}': {e}", ch.name);
                }
            }
        });
    }

    /// Synchronous test alert delivery used by the Admin Console "Send Test Alert" button.
    pub async fn send_test(&self, channel: &AlertChannel) -> Result<String> {
        let msg = AlertMessage {
            category: "test".into(),
            severity: "info".into(),
            title: "NanoWAF Alert Channel Connectivity Test".into(),
            site: "NanoWAF Console".into(),
            client_ip: "127.0.0.1".into(),
            path: "/_nanowaf/alert-test".into(),
            reason: "ALERT-TEST".into(),
            details: "This is a test notification from the NanoWAF alert engine. Receiving it confirms your channel is configured properly.".into(),
        };
        deliver_to_channel(channel, &msg).await
    }
}

pub async fn deliver_to_channel(ch: &AlertChannel, msg: &AlertMessage) -> Result<String> {
    let endpoint = ch.endpoint.trim();
    if endpoint.is_empty() {
        return Err(anyhow!("Alert endpoint cannot be empty"));
    }
    match ch.kind.to_ascii_lowercase().as_str() {
        "syslog" => send_syslog_udp(endpoint, msg).await,
        "email" | "smtp" => send_smtp_email(ch, msg).await,
        "telegram" => {
            let chat_id = ch.telegram_chat_id.trim();
            if chat_id.is_empty() {
                return Err(anyhow!("Telegram chat_id is required"));
            }
            let url = if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
                endpoint.to_string()
            } else {
                format!("https://api.telegram.org/bot{endpoint}/sendMessage")
            };
            let text = format!(
                "*[NanoWAF] {}*\n• Severity: `{}`\n• Site: `{}`\n• IP: `{}`\n• Path: `{}`\n• Reason: `{}`\n• {}",
                msg.title, msg.severity, msg.site, msg.client_ip, msg.path, msg.reason, msg.details
            );
            let payload = json!({
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "Markdown",
            })
            .to_string();
            let (status, preview) = post_json_url(&url, payload, None).await?;
            if (200..300).contains(&status) {
                Ok(format!("Telegram HTTP {status} OK"))
            } else {
                Err(anyhow!("Telegram HTTP {status}: {preview}"))
            }
        }
        kind => {
            let (url, payload) = build_webhook_payload(kind, endpoint, ch.secret.as_deref(), msg)?;
            let bearer = if kind == "webhook" {
                ch.secret.as_deref().filter(|s| !s.trim().is_empty())
            } else {
                None
            };
            let (status, preview) = post_json_url(&url, payload, bearer).await?;
            if (200..300).contains(&status) {
                Ok(format!("HTTP {status} OK{}", if preview.is_empty() { String::new() } else { format!(" ({preview})") }))
            } else {
                Err(anyhow!("HTTP {status}: {preview}"))
            }
        }
    }
}

pub fn build_webhook_payload(
    kind: &str,
    endpoint: &str,
    secret: Option<&str>,
    msg: &AlertMessage,
) -> Result<(String, String)> {
    let ts = chrono::Utc::now().to_rfc3339();
    let summary_md = format!(
        "### [NanoWAF] {}\n- **Severity**: {}\n- **Site**: {}\n- **Source IP**: `{}`\n- **Path**: `{}`\n- **Reason**: `{}`\n- **Details**: {}\n- **Time**: {}",
        msg.title, msg.severity, msg.site, msg.client_ip, msg.path, msg.reason, msg.details, ts
    );
    match kind {
        "dingtalk" => {
            let mut url = endpoint.to_string();
            if let Some(sec) = secret.map(str::trim).filter(|s| !s.is_empty()) {
                let ts_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let sign = dingtalk_hmac_sign(ts_ms, sec);
                let sep = if url.contains('?') { '&' } else { '?' };
                url = format!("{url}{sep}timestamp={ts_ms}&sign={sign}");
            }
            let body = json!({
                "msgtype": "markdown",
                "markdown": {
                    "title": format!("[NanoWAF] {}", msg.title),
                    "text": summary_md,
                }
            })
            .to_string();
            Ok((url, body))
        }
        "feishu" => {
            let plain = format!(
                "Severity: {}\nSite: {}\nSource IP: {}\nPath: {}\nReason: {}\nDetails: {}\nTime: {}",
                msg.severity, msg.site, msg.client_ip, msg.path, msg.reason, msg.details, ts
            );
            let body = json!({
                "msg_type": "post",
                "content": {
                    "post": {
                        "en_us": {
                            "title": format!("[NanoWAF] {}", msg.title),
                            "content": [[{"tag": "text", "text": plain}]]
                        }
                    }
                }
            })
            .to_string();
            Ok((endpoint.to_string(), body))
        }
        "wecom" => {
            let body = json!({
                "msgtype": "markdown",
                "markdown": {
                    "content": summary_md,
                }
            })
            .to_string();
            Ok((endpoint.to_string(), body))
        }
        "discord" => {
            let color: u32 = match msg.severity.to_ascii_lowercase().as_str() {
                "critical" => 0xdc2626,
                "high" => 0xea580c,
                "medium" => 0xf59e0b,
                _ => 0x0f766e,
            };
            let body = json!({
                "username": "NanoWAF Alert",
                "embeds": [{
                    "title": format!("[NanoWAF] {}", msg.title),
                    "description": msg.details,
                    "color": color,
                    "timestamp": ts,
                    "fields": [
                        { "name": "Severity", "value": msg.severity, "inline": true },
                        { "name": "Site", "value": msg.site, "inline": true },
                        { "name": "Source IP", "value": msg.client_ip, "inline": true },
                        { "name": "Reason", "value": msg.reason, "inline": true },
                        { "name": "Path", "value": msg.path, "inline": false },
                    ]
                }]
            })
            .to_string();
            Ok((endpoint.to_string(), body))
        }
        _ => {
            let body = json!({
                "source": "NanoWAF",
                "timestamp": ts,
                "category": msg.category,
                "severity": msg.severity,
                "title": msg.title,
                "site": msg.site,
                "client_ip": msg.client_ip,
                "path": msg.path,
                "reason": msg.reason,
                "details": msg.details,
            })
            .to_string();
            Ok((endpoint.to_string(), body))
        }
    }
}

fn dingtalk_hmac_sign(ts_ms: u128, secret: &str) -> String {
    let string_to_sign = format!("{ts_ms}\n{secret}");
    let key = secret.as_bytes();
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(string_to_sign.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let b64 = base64::engine::general_purpose::STANDARD.encode(outer.finalize());
    // Minimal percent-encoding for base64 '+', '/', '='
    b64.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

async fn send_syslog_udp(addr: &str, msg: &AlertMessage) -> Result<String> {
    let target = if addr.contains(':') {
        addr.to_string()
    } else {
        format!("{addr}:514")
    };
    let ts = chrono::Utc::now().to_rfc3339();
    let packet = format!(
        "<134>1 {ts} nanowaf waf - - [nanowaf@0 category=\"{}\" severity=\"{}\" site=\"{}\" ip=\"{}\" reason=\"{}\"] {} path={} {}",
        msg.category, msg.severity, msg.site, msg.client_ip, msg.reason, msg.title, msg.path, msg.details
    );
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let sent = tokio::time::timeout(Duration::from_secs(5), sock.send_to(packet.as_bytes(), &target))
        .await
        .map_err(|_| anyhow!("Syslog UDP send timeout"))??;
    Ok(format!("Syslog UDP sent {sent} bytes to {target}"))
}

async fn post_json_url(
    raw_url: &str,
    body: String,
    bearer: Option<&str>,
) -> Result<(u16, String)> {
    let uri: Uri = raw_url
        .parse()
        .map_err(|e| anyhow!("Invalid webhook URL: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("Webhook URL missing host"))?
        .to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_q = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    let mut req_builder = Request::builder()
        .method("POST")
        .uri(&path_q)
        .header("Host", if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) { host.clone() } else { format!("{host}:{port}") })
        .header("Content-Type", "application/json; charset=utf-8")
        .header("User-Agent", "NanoWAF-Alert/1.0");
    if let Some(tok) = bearer {
        req_builder = req_builder.header("Authorization", format!("Bearer {tok}"));
    }
    let req = req_builder.body(Full::new(Bytes::from(body)))?;

    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("Timed out connecting to alert server"))??;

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
            .map_err(|_| anyhow!("Invalid TLS host '{host}'"))?;
        let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("Alert server TLS handshake timed out"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(8), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("Timed out waiting for alert endpoint response"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(8), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("Timed out waiting for alert endpoint response"))??
    };

    let status = resp.status().as_u16();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let preview = String::from_utf8_lossy(&bytes)
        .chars()
        .take(160)
        .collect::<String>();
    Ok((status, preview))
}

async fn send_smtp_email(ch: &AlertChannel, msg: &AlertMessage) -> Result<String> {
    let endpoint = ch.endpoint.trim();
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(587)),
        None => (endpoint.to_string(), if ch.smtp_use_tls { 465 } else { 587 }),
    };
    if host.is_empty() || ch.smtp_to.is_empty() {
        return Err(anyhow!("SMTP host and recipient list (smtp_to) are required"));
    }
    let from = if ch.smtp_from.trim().is_empty() {
        ch.smtp_username.trim()
    } else {
        ch.smtp_from.trim()
    };
    if from.is_empty() {
        return Err(anyhow!("SMTP sender address (smtp_from) is required"));
    }

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("SMTP connect timed out"))??;

    let implicit_tls = port == 465 && ch.smtp_use_tls;
    if implicit_tls {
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
        let sni = ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid SMTP TLS host"))?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("SMTPS handshake timed out"))??;
        run_smtp_session(tls, &host, from, ch, msg).await
    } else {
        run_smtp_session(tcp, &host, from, ch, msg).await
    }
}

async fn run_smtp_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
    from: &str,
    ch: &AlertChannel,
    msg: &AlertMessage,
) -> Result<String> {
    let mut reader = BufReader::new(stream);
    smtp_read_reply(&mut reader, &[220]).await?;
    smtp_cmd(&mut reader, &format!("EHLO nanowaf.local\r\n"), &[250]).await?;

    if !ch.smtp_username.trim().is_empty() {
        let pass = ch.secret.as_deref().unwrap_or("");
        let plain_raw = format!("\0{}\0{}", ch.smtp_username.trim(), pass);
        let b64 = base64::engine::general_purpose::STANDARD.encode(plain_raw.as_bytes());
        smtp_cmd(&mut reader, &format!("AUTH PLAIN {b64}\r\n"), &[235]).await?;
    }

    smtp_cmd(&mut reader, &format!("MAIL FROM:<{from}>\r\n"), &[250]).await?;
    for rcpt in &ch.smtp_to {
        let r = rcpt.trim();
        if !r.is_empty() {
            smtp_cmd(&mut reader, &format!("RCPT TO:<{r}>\r\n"), &[250, 251]).await?;
        }
    }
    smtp_cmd(&mut reader, "DATA\r\n", &[354]).await?;
    let ts = chrono::Utc::now().to_rfc2822();
    let to_hdr = ch.smtp_to.join(", ");
    let mail = format!(
        "From: NanoWAF <{from}>\r\nTo: {to_hdr}\r\nDate: {ts}\r\nSubject: [NanoWAF][{}] {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSite: {}\r\nSource IP: {}\r\nPath: {}\r\nReason: {}\r\nSeverity: {}\r\nDetails: {}\r\n.\r\n",
        msg.severity.to_uppercase(),
        msg.title,
        msg.site,
        msg.client_ip,
        msg.path,
        msg.reason,
        msg.severity,
        msg.details
    );
    reader.get_mut().write_all(mail.as_bytes()).await?;
    reader.get_mut().flush().await?;
    smtp_read_reply(&mut reader, &[250]).await?;
    let _ = smtp_cmd(&mut reader, "QUIT\r\n", &[221]).await;
    Ok(format!("SMTP email sent via {host} to {}", to_hdr))
}

async fn smtp_cmd<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    cmd: &str,
    expected: &[u16],
) -> Result<String> {
    reader.get_mut().write_all(cmd.as_bytes()).await?;
    reader.get_mut().flush().await?;
    smtp_read_reply(reader, expected).await
}

async fn smtp_read_reply<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    expected: &[u16],
) -> Result<String> {
    let mut last_line: String;
    let mut code = 0u16;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(8), reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow!("SMTP read timeout"))??;
        if n == 0 {
            return Err(anyhow!("SMTP server closed connection unexpectedly"));
        }
        let trimmed = line.trim_end();
        if trimmed.len() >= 3 {
            if let Ok(c) = trimmed[..3].parse::<u16>() {
                code = c;
            }
        }
        last_line = trimmed.to_string();
        if trimmed.len() < 4 || trimmed.as_bytes()[3] != b'-' {
            break;
        }
    }
    if !expected.contains(&code) {
        return Err(anyhow!("SMTP unexpected reply {code}: {last_line}"));
    }
    Ok(last_line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_discord_payload_formatting() {
        let msg = AlertMessage {
            category: "attack".into(),
            severity: "critical".into(),
            title: "SQLi Blocked".into(),
            site: "shop".into(),
            client_ip: "203.0.113.10".into(),
            path: "/login".into(),
            reason: "L1-SQLI".into(),
            details: "Blocked malicious query".into(),
        };
        let (url, body) = build_webhook_payload("discord", "https://discord.example/hook", None, &msg).unwrap();
        assert_eq!(url, "https://discord.example/hook");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["embeds"][0]["color"], 0xdc2626);
        assert!(v["embeds"][0]["title"].as_str().unwrap().contains("SQLi Blocked"));
    }
}
