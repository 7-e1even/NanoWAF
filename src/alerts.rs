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

        let channels: Vec<AlertChannel> =
            cfg.channels.into_iter().filter(|c| c.enabled).collect();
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
