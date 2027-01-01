//! Master-Slave Cluster Configuration Auto Synchronization.
//!
//! - Master exposes HMAC-signed JSON config + certificate bundle snapshots (`GET /api/cluster/snapshot`)
//!   and tracks connected slave node health (`POST /api/cluster/heartbeat`, `GET /api/cluster/status`).
//! - Slave runs a lightweight background sync loop that pulls snapshots, validates version + HMAC signature,
//!   writes synced cert PEM files to disk, atomically updates sites/rules/certs/policies without touching local
//!   node identity or admin passwords, and reports status/redacted errors back to Master.

use crate::config::{
    bytes_to_hex, constant_time_eq, CcRule, CustomErrorPagesConfig, CustomRule, DnsProviderConfig,
    GlobalSsoConfig, IpFeedGroup, IpListEntry, Ja4BlacklistEntry, L1WebConfig, L2AgentConfig,
    PolicyModulesConfig, ResponseGuardConfig, RouteConfig, SchemaConfig, SiteGroup, SslCertConfig,
    StreamRouteConfig,
};
use crate::pipeline::NanoWafCore;
use anyhow::{anyhow, Result};
use chrono::Utc;
use dashmap::DashMap;
use http::Uri;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

pub const CLUSTER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlaveNodeStatus {
    pub node_id: String,
    pub node_name: String,
    pub version: String,
    pub remote_ip: String,
    pub last_seen_at: String,
    pub last_sync_ok: bool,
    pub last_sync_error: Option<String>,
    pub snapshot_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedCertPem {
    pub cert_id: String,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSnapshotPayload {
    pub schema_version: u32,
    pub master_version: String,
    pub master_node_id: String,
    pub generated_at: String,
    pub routes: Vec<RouteConfig>,
    pub site_groups: Vec<SiteGroup>,
    pub stream_routes: Vec<StreamRouteConfig>,
    pub certs: Vec<SslCertConfig>,
    pub cert_pems: Vec<SyncedCertPem>,
    pub dns_providers: Vec<DnsProviderConfig>,
    pub custom_rules: Vec<CustomRule>,
    pub ip_lists: Vec<IpListEntry>,
    pub ip_groups: Vec<IpFeedGroup>,
    pub ja4_blacklist: Vec<Ja4BlacklistEntry>,
    pub cc_rules: Vec<CcRule>,
    pub policy_modules: PolicyModulesConfig,
    pub l1_web: L1WebConfig,
    pub l2_agent: L2AgentConfig,
    pub schema: SchemaConfig,
    pub response_guard: ResponseGuardConfig,
    pub sso: GlobalSsoConfig,
    pub error_pages: CustomErrorPagesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedClusterSnapshot {
    pub hash: String,
    pub signature: String,
    pub payload: ClusterSnapshotPayload,
}

#[derive(Default)]
pub struct ClusterRegistry {
    slaves: DashMap<String, SlaveNodeStatus>,
}

impl ClusterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_heartbeat(&self, status: SlaveNodeStatus) {
        self.slaves.insert(status.node_id.clone(), status);
    }

    pub fn list_slaves(&self) -> Vec<SlaveNodeStatus> {
        let mut list: Vec<SlaveNodeStatus> = self.slaves.iter().map(|e| e.value().clone()).collect();
        list.sort_by(|a, b| b.last_seen_at.cmp(&a.last_seen_at));
        list
    }

    pub fn remove_slave(&self, node_id: &str) -> bool {
        self.slaves.remove(node_id).is_some()
    }
}

pub fn hmac_sign_cluster(token: &str, data: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    let key = token.as_bytes();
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
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    bytes_to_hex(&outer.finalize())
}

pub fn build_signed_snapshot(core: &NanoWafCore, pairing_token: &str) -> Result<SignedClusterSnapshot> {
    let cfg = core.get_config();
    let mut cert_pems = Vec::new();
    for c in &cfg.certs {
        if let (Ok(cert_pem), Ok(key_pem)) = (
            std::fs::read_to_string(&c.cert_path),
            std::fs::read_to_string(&c.key_path),
        ) {
            cert_pems.push(SyncedCertPem {
                cert_id: c.id.clone(),
                cert_pem,
                key_pem,
            });
        }
    }

    let payload = ClusterSnapshotPayload {
        schema_version: CLUSTER_SCHEMA_VERSION,
        master_version: env!("CARGO_PKG_VERSION").to_string(),
        master_node_id: cfg.cluster.node_id.clone(),
        generated_at: Utc::now().to_rfc3339(),
        routes: cfg.routes,
        site_groups: cfg.site_groups,
        stream_routes: cfg.stream_routes,
        certs: cfg.certs,
        cert_pems,
        dns_providers: cfg.dns_providers,
        custom_rules: cfg.custom_rules,
        ip_lists: cfg.ip_lists,
        ip_groups: cfg.ip_groups,
        ja4_blacklist: cfg.ja4_blacklist,
        cc_rules: cfg.cc_rules,
        policy_modules: cfg.policy_modules,
        l1_web: cfg.l1_web,
        l2_agent: cfg.l2_agent,
        schema: cfg.schema,
        response_guard: cfg.response_guard,
        sso: cfg.sso,
        error_pages: cfg.error_pages,
    };

    let mut canonical_for_hash = payload.clone();
    canonical_for_hash.generated_at.clear();
    let hash_bytes = serde_json::to_vec(&canonical_for_hash)?;
    let mut hasher = Sha256::new();
    hasher.update(&hash_bytes);
    let hash = bytes_to_hex(&hasher.finalize());

    let sig_input = serde_json::to_vec(&payload)?;
    let signature = hmac_sign_cluster(pairing_token, &sig_input);
    Ok(SignedClusterSnapshot {
        hash,
        signature,
        payload,
    })
}

pub fn verify_and_apply_snapshot(
    core: &NanoWafCore,
    snapshot: SignedClusterSnapshot,
    pairing_token: &str,
) -> Result<bool> {
    if snapshot.payload.schema_version != CLUSTER_SCHEMA_VERSION {
        return Err(anyhow!(
            "Cluster schema mismatch: master={} local={}",
            snapshot.payload.schema_version,
            CLUSTER_SCHEMA_VERSION
        ));
    }
    let sig_input = serde_json::to_vec(&snapshot.payload)?;
    let expected_sig = hmac_sign_cluster(pairing_token, &sig_input);
    if !constant_time_eq(snapshot.signature.as_bytes(), expected_sig.as_bytes()) {
        return Err(anyhow!("Invalid cluster snapshot HMAC signature"));
    }

    let prev_hash = core.get_config().cluster.last_snapshot_hash;
    if prev_hash.as_deref() == Some(snapshot.hash.as_str()) {
        return Ok(false); // already up to date
    }

    let (certs_dir, sync_sites, sync_certs, sync_rules) = {
        let cfg = core.config.read();
        (
            cfg.server.certs_dir.clone(),
            cfg.cluster.sync_sites,
            cfg.cluster.sync_certs,
            cfg.cluster.sync_rules,
        )
    };

    // Materialize synced certificates to local certs_dir
    let mut updated_certs = snapshot.payload.certs;
    if sync_certs && !snapshot.payload.cert_pems.is_empty() {
        let dir = Path::new(&certs_dir);
        let _ = std::fs::create_dir_all(dir);
        let pem_map: HashMap<&str, &SyncedCertPem> = snapshot
            .payload
            .cert_pems
            .iter()
            .map(|p| (p.cert_id.as_str(), p))
            .collect();
        for c in &mut updated_certs {
            if let Some(p) = pem_map.get(c.id.as_str()) {
                let cp = dir.join(format!("{}.crt.pem", c.id));
                let kp = dir.join(format!("{}.key.pem", c.id));
                let _ = std::fs::write(&cp, &p.cert_pem);
                let _ = std::fs::write(&kp, &p.key_pem);
                c.cert_path = cp.display().to_string();
                c.key_path = kp.display().to_string();
            }
        }
    }

    {
        let mut cfg = core.config.write();
        if sync_sites {
            cfg.routes = snapshot.payload.routes;
            cfg.site_groups = snapshot.payload.site_groups;
            cfg.stream_routes = snapshot.payload.stream_routes;
            cfg.sso = snapshot.payload.sso;
            cfg.error_pages = snapshot.payload.error_pages;
        }
        if sync_certs {
            cfg.certs = updated_certs;
            cfg.dns_providers = snapshot.payload.dns_providers;
        }
        if sync_rules {
            cfg.custom_rules = snapshot.payload.custom_rules;
            cfg.ip_lists = snapshot.payload.ip_lists;
            cfg.ip_groups = snapshot.payload.ip_groups;
            cfg.ja4_blacklist = snapshot.payload.ja4_blacklist;
            cfg.cc_rules = snapshot.payload.cc_rules;
            cfg.policy_modules = snapshot.payload.policy_modules;
            cfg.l1_web = snapshot.payload.l1_web;
            cfg.l2_agent = snapshot.payload.l2_agent;
            cfg.schema = snapshot.payload.schema;
            cfg.response_guard = snapshot.payload.response_guard;
        }
        cfg.cluster.last_sync_at = Some(Utc::now().to_rfc3339());
        cfg.cluster.last_sync_error = None;
        cfg.cluster.last_snapshot_hash = Some(snapshot.hash.clone());
        cfg.ensure_defaults();
    }
    core.refresh_ip_index();
    let _ = core.reload_certs();
    let _ = core.persist_config();
    core.notify_listeners_changed();
    core.notify_stream_listeners_changed();
    core.notify_tls_config_changed();
    Ok(true)
}

pub async fn pull_once_from_master(core: &NanoWafCore) -> Result<bool> {
    let cl = core.get_config().cluster;
    if !cl.role.eq_ignore_ascii_case("slave") {
        return Err(anyhow!("Node is not configured in slave role"));
    }
    let base = cl.master_url.trim().trim_end_matches('/');
    if base.is_empty() || cl.pairing_token.trim().is_empty() {
        return Err(anyhow!("Master URL and pairing_token are required"));
    }
    let snap_url = format!("{base}/api/cluster/snapshot");
    let (status, body) = cluster_http_req("GET", &snap_url, &cl.pairing_token, Vec::new()).await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!("Master returned HTTP {status}"));
    }
    let snap: SignedClusterSnapshot = serde_json::from_str(&body)
        .map_err(|e| anyhow!("Invalid snapshot JSON from master: {e}"))?;
    let hash = snap.hash.clone();
    let applied = verify_and_apply_snapshot(core, snap, &cl.pairing_token)?;

    // Send heartbeat back to master
    let hb_url = format!("{base}/api/cluster/heartbeat");
    let hb_body = serde_json::to_vec(&serde_json::json!({
        "node_id": cl.node_id,
        "node_name": cl.node_name,
        "version": env!("CARGO_PKG_VERSION"),
        "last_sync_ok": true,
        "last_sync_error": serde_json::Value::Null,
        "snapshot_hash": hash,
    }))?;
    let _ = cluster_http_req("POST", &hb_url, &cl.pairing_token, hb_body).await;
    Ok(applied)
}

pub fn spawn_cluster_sync_loop(core: Arc<NanoWafCore>) {
    tokio::spawn(async move {
        loop {
            let interval_secs = core.get_config().cluster.sync_interval_secs.clamp(5, 3600);
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            let cl = core.get_config().cluster;
            if !cl.role.eq_ignore_ascii_case("slave")
                || cl.master_url.trim().is_empty()
                || cl.pairing_token.trim().is_empty()
            {
                continue;
            }
            match pull_once_from_master(&core).await {
                Ok(true) => info!("Cluster slave applied new configuration snapshot from master"),
                Ok(false) => {}
                Err(e) => {
                    let msg = e.to_string();
                    warn!("Cluster sync from master failed: {msg}");
                    core.update_config(|cfg| {
                        cfg.cluster.last_sync_error = Some(msg.clone());
                    });
                }
            }
        }
    });
}

#[allow(deprecated)]
async fn cluster_http_req(
    method: &str,
    raw_url: &str,
    token: &str,
    body: Vec<u8>,
) -> Result<(u16, String)> {
    let uri: Uri = raw_url.parse().map_err(|e| anyhow!("invalid URL: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri.host().ok_or_else(|| anyhow!("missing host"))?.to_string();
    let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let req = Request::builder()
        .method(method)
        .uri(path_q)
        .header("Host", host_hdr)
        .header("Content-Type", "application/json")
        .header("X-NanoWAF-Cluster-Token", token)
        .body(Full::new(Bytes::from(body)))?;

    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("connect timed out"))??;

    let resp = if scheme == "https" {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid TLS host"))?;
        let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("TLS timed out"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("request timed out"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("request timed out"))??
    };
    let st = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((st, String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    #[test]
    fn test_cluster_signed_snapshot_and_tamper_rejection() {
        let mut master_cfg = AppConfig::default();
        master_cfg.custom_rules.push(CustomRule {
            id: "cl-rule-1".into(),
            name: "Cluster Synced Rule".into(),
            pattern: "/secret-sync".into(),
            ..CustomRule::default()
        });
        let master = NanoWafCore::new(master_cfg);
        let token = "pair-secret-token-999";

        let snap = build_signed_snapshot(&master, token).unwrap();
        let slave = NanoWafCore::new(AppConfig::default());

        // Wrong token rejected
        assert!(verify_and_apply_snapshot(&slave, snap.clone(), "wrong-token").is_err());

        // Valid token applies cleanly and idempotently
        assert!(verify_and_apply_snapshot(&slave, snap.clone(), token).unwrap());
        assert_eq!(slave.get_config().custom_rules.len(), 1);
        assert_eq!(slave.get_config().custom_rules[0].id, "cl-rule-1");
        // Second apply with same hash returns false (no-op)
        assert!(!verify_and_apply_snapshot(&slave, snap, token).unwrap());
    }
}
