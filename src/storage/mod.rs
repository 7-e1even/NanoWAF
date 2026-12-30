//! Embedded SQLite (WAL) Persistent Storage Engine with Zero-Blocking Async Batch Writer.
//!
//! Architecture:
//! - Exposes a clean `StorageBackend` trait so external PostgreSQL/ClickHouse backends can be plugged in later.
//! - Default `SqliteStorage` compiles bundled SQLite into the single binary (zero external runtime dependencies).
//! - Proxy hot path NEVER blocks on disk I/O: writes enqueue onto a bounded `sync_channel` and a dedicated
//!   background writer thread batches up to 500 operations or 150 ms into a single WAL transaction.
//! - Stores: `security_events`, `access_logs`, `challenge_logs`, `audit_logs`, `minute_metrics`,
//!   `saved_reports`, `rule_hits`, and `users` (for Phase 6 multi-user RBAC).

use crate::telemetry::{PagedEventsResponse, SavedReport};
use crate::types::SecurityEvent;
use anyhow::Result;
use chrono::Utc;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

const WRITE_QUEUE_CAPACITY: usize = 16_384;
const BATCH_MAX_OPS: usize = 500;
const BATCH_FLUSH_MS: u64 = 150;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLogEntry {
    pub id: i64,
    pub ts_unix: i64,
    pub timestamp: String,
    pub request_id: String,
    pub client_ip: String,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub route_name: String,
    pub status_code: u16,
    pub is_waf_response: bool,
    pub bytes_sent: u64,
    pub latency_ms: u64,
    pub user_agent: String,
    pub referer: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeLogEntry {
    pub id: i64,
    pub ts_unix: i64,
    pub timestamp: String,
    pub request_id: String,
    /// "captcha" | "auth" | "waiting_room"
    pub kind: String,
    pub client_ip: String,
    pub route_name: String,
    pub host: String,
    pub path: String,
    pub username: String,
    /// "issued" | "passed" | "failed" | "queued" | "admitted"
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts_unix: i64,
    pub timestamp: String,
    pub actor: String,
    pub actor_role: String,
    pub client_ip: String,
    pub action: String,
    pub resource: String,
    pub detail: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedMinuteMetric {
    pub minute_bucket: i64,
    pub route_name: String,
    pub requests: u64,
    pub blocked: u64,
    pub deceived: u64,
    pub waf_4xx: u64,
    pub origin_4xx: u64,
    pub origin_5xx: u64,
    pub attack: u64,
    pub acl: u64,
    pub cc: u64,
    pub waiting_room: u64,
    pub captcha: u64,
    pub auth: u64,
    pub tamper: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PagedAccessLogsResponse {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub items: Vec<AccessLogEntry>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PagedChallengeLogsResponse {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub items: Vec<ChallengeLogEntry>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PagedAuditLogsResponse {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub items: Vec<AuditLogEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageStats {
    pub backend: String,
    pub db_path: String,
    pub file_size_bytes: u64,
    pub security_events_count: u64,
    pub access_logs_count: u64,
    pub challenge_logs_count: u64,
    pub audit_logs_count: u64,
    pub reports_count: u64,
    pub minute_metrics_count: u64,
    pub dropped_writes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EventQueryFilter {
    pub page: usize,
    pub page_size: usize,
    pub ip: Option<String>,
    pub path: Option<String>,
    pub site: Option<String>,
    pub action: Option<String>,
    pub category: Option<String>,
    pub rule_id: Option<String>,
    pub scope: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct AccessLogFilter {
    pub page: usize,
    pub page_size: usize,
    pub site: Option<String>,
    pub ip: Option<String>,
    pub path: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub is_waf_response: Option<bool>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ChallengeLogFilter {
    pub page: usize,
    pub page_size: usize,
    pub kind: Option<String>,
    pub ip: Option<String>,
    pub site: Option<String>,
    pub outcome: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditLogFilter {
    pub page: usize,
    pub page_size: usize,
    pub actor: Option<String>,
    pub resource: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleUserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    /// "super_admin" | "admin" | "operator" | "auditor" | "read_only"
    pub role: String,
    pub enabled: bool,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub must_change_password: bool,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

enum DbWriteOp {
    SecurityEvent {
        event: Box<SecurityEvent>,
        scope: String,
        primary_category: String,
        primary_rule_id: String,
    },
    AccessLog(Box<AccessLogEntry>),
    ChallengeLog(Box<ChallengeLogEntry>),
    AuditLog(Box<AuditLogEntry>),
    MinuteMetricDelta(PersistedMinuteMetric),
    RuleHit {
        rule_id: String,
        day_bucket: String,
    },
    SaveReport(Box<SavedReport>),
    DeleteReport(String),
    Flush(mpsc::Sender<()>),
}

/// Pluggable persistence backend trait (default: embedded `SqliteStorage`; future: Postgres/ClickHouse).
pub trait StorageBackend: Send + Sync {
    fn enqueue_security_event(&self, event: SecurityEvent, scope: &str);
    fn enqueue_access_log(&self, entry: AccessLogEntry);
    fn enqueue_challenge_log(&self, entry: ChallengeLogEntry);
    fn enqueue_audit_log(&self, entry: AuditLogEntry);
    fn enqueue_minute_metric(&self, metric: PersistedMinuteMetric);
    fn enqueue_rule_hit(&self, rule_id: &str);
    fn save_report(&self, report: SavedReport);
    fn delete_report(&self, id: &str);
    fn flush(&self);

    fn query_security_events(&self, filter: &EventQueryFilter) -> PagedEventsResponse;
    fn get_security_event(&self, request_id: &str) -> Option<SecurityEvent>;
    fn load_recent_security_events(&self, limit: usize) -> Vec<SecurityEvent>;
    fn export_security_events_csv(&self, filter: &EventQueryFilter, max_rows: usize) -> String;
    fn export_security_events_jsonl(&self, filter: &EventQueryFilter, max_rows: usize) -> String;

    fn query_access_logs(&self, filter: &AccessLogFilter) -> PagedAccessLogsResponse;
    fn query_challenge_logs(&self, filter: &ChallengeLogFilter) -> PagedChallengeLogsResponse;
    fn query_audit_logs(&self, filter: &AuditLogFilter) -> PagedAuditLogsResponse;
    fn query_minute_metrics(
        &self,
        from_min: i64,
        to_min: i64,
        site_filter: Option<&str>,
    ) -> Vec<PersistedMinuteMetric>;

    fn list_reports(&self) -> Vec<SavedReport>;
    fn get_report(&self, id: &str) -> Option<SavedReport>;
    fn get_rule_hit_counts(&self) -> HashMap<String, (u64, u64)>;

    fn list_users(&self) -> Vec<ConsoleUserRecord>;
    fn get_user_by_username(&self, username: &str) -> Option<ConsoleUserRecord>;
    fn get_user_by_id(&self, id: &str) -> Option<ConsoleUserRecord>;
    fn upsert_user(&self, user: &ConsoleUserRecord) -> Result<()>;
    fn delete_user(&self, id: &str) -> Result<bool>;
    fn update_user_last_login(&self, id: &str);

    fn cleanup_expired(&self, retention_days: u32, access_retention_days: u32) -> (u64, u64);
    fn stats(&self) -> StorageStats;
}

pub struct SqliteStorage {
    db_path: Option<PathBuf>,
    read_conn: Mutex<Connection>,
    tx: SyncSender<DbWriteOp>,
    dropped_writes: Arc<AtomicU64>,
}

impl SqliteStorage {
    /// Open a persistent WAL SQLite database on disk (creating parent directories if needed).
    pub fn open_file(path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let write_conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        init_pragmas_and_schema(&write_conn, true)?;

        let read_conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let _ = read_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA temp_store = MEMORY;");

        info!("Embedded SQLite WAL storage initialized at `{}`", path.display());
        Ok(Self::spawn_writer(Some(path.to_path_buf()), write_conn, read_conn))
    }

    /// Open an isolated in-memory shared-cache SQLite instance (for unit/E2E tests or ephemeral mode).
    pub fn open_in_memory() -> Result<Arc<Self>> {
        let uri = format!(
            "file:nanowaf_mem_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4().simple()
        );
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let write_conn = Connection::open_with_flags(&uri, flags)?;
        init_pragmas_and_schema(&write_conn, false)?;
        let read_conn = Connection::open_with_flags(&uri, flags)?;
        let _ = read_conn.execute_batch("PRAGMA busy_timeout = 5000;");
        Ok(Self::spawn_writer(None, write_conn, read_conn))
    }

    fn spawn_writer(
        db_path: Option<PathBuf>,
        mut write_conn: Connection,
        read_conn: Connection,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<DbWriteOp>(WRITE_QUEUE_CAPACITY);
        let dropped_writes = Arc::new(AtomicU64::new(0));

        let _ = std::thread::Builder::new()
            .name("nanowaf-sqlite-writer".to_string())
            .spawn(move || {
                let mut batch: Vec<DbWriteOp> = Vec::with_capacity(BATCH_MAX_OPS);
                let mut flush_waiters: Vec<mpsc::Sender<()>> = Vec::new();
                let mut ops_since_checkpoint: u64 = 0;

                loop {
                    let first = match rx.recv() {
                        Ok(op) => op,
                        Err(_) => break,
                    };
                    match first {
                        DbWriteOp::Flush(ack) => flush_waiters.push(ack),
                        other => batch.push(other),
                    }

                    let deadline = std::time::Instant::now() + Duration::from_millis(BATCH_FLUSH_MS);
                    while batch.len() < BATCH_MAX_OPS && flush_waiters.is_empty() {
                        let rem = deadline.saturating_duration_since(std::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match rx.recv_timeout(rem) {
                            Ok(DbWriteOp::Flush(ack)) => {
                                flush_waiters.push(ack);
                                break;
                            }
                            Ok(op) => batch.push(op),
                            Err(mpsc::RecvTimeoutError::Timeout) => break,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    // Drain any already queued ops before committing
                    while batch.len() < BATCH_MAX_OPS {
                        match rx.try_recv() {
                            Ok(DbWriteOp::Flush(ack)) => flush_waiters.push(ack),
                            Ok(op) => batch.push(op),
                            Err(_) => break,
                        }
                    }

                    if !batch.is_empty() {
                        let count = batch.len() as u64;
                        if let Err(e) = apply_batch(&mut write_conn, &batch) {
                            warn!("SQLite batch write error: {e}");
                        }
                        batch.clear();
                        ops_since_checkpoint += count;
                        if ops_since_checkpoint >= 10_000 {
                            let _ = write_conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                            ops_since_checkpoint = 0;
                        }
                    }

                    for ack in flush_waiters.drain(..) {
                        let _ = ack.send(());
                    }
                }
            });

        Arc::new(Self {
            db_path,
            read_conn: Mutex::new(read_conn),
            tx,
            dropped_writes,
        })
    }

    fn send_non_blocking(&self, op: DbWriteOp) {
        if self.tx.try_send(op).is_err() {
            self.dropped_writes.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn init_pragmas_and_schema(conn: &Connection, is_file: bool) -> Result<()> {
    if is_file {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_autocheckpoint = 1000;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;",
        )?;
    } else {
        conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA temp_store = MEMORY;")?;
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_unix INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            request_id TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            client_id TEXT NOT NULL,
            country TEXT,
            asn INTEGER,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT NOT NULL,
            route_name TEXT NOT NULL,
            action TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            total_score INTEGER NOT NULL,
            agent_risk_score INTEGER NOT NULL,
            latency_us INTEGER NOT NULL,
            reason TEXT NOT NULL,
            category TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            scope TEXT NOT NULL,
            ja4 TEXT,
            payload_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events(ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_sec_events_reqid ON security_events(request_id);
        CREATE INDEX IF NOT EXISTS idx_sec_events_ip ON security_events(client_ip, ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_sec_events_route ON security_events(route_name, ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_sec_events_rule ON security_events(rule_id, ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_sec_events_scope ON security_events(scope, ts_unix DESC);

        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_unix INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            request_id TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            country TEXT,
            asn INTEGER,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT NOT NULL,
            route_name TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            is_waf_response INTEGER NOT NULL,
            bytes_sent INTEGER NOT NULL,
            latency_ms INTEGER NOT NULL,
            user_agent TEXT NOT NULL,
            referer TEXT NOT NULL,
            protocol TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_access_ts ON access_logs(ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_access_route ON access_logs(route_name, ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_access_ip ON access_logs(client_ip, ts_unix DESC);

        CREATE TABLE IF NOT EXISTS challenge_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_unix INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            request_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            route_name TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            username TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_chal_ts ON challenge_logs(ts_unix DESC);
        CREATE INDEX IF NOT EXISTS idx_chal_kind ON challenge_logs(kind, ts_unix DESC);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_unix INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            detail TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts_unix DESC);

        CREATE TABLE IF NOT EXISTS minute_metrics (
            minute_bucket INTEGER NOT NULL,
            route_name TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            deceived INTEGER NOT NULL DEFAULT 0,
            waf_4xx INTEGER NOT NULL DEFAULT 0,
            origin_4xx INTEGER NOT NULL DEFAULT 0,
            origin_5xx INTEGER NOT NULL DEFAULT 0,
            attack INTEGER NOT NULL DEFAULT 0,
            acl INTEGER NOT NULL DEFAULT 0,
            cc INTEGER NOT NULL DEFAULT 0,
            waiting_room INTEGER NOT NULL DEFAULT 0,
            captcha INTEGER NOT NULL DEFAULT 0,
            auth INTEGER NOT NULL DEFAULT 0,
            tamper INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (minute_bucket, route_name)
        );
        CREATE INDEX IF NOT EXISTS idx_metrics_min ON minute_metrics(minute_bucket DESC);

        CREATE TABLE IF NOT EXISTS saved_reports (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            ts_unix INTEGER NOT NULL,
            name TEXT NOT NULL,
            site_filter TEXT,
            window_mins INTEGER NOT NULL,
            report_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_reports_ts ON saved_reports(ts_unix DESC);

        CREATE TABLE IF NOT EXISTS rule_hits (
            rule_id TEXT NOT NULL,
            day_bucket TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (rule_id, day_bucket)
        );

        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            last_login_at TEXT
        );",
    )?;
    Ok(())
}

fn apply_batch(conn: &mut Connection, ops: &[DbWriteOp]) -> Result<()> {
    let tx = conn.transaction()?;
    for op in ops {
        match op {
            DbWriteOp::SecurityEvent {
                event,
                scope,
                primary_category,
                primary_rule_id,
            } => {
                let ts_unix = parse_rfc3339_unix(&event.timestamp);
                let action_str = format!("{:?}", event.action).to_ascii_lowercase();
                let payload_json = serde_json::to_string(event.as_ref()).unwrap_or_default();
                tx.execute(
                    "INSERT INTO security_events (
                        ts_unix, timestamp, request_id, client_ip, client_id, country, asn,
                        method, host, path, query, route_name, action, status_code,
                        total_score, agent_risk_score, latency_us, reason, category,
                        rule_id, scope, ja4, payload_json
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
                    params![
                        ts_unix,
                        event.timestamp,
                        event.request_id,
                        event.client_ip,
                        event.client_id,
                        event.country,
                        event.asn.map(|a| a as i64),
                        event.method,
                        event.host,
                        event.path,
                        event.query,
                        event.route_name,
                        action_str,
                        event.status_code as i64,
                        event.total_score as i64,
                        event.agent_risk_score as i64,
                        event.latency_us as i64,
                        event.reason,
                        primary_category,
                        primary_rule_id,
                        scope,
                        event.ja4,
                        payload_json,
                    ],
                )?;
            }
            DbWriteOp::AccessLog(e) => {
                tx.execute(
                    "INSERT INTO access_logs (
                        ts_unix, timestamp, request_id, client_ip, country, asn,
                        method, host, path, query, route_name, status_code,
                        is_waf_response, bytes_sent, latency_ms, user_agent, referer, protocol
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                    params![
                        e.ts_unix,
                        e.timestamp,
                        e.request_id,
                        e.client_ip,
                        e.country,
                        e.asn.map(|a| a as i64),
                        e.method,
                        e.host,
                        e.path,
                        e.query,
                        e.route_name,
                        e.status_code as i64,
                        if e.is_waf_response { 1i64 } else { 0i64 },
                        e.bytes_sent as i64,
                        e.latency_ms as i64,
                        e.user_agent,
                        e.referer,
                        e.protocol,
                    ],
                )?;
            }
            DbWriteOp::ChallengeLog(e) => {
                tx.execute(
                    "INSERT INTO challenge_logs (
                        ts_unix, timestamp, request_id, kind, client_ip, route_name,
                        host, path, username, outcome, detail
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                    params![
                        e.ts_unix,
                        e.timestamp,
                        e.request_id,
                        e.kind,
                        e.client_ip,
                        e.route_name,
                        e.host,
                        e.path,
                        e.username,
                        e.outcome,
                        e.detail,
                    ],
                )?;
            }
            DbWriteOp::AuditLog(e) => {
                tx.execute(
                    "INSERT INTO audit_logs (
                        ts_unix, timestamp, actor, actor_role, client_ip, action, resource, detail, status
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        e.ts_unix,
                        e.timestamp,
                        e.actor,
                        e.actor_role,
                        e.client_ip,
                        e.action,
                        e.resource,
                        e.detail,
                        e.status,
                    ],
                )?;
            }
            DbWriteOp::MinuteMetricDelta(m) => {
                tx.execute(
                    "INSERT INTO minute_metrics (
                        minute_bucket, route_name, requests, blocked, deceived,
                        waf_4xx, origin_4xx, origin_5xx, attack, acl, cc,
                        waiting_room, captcha, auth, tamper
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
                    ON CONFLICT(minute_bucket, route_name) DO UPDATE SET
                        requests = requests + excluded.requests,
                        blocked = blocked + excluded.blocked,
                        deceived = deceived + excluded.deceived,
                        waf_4xx = waf_4xx + excluded.waf_4xx,
                        origin_4xx = origin_4xx + excluded.origin_4xx,
                        origin_5xx = origin_5xx + excluded.origin_5xx,
                        attack = attack + excluded.attack,
                        acl = acl + excluded.acl,
                        cc = cc + excluded.cc,
                        waiting_room = waiting_room + excluded.waiting_room,
                        captcha = captcha + excluded.captcha,
                        auth = auth + excluded.auth,
                        tamper = tamper + excluded.tamper",
                    params![
                        m.minute_bucket,
                        m.route_name,
                        m.requests as i64,
                        m.blocked as i64,
                        m.deceived as i64,
                        m.waf_4xx as i64,
                        m.origin_4xx as i64,
                        m.origin_5xx as i64,
                        m.attack as i64,
                        m.acl as i64,
                        m.cc as i64,
                        m.waiting_room as i64,
                        m.captcha as i64,
                        m.auth as i64,
                        m.tamper as i64,
                    ],
                )?;
            }
            DbWriteOp::RuleHit {
                rule_id,
                day_bucket,
            } => {
                tx.execute(
                    "INSERT INTO rule_hits (rule_id, day_bucket, hits) VALUES (?1, ?2, 1)
                     ON CONFLICT(rule_id, day_bucket) DO UPDATE SET hits = hits + 1",
                    params![rule_id, day_bucket],
                )?;
            }
            DbWriteOp::SaveReport(r) => {
                let ts_unix = parse_rfc3339_unix(&r.created_at);
                let json_str = serde_json::to_string(r.as_ref()).unwrap_or_default();
                tx.execute(
                    "INSERT OR REPLACE INTO saved_reports (id, created_at, ts_unix, name, site_filter, window_mins, report_json)
                     VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        r.id,
                        r.created_at,
                        ts_unix,
                        r.name,
                        r.site_filter,
                        r.window_mins as i64,
                        json_str,
                    ],
                )?;
            }
            DbWriteOp::DeleteReport(id) => {
                tx.execute("DELETE FROM saved_reports WHERE id = ?1", params![id])?;
            }
            DbWriteOp::Flush(_) => {}
        }
    }
    tx.commit()?;
    Ok(())
}

fn build_event_where(filter: &EventQueryFilter) -> (String, Vec<rusqlite::types::Value>) {
    let mut clauses = Vec::new();
    let mut vals: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref scope) = filter.scope {
        if !scope.is_empty() && scope != "all" {
            clauses.push("scope = ?".to_string());
            vals.push(scope.clone().into());
        }
    }
    if let Some(ref ip) = filter.ip {
        if !ip.is_empty() {
            clauses.push("(client_ip LIKE ? OR client_id LIKE ?)".to_string());
            let pat = format!("%{ip}%");
            vals.push(pat.clone().into());
            vals.push(pat.into());
        }
    }
    if let Some(ref path) = filter.path {
        if !path.is_empty() {
            clauses.push("(LOWER(path) LIKE ? OR LOWER(query) LIKE ?)".to_string());
            let pat = format!("%{}%", path.to_ascii_lowercase());
            vals.push(pat.clone().into());
            vals.push(pat.into());
        }
    }
    if let Some(ref site) = filter.site {
        if !site.is_empty() {
            clauses.push("(LOWER(route_name) = ? OR LOWER(host) LIKE ?)".to_string());
            vals.push(site.to_ascii_lowercase().into());
            vals.push(format!("%{}%", site.to_ascii_lowercase()).into());
        }
    }
    if let Some(ref action) = filter.action {
        if !action.is_empty() && action != "all" {
            clauses.push("action = ?".to_string());
            vals.push(action.to_ascii_lowercase().into());
        }
    }
    if let Some(ref cat) = filter.category {
        if !cat.is_empty() {
            clauses.push("(LOWER(category) LIKE ? OR LOWER(reason) LIKE ? OR LOWER(rule_id) LIKE ?)".to_string());
            let pat = format!("%{}%", cat.to_ascii_lowercase());
            vals.push(pat.clone().into());
            vals.push(pat.clone().into());
            vals.push(pat.into());
        }
    }
    if let Some(ref rid) = filter.rule_id {
        if !rid.is_empty() {
            clauses.push("(rule_id = ? OR LOWER(reason) LIKE ?)".to_string());
            vals.push(rid.clone().into());
            vals.push(format!("%{}%", rid.to_ascii_lowercase()).into());
        }
    }
    if let Some(ref country) = filter.country {
        if !country.is_empty() {
            clauses.push("LOWER(country) LIKE ?".to_string());
            vals.push(format!("%{}%", country.to_ascii_lowercase()).into());
        }
    }
    if let Some(asn) = filter.asn {
        clauses.push("asn = ?".to_string());
        vals.push((asn as i64).into());
    }
    if let Some(from_ts) = filter.from_ts {
        clauses.push("ts_unix >= ?".to_string());
        vals.push(from_ts.into());
    }
    if let Some(to_ts) = filter.to_ts {
        clauses.push("ts_unix <= ?".to_string());
        vals.push(to_ts.into());
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    (where_sql, vals)
}

impl StorageBackend for SqliteStorage {
    fn enqueue_security_event(&self, event: SecurityEvent, scope: &str) {
        let primary_category = event
            .findings
            .first()
            .map(|f| f.category.clone())
            .unwrap_or_else(|| event.reason.clone());
        let primary_rule_id = event
            .findings
            .first()
            .map(|f| f.rule_id.clone())
            .unwrap_or_default();
        self.send_non_blocking(DbWriteOp::SecurityEvent {
            event: Box::new(event),
            scope: scope.to_string(),
            primary_category,
            primary_rule_id,
        });
    }

    fn enqueue_access_log(&self, entry: AccessLogEntry) {
        self.send_non_blocking(DbWriteOp::AccessLog(Box::new(entry)));
    }

    fn enqueue_challenge_log(&self, entry: ChallengeLogEntry) {
        self.send_non_blocking(DbWriteOp::ChallengeLog(Box::new(entry)));
    }

    fn enqueue_audit_log(&self, entry: AuditLogEntry) {
        self.send_non_blocking(DbWriteOp::AuditLog(Box::new(entry)));
    }

    fn enqueue_minute_metric(&self, metric: PersistedMinuteMetric) {
        self.send_non_blocking(DbWriteOp::MinuteMetricDelta(metric));
    }

    fn enqueue_rule_hit(&self, rule_id: &str) {
        let day_bucket = Utc::now().format("%Y-%m-%d").to_string();
        self.send_non_blocking(DbWriteOp::RuleHit {
            rule_id: rule_id.to_string(),
            day_bucket,
        });
    }

    fn save_report(&self, report: SavedReport) {
        self.send_non_blocking(DbWriteOp::SaveReport(Box::new(report)));
    }

    fn delete_report(&self, id: &str) {
        self.send_non_blocking(DbWriteOp::DeleteReport(id.to_string()));
    }

    fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(DbWriteOp::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }

    fn query_security_events(&self, filter: &EventQueryFilter) -> PagedEventsResponse {
        let p = filter.page.max(1);
        let ps = filter.page_size.clamp(1, 200);
        let offset = ((p - 1) * ps) as i64;
        let (where_sql, vals) = build_event_where(filter);

        let Ok(conn) = self.read_conn.lock() else {
            return PagedEventsResponse {
                total: 0,
                page: p,
                page_size: ps,
                items: Vec::new(),
            };
        };

        let count_sql = format!("SELECT COUNT(*) FROM security_events {where_sql}");
        let total: usize = conn
            .query_row(
                &count_sql,
                rusqlite::params_from_iter(vals.iter()),
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;

        let mut query_vals = vals;
        query_vals.push((ps as i64).into());
        query_vals.push(offset.into());
        let data_sql = format!(
            "SELECT payload_json FROM security_events {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&data_sql) {
            if let Ok(rows) =
                stmt.query_map(rusqlite::params_from_iter(query_vals.iter()), |r| {
                    r.get::<_, String>(0)
                })
            {
                for raw in rows.flatten() {
                    if let Ok(ev) = serde_json::from_str::<SecurityEvent>(&raw) {
                        items.push(ev);
                    }
                }
            }
        }
        PagedEventsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }

    fn get_security_event(&self, request_id: &str) -> Option<SecurityEvent> {
        let conn = self.read_conn.lock().ok()?;
        let raw: String = conn
            .query_row(
                "SELECT payload_json FROM security_events WHERE request_id = ?1 ORDER BY id DESC LIMIT 1",
                params![request_id],
                |r| r.get(0),
            )
            .ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn load_recent_security_events(&self, limit: usize) -> Vec<SecurityEvent> {
        let Ok(conn) = self.read_conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT payload_json FROM security_events ORDER BY id DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0)) {
                for raw in rows.flatten() {
                    if let Ok(ev) = serde_json::from_str::<SecurityEvent>(&raw) {
                        out.push(ev);
                    }
                }
            }
        }
        out.reverse();
        out
    }

    fn export_security_events_csv(&self, filter: &EventQueryFilter, max_rows: usize) -> String {
        let mut csv = String::from(
            "timestamp,request_id,client_ip,country,asn,site,host,method,path,action,status,score,rule_id,reason,ja4\n",
        );
        let (where_sql, mut vals) = build_event_where(filter);
        vals.push((max_rows.clamp(1, 50_000) as i64).into());
        let sql = format!(
            "SELECT timestamp,request_id,client_ip,COALESCE(country,''),COALESCE(asn,0),route_name,host,method,path,action,status_code,total_score,rule_id,reason,COALESCE(ja4,'') FROM security_events {where_sql} ORDER BY id DESC LIMIT ?"
        );
        if let Ok(conn) = self.read_conn.lock() {
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                        r.get::<_, String>(14)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let asn_s = if row.4 > 0 {
                            format!("AS{}", row.4)
                        } else {
                            String::new()
                        };
                        csv.push_str(&format!(
                            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                            csv_esc(&row.0),
                            csv_esc(&row.1),
                            csv_esc(&row.2),
                            csv_esc(&row.3),
                            csv_esc(&asn_s),
                            csv_esc(&row.5),
                            csv_esc(&row.6),
                            csv_esc(&row.7),
                            csv_esc(&row.8),
                            csv_esc(&row.9),
                            row.10,
                            row.11,
                            csv_esc(&row.12),
                            csv_esc(&row.13),
                            csv_esc(&row.14),
                        ));
                    }
                }
            }
        }
        csv
    }

    fn export_security_events_jsonl(&self, filter: &EventQueryFilter, max_rows: usize) -> String {
        let mut out = String::new();
        let (where_sql, mut vals) = build_event_where(filter);
        vals.push((max_rows.clamp(1, 50_000) as i64).into());
        let sql = format!(
            "SELECT payload_json FROM security_events {where_sql} ORDER BY id DESC LIMIT ?"
        );
        if let Ok(conn) = self.read_conn.lock() {
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                    r.get::<_, String>(0)
                }) {
                    for line in rows.flatten() {
                        out.push_str(&line);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    fn query_access_logs(&self, filter: &AccessLogFilter) -> PagedAccessLogsResponse {
        let p = filter.page.max(1);
        let ps = filter.page_size.clamp(1, 200);
        let offset = ((p - 1) * ps) as i64;

        let mut clauses = Vec::new();
        let mut vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ref site) = filter.site {
            if !site.is_empty() {
                clauses.push("(LOWER(route_name) = ? OR LOWER(host) LIKE ?)".to_string());
                vals.push(site.to_ascii_lowercase().into());
                vals.push(format!("%{}%", site.to_ascii_lowercase()).into());
            }
        }
        if let Some(ref ip) = filter.ip {
            if !ip.is_empty() {
                clauses.push("client_ip LIKE ?".to_string());
                vals.push(format!("%{ip}%").into());
            }
        }
        if let Some(ref path) = filter.path {
            if !path.is_empty() {
                clauses.push("LOWER(path) LIKE ?".to_string());
                vals.push(format!("%{}%", path.to_ascii_lowercase()).into());
            }
        }
        if let Some(smin) = filter.status_min {
            clauses.push("status_code >= ?".to_string());
            vals.push((smin as i64).into());
        }
        if let Some(smax) = filter.status_max {
            clauses.push("status_code <= ?".to_string());
            vals.push((smax as i64).into());
        }
        if let Some(is_waf) = filter.is_waf_response {
            clauses.push("is_waf_response = ?".to_string());
            vals.push(if is_waf { 1i64 } else { 0i64 }.into());
        }
        if let Some(from_ts) = filter.from_ts {
            clauses.push("ts_unix >= ?".to_string());
            vals.push(from_ts.into());
        }
        if let Some(to_ts) = filter.to_ts {
            clauses.push("ts_unix <= ?".to_string());
            vals.push(to_ts.into());
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let Ok(conn) = self.read_conn.lock() else {
            return PagedAccessLogsResponse::default();
        };
        let total: usize = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM access_logs {where_sql}"),
                rusqlite::params_from_iter(vals.iter()),
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;

        vals.push((ps as i64).into());
        vals.push(offset.into());
        let sql = format!(
            "SELECT id,ts_unix,timestamp,request_id,client_ip,country,asn,method,host,path,query,route_name,status_code,is_waf_response,bytes_sent,latency_ms,user_agent,referer,protocol
             FROM access_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(AccessLogEntry {
                    id: r.get(0)?,
                    ts_unix: r.get(1)?,
                    timestamp: r.get(2)?,
                    request_id: r.get(3)?,
                    client_ip: r.get(4)?,
                    country: r.get(5)?,
                    asn: r.get::<_, Option<i64>>(6)?.map(|a| a as u32),
                    method: r.get(7)?,
                    host: r.get(8)?,
                    path: r.get(9)?,
                    query: r.get(10)?,
                    route_name: r.get(11)?,
                    status_code: r.get::<_, i64>(12)? as u16,
                    is_waf_response: r.get::<_, i64>(13)? != 0,
                    bytes_sent: r.get::<_, i64>(14)?.max(0) as u64,
                    latency_ms: r.get::<_, i64>(15)?.max(0) as u64,
                    user_agent: r.get(16)?,
                    referer: r.get(17)?,
                    protocol: r.get(18)?,
                })
            }) {
                items.extend(rows.flatten());
            }
        }
        PagedAccessLogsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }

    fn query_challenge_logs(&self, filter: &ChallengeLogFilter) -> PagedChallengeLogsResponse {
        let p = filter.page.max(1);
        let ps = filter.page_size.clamp(1, 200);
        let offset = ((p - 1) * ps) as i64;
        let mut clauses = Vec::new();
        let mut vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ref k) = filter.kind {
            if !k.is_empty() && k != "all" {
                clauses.push("kind = ?".to_string());
                vals.push(k.clone().into());
            }
        }
        if let Some(ref ip) = filter.ip {
            if !ip.is_empty() {
                clauses.push("client_ip LIKE ?".to_string());
                vals.push(format!("%{ip}%").into());
            }
        }
        if let Some(ref site) = filter.site {
            if !site.is_empty() {
                clauses.push("LOWER(route_name) = ?".to_string());
                vals.push(site.to_ascii_lowercase().into());
            }
        }
        if let Some(ref out) = filter.outcome {
            if !out.is_empty() && out != "all" {
                clauses.push("outcome = ?".to_string());
                vals.push(out.clone().into());
            }
        }
        if let Some(from_ts) = filter.from_ts {
            clauses.push("ts_unix >= ?".to_string());
            vals.push(from_ts.into());
        }
        if let Some(to_ts) = filter.to_ts {
            clauses.push("ts_unix <= ?".to_string());
            vals.push(to_ts.into());
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let Ok(conn) = self.read_conn.lock() else {
            return PagedChallengeLogsResponse::default();
        };
        let total: usize = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM challenge_logs {where_sql}"),
                rusqlite::params_from_iter(vals.iter()),
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;
        vals.push((ps as i64).into());
        vals.push(offset.into());
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT id,ts_unix,timestamp,request_id,kind,client_ip,route_name,host,path,username,outcome,detail
             FROM challenge_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        )) {
            if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(ChallengeLogEntry {
                    id: r.get(0)?,
                    ts_unix: r.get(1)?,
                    timestamp: r.get(2)?,
                    request_id: r.get(3)?,
                    kind: r.get(4)?,
                    client_ip: r.get(5)?,
                    route_name: r.get(6)?,
                    host: r.get(7)?,
                    path: r.get(8)?,
                    username: r.get(9)?,
                    outcome: r.get(10)?,
                    detail: r.get(11)?,
                })
            }) {
                items.extend(rows.flatten());
            }
        }
        PagedChallengeLogsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }

    fn query_audit_logs(&self, filter: &AuditLogFilter) -> PagedAuditLogsResponse {
        let p = filter.page.max(1);
        let ps = filter.page_size.clamp(1, 200);
        let offset = ((p - 1) * ps) as i64;
        let mut clauses = Vec::new();
        let mut vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ref actor) = filter.actor {
            if !actor.is_empty() {
                clauses.push("LOWER(actor) LIKE ?".to_string());
                vals.push(format!("%{}%", actor.to_ascii_lowercase()).into());
            }
        }
        if let Some(ref res) = filter.resource {
            if !res.is_empty() {
                clauses.push("LOWER(resource) LIKE ?".to_string());
                vals.push(format!("%{}%", res.to_ascii_lowercase()).into());
            }
        }
        if let Some(from_ts) = filter.from_ts {
            clauses.push("ts_unix >= ?".to_string());
            vals.push(from_ts.into());
        }
        if let Some(to_ts) = filter.to_ts {
            clauses.push("ts_unix <= ?".to_string());
            vals.push(to_ts.into());
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let Ok(conn) = self.read_conn.lock() else {
            return PagedAuditLogsResponse::default();
        };
        let total: usize = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM audit_logs {where_sql}"),
                rusqlite::params_from_iter(vals.iter()),
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;
        vals.push((ps as i64).into());
        vals.push(offset.into());
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT id,ts_unix,timestamp,actor,actor_role,client_ip,action,resource,detail,status
             FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        )) {
            if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(AuditLogEntry {
                    id: r.get(0)?,
                    ts_unix: r.get(1)?,
                    timestamp: r.get(2)?,
                    actor: r.get(3)?,
                    actor_role: r.get(4)?,
                    client_ip: r.get(5)?,
                    action: r.get(6)?,
                    resource: r.get(7)?,
                    detail: r.get(8)?,
                    status: r.get(9)?,
                })
            }) {
                items.extend(rows.flatten());
            }
        }
        PagedAuditLogsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }

    fn query_minute_metrics(
        &self,
        from_min: i64,
        to_min: i64,
        site_filter: Option<&str>,
    ) -> Vec<PersistedMinuteMetric> {
        let Ok(conn) = self.read_conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let (sql, vals): (String, Vec<rusqlite::types::Value>) = match site_filter.filter(|s| !s.is_empty()) {
            Some(site) => (
                "SELECT minute_bucket, route_name, requests, blocked, deceived, waf_4xx, origin_4xx, origin_5xx, attack, acl, cc, waiting_room, captcha, auth, tamper
                 FROM minute_metrics WHERE minute_bucket >= ?1 AND minute_bucket <= ?2 AND LOWER(route_name) = ?3 ORDER BY minute_bucket ASC".to_string(),
                vec![from_min.into(), to_min.into(), site.to_ascii_lowercase().into()],
            ),
            None => (
                "SELECT minute_bucket, '*' as route_name, SUM(requests), SUM(blocked), SUM(deceived), SUM(waf_4xx), SUM(origin_4xx), SUM(origin_5xx), SUM(attack), SUM(acl), SUM(cc), SUM(waiting_room), SUM(captcha), SUM(auth), SUM(tamper)
                 FROM minute_metrics WHERE minute_bucket >= ?1 AND minute_bucket <= ?2 GROUP BY minute_bucket ORDER BY minute_bucket ASC".to_string(),
                vec![from_min.into(), to_min.into()],
            ),
        };
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(PersistedMinuteMetric {
                    minute_bucket: r.get(0)?,
                    route_name: r.get(1)?,
                    requests: r.get::<_, i64>(2)?.max(0) as u64,
                    blocked: r.get::<_, i64>(3)?.max(0) as u64,
                    deceived: r.get::<_, i64>(4)?.max(0) as u64,
                    waf_4xx: r.get::<_, i64>(5)?.max(0) as u64,
                    origin_4xx: r.get::<_, i64>(6)?.max(0) as u64,
                    origin_5xx: r.get::<_, i64>(7)?.max(0) as u64,
                    attack: r.get::<_, i64>(8)?.max(0) as u64,
                    acl: r.get::<_, i64>(9)?.max(0) as u64,
                    cc: r.get::<_, i64>(10)?.max(0) as u64,
                    waiting_room: r.get::<_, i64>(11)?.max(0) as u64,
                    captcha: r.get::<_, i64>(12)?.max(0) as u64,
                    auth: r.get::<_, i64>(13)?.max(0) as u64,
                    tamper: r.get::<_, i64>(14)?.max(0) as u64,
                })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    fn list_reports(&self) -> Vec<SavedReport> {
        let Ok(conn) = self.read_conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) =
            conn.prepare("SELECT report_json FROM saved_reports ORDER BY ts_unix DESC LIMIT 100")
        {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for raw in rows.flatten() {
                    if let Ok(rpt) = serde_json::from_str::<SavedReport>(&raw) {
                        out.push(rpt);
                    }
                }
            }
        }
        out
    }

    fn get_report(&self, id: &str) -> Option<SavedReport> {
        let conn = self.read_conn.lock().ok()?;
        let raw: String = conn
            .query_row(
                "SELECT report_json FROM saved_reports WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn get_rule_hit_counts(&self) -> HashMap<String, (u64, u64)> {
        let Ok(conn) = self.read_conn.lock() else {
            return HashMap::new();
        };
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let mut out: HashMap<String, (u64, u64)> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT rule_id, SUM(CASE WHEN day_bucket = ?1 THEN hits ELSE 0 END), SUM(hits)
             FROM rule_hits GROUP BY rule_id",
        ) {
            if let Ok(rows) = stmt.query_map(params![today], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?.max(0) as u64,
                    r.get::<_, i64>(2)?.max(0) as u64,
                ))
            }) {
                for (rid, today_h, total_h) in rows.flatten() {
                    out.insert(rid, (today_h, total_h));
                }
            }
        }
        out
    }

    fn list_users(&self) -> Vec<ConsoleUserRecord> {
        let Ok(conn) = self.read_conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id,username,password_hash,role,enabled,totp_secret,totp_enabled,must_change_password,created_at,last_login_at
             FROM users ORDER BY created_at ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], map_user_row) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    fn get_user_by_username(&self, username: &str) -> Option<ConsoleUserRecord> {
        let conn = self.read_conn.lock().ok()?;
        conn.query_row(
            "SELECT id,username,password_hash,role,enabled,totp_secret,totp_enabled,must_change_password,created_at,last_login_at
             FROM users WHERE LOWER(username) = LOWER(?1) LIMIT 1",
            params![username],
            map_user_row,
        )
        .ok()
    }

    fn get_user_by_id(&self, id: &str) -> Option<ConsoleUserRecord> {
        let conn = self.read_conn.lock().ok()?;
        conn.query_row(
            "SELECT id,username,password_hash,role,enabled,totp_secret,totp_enabled,must_change_password,created_at,last_login_at
             FROM users WHERE id = ?1 LIMIT 1",
            params![id],
            map_user_row,
        )
        .ok()
    }

    fn upsert_user(&self, user: &ConsoleUserRecord) -> Result<()> {
        let conn = self
            .read_conn
            .lock()
            .map_err(|_| anyhow::anyhow!("storage lock poisoned"))?;
        conn.execute(
            "INSERT INTO users (id,username,password_hash,role,enabled,totp_secret,totp_enabled,must_change_password,created_at,last_login_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(id) DO UPDATE SET
                username = excluded.username,
                password_hash = excluded.password_hash,
                role = excluded.role,
                enabled = excluded.enabled,
                totp_secret = excluded.totp_secret,
                totp_enabled = excluded.totp_enabled,
                must_change_password = excluded.must_change_password,
                last_login_at = COALESCE(excluded.last_login_at, users.last_login_at)",
            params![
                user.id,
                user.username,
                user.password_hash,
                user.role,
                if user.enabled { 1i64 } else { 0i64 },
                user.totp_secret,
                if user.totp_enabled { 1i64 } else { 0i64 },
                if user.must_change_password { 1i64 } else { 0i64 },
                user.created_at,
                user.last_login_at,
            ],
        )?;
        Ok(())
    }

    fn delete_user(&self, id: &str) -> Result<bool> {
        let conn = self
            .read_conn
            .lock()
            .map_err(|_| anyhow::anyhow!("storage lock poisoned"))?;
        let n = conn.execute("DELETE FROM users WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    fn update_user_last_login(&self, id: &str) {
        if let Ok(conn) = self.read_conn.lock() {
            let _ = conn.execute(
                "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
                params![Utc::now().to_rfc3339(), id],
            );
        }
    }

    fn cleanup_expired(&self, retention_days: u32, access_retention_days: u32) -> (u64, u64) {
        let now = now_unix_i64();
        let ev_cutoff = now.saturating_sub((retention_days.max(1) as i64) * 86_400);
        let min_cutoff = ev_cutoff / 60;
        let acc_cutoff = now.saturating_sub((access_retention_days.max(1) as i64) * 86_400);

        let Ok(conn) = self.read_conn.lock() else {
            return (0, 0);
        };
        let d_ev = conn
            .execute(
                "DELETE FROM security_events WHERE ts_unix < ?1",
                params![ev_cutoff],
            )
            .unwrap_or(0) as u64;
        let _ = conn.execute(
            "DELETE FROM challenge_logs WHERE ts_unix < ?1",
            params![ev_cutoff],
        );
        let _ = conn.execute(
            "DELETE FROM audit_logs WHERE ts_unix < ?1",
            params![ev_cutoff],
        );
        let _ = conn.execute(
            "DELETE FROM minute_metrics WHERE minute_bucket < ?1",
            params![min_cutoff],
        );
        let d_acc = conn
            .execute(
                "DELETE FROM access_logs WHERE ts_unix < ?1",
                params![acc_cutoff],
            )
            .unwrap_or(0) as u64;
        if d_ev + d_acc > 0 {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        (d_ev, d_acc)
    }

    fn stats(&self) -> StorageStats {
        let file_size_bytes = self
            .db_path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let db_path = self
            .db_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ":memory:".to_string());

        let count_tbl = |conn: &Connection, tbl: &str| -> u64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as u64
        };

        let (sec, acc, chal, aud, rpt, met) = match self.read_conn.lock() {
            Ok(conn) => (
                count_tbl(&conn, "security_events"),
                count_tbl(&conn, "access_logs"),
                count_tbl(&conn, "challenge_logs"),
                count_tbl(&conn, "audit_logs"),
                count_tbl(&conn, "saved_reports"),
                count_tbl(&conn, "minute_metrics"),
            ),
            Err(_) => (0, 0, 0, 0, 0, 0),
        };

        StorageStats {
            backend: "sqlite_wal".to_string(),
            db_path,
            file_size_bytes,
            security_events_count: sec,
            access_logs_count: acc,
            challenge_logs_count: chal,
            audit_logs_count: aud,
            reports_count: rpt,
            minute_metrics_count: met,
            dropped_writes: self.dropped_writes.load(Ordering::Relaxed),
        }
    }
}

fn map_user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConsoleUserRecord> {
    Ok(ConsoleUserRecord {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        role: r.get(3)?,
        enabled: r.get::<_, i64>(4)? != 0,
        totp_secret: r.get(5)?,
        totp_enabled: r.get::<_, i64>(6)? != 0,
        must_change_password: r.get::<_, i64>(7)? != 0,
        created_at: r.get(8)?,
        last_login_at: r.get(9)?,
    })
}

fn csv_esc(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_rfc3339_unix(ts: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|_| now_unix_i64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Action, Finding, Layer, Severity};

    #[test]
    fn test_sqlite_wal_persistence_roundtrip_and_export() {
        let tmp = std::env::temp_dir().join(format!(
            "nanowaf_sqlite_test_{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        {
            let store = SqliteStorage::open_file(&tmp).unwrap();
            store.enqueue_security_event(
                SecurityEvent {
                    timestamp: Utc::now().to_rfc3339(),
                    request_id: "req-101".into(),
                    client_ip: "203.0.113.50".into(),
                    client_id: "203.0.113.50".into(),
                    method: "GET".into(),
                    path: "/login".into(),
                    route_name: "prod-web".into(),
                    action: Action::Block,
                    status_code: 403,
                    total_score: 90,
                    agent_risk_score: 20,
                    latency_us: 140,
                    reason: "L1-SQLI-AST(sqli)".into(),
                    findings: vec![Finding {
                        layer: Layer::L1WebSemantic,
                        category: "sqli".into(),
                        rule_id: "L1-SQLI-AST".into(),
                        severity: Severity::Critical,
                        score: 90,
                        location: "query.id".into(),
                        matched_sample: "1' OR 1=1--".into(),
                        explanation: "SQLi".into(),
                        token_trace: None,
                    }],
                    host: "example.com".into(),
                    query: "id=1' OR 1=1--".into(),
                    user_agent: "curl/8.0".into(),
                    referer: String::new(),
                    req_headers: Vec::new(),
                    req_body_preview: String::new(),
                    ja4: Some("t13d1516h2_abc_def".into()),
                    nanoscore: Some(88),
                    nanoscore_top: Vec::new(),
                    country: Some("US".into()),
                    province: None,
                    city: None,
                    asn: Some(13335),
                    asn_org: Some("Cloudflare".into()),
                },
                "attack",
            );
            store.enqueue_access_log(AccessLogEntry {
                id: 0,
                ts_unix: now_unix_i64(),
                timestamp: Utc::now().to_rfc3339(),
                request_id: "req-101".into(),
                client_ip: "203.0.113.50".into(),
                country: Some("US".into()),
                asn: Some(13335),
                method: "GET".into(),
                host: "example.com".into(),
                path: "/login".into(),
                query: "id=1".into(),
                route_name: "prod-web".into(),
                status_code: 403,
                is_waf_response: true,
                bytes_sent: 128,
                latency_ms: 2,
                user_agent: "curl/8.0".into(),
                referer: String::new(),
                protocol: "HTTP/1.1".into(),
            });
            store.enqueue_audit_log(AuditLogEntry {
                id: 0,
                ts_unix: now_unix_i64(),
                timestamp: Utc::now().to_rfc3339(),
                actor: "admin".into(),
                actor_role: "super_admin".into(),
                client_ip: "127.0.0.1".into(),
                action: "update_site".into(),
                resource: "site/prod-web".into(),
                detail: "Enabled HSTS".into(),
                status: "ok".into(),
            });
            store.enqueue_rule_hit("CUSTOM-r1");
            store.enqueue_rule_hit("CUSTOM-r1");
            store.flush();
        }

        // Re-open the same file to confirm full persistence across process restarts!
        let reopened = SqliteStorage::open_file(&tmp).unwrap();
        let evs = reopened.query_security_events(&EventQueryFilter {
            page: 1,
            page_size: 20,
            rule_id: Some("L1-SQLI-AST".into()),
            asn: Some(13335),
            ..Default::default()
        });
        assert_eq!(evs.total, 1);
        assert_eq!(evs.items[0].request_id, "req-101");

        let csv = reopened.export_security_events_csv(&EventQueryFilter::default(), 100);
        assert!(csv.contains("req-101") && csv.contains("AS13335"));

        let acc = reopened.query_access_logs(&AccessLogFilter {
            is_waf_response: Some(true),
            ..Default::default()
        });
        assert_eq!(acc.total, 1);

        let aud = reopened.query_audit_logs(&AuditLogFilter::default());
        assert_eq!(aud.total, 1);
        assert_eq!(aud.items[0].actor, "admin");

        let hits = reopened.get_rule_hit_counts();
        assert_eq!(hits.get("CUSTOM-r1"), Some(&(2, 2)));

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("db-wal"));
        let _ = std::fs::remove_file(tmp.with_extension("db-shm"));
    }
}
