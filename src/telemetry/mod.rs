use crate::types::{Action, Layer, SecurityEvent};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RECENT_EVENTS: usize = 500;
const MAX_LATENCY_SAMPLES: usize = 4096;

pub struct TelemetryStore {
    pub total_requests: AtomicU64,
    pub allowed_requests: AtomicU64,
    pub blocked_requests: AtomicU64,
    pub deceived_requests: AtomicU64,
    pub monitored_alerts: AtomicU64,
    pub l0_hits: AtomicU64,
    pub l1_web_hits: AtomicU64,
    pub l2_agent_hits: AtomicU64,
    pub l3_response_hits: AtomicU64,
    latencies_us: RwLock<VecDeque<u64>>,
    recent_events: RwLock<VecDeque<SecurityEvent>>,
    audit_log_path: RwLock<Option<PathBuf>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub deceived_requests: u64,
    pub monitored_alerts: u64,
    pub l0_hits: u64,
    pub l1_web_hits: u64,
    pub l2_agent_hits: u64,
    pub l3_response_hits: u64,
    pub p50_latency_us: u64,
    pub p95_latency_us: u64,
    pub p99_latency_us: u64,
    pub avg_latency_us: u64,
}

impl Default for TelemetryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryStore {
    pub fn new() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            allowed_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            deceived_requests: AtomicU64::new(0),
            monitored_alerts: AtomicU64::new(0),
            l0_hits: AtomicU64::new(0),
            l1_web_hits: AtomicU64::new(0),
            l2_agent_hits: AtomicU64::new(0),
            l3_response_hits: AtomicU64::new(0),
            latencies_us: RwLock::new(VecDeque::with_capacity(MAX_LATENCY_SAMPLES)),
            recent_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            audit_log_path: RwLock::new(None),
        }
    }

    pub fn set_audit_log_path(&self, path: Option<PathBuf>) {
        *self.audit_log_path.write() = path;
    }

    fn append_audit_jsonl(&self, event: &SecurityEvent) {
        let Some(path) = self.audit_log_path.read().clone() else {
            return;
        };
        if let Ok(line) = serde_json::to_string(event) {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "{line}");
            }
        }
    }

    pub fn record(&self, event: SecurityEvent) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        match event.action {
            Action::Allow => {
                self.allowed_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Block | Action::Challenge => {
                self.blocked_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Deceive | Action::Tarpit => {
                self.deceived_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Monitor => {
                self.monitored_alerts.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut layers_seen = [false; 4];
        for f in &event.findings {
            let idx = match f.layer {
                Layer::L0Protocol => 0,
                Layer::L1WebSemantic => 1,
                Layer::L2AntiAgent => 2,
                Layer::L3ResponseGuard => 3,
            };
            if !layers_seen[idx] {
                layers_seen[idx] = true;
                match f.layer {
                    Layer::L0Protocol => self.l0_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L1WebSemantic => self.l1_web_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L2AntiAgent => self.l2_agent_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L3ResponseGuard => self.l3_response_hits.fetch_add(1, Ordering::Relaxed),
                };
            }
        }

        {
            let mut lats = self.latencies_us.write();
            if lats.len() >= MAX_LATENCY_SAMPLES {
                lats.pop_front();
            }
            lats.push_back(event.latency_us);
        }

        if !event.findings.is_empty() || event.action != Action::Allow {
            self.append_audit_jsonl(&event);
            let mut evs = self.recent_events.write();
            if evs.len() >= MAX_RECENT_EVENTS {
                evs.pop_front();
            }
            evs.push_back(event);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let mut sorted: Vec<u64> = self.latencies_us.read().iter().copied().collect();
        sorted.sort_unstable();
        let (p50, p95, p99, avg) = if sorted.is_empty() {
            (0, 0, 0, 0)
        } else {
            let n = sorted.len();
            let sum: u64 = sorted.iter().sum();
            (
                sorted[(n * 50 / 100).min(n - 1)],
                sorted[(n * 95 / 100).min(n - 1)],
                sorted[(n * 99 / 100).min(n - 1)],
                sum / n as u64,
            )
        };

        TelemetrySnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            deceived_requests: self.deceived_requests.load(Ordering::Relaxed),
            monitored_alerts: self.monitored_alerts.load(Ordering::Relaxed),
            l0_hits: self.l0_hits.load(Ordering::Relaxed),
            l1_web_hits: self.l1_web_hits.load(Ordering::Relaxed),
            l2_agent_hits: self.l2_agent_hits.load(Ordering::Relaxed),
            l3_response_hits: self.l3_response_hits.load(Ordering::Relaxed),
            p50_latency_us: p50,
            p95_latency_us: p95,
            p99_latency_us: p99,
            avg_latency_us: avg,
        }
    }

    pub fn recent_events(&self, limit: usize) -> Vec<SecurityEvent> {
        let evs = self.recent_events.read();
        evs.iter().rev().take(limit).cloned().collect()
    }
}
