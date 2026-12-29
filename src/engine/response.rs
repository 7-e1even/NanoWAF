//! L3 Streaming Response Guard (DLP / Sensitive Leak & Error-Oracle Killer).
//!
//! Provides defense-in-depth even against unknown 0-day request bypasses by inspecting
//! upstream textual response chunks using precompiled O(N) Aho-Corasick automata:
//! - Detects sensitive system file & private key exfiltration (`/etc/passwd`, PEM private keys)
//! - Detects SQL/Template error-based blind injection oracles and feeds back into L2 anti-agent engine

use crate::config::ResponseGuardConfig;
use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::sync::OnceLock;

struct ResponseDetectors {
    leak_ac: AhoCorasick,
    leak_meta: Vec<(&'static str, &'static str)>,
    oracle_ac: AhoCorasick,
    oracle_meta: Vec<(&'static str, &'static str)>,
}

fn detectors() -> &'static ResponseDetectors {
    static INSTANCE: OnceLock<ResponseDetectors> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let leak_defs: Vec<(&'static str, &'static str, &'static str)> = vec![
            ("root:x:0:0:", "L3-LEAK-PASSWD", "Unix /etc/passwd leak in upstream response"),
            ("root:*:0:0:", "L3-LEAK-PASSWD", "BSD/macOS passwd leak in upstream response"),
            ("-----BEGIN RSA PRIVATE KEY-----", "L3-LEAK-PRIVKEY", "RSA private key leak in upstream response"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "L3-LEAK-PRIVKEY", "OpenSSH private key leak in upstream response"),
            ("-----BEGIN EC PRIVATE KEY-----", "L3-LEAK-PRIVKEY", "EC private key leak in upstream response"),
            ("-----BEGIN PRIVATE KEY-----", "L3-LEAK-PRIVKEY", "PKCS#8 private key leak in upstream response"),
            ("; for 16-bit app support", "L3-LEAK-WININI", "Windows win.ini file leak in upstream response"),
        ];
        let leak_pats: Vec<&str> = leak_defs.iter().map(|d| d.0).collect();
        let leak_meta: Vec<(&str, &str)> = leak_defs.iter().map(|d| (d.1, d.2)).collect();
        let leak_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(false)
            .match_kind(MatchKind::LeftmostFirst)
            .build(leak_pats)
            .expect("valid leak AC");

        let oracle_defs: Vec<(&'static str, &'static str, &'static str)> = vec![
            ("You have an error in your SQL syntax", "L3-ORACLE-MYSQL", "MySQL syntax error oracle leaked in response"),
            ("SQLSTATE[42000]", "L3-ORACLE-SQLSTATE", "PDO SQLSTATE[42000] syntax error oracle in response"),
            ("ORA-00933:", "L3-ORACLE-ORACLE", "Oracle ORA-00933 SQL error oracle in response"),
            ("ORA-01756:", "L3-ORACLE-ORACLE", "Oracle ORA-01756 quoted-string error oracle in response"),
            ("PG::SyntaxError:", "L3-ORACLE-PG", "PostgreSQL syntax error oracle in response"),
            ("unterminated quoted string at or near", "L3-ORACLE-PG", "PostgreSQL quote breakout error oracle in response"),
            ("Unclosed quotation mark after the character string", "L3-ORACLE-MSSQL", "MSSQL quote breakout error oracle in response"),
            ("Microsoft OLE DB Provider for SQL Server", "L3-ORACLE-MSSQL", "MSSQL OLE DB error oracle in response"),
            ("SQLite3::SQLException", "L3-ORACLE-SQLITE", "SQLite syntax error oracle in response"),
            ("jinja2.exceptions.TemplateSyntaxError", "L3-ORACLE-SSTI", "Jinja2 template error oracle in response"),
            ("freemarker.core.ParseException", "L3-ORACLE-SSTI", "Freemarker template error oracle in response"),
        ];
        let oracle_pats: Vec<&str> = oracle_defs.iter().map(|d| d.0).collect();
        let oracle_meta: Vec<(&str, &str)> = oracle_defs.iter().map(|d| (d.1, d.2)).collect();
        let oracle_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(oracle_pats)
            .expect("valid oracle AC");

        ResponseDetectors {
            leak_ac,
            leak_meta,
            oracle_ac,
            oracle_meta,
        }
    })
}

#[derive(Debug, Clone)]
pub struct ResponseInspection {
    pub should_block_leak: bool,
    pub is_error_oracle: bool,
    pub finding: Option<Finding>,
}

/// Inspect an upstream textual response chunk for sensitive leaks or blind-injection error oracles.
pub fn inspect_response_body(
    content_type: Option<&str>,
    body: &[u8],
    cfg: &ResponseGuardConfig,
) -> ResponseInspection {
    if !cfg.enabled || body.is_empty() {
        return ResponseInspection {
            should_block_leak: false,
            is_error_oracle: false,
            finding: None,
        };
    }

    if let Some(ct) = content_type {
        let ctl = ct.to_ascii_lowercase();
        let inspectable = ctl.contains("text/")
            || ctl.contains("json")
            || ctl.contains("xml")
            || ctl.contains("html")
            || ctl.contains("javascript");
        if !inspectable {
            return ResponseInspection {
                should_block_leak: false,
                is_error_oracle: false,
                finding: None,
            };
        }
    }

    let scan_bytes = &body[..body.len().min(32_768)];
    let text = String::from_utf8_lossy(scan_bytes);
    let det = detectors();

    if cfg.block_sensitive_leaks {
        if let Some(m) = det.leak_ac.find(text.as_ref()) {
            let (rule_id, desc) = det.leak_meta[m.pattern().as_usize()];
            return ResponseInspection {
                should_block_leak: true,
                is_error_oracle: false,
                finding: Some(Finding {
                    layer: Layer::L3ResponseGuard,
                    category: "data_exfiltration".into(),
                    rule_id: rule_id.into(),
                    severity: Severity::Critical,
                    score: 100,
                    location: "response.body".into(),
                    matched_sample: truncate(&text[m.start()..], 80),
                    explanation: desc.into(),
                    token_trace: Some("response_dlp=blocked".into()),
                }),
            };
        }
    }

    if cfg.detect_error_oracles {
        if let Some(m) = det.oracle_ac.find(text.as_ref()) {
            let (rule_id, desc) = det.oracle_meta[m.pattern().as_usize()];
            return ResponseInspection {
                should_block_leak: false,
                is_error_oracle: true,
                finding: Some(Finding {
                    layer: Layer::L3ResponseGuard,
                    category: "error_oracle".into(),
                    rule_id: rule_id.into(),
                    severity: Severity::High,
                    score: 75,
                    location: "response.body".into(),
                    matched_sample: truncate(&text[m.start()..], 80),
                    explanation: desc.into(),
                    token_trace: Some("response_oracle=detected".into()),
                }),
            };
        }
    }

    ResponseInspection {
        should_block_leak: false,
        is_error_oracle: false,
        finding: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_response_guard_dlp_and_oracle() {
        let cfg = ResponseGuardConfig::default();

        let r1 = inspect_response_body(
            Some("text/plain"),
            b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:",
            &cfg,
        );
        assert!(r1.should_block_leak);
        assert_eq!(r1.finding.unwrap().rule_id, "L3-LEAK-PASSWD");

        let r2 = inspect_response_body(
            Some("text/html"),
            b"Error: You have an error in your SQL syntax near '' at line 1",
            &cfg,
        );
        assert!(!r2.should_block_leak);
        assert!(r2.is_error_oracle);

        let r3 = inspect_response_body(Some("application/json"), br#"{"status":"ok"}"#, &cfg);
        assert!(!r3.should_block_leak && !r3.is_error_oracle && r3.finding.is_none());
    }
}
