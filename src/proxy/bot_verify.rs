//! Async Forward-Confirmed Reverse DNS (FCrDNS) Friendly Search-Engine Bot Verifier.
//!
//! Unlike PTR-only checks (which can be bypassed by any attacker controlling their own
//! reverse DNS record), this module performs full two-step FCrDNS verification:
//!   1. Async UDP RFC 1035 PTR lookup for the client IP (`in-addr.arpa` / `ip6.arpa`)
//!   2. Strict label-boundary official domain suffix verification (rejects `evilgooglebot.com`)
//!   3. Async forward A/AAAA resolution confirming the resolved addresses contain the original IP
//!   4. Bounded TTL caching (positive & negative) to prevent DNS amplification or latency spikes

use crate::config::VerifyBotConfig;
use dashmap::DashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MAX_BOT_CACHE_ENTRIES: usize = 50_000;
const DNS_TYPE_PTR: u16 = 12;
const DNS_CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FriendlyBotId {
    Google,
    Bing,
    Baidu,
    Yandex,
    Sogou,
    Apple,
}

pub const ALL_FRIENDLY_BOTS: [FriendlyBotId; 6] = [
    FriendlyBotId::Google,
    FriendlyBotId::Bing,
    FriendlyBotId::Baidu,
    FriendlyBotId::Yandex,
    FriendlyBotId::Sogou,
    FriendlyBotId::Apple,
];

impl FriendlyBotId {
    pub fn key(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Bing => "bing",
            Self::Baidu => "baidu",
            Self::Yandex => "yandex",
            Self::Sogou => "sogou",
            Self::Apple => "apple",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Google => "Googlebot",
            Self::Bing => "Bingbot",
            Self::Baidu => "Baiduspider",
            Self::Yandex => "YandexBot",
            Self::Sogou => "SogouSpider",
            Self::Apple => "Applebot",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "google" | "googlebot" => Some(Self::Google),
            "bing" | "bingbot" => Some(Self::Bing),
            "baidu" | "baiduspider" => Some(Self::Baidu),
            "yandex" | "yandexbot" => Some(Self::Yandex),
            "sogou" | "sogouspider" => Some(Self::Sogou),
            "apple" | "applebot" => Some(Self::Apple),
            _ => None,
        }
    }

    /// Lowercase UA substrings identifying a client claiming to be this search engine crawler.
    pub fn ua_markers(self) -> &'static [&'static str] {
        match self {
            Self::Google => &[
                "googlebot",
                "google-inspectiontool",
                "googleother",
                "adsbot-google",
                "apis-google",
                "mediapartners-google",
                "storebot-google",
                "google-read-aloud",
                "duplexweb-google",
                "google favicon",
            ],
            Self::Bing => &["bingbot", "adidxbot", "bingpreview", "msnbot"],
            Self::Baidu => &["baiduspider"],
            Self::Yandex => &[
                "yandexbot",
                "yandexmobilebot",
                "yandeximages",
                "yandexvideo",
                "yandexnews",
                "yandexmetrika",
                "yandexdirect",
                "yandexwebmaster",
                "yadirectfetcher",
            ],
            Self::Sogou => &[
                "sogou web spider",
                "sogou inst spider",
                "sogou news spider",
                "sogou spider",
                "sogou-test-spider",
            ],
            Self::Apple => &["applebot"],
        }
    }

    /// Official reverse-DNS parent domains authorized for this crawler.
    pub fn official_domain_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Google => &["googlebot.com", "google.com"],
            Self::Bing => &["search.msn.com"],
            Self::Baidu => &["baidu.com", "baidu.jp"],
            Self::Yandex => &["yandex.com", "yandex.net", "yandex.ru"],
            Self::Sogou => &["sogou.com"],
            Self::Apple => &["applebot.apple.com"],
        }
    }

    pub fn matches_ua(self, ua_lower: &str) -> bool {
        // Never treat AI training variants (`google-extended`, `applebot-extended`) as SEO bots
        if matches!(self, Self::Apple) && ua_lower.contains("applebot-extended") {
            return false;
        }
        if matches!(self, Self::Google) && ua_lower.contains("google-extended") {
            return false;
        }
        self.ua_markers().iter().any(|m| ua_lower.contains(m))
    }

    pub fn matches_official_hostname(self, hostname: &str) -> bool {
        self.official_domain_suffixes()
            .iter()
            .any(|suf| hostname_matches_suffix(hostname, suf))
    }
}

/// Strict label-boundary domain suffix match (case-insensitive, trailing-dot agnostic).
/// `"crawl-1.googlebot.com."` matches `"googlebot.com"`, whereas `"evilgooglebot.com"` does NOT.
pub fn hostname_matches_suffix(hostname: &str, suffix: &str) -> bool {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    let suf = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || suf.is_empty() || host.len() < suf.len() {
        return false;
    }
    if host == suf {
        return true;
    }
    host.ends_with(&suf) && host.as_bytes()[host.len() - suf.len() - 1] == b'.'
}

/// Detect which enabled friendly bot (if any) a User-Agent claims to be.
pub fn detect_claimed_bot(ua: &str, enabled_bots: &[String]) -> Option<FriendlyBotId> {
    if ua.trim().is_empty() {
        return None;
    }
    let ua_lower = ua.to_ascii_lowercase();
    for bot in ALL_FRIENDLY_BOTS {
        let enabled = enabled_bots.is_empty()
            || enabled_bots
                .iter()
                .filter_map(|s| FriendlyBotId::from_name(s))
                .any(|b| b == bot);
        if enabled && bot.matches_ua(&ua_lower) {
            return Some(bot);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotVerifyOutcome {
    /// Request User-Agent did not claim to be an enabled search-engine crawler.
    NotClaimed,
    /// Full FCrDNS verification succeeded: IP truly belongs to the official crawler.
    RealBot {
        bot_name: &'static str,
        hostname: String,
    },
    /// User-Agent claimed an official crawler, but FCrDNS proved the IP does NOT belong to it.
    FakeBot {
        bot_name: &'static str,
        reason: String,
    },
    /// Transient DNS lookup failure/timeout (do not false-block real crawlers on local resolver hiccups).
    LookupError {
        bot_name: &'static str,
    },
}

#[derive(Debug, Clone)]
enum CachedEntry {
    Real(String),
    Fake(String),
}

pub struct FriendlyBotVerifier {
    cache: DashMap<(IpAddr, FriendlyBotId), (CachedEntry, Instant)>,
    max_entries: usize,
    next_txid: AtomicU16,
}

impl Default for FriendlyBotVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl FriendlyBotVerifier {
    pub fn new() -> Self {
        Self::with_capacity(MAX_BOT_CACHE_ENTRIES)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            cache: DashMap::new(),
            max_entries: max_entries.max(64),
            next_txid: AtomicU16::new(0x4a21),
        }
    }

    pub fn cached_count(&self) -> usize {
        self.cache.len()
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        self.cache.retain(|_, (_, exp)| now < *exp);
    }

    fn cache_insert(
        &self,
        key: (IpAddr, FriendlyBotId),
        val: CachedEntry,
        ttl: Duration,
        now: Instant,
    ) {
        if self.cache.len() >= self.max_entries && !self.cache.contains_key(&key) {
            self.cache.retain(|_, (_, exp)| now < *exp);
            if self.cache.len() >= self.max_entries {
                let target = (self.max_entries * 4) / 5;
                let to_evict = self.cache.len().saturating_sub(target).max(1);
                let mut candidates: Vec<(Instant, (IpAddr, FriendlyBotId))> = self
                    .cache
                    .iter()
                    .take(to_evict.saturating_mul(3).min(self.cache.len()))
                    .map(|e| (e.value().1, *e.key()))
                    .collect();
                candidates.sort_unstable_by_key(|(exp, _)| *exp);
                for (_, k) in candidates.into_iter().take(to_evict) {
                    self.cache.remove(&k);
                }
            }
        }
        self.cache.insert(key, (val, now + ttl));
    }

    /// Perform async FCrDNS verification if `ua` claims to be an enabled friendly crawler.
    pub async fn verify(
        &self,
        ua: &str,
        client_ip: &str,
        cfg: &VerifyBotConfig,
    ) -> BotVerifyOutcome {
        if !cfg.is_enabled() {
            return BotVerifyOutcome::NotClaimed;
        }
        let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 5000));
        let dns_servers = resolve_dns_servers(cfg.dns_server.as_deref());
        let txid = self.next_txid.fetch_add(1, Ordering::Relaxed);

        self.verify_with_resolver(
            ua,
            client_ip,
            cfg,
            move |ip| {
                let servers = dns_servers.clone();
                async move { query_ptr_udp(ip, &servers, timeout, txid).await }
            },
            move |host| async move { lookup_forward_ips(&host, timeout).await },
        )
        .await
    }

    /// Testable FCrDNS core accepting injectable async PTR and forward-DNS resolvers.
    pub async fn verify_with_resolver<FPtr, FutPtr, FFwd, FutFwd>(
        &self,
        ua: &str,
        client_ip: &str,
        cfg: &VerifyBotConfig,
        ptr_fn: FPtr,
        fwd_fn: FFwd,
    ) -> BotVerifyOutcome
    where
        FPtr: FnOnce(IpAddr) -> FutPtr,
        FutPtr: Future<Output = Result<Vec<String>, &'static str>>,
        FFwd: Fn(String) -> FutFwd,
        FutFwd: Future<Output = Result<Vec<IpAddr>, &'static str>>,
    {
        if !cfg.is_enabled() {
            return BotVerifyOutcome::NotClaimed;
        }
        let Some(bot) = detect_claimed_bot(ua, &cfg.bots) else {
            return BotVerifyOutcome::NotClaimed;
        };
        let clean_ip = client_ip.trim().trim_matches(|c| c == '[' || c == ']');
        let Ok(ip) = clean_ip.parse::<IpAddr>() else {
            return BotVerifyOutcome::FakeBot {
                bot_name: bot.display_name(),
                reason: "invalid_client_ip".to_string(),
            };
        };

        let now = Instant::now();
        let cache_key = (ip, bot);
        if let Some(entry) = self.cache.get(&cache_key) {
            if now < entry.1 {
                return match &entry.0 {
                    CachedEntry::Real(host) => BotVerifyOutcome::RealBot {
                        bot_name: bot.display_name(),
                        hostname: host.clone(),
                    },
                    CachedEntry::Fake(reason) => BotVerifyOutcome::FakeBot {
                        bot_name: bot.display_name(),
                        reason: reason.clone(),
                    },
                };
            }
        }

        let pos_ttl = Duration::from_secs(cfg.cache_ttl_secs.clamp(60, 86_400));
        let neg_ttl = Duration::from_secs((cfg.cache_ttl_secs / 6).clamp(60, 600));

        // Step 1: Reverse PTR lookup
        let ptr_hosts = match ptr_fn(ip).await {
            Ok(hosts) => hosts,
            Err(_) => {
                return BotVerifyOutcome::LookupError {
                    bot_name: bot.display_name(),
                };
            }
        };

        if ptr_hosts.is_empty() {
            let reason = "no_ptr_record".to_string();
            self.cache_insert(cache_key, CachedEntry::Fake(reason.clone()), neg_ttl, now);
            return BotVerifyOutcome::FakeBot {
                bot_name: bot.display_name(),
                reason,
            };
        }

        // Step 2: Label-boundary official domain suffix match
        let official_candidates: Vec<String> = ptr_hosts
            .iter()
            .filter(|h| bot.matches_official_hostname(h))
            .cloned()
            .collect();

        if official_candidates.is_empty() {
            let first = ptr_hosts.first().cloned().unwrap_or_default();
            let reason = format!("ptr_domain_mismatch:{first}");
            self.cache_insert(cache_key, CachedEntry::Fake(reason.clone()), neg_ttl, now);
            return BotVerifyOutcome::FakeBot {
                bot_name: bot.display_name(),
                reason,
            };
        }

        // Step 3: Forward-Confirmed Reverse DNS (FCrDNS) — verify A/AAAA resolves back to exact client IP
        let mut saw_forward_error = false;
        for candidate in &official_candidates {
            match fwd_fn(candidate.clone()).await {
                Ok(addrs) => {
                    if addrs.contains(&ip) {
                        self.cache_insert(
                            cache_key,
                            CachedEntry::Real(candidate.clone()),
                            pos_ttl,
                            now,
                        );
                        return BotVerifyOutcome::RealBot {
                            bot_name: bot.display_name(),
                            hostname: candidate.clone(),
                        };
                    }
                }
                Err(_) => {
                    saw_forward_error = true;
                }
            }
        }

        if saw_forward_error {
            return BotVerifyOutcome::LookupError {
                bot_name: bot.display_name(),
            };
        }

        let reason = format!("fcrdns_forward_mismatch:{}", official_candidates[0]);
        self.cache_insert(cache_key, CachedEntry::Fake(reason.clone()), neg_ttl, now);
        BotVerifyOutcome::FakeBot {
            bot_name: bot.display_name(),
            reason,
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1035 Async UDP PTR Resolver & Wire Codec
// ---------------------------------------------------------------------------

/// Format an IPv4 or IPv6 address into its reverse DNS ARPA query name.
pub fn ip_to_reverse_arpa(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut out = String::with_capacity(72);
            for &byte in octets.iter().rev() {
                let lo = byte & 0x0f;
                let hi = (byte >> 4) & 0x0f;
                out.push(char::from_digit(u32::from(lo), 16).unwrap_or('0'));
                out.push('.');
                out.push(char::from_digit(u32::from(hi), 16).unwrap_or('0'));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

/// Build an RFC 1035 UDP DNS PTR query packet.
pub fn build_ptr_query(txid: u16, arpa_name: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(12 + arpa_name.len() + 6);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, Recursion Desired (RD=1)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in arpa_name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        buf.push(len as u8);
        buf.extend_from_slice(&bytes[..len]);
    }
    buf.push(0); // Root terminator
    buf.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    buf
}

/// Parse an RFC 1035 DNS response packet and extract all PTR target hostnames.
/// Returns `Ok(Vec::new())` on NXDOMAIN or empty answer; `Err` on malformed packet or server error.
pub fn parse_ptr_response(packet: &[u8], expected_txid: u16) -> Result<Vec<String>, &'static str> {
    if packet.len() < 12 {
        return Err("truncated_dns_header");
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err("dns_txid_mismatch");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err("not_dns_response");
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        // NXDOMAIN — conclusively no PTR record exists
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err("dns_server_error");
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 16 || ancount > 64 {
        return Err("dns_count_excessive");
    }

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err("truncated_dns_question");
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut hostnames = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err("truncated_dns_answer");
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > packet.len() {
            return Err("truncated_dns_rdata");
        }
        if rtype == DNS_TYPE_PTR && rclass == DNS_CLASS_IN {
            let (name, _) = read_dns_name(packet, offset)?;
            if !name.is_empty() {
                hostnames.push(name);
            }
        }
        offset += rdlen;
    }

    Ok(hostnames)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, &'static str> {
    let mut labels = 0usize;
    loop {
        if offset >= packet.len() || labels > 128 {
            return Err("malformed_dns_name");
        }
        let len = packet[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if offset + 2 > packet.len() {
                return Err("truncated_dns_pointer");
            }
            return Ok(offset + 2);
        }
        if (len & 0xc0) != 0 {
            return Err("invalid_dns_label_bits");
        }
        let step = 1 + (len as usize);
        if offset + step > packet.len() {
            return Err("truncated_dns_label");
        }
        offset += step;
        labels += 1;
    }
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut out = String::new();
    let mut offset = start;
    let mut end_offset = start;
    let mut jumped = false;
    let mut jumps = 0usize;

    loop {
        if offset >= packet.len() || jumps > 16 || out.len() > 255 {
            return Err("malformed_or_cyclic_dns_name");
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if offset + 2 > packet.len() {
                return Err("truncated_dns_pointer");
            }
            let ptr = (u16::from(len & 0x3f) << 8) | u16::from(packet[offset + 1]);
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr as usize;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err("invalid_dns_label_bits");
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            return Err("truncated_dns_label");
        }
        if !out.is_empty() {
            out.push('.');
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len])
            .map_err(|_| "non_utf8_dns_label")?;
        if label.bytes().any(|b| b < 0x21 || b > 0x7e) {
            return Err("invalid_dns_label_char");
        }
        out.push_str(&label.to_ascii_lowercase());
        offset += label_len;
    }

    Ok((out, end_offset))
}

fn resolve_dns_servers(explicit: Option<&str>) -> Vec<SocketAddr> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(sa) = raw.parse::<SocketAddr>() {
            return vec![sa];
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, 53)];
        }
    }
    let mut servers = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(ip) = tok.parse::<IpAddr>() {
                        servers.push(SocketAddr::new(ip, 53));
                        if servers.len() >= 2 {
                            break;
                        }
                    }
                }
            }
        }
    }
    if servers.is_empty() {
        servers.push(SocketAddr::from(([8, 8, 8, 8], 53)));
    }
    servers
}

async fn query_ptr_udp(
    ip: IpAddr,
    dns_servers: &[SocketAddr],
    timeout: Duration,
    txid: u16,
) -> Result<Vec<String>, &'static str> {
    let arpa = ip_to_reverse_arpa(ip);
    let query = build_ptr_query(txid, &arpa);
    let mut last_err = "no_dns_server";

    for &server in dns_servers {
        let bind_addr = if server.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            last_err = "udp_bind_failed";
            continue;
        };
        if sock.connect(server).await.is_err() {
            last_err = "udp_connect_failed";
            continue;
        }
        if sock.send(&query).await.is_err() {
            last_err = "udp_send_failed";
            continue;
        }
        let mut resp = [0u8; 1500];
        match tokio::time::timeout(timeout, sock.recv(&mut resp)).await {
            Ok(Ok(n)) => return parse_ptr_response(&resp[..n], txid),
            Ok(Err(_)) => last_err = "udp_recv_failed",
            Err(_) => last_err = "dns_timeout",
        }
    }
    Err(last_err)
}

async fn lookup_forward_ips(hostname: &str, timeout: Duration) -> Result<Vec<IpAddr>, &'static str> {
    match tokio::time::timeout(timeout, tokio::net::lookup_host((hostname, 0))).await {
        Ok(Ok(addrs)) => Ok(addrs.map(|sa| sa.ip()).collect()),
        Ok(Err(_)) => Err("forward_lookup_failed"),
        Err(_) => Err("forward_lookup_timeout"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reverse_arpa_v4_and_v6_and_domain_boundary() {
        assert_eq!(
            ip_to_reverse_arpa("66.249.66.1".parse().unwrap()),
            "1.66.249.66.in-addr.arpa"
        );
        assert_eq!(
            ip_to_reverse_arpa("2001:4860:4801:10::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.1.0.8.4.0.6.8.4.1.0.0.2.ip6.arpa"
        );

        assert!(hostname_matches_suffix("crawl-66-249-66-1.googlebot.com.", "googlebot.com"));
        assert!(hostname_matches_suffix("googlebot.com", "googlebot.com"));
        assert!(!hostname_matches_suffix("evilgooglebot.com", "googlebot.com"));
        assert!(!hostname_matches_suffix("googlebot.com.attacker.net", "googlebot.com"));
        assert!(!hostname_matches_suffix("crawl.googleusercontent.com", "google.com"));

        // AI training variants are excluded from friendly SEO bot detection
        assert_eq!(detect_claimed_bot("Mozilla/5.0 (compatible; Googlebot/2.1)", &[]), Some(FriendlyBotId::Google));
        assert_eq!(detect_claimed_bot("Google-Extended", &[]), None);
        assert_eq!(detect_claimed_bot("Applebot-Extended/0.1", &[]), None);
    }

    #[test]
    fn test_rfc1035_ptr_wire_codec_and_cycle_protection() {
        let txid = 0x1234u16;
        let query = build_ptr_query(txid, "1.66.249.66.in-addr.arpa");
        assert!(query.len() > 20);

        // Build a synthetic compressed DNS PTR response answering `crawl.googlebot.com`
        let mut resp = Vec::new();
        resp.extend_from_slice(&txid.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Copy question from query
        resp.extend_from_slice(&query[12..]);
        // Answer RR: pointer to QNAME at offset 12 (0xC00C)
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
        let rdata = b"\x05crawl\x09googlebot\x03com\x00";
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(rdata);

        let parsed = parse_ptr_response(&resp, txid).unwrap();
        assert_eq!(parsed, vec!["crawl.googlebot.com".to_string()]);

        // Compression pointer self-loop must fail safely without hanging
        let mut cyclic = resp.clone();
        let rdata_start = cyclic.len() - rdata.len();
        cyclic[rdata_start] = 0xc0;
        cyclic[rdata_start + 1] = rdata_start as u8;
        assert!(parse_ptr_response(&cyclic, txid).is_err());

        // NXDOMAIN returns Ok(empty)
        let mut nx = resp.clone();
        nx[3] = (nx[3] & 0xf0) | 3; // RCODE=3
        assert_eq!(parse_ptr_response(&nx, txid).unwrap(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn test_fcrdns_real_bot_spoofed_ptr_and_cache() {
        let verifier = FriendlyBotVerifier::with_capacity(64);
        let cfg = VerifyBotConfig {
            mode: "strict".to_string(),
            ..VerifyBotConfig::default()
        };
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

        // 1. Real Googlebot: PTR -> googlebot.com AND forward A returns same IP
        let real_ip: IpAddr = "66.249.66.1".parse().unwrap();
        let out = verifier
            .verify_with_resolver(
                ua,
                "66.249.66.1",
                &cfg,
                |_| async { Ok(vec!["crawl-66-249-66-1.googlebot.com".to_string()]) },
                move |_| async move { Ok(vec![real_ip]) },
            )
            .await;
        assert_eq!(
            out,
            BotVerifyOutcome::RealBot {
                bot_name: "Googlebot",
                hostname: "crawl-66-249-66-1.googlebot.com".to_string(),
            }
        );

        // 2. Cached result succeeds even if resolver would fail
        let cached = verifier
            .verify_with_resolver(
                ua,
                "66.249.66.1",
                &cfg,
                |_| async { Err("should_not_be_called") },
                |_| async { Err("should_not_be_called") },
            )
            .await;
        assert!(matches!(cached, BotVerifyOutcome::RealBot { .. }));

        // 3. Attacker controls their own PTR -> sets `crawl.googlebot.com`,
        //    but forward A record of `crawl.googlebot.com` resolves to Google's IP, NOT attacker's IP!
        let spoofed = verifier
            .verify_with_resolver(
                ua,
                "198.51.100.77",
                &cfg,
                |_| async { Ok(vec!["crawl-66-249-66-1.googlebot.com".to_string()]) },
                move |_| async move { Ok(vec![real_ip]) },
            )
            .await;
        assert!(matches!(
            spoofed,
            BotVerifyOutcome::FakeBot {
                bot_name: "Googlebot",
                ref reason
            } if reason.starts_with("fcrdns_forward_mismatch:")
        ));

        // 4. Evil lookalike domain `evilgooglebot.com` rejected before forward lookup
        let lookalike = verifier
            .verify_with_resolver(
                ua,
                "203.0.113.55",
                &cfg,
                |_| async { Ok(vec!["bot.evilgooglebot.com".to_string()]) },
                |_| async { Ok(vec!["203.0.113.55".parse().unwrap()]) },
            )
            .await;
        assert!(matches!(
            lookalike,
            BotVerifyOutcome::FakeBot {
                bot_name: "Googlebot",
                ref reason
            } if reason.contains("ptr_domain_mismatch")
        ));

        // 5. Transient DNS timeout returns LookupError (fail-open, not cached as fake)
        let timeout_out = verifier
            .verify_with_resolver(
                ua,
                "203.0.113.99",
                &cfg,
                |_| async { Err("dns_timeout") },
                |_| async { Err("dns_timeout") },
            )
            .await;
        assert_eq!(
            timeout_out,
            BotVerifyOutcome::LookupError {
                bot_name: "Googlebot"
            }
        );
    }
}
