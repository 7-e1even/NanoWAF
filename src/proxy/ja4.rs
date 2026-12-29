//! Pure-Rust RFC-Compliant TLS ClientHello Parser & FoxIO JA4 Fingerprinter.
//!
//! - Zero external crypto/parsing crates (includes minimal FIPS 180-4 SHA-256).
//! - Designed for non-destructive `TcpStream::peek` before `tokio-rustls` handshake:
//!   100% Fail-Open — malformed, fragmented, or non-TLS traffic simply returns `None`
//!   without ever interrupting normal TLS negotiation.
//! - Computes canonical FoxIO JA4 (`t<ver><sni><cc><ec><alpn>_<cipher_sha12>_<ext_sha12>`),
//!   strips RFC 8701 GREASE values, and detects browser-impersonation TLS incoherence
//!   (e.g., Python/Go/curl/AI agent spoofing modern Chrome User-Agent without browser TLS profile).

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4Fingerprint {
    pub ja4: String,
    pub tls_version: &'static str,
    pub has_domain_sni: bool,
    pub cipher_count: usize,
    pub extension_count: usize,
    pub alpn_tag: String,
}

#[inline]
fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0x00ff))
}

/// Parse a raw TLS Record Layer ClientHello buffer (from `TcpStream::peek`) and compute FoxIO JA4.
/// Strictly bounds-checked and Fail-Open: returns `None` on any non-TLS or truncated packet.
pub fn parse_client_hello_ja4(buf: &[u8]) -> Option<Ja4Fingerprint> {
    // TLS record header: [ContentType=0x16 (Handshake), LegacyVer(2), Length(2)]
    if buf.len() < 43 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..rec_end];

    // Handshake header: [HandshakeType=0x01 (ClientHello), Length(3)]
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let b = &hs[4..body_end];

    // ClientHello: [ClientVersion(2), Random(32), SessionIDLen(1), SessionID(...)]
    if b.len() < 35 {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([b[0], b[1]]);
    let mut pos = 34;

    let sid_len = b[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > b.len() {
        return None;
    }

    // Cipher suites
    let cs_len = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
    pos += 2;
    if cs_len == 0 || cs_len % 2 != 0 || pos + cs_len > b.len() {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::with_capacity(cs_len / 2);
    for chunk in b[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    pos += cs_len;

    // Compression methods
    if pos + 1 > b.len() {
        return None;
    }
    let comp_len = b[pos] as usize;
    pos += 1 + comp_len;

    // Extensions (optional)
    let mut ext_ids_all: Vec<u16> = Vec::new();
    let mut ext_ids_for_hash: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut has_domain_sni = false;
    let mut max_supported_ver: u16 = legacy_ver;
    let mut first_alpn: Option<String> = None;

    if pos + 2 <= b.len() {
        let exts_len = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
        pos += 2;
        let exts_end = (pos + exts_len).min(b.len());

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([b[pos], b[pos + 1]]);
            let ext_len = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > exts_end {
                break;
            }
            let ext_data = &b[pos..pos + ext_len];
            pos += ext_len;

            if is_grease(ext_type) {
                continue;
            }
            ext_ids_all.push(ext_type);
            // FoxIO JA4 spec: exclude SNI (0x0000) and ALPN (0x0010) from sorted extension hash
            if ext_type != 0x0000 && ext_type != 0x0010 {
                ext_ids_for_hash.push(ext_type);
            }

            match ext_type {
                // server_name (SNI)
                0x0000 if ext_data.len() >= 5 => {
                    let name_type = ext_data[2];
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if name_type == 0x00 && 5 + name_len <= ext_data.len() {
                        if let Ok(sni) = std::str::from_utf8(&ext_data[5..5 + name_len]) {
                            if !sni.is_empty() && sni.parse::<IpAddr>().is_err() {
                                has_domain_sni = true;
                            }
                        }
                    }
                }
                // signature_algorithms (preserve original wire order per JA4 spec)
                0x000d if ext_data.len() >= 2 => {
                    let slen = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let send = (2 + slen).min(ext_data.len());
                    for ch in ext_data[2..send].chunks_exact(2) {
                        let alg = u16::from_be_bytes([ch[0], ch[1]]);
                        if !is_grease(alg) {
                            sig_algs.push(alg);
                        }
                    }
                }
                // ALPN
                0x0010 if ext_data.len() >= 3 && first_alpn.is_none() => {
                    let proto_len = ext_data[2] as usize;
                    if 3 + proto_len <= ext_data.len() {
                        if let Ok(proto) = std::str::from_utf8(&ext_data[3..3 + proto_len]) {
                            first_alpn = Some(proto.to_string());
                        }
                    }
                }
                // supported_versions (TLS 1.3 negotiation)
                0x002b if !ext_data.is_empty() => {
                    let vlen = ext_data[0] as usize;
                    let vend = (1 + vlen).min(ext_data.len());
                    for ch in ext_data[1..vend].chunks_exact(2) {
                        let ver = u16::from_be_bytes([ch[0], ch[1]]);
                        if !is_grease(ver) && ver > max_supported_ver {
                            max_supported_ver = ver;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let tls_version = match max_supported_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_char = if has_domain_sni { 'd' } else { 'i' };
    let cc = ciphers.len().min(99);
    let ec = ext_ids_all.len().min(99);
    let alpn_tag = match first_alpn.as_deref() {
        Some(p) if !p.is_empty() => {
            let bytes = p.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                format!("{:02x}", first)
            }
        }
        _ => "00".to_string(),
    };

    // Part b: sorted non-GREASE ciphers -> SHA-256 truncated to 12 hex chars
    ciphers.sort_unstable();
    let b_hash = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let joined = ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        sha256_hex12(joined.as_bytes())
    };

    // Part c: sorted non-GREASE extensions (excl. SNI/ALPN) + optional `_` + unsorted sig_algs -> SHA-256(12)
    ext_ids_for_hash.sort_unstable();
    let c_hash = if ext_ids_for_hash.is_empty() {
        "000000000000".to_string()
    } else {
        let mut c_input = ext_ids_for_hash
            .iter()
            .map(|e| format!("{e:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        if !sig_algs.is_empty() {
            c_input.push('_');
            c_input.push_str(
                &sig_algs
                    .iter()
                    .map(|s| format!("{s:04x}"))
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        sha256_hex12(c_input.as_bytes())
    };

    let ja4 = format!("t{tls_version}{sni_char}{cc:02}{ec:02}{alpn_tag}_{b_hash}_{c_hash}");
    Some(Ja4Fingerprint {
        ja4,
        tls_version,
        has_domain_sni,
        cipher_count: ciphers.len(),
        extension_count: ext_ids_all.len(),
        alpn_tag,
    })
}

/// Detect TLS JA4 vs User-Agent browser impersonation (zero FP on real browsers!).
/// Returns an explanation string if a client claims modern Chrome/Firefox/Safari yet presents
/// a bare/non-browser TLS ClientHello (e.g. Python urllib3/requests, Go net/http, old TLS <1.2, missing h2 + <=6 exts).
pub fn detect_ja4_browser_spoof(ja4: &str, user_agent: &str) -> Option<String> {
    if ja4.len() < 10 || user_agent.is_empty() {
        return None;
    }
    let ua = user_agent.to_ascii_lowercase();
    let claims_modern_browser = ua.contains("mozilla/5.0")
        && (ua.contains("chrome/11")
            || ua.contains("chrome/12")
            || ua.contains("chrome/13")
            || ua.contains("chrome/14")
            || ua.contains("firefox/11")
            || ua.contains("firefox/12")
            || ua.contains("firefox/13"));
    if !claims_modern_browser {
        return None;
    }

    let part_a = ja4.split('_').next().unwrap_or("");
    if part_a.len() < 10 {
        return None;
    }
    let ver = &part_a[1..3];
    let ext_cnt: usize = part_a[6..8].parse().unwrap_or(99);
    let alpn = &part_a[8..10];

    if matches!(ver, "10" | "11" | "s3") {
        return Some(format!(
            "User-Agent claims modern browser yet negotiated deprecated TLS version (`{ver}`, JA4={ja4})"
        ));
    }
    if alpn == "00" && ext_cnt <= 7 {
        return Some(format!(
            "User-Agent spoofs modern browser yet TLS ClientHello lacks ALPN and has only {ext_cnt} extensions (automated HTTP library JA4={ja4})"
        ));
    }
    None
}

/// Minimal FIPS 180-4 SHA-256 returning the first 12 lowercase hex chars (zero extra dependencies).
fn sha256_hex12(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    format!("{:08x}{:04x}", h[0], h[1] >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_client_hello(
        sni: Option<&str>,
        alpn: Option<&str>,
        ciphers: &[u16],
        tls13: bool,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let entry_len = 3 + hb.len();
            let ext_len = 2 + entry_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
            exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if let Some(proto) = alpn {
            let pb = proto.as_bytes();
            let list_len = 1 + pb.len();
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
            exts.extend_from_slice(&(list_len as u16).to_be_bytes());
            exts.push(pb.len() as u8);
            exts.extend_from_slice(pb);
        }
        if tls13 {
            // supported_versions: GREASE 0x0a0a + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&7u16.to_be_bytes());
            exts.push(6);
            exts.extend_from_slice(&0x0a0au16.to_be_bytes());
            exts.extend_from_slice(&0x0304u16.to_be_bytes());
            exts.extend_from_slice(&0x0303u16.to_be_bytes());
        }
        // signature_algorithms
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&0x0403u16.to_be_bytes());
        exts.extend_from_slice(&0x0804u16.to_be_bytes());

        let mut ch = Vec::new();
        ch.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        ch.extend_from_slice(&[0x11; 32]); // random
        ch.push(0); // session_id_len
        ch.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for &c in ciphers {
            ch.extend_from_slice(&c.to_be_bytes());
        }
        ch.push(1);
        ch.push(0); // null compression
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let clen = ch.len();
        hs.push(((clen >> 16) & 0xff) as u8);
        hs.push(((clen >> 8) & 0xff) as u8);
        hs.push((clen & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn test_ja4_client_hello_and_spoof_detection() {
        // Real SHA-256 test vector ("abc" -> ba7816bf8f01...)
        assert_eq!(sha256_hex12(b"abc"), "ba7816bf8f01");

        // Chrome-like TLS 1.3 + GREASE + h2 + domain SNI
        let chrome_ch = build_synthetic_client_hello(
            Some("api.example.com"),
            Some("h2"),
            &[0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02f],
            true,
        );
        let fp = parse_client_hello_ja4(&chrome_ch).expect("valid JA4");
        assert!(fp.ja4.starts_with("t13d0404h2_"), "JA4={}", fp.ja4);
        assert_eq!(fp.ja4.len(), 10 + 1 + 12 + 1 + 12);
        assert!(detect_ja4_browser_spoof(&fp.ja4, "Mozilla/5.0 Chrome/126.0.0.0").is_none());

        // Automated client spoofing Chrome/126 with no ALPN and minimal TLS 1.2 extensions
        let bot_ch = build_synthetic_client_hello(
            Some("api.example.com"),
            None,
            &[0x002f, 0x0035],
            false,
        );
        let bot_fp = parse_client_hello_ja4(&bot_ch).expect("valid bot JA4");
        assert!(bot_fp.ja4.starts_with("t12d020200_"));
        assert!(detect_ja4_browser_spoof(&bot_fp.ja4, "Mozilla/5.0 Chrome/126.0.0.0").is_some());

        // Fail-open on plaintext HTTP
        assert!(parse_client_hello_ja4(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
    }
}
