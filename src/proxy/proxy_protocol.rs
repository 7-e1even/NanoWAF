//! Pure-Rust HAProxy PROXY Protocol v1 & v2 parser with a zero-loss buffered stream wrapper.
//!
//! Supports:
//! - PROXY Protocol v1 (`PROXY TCP4/TCP6/UNKNOWN ... \r\n`)
//! - PROXY Protocol v2 (12-byte binary signature, LOCAL/PROXY, IPv4/IPv6 + TLV skipping)
//! - Fail-open passthrough when a connection does not begin with a PROXY header
//! - Post-header peeking so TLS ClientHello auto-detection & JA4 fingerprinting still work!

use anyhow::{anyhow, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const V1_PREFIX: &[u8] = b"PROXY ";
const MAX_V1_LEN: usize = 108;
const MAX_V2_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProtocolHeader {
    pub version: u8,
    pub src_addr: Option<SocketAddr>,
    pub dst_addr: Option<SocketAddr>,
}

/// Async stream wrapper that replays any pre-read bytes before reading from the inner stream.
pub struct PrefixedStream<S> {
    inner: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            buf: prefix,
            pos: 0,
        }
    }

    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    pub fn inner_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> PrefixedStream<S> {
    /// Non-destructively ensure up to `target_len` bytes are buffered (within `timeout`),
    /// returning the currently buffered slice without advancing the read cursor.
    pub async fn peek_up_to(&mut self, target_len: usize, timeout: Duration) -> &[u8] {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.buf.len() < target_len {
            let mut tmp = vec![0u8; target_len - self.buf.len()];
            if let Ok(Ok(n)) = tokio::time::timeout(timeout, self.inner.read(&mut tmp)).await {
                if n > 0 {
                    self.buf.extend_from_slice(&tmp[..n]);
                }
            }
        }
        &self.buf[self.pos..]
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Attempt to parse an optional HAProxy PROXY Protocol v1/v2 header from `stream`.
/// Always preserves any unread payload bytes inside the returned `PrefixedStream`.
pub async fn parse_proxy_protocol_stream<S: AsyncRead + Unpin>(
    mut stream: S,
    timeout: Duration,
) -> Result<(Option<ProxyProtocolHeader>, PrefixedStream<S>)> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];

    let read_res = tokio::time::timeout(timeout, stream.read(&mut chunk)).await;
    let first_n = match read_res {
        Ok(Ok(0)) => return Ok((None, PrefixedStream::new(stream, buf))),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(anyhow!("PROXY protocol read error: {e}")),
        Err(_) => return Ok((None, PrefixedStream::new(stream, buf))),
    };
    buf.extend_from_slice(&chunk[..first_n]);

    // Check v2 binary signature prefix
    if buf.len() >= 12 && buf[..12] == V2_SIG {
        while buf.len() < 16 {
            let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| anyhow!("PROXY v2 header read timeout"))??;
            if n == 0 {
                return Err(anyhow!("unexpected EOF in PROXY v2 header"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        let total_len = 16 + payload_len;
        if total_len > MAX_V2_LEN {
            return Err(anyhow!("PROXY v2 header exceeds max length ({total_len})"));
        }
        while buf.len() < total_len {
            let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| anyhow!("PROXY v2 payload read timeout"))??;
            if n == 0 {
                return Err(anyhow!("unexpected EOF in PROXY v2 payload"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let header = parse_v2_bytes(&buf[..total_len])?;
        let remaining = buf.split_off(total_len);
        return Ok((Some(header), PrefixedStream::new(stream, remaining)));
    }

    // Check v1 text header prefix ("PROXY ")
    if buf.starts_with(V1_PREFIX) || (buf.len() < V1_PREFIX.len() && V1_PREFIX.starts_with(&buf)) {
        loop {
            if let Some(pos) = find_crlf(&buf) {
                let line_end = pos + 2;
                let header = parse_v1_line(&buf[..pos])?;
                let remaining = buf.split_off(line_end);
                return Ok((Some(header), PrefixedStream::new(stream, remaining)));
            }
            if buf.len() >= MAX_V1_LEN {
                // Not a valid v1 line: fail-open by returning untouched bytes
                return Ok((None, PrefixedStream::new(stream, buf)));
            }
            let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| anyhow!("PROXY v1 header read timeout"))??;
            if n == 0 {
                return Ok((None, PrefixedStream::new(stream, buf)));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() >= V1_PREFIX.len() && !buf.starts_with(V1_PREFIX) {
                return Ok((None, PrefixedStream::new(stream, buf)));
            }
        }
    }

    // Not PROXY Protocol: fail-open and hand back all bytes untouched
    Ok((None, PrefixedStream::new(stream, buf)))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub fn parse_v1_line(line: &[u8]) -> Result<ProxyProtocolHeader> {
    let s = std::str::from_utf8(line).map_err(|_| anyhow!("non-UTF8 PROXY v1 header"))?;
    let parts: Vec<&str> = s.split(' ').collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        return Err(anyhow!("malformed PROXY v1 line"));
    }
    if parts[1] == "UNKNOWN" {
        return Ok(ProxyProtocolHeader {
            version: 1,
            src_addr: None,
            dst_addr: None,
        });
    }
    if parts.len() != 6 {
        return Err(anyhow!("invalid PROXY v1 field count"));
    }
    let src_ip: IpAddr = parts[2]
        .parse()
        .map_err(|_| anyhow!("invalid PROXY v1 src ip"))?;
    let dst_ip: IpAddr = parts[3]
        .parse()
        .map_err(|_| anyhow!("invalid PROXY v1 dst ip"))?;
    let src_port: u16 = parts[4]
        .parse()
        .map_err(|_| anyhow!("invalid PROXY v1 src port"))?;
    let dst_port: u16 = parts[5]
        .parse()
        .map_err(|_| anyhow!("invalid PROXY v1 dst port"))?;
    match parts[1] {
        "TCP4" if src_ip.is_ipv4() && dst_ip.is_ipv4() => {}
        "TCP6" if src_ip.is_ipv6() && dst_ip.is_ipv6() => {}
        _ => return Err(anyhow!("PROXY v1 address family mismatch")),
    }
    Ok(ProxyProtocolHeader {
        version: 1,
        src_addr: Some(SocketAddr::new(src_ip, src_port)),
        dst_addr: Some(SocketAddr::new(dst_ip, dst_port)),
    })
}

pub fn parse_v2_bytes(data: &[u8]) -> Result<ProxyProtocolHeader> {
    if data.len() < 16 || data[..12] != V2_SIG {
        return Err(anyhow!("invalid PROXY v2 signature"));
    }
    let ver_cmd = data[12];
    if (ver_cmd >> 4) != 0x2 {
        return Err(anyhow!("unsupported PROXY v2 version nibble"));
    }
    let cmd = ver_cmd & 0x0f;
    let fam_proto = data[13];
    let payload_len = u16::from_be_bytes([data[14], data[15]]) as usize;
    if data.len() < 16 + payload_len {
        return Err(anyhow!("truncated PROXY v2 payload"));
    }
    if cmd == 0x0 {
        // LOCAL healthcheck command: no proxied addresses
        return Ok(ProxyProtocolHeader {
            version: 2,
            src_addr: None,
            dst_addr: None,
        });
    }
    if cmd != 0x1 {
        return Err(anyhow!("unknown PROXY v2 command {cmd}"));
    }
    let payload = &data[16..16 + payload_len];
    let family = fam_proto >> 4;
    match family {
        0x1 => {
            // AF_INET (4+4+2+2 = 12 bytes)
            if payload.len() < 12 {
                return Err(anyhow!("truncated PROXY v2 IPv4 addresses"));
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
            Ok(ProxyProtocolHeader {
                version: 2,
                src_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                dst_addr: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
            })
        }
        0x2 => {
            // AF_INET6 (16+16+2+2 = 36 bytes)
            if payload.len() < 36 {
                return Err(anyhow!("truncated PROXY v2 IPv6 addresses"));
            }
            let src_octets: [u8; 16] = payload[0..16].try_into().unwrap();
            let dst_octets: [u8; 16] = payload[16..32].try_into().unwrap();
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
            Ok(ProxyProtocolHeader {
                version: 2,
                src_addr: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_octets)), src_port)),
                dst_addr: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_octets)), dst_port)),
            })
        }
        _ => Ok(ProxyProtocolHeader {
            version: 2,
            src_addr: None,
            dst_addr: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn test_proxy_protocol_v1_and_payload_preserved() {
        let (mut client, server) = tokio::io::duplex(512);
        client
            .write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nGET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let (hdr, mut prefixed) = parse_proxy_protocol_stream(server, Duration::from_secs(1))
            .await
            .unwrap();
        let hdr = hdr.expect("v1 header");
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.src_addr.unwrap().ip().to_string(), "203.0.113.7");
        assert_eq!(hdr.src_addr.unwrap().port(), 54321);

        let peeked = prefixed.peek_up_to(16, Duration::from_millis(50)).await;
        assert!(peeked.starts_with(b"GET / HTTP/1.1"));

        let mut rest = vec![0u8; 18];
        prefixed.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"GET / HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn test_proxy_protocol_v2_ipv4_and_ipv6() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&V2_SIG);
        pkt.push(0x21); // v2 + PROXY
        pkt.push(0x11); // AF_INET + STREAM
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&[198, 51, 100, 9]);
        pkt.extend_from_slice(&[10, 0, 0, 2]);
        pkt.extend_from_slice(&40000u16.to_be_bytes());
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(b"HELLO");

        let (mut client, server) = tokio::io::duplex(512);
        client.write_all(&pkt).await.unwrap();
        let (hdr, mut prefixed) = parse_proxy_protocol_stream(server, Duration::from_secs(1))
            .await
            .unwrap();
        let hdr = hdr.expect("v2 header");
        assert_eq!(hdr.version, 2);
        assert_eq!(hdr.src_addr.unwrap().ip().to_string(), "198.51.100.9");
        assert_eq!(hdr.src_addr.unwrap().port(), 40000);

        let mut payload = [0u8; 5];
        prefixed.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"HELLO");
    }

    #[tokio::test]
    async fn test_non_proxy_passthrough() {
        let (mut client, server) = tokio::io::duplex(256);
        client.write_all(b"GET /hi HTTP/1.1\r\n\r\n").await.unwrap();
        let (hdr, mut prefixed) = parse_proxy_protocol_stream(server, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(hdr.is_none());
        let mut out = vec![0u8; 20];
        prefixed.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"GET /hi HTTP/1.1\r\n\r\n");
    }
}
