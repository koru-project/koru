//! Reading the PROXY protocol (HAProxy's, versions 1 and 2): a load
//! balancer that forwards connections without opening them puts the
//! client's address at the start of each one.
//!
//! koru reads it only from the addresses in `server.proxy_protocol_from`,
//! and from those it is required: a connection from a balancer without the
//! header is closed, and a header from anyone else is not read (it would
//! let a client claim any address). See `stream::Router`.
//!
//! Exactly the header is consumed; what follows (a TLS hello, an HTTP
//! request) is left for the rest of koru.
//!
//! As the specification (HAProxy's proxy-protocol.txt) asks of receivers:
//! v1 lines must end in CRLF within 107 bytes, with single spaces and no
//! leading zeros; v2 must have version 2, command LOCAL or PROXY, and a
//! defined family (UNSPEC, TCP or UDP over IPv4 or IPv6, UNIX), anything
//! else being refused; LOCAL and UNSPEC and UNIX keep the connection's
//! own address; TLVs are skipped, except that a CRC32C TLV is verified and
//! a mismatch refuses the connection. A header from an address not in
//! `proxy_protocol_from` is never read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// The version 2 signature.
pub const V2_SIGNATURE: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
/// A version 1 line is at most this long, `\r\n` included.
const V1_MAX: usize = 107;
/// Longer version 2 headers (addresses plus TLVs) are refused.
const V2_MAX: usize = 4096;
/// TLV types (section 2.2.1 of the specification).
pub const TLV_AUTHORITY: u8 = 0x02;
pub const TLV_CRC32C: u8 = 0x03;

/// Read the header at the start of `r`. `Ok(Some(addr))`: the client's
/// address. `Ok(None)`: a valid header that names no client (a balancer's
/// health check, `LOCAL` or `UNKNOWN`): keep the connection's own address.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<SocketAddr>, String> {
    let mut start = [0u8; 6];
    r.read_exact(&mut start).await.map_err(|e| format!("no PROXY header: {e}"))?;
    if &start == b"PROXY " {
        let mut line = start.to_vec();
        while !line.ends_with(b"\r\n") {
            if line.len() >= V1_MAX {
                return Err("PROXY header too long".into());
            }
            let mut b = [0u8; 1];
            r.read_exact(&mut b).await.map_err(|e| format!("PROXY header cut short: {e}"))?;
            line.push(b[0]);
        }
        return parse_v1(&line);
    }
    if start != V2_SIGNATURE[..6] {
        return Err("the connection does not start with a PROXY header".into());
    }
    let mut head = [0u8; 16];
    head[..6].copy_from_slice(&start);
    r.read_exact(&mut head[6..]).await.map_err(|e| format!("PROXY header cut short: {e}"))?;
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if len > V2_MAX {
        return Err(format!("PROXY header too long ({len} bytes)"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(|e| format!("PROXY header cut short: {e}"))?;
    parse_v2(&head, &body)
}

/// A version 1 line, `\r\n` included.
pub fn parse_v1(line: &[u8]) -> Result<Option<SocketAddr>, String> {
    let text = std::str::from_utf8(line).map_err(|_| "PROXY header is not text".to_string())?;
    let text = text.strip_suffix("\r\n").ok_or("PROXY header does not end with CRLF")?;
    let parts: Vec<&str> = text.split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", family @ ("TCP4" | "TCP6"), src, dst, sport, dport] => {
            let addr = |s: &str| -> Result<IpAddr, String> {
                let ip: IpAddr = s.parse().map_err(|_| format!("PROXY header: bad address {s:?}"))?;
                if matches!((*family, ip), ("TCP4", IpAddr::V6(_)) | ("TCP6", IpAddr::V4(_))) {
                    return Err(format!("PROXY header: {s} is not {family}"));
                }
                Ok(ip)
            };
            // "Heading zeroes are not permitted" (Rust's IPv4 parser refuses them too).
            let port = |s: &str| -> Result<u16, String> {
                if s.len() > 1 && s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("PROXY header: bad port {s:?}"));
                }
                s.parse().map_err(|_| format!("PROXY header: bad port {s:?}"))
            };
            let (ip, _) = (addr(src)?, addr(dst)?);
            let (sport, _) = (port(sport)?, port(dport)?);
            Ok(Some(SocketAddr::new(ip, sport)))
        }
        _ => Err(format!("PROXY header not understood: {text:?}")),
    }
}

/// A version 2 header: its 16 fixed bytes and what follows them.
pub fn parse_v2(head: &[u8; 16], body: &[u8]) -> Result<Option<SocketAddr>, String> {
    if head[..12] != V2_SIGNATURE {
        return Err("bad PROXY v2 signature".into());
    }
    if head[12] >> 4 != 2 {
        return Err(format!("PROXY header version {} is not 2", head[12] >> 4));
    }
    let local = match head[12] & 0x0f {
        0 => true,
        1 => false,
        c => return Err(format!("PROXY v2 command {c} is not LOCAL or PROXY")),
    };
    // The address block's size by family; what follows it is TLVs.
    let block = match head[13] {
        0x00 => 0,
        0x11 | 0x12 => 12,
        0x21 | 0x22 => 36,
        0x31 | 0x32 => 216,
        // LOCAL: "the family ... is ignored".
        _ if local => 0,
        f => return Err(format!("PROXY v2 family {f:#04x} is not defined")),
    };
    if body.len() < block {
        return Err("PROXY v2 header too short for its addresses".into());
    }
    check_tlvs(head, body, block)?;
    if local {
        // The balancer speaking for itself (a health check).
        return Ok(None);
    }
    Ok(match head[13] {
        // Source, destination, source port, destination port.
        0x11 | 0x12 => Some(SocketAddr::new(Ipv4Addr::new(body[0], body[1], body[2], body[3]).into(), u16::from_be_bytes([body[8], body[9]]))),
        0x21 | 0x22 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&body[..16]);
            Some(SocketAddr::new(Ipv6Addr::from(a).into(), u16::from_be_bytes([body[32], body[33]])))
        }
        // UNSPEC, Unix sockets: keep the connection's own address.
        _ => None,
    })
}

/// Walk the TLVs after the address block. Unknown ones are skipped; a
/// CRC32C must match the header, with its own value counted as zeros.
fn check_tlvs(head: &[u8; 16], body: &[u8], block: usize) -> Result<(), String> {
    let mut at = block;
    while at + 3 <= body.len() {
        let kind = body[at];
        let len = usize::from(u16::from_be_bytes([body[at + 1], body[at + 2]]));
        let value = at + 3;
        if value + len > body.len() {
            // A malformed tail: skipped, as unknown TLVs are.
            break;
        }
        if kind == TLV_CRC32C {
            if len != 4 {
                return Err("PROXY v2 CRC32C TLV is not 4 bytes".into());
            }
            let sent = u32::from_be_bytes([body[value], body[value + 1], body[value + 2], body[value + 3]]);
            let mut whole = head.to_vec();
            whole.extend_from_slice(body);
            whole[16 + value..16 + value + 4].fill(0);
            if crc32c(&whole) != sent {
                return Err("PROXY v2 header checksum (CRC32C) does not match".into());
            }
        }
        at = value + len;
    }
    Ok(())
}

/// CRC32C (Castagnoli, RFC 4960 appendix B).
pub fn crc32c(data: &[u8]) -> u32 {
    static TABLE: std::sync::LazyLock<[u32; 256]> = std::sync::LazyLock::new(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            }
            *slot = c;
        }
        t
    });
    !data.iter().fold(!0u32, |c, &b| TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8))
}

/// A UDP datagram from a load balancer: the client its v2 header names, and
/// where the payload starts. `Ok((None, 0))`: no header. Version 1 has no
/// UDP form.
pub fn parse_datagram(d: &[u8]) -> Result<(Option<SocketAddr>, usize), String> {
    if !d.starts_with(&V2_SIGNATURE) {
        return Ok((None, 0));
    }
    if d.len() < 16 {
        return Err("PROXY header cut short".into());
    }
    let len = usize::from(u16::from_be_bytes([d[14], d[15]]));
    if d.len() < 16 + len {
        return Err("PROXY header cut short".into());
    }
    let head: &[u8; 16] = d[..16].try_into().map_err(|_| "PROXY header cut short".to_string())?;
    Ok((parse_v2(head, &d[16..16 + len])?, 16 + len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::stream::{ProxyProtocol, proxy_header};

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    async fn read_all(bytes: &[u8]) -> (Result<Option<SocketAddr>, String>, Vec<u8>) {
        let mut r = bytes;
        let got = read(&mut r).await;
        (got, r.to_vec())
    }

    #[tokio::test]
    async fn what_koru_writes_it_reads() {
        for v in [ProxyProtocol::V1, ProxyProtocol::V2] {
            for (client, local) in [("203.0.113.7:51000", "10.0.0.2:443"), ("[2001:db8::7]:51000", "[2001:db8::2]:443")] {
                let mut bytes = proxy_header(v, addr(client), addr(local));
                bytes.extend_from_slice(b"\x16\x03\x01rest");
                let (got, rest) = read_all(&bytes).await;
                assert_eq!(got, Ok(Some(addr(client))), "{v:?} {client}");
                assert_eq!(rest, b"\x16\x03\x01rest", "only the header is consumed");
            }
        }
    }

    #[tokio::test]
    async fn version_1() {
        let (got, rest) = read_all(b"PROXY TCP4 198.51.100.4 10.0.0.2 4242 80\r\nGET / HTTP/1.1\r\n").await;
        assert_eq!(got, Ok(Some(addr("198.51.100.4:4242"))));
        assert_eq!(rest, b"GET / HTTP/1.1\r\n");
        assert_eq!(read_all(b"PROXY UNKNOWN\r\nGET").await.0, Ok(None));
        assert!(read_all(b"PROXY TCP4 2001:db8::1 10.0.0.2 1 2\r\n").await.0.is_err(), "family must match");
        assert!(read_all(b"PROXY TCP4 1.2.3.4 10.0.0.2 99999 80\r\n").await.0.is_err());
        assert!(read_all(&[b"PROXY TCP4 ".as_slice(), &[b'1'; 200]].concat()).await.0.unwrap_err().contains("too long"));
    }

    #[tokio::test]
    async fn version_2() {
        // LOCAL (a health check): no client, and nothing after is eaten.
        let mut local = V2_SIGNATURE.to_vec();
        local.extend_from_slice(&[0x20, 0x00, 0, 0]);
        local.extend_from_slice(b"GET");
        let (got, rest) = read_all(&local).await;
        assert_eq!((got, rest.as_slice()), (Ok(None), b"GET".as_slice()));
        // TLVs after the addresses are skipped.
        let mut tlv = proxy_header(ProxyProtocol::V2, addr("192.0.2.9:1234"), addr("10.0.0.2:443"));
        let len = u16::from_be_bytes([tlv[14], tlv[15]]) + 7;
        tlv[14..16].copy_from_slice(&len.to_be_bytes());
        tlv.extend_from_slice(&[0x04, 0x00, 0x04, 1, 2, 3, 4]);
        tlv.extend_from_slice(b"X");
        let (got, rest) = read_all(&tlv).await;
        assert_eq!((got, rest.as_slice()), (Ok(Some(addr("192.0.2.9:1234"))), b"X".as_slice()));
        let mut huge = V2_SIGNATURE.to_vec();
        huge.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
        assert!(read_all(&huge).await.0.unwrap_err().contains("too long"));
    }

    #[test]
    fn crc32c_check_value() {
        // The standard check value for CRC-32C.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    fn with_tlvs(mut header: Vec<u8>, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut extra = Vec::new();
        for (kind, value) in tlvs {
            extra.push(*kind);
            extra.extend_from_slice(&(value.len() as u16).to_be_bytes());
            extra.extend_from_slice(value);
        }
        let len = u16::from_be_bytes([header[14], header[15]]) + extra.len() as u16;
        header[14..16].copy_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&extra);
        header
    }

    #[tokio::test]
    async fn checksums_are_verified() {
        let base = proxy_header(ProxyProtocol::V2, addr("192.0.2.9:1234"), addr("10.0.0.2:443"));
        let mut h = with_tlvs(base, &[(TLV_AUTHORITY, b"shop.example"), (TLV_CRC32C, &[0, 0, 0, 0])]);
        let crc = crc32c(&h);
        let at = h.len() - 4;
        h[at..].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(read_all(&h).await.0, Ok(Some(addr("192.0.2.9:1234"))));
        h[at] ^= 1;
        assert!(read_all(&h).await.0.unwrap_err().contains("checksum"));
        // Unknown and NOOP TLVs are skipped.
        let skipped = with_tlvs(proxy_header(ProxyProtocol::V2, addr("192.0.2.9:1"), addr("10.0.0.2:2")), &[(0x04, b""), (0xE0, b"custom")]);
        assert_eq!(read_all(&skipped).await.0, Ok(Some(addr("192.0.2.9:1"))));
    }

    #[tokio::test]
    async fn families() {
        let mut h = proxy_header(ProxyProtocol::V2, addr("192.0.2.9:1234"), addr("10.0.0.2:443"));
        // UDP over IPv4 names a client too.
        h[13] = 0x12;
        assert_eq!(read_all(&h).await.0, Ok(Some(addr("192.0.2.9:1234"))));
        // UNIX: the connection's own address.
        let mut unix = V2_SIGNATURE.to_vec();
        unix.extend_from_slice(&[0x21, 0x31, 0, 216]);
        unix.extend_from_slice(&[0u8; 216]);
        assert_eq!(read_all(&unix).await.0, Ok(None));
        // Undefined: refused.
        h[13] = 0x41;
        assert!(read_all(&h).await.0.unwrap_err().contains("not defined"));
        // ... except under LOCAL, where the family is ignored.
        h[12] = 0x20;
        assert_eq!(read_all(&h).await.0, Ok(None));
    }

    #[tokio::test]
    async fn version_1_is_strict() {
        assert!(read_all(b"PROXY TCP4 198.51.100.4 10.0.0.2 04242 80\r\n").await.0.is_err(), "leading zero in a port");
        assert!(read_all(b"PROXY TCP4 198.51.100.04 10.0.0.2 4242 80\r\n").await.0.is_err(), "leading zero in an address");
        assert!(read_all(b"PROXY TCP4  198.51.100.4 10.0.0.2 4242 80\r\n").await.0.is_err(), "two spaces");
        assert!(read_all(b"PROXY TCP4 198.51.100.4 10.0.0.2 4242 80\n\r\n").await.0.is_err(), "a lone LF");
        assert_eq!(read_all(b"PROXY UNKNOWN anything at all\r\n").await.0, Ok(None));
        assert_eq!(read_all(b"PROXY TCP4 198.51.100.4 10.0.0.2 0 80\r\n").await.0, Ok(Some(addr("198.51.100.4:0"))), "port zero is a number");
    }

    #[test]
    fn datagrams() {
        let mut d = crate::net::stream::proxy_header_udp(addr("198.51.100.20:5555"), addr("10.0.0.2:3478"));
        let header = d.len();
        d.extend_from_slice(b"payload");
        assert_eq!(parse_datagram(&d), Ok((Some(addr("198.51.100.20:5555")), header)));
        assert_eq!(parse_datagram(b"plain"), Ok((None, 0)));
        assert!(parse_datagram(&d[..20]).is_err());
    }

    #[tokio::test]
    async fn anything_else_is_refused() {
        assert!(read_all(b"GET / HTTP/1.1\r\n\r\n").await.0.unwrap_err().contains("does not start"));
        assert!(read_all(b"\x16\x03\x01\x02\x00\x01").await.0.is_err());
        assert!(read_all(b"PRO").await.0.is_err());
    }
}
