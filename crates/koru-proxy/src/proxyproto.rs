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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// The version 2 signature.
pub const V2_SIGNATURE: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
/// A version 1 line is at most this long, `\r\n` included.
const V1_MAX: usize = 107;
/// Longer version 2 headers (addresses plus TLVs) are refused.
const V2_MAX: usize = 1024;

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
        ["PROXY", family @ ("TCP4" | "TCP6"), src, _dst, sport, _dport] => {
            let ip: IpAddr = src.parse().map_err(|_| format!("PROXY header: bad address {src:?}"))?;
            if matches!((*family, ip), ("TCP4", IpAddr::V6(_)) | ("TCP6", IpAddr::V4(_))) {
                return Err(format!("PROXY header: {src} is not {family}"));
            }
            let port: u16 = sport.parse().map_err(|_| format!("PROXY header: bad port {sport:?}"))?;
            Ok(Some(SocketAddr::new(ip, port)))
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
    match head[12] & 0x0f {
        // LOCAL: the balancer speaking for itself (a health check).
        0 => return Ok(None),
        1 => {}
        c => return Err(format!("PROXY v2 command {c} is not LOCAL or PROXY")),
    }
    match head[13] {
        // TCP over IPv4: source, destination, source port, destination port.
        0x11 if body.len() >= 12 => {
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            Ok(Some(SocketAddr::new(ip.into(), u16::from_be_bytes([body[8], body[9]]))))
        }
        0x21 if body.len() >= 36 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&body[..16]);
            Ok(Some(SocketAddr::new(Ipv6Addr::from(a).into(), u16::from_be_bytes([body[32], body[33]]))))
        }
        0x11 | 0x21 => Err("PROXY v2 header too short for its addresses".into()),
        // UNSPEC, UDP, Unix sockets: nothing koru can use as a client address.
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{ProxyProtocol, proxy_header};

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

    #[tokio::test]
    async fn anything_else_is_refused() {
        assert!(read_all(b"GET / HTTP/1.1\r\n\r\n").await.0.unwrap_err().contains("does not start"));
        assert!(read_all(b"\x16\x03\x01\x02\x00\x01").await.0.is_err());
        assert!(read_all(b"PRO").await.0.is_err());
    }
}
