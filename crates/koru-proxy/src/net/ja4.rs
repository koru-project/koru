//! JA4, the TLS client fingerprint: what a client's TLS library offers in
//! its ClientHello, summed up as `t13d1516h2_8daaf6152771_e5627efa2ab1`.
//! A browser, curl, Python's requests and a scraping framework each give
//! their own, whatever User-Agent they send.
//!
//! Written from FoxIO's specification (technical_details/JA4.md in
//! github.com/FoxIO-LLC/ja4). JA4 itself is BSD 3-Clause; see NOTICE. Only
//! JA4 is implemented: the other JA4+ fingerprints are under another
//! licence.
//!
//! Behind a proxy or CDN that ends TLS, the fingerprint is the proxy's,
//! not the client's.

use sha2::{Digest, Sha256};

/// GREASE values (RFC 8701) are ignored wherever they appear.
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// What JA4 reads from a ClientHello.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hello {
    /// The hello's own version field.
    pub legacy_version: u16,
    pub ciphers: Vec<u16>,
    /// Extension types, in the order sent.
    pub extensions: Vec<u16>,
    /// The highest of supported_versions, when sent.
    pub supported_version: Option<u16>,
    pub signature_algorithms: Vec<u16>,
    /// The first ALPN value.
    pub alpn: Option<Vec<u8>>,
}

/// Read a ClientHello from the first TLS record of a connection. None for
/// anything else, or a hello that does not fit in that record.
pub fn read(record: &[u8]) -> Option<Hello> {
    struct Cur<'a>(&'a [u8]);
    impl<'a> Cur<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            if self.0.len() < n {
                return None;
            }
            let (head, rest) = self.0.split_at(n);
            self.0 = rest;
            Some(head)
        }
        fn num(&mut self, bytes: usize) -> Option<usize> {
            Some(self.take(bytes)?.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b)))
        }
        fn u16(&mut self) -> Option<u16> {
            self.num(2).map(|n| n as u16)
        }
        fn list(&mut self, len_bytes: usize) -> Option<Cur<'a>> {
            let n = self.num(len_bytes)?;
            self.take(n).map(Cur)
        }
    }
    let mut rec = Cur(record);
    if rec.take(1)? != [22] {
        return None;
    }
    rec.take(2)?;
    let mut body = rec.list(2)?;
    if body.take(1)? != [1] {
        return None;
    }
    let mut hello = body.list(3)?;
    let mut out = Hello { legacy_version: hello.u16()?, ..Hello::default() };
    hello.take(32)?; // random
    hello.list(1)?; // session id
    let mut ciphers = hello.list(2)?;
    while !ciphers.0.is_empty() {
        out.ciphers.push(ciphers.u16()?);
    }
    hello.list(1)?; // compression methods
    if hello.0.is_empty() {
        return Some(out);
    }
    let mut extensions = hello.list(2)?;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let mut data = extensions.list(2)?;
        out.extensions.push(kind);
        match kind {
            // application_layer_protocol_negotiation: the first value.
            0x0010 => {
                let mut list = data.list(2)?;
                if !list.0.is_empty() {
                    let mut first = list.list(1)?;
                    out.alpn = Some(first.take(first.0.len())?.to_vec());
                }
            }
            // signature_algorithms, in the order sent.
            0x000d => {
                let mut list = data.list(2)?;
                while !list.0.is_empty() {
                    out.signature_algorithms.push(list.u16()?);
                }
            }
            // supported_versions: the highest, GREASE aside.
            0x002b => {
                let mut list = data.list(1)?;
                while !list.0.is_empty() {
                    let v = list.u16()?;
                    if !is_grease(v) {
                        out.supported_version = Some(out.supported_version.map_or(v, |m| m.max(v)));
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn hash12(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

/// The JA4 of a hello received over TCP.
pub fn fingerprint(h: &Hello) -> String {
    let version = match h.supported_version.unwrap_or(h.legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
    let extensions: Vec<u16> = h.extensions.iter().copied().filter(|e| !is_grease(*e)).collect();
    let sni = if extensions.contains(&0x0000) { 'd' } else { 'i' };
    let alpn = match h.alpn.as_deref() {
        None | Some([]) => "00".to_string(),
        Some(v) => {
            let (first, last) = (v[0], v[v.len() - 1]);
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                // The first and last characters of the value in hex.
                let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
                format!("{}{}", &hex[..1], &hex[hex.len() - 1..])
            }
        }
    };
    let a = format!("t{version}{sni}{:02}{:02}{alpn}", ciphers.len().min(99), extensions.len().min(99));
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let b = if sorted_ciphers.is_empty() { "000000000000".to_string() } else { hash12(&hex_list(&sorted_ciphers)) };
    let mut sorted_extensions: Vec<u16> = extensions.iter().copied().filter(|e| *e != 0x0000 && *e != 0x0010).collect();
    sorted_extensions.sort_unstable();
    let c = if sorted_extensions.is_empty() {
        "000000000000".to_string()
    } else {
        let sigs: Vec<u16> = h.signature_algorithms.iter().copied().filter(|s| !is_grease(*s)).collect();
        let text = if sigs.is_empty() { hex_list(&sorted_extensions) } else { format!("{}_{}", hex_list(&sorted_extensions), hex_list(&sigs)) };
        hash12(&text)
    };
    format!("{a}_{b}_{c}")
}

/// The JA4 of a connection's first TLS record, when it is a ClientHello.
pub fn of_record(record: &[u8]) -> Option<String> {
    read(record).map(|h| fingerprint(&h))
}

tokio::task_local! {
    /// The fingerprint of the hello being handshaken, for the TLS
    /// callback that keeps it with the connection (`mtls::KeepPeerCert`):
    /// the callback runs in the task that peeked at the hello.
    pub static HELLO: Option<String>;
}

/// The fingerprint set for this task's handshake, if any.
pub fn current() -> Option<String> {
    HELLO.try_with(Clone::clone).ok().flatten()
}

/// Whether `fingerprint` is one of `patterns`: a whole fingerprint, or a
/// start of one ending in `*` (`t13d1516h2_*`).
pub fn listed(fingerprint: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(start) => fingerprint.starts_with(start),
        None => fingerprint == p,
    })
}

/// Check a list of fingerprints as written in the configuration.
pub fn check_patterns(patterns: &[String]) -> Result<(), String> {
    for p in patterns {
        let body = p.strip_suffix('*').unwrap_or(p);
        if body.is_empty() || body.len() > 36 || !body.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(format!("JA4 {p:?}: a fingerprint such as t13d1516h2_8daaf6152771_e5627efa2ab1, or its start ending in *"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A ClientHello record from its parts, GREASE and all, as a client
    /// would send it.
    pub fn hello_record(ciphers: &[u16], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]);
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn u16s(len_bytes: usize, values: &[u16]) -> Vec<u8> {
        let mut out = Vec::new();
        let n = values.len() * 2;
        if len_bytes == 2 {
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            out.push(n as u8);
        }
        for v in values {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// The spec's example: its ciphers, extensions and signature
    /// algorithms, with GREASE added as browsers send it.
    pub fn spec_example() -> Vec<u8> {
        let mut ciphers = vec![0x1a1a];
        ciphers.extend_from_slice(&[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]);
        let sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        let alpn = {
            let list = [&[2u8, b'h', b'2'][..], &[8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']].concat();
            [(list.len() as u16).to_be_bytes().to_vec(), list].concat()
        };
        let sni = {
            let name = b"example.com";
            let mut entry = vec![0u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name);
            [(entry.len() as u16).to_be_bytes().to_vec(), entry].concat()
        };
        let order = [0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015];
        let mut extensions: Vec<(u16, Vec<u8>)> = vec![(0x2a2a, vec![])];
        for e in order {
            let data = match e {
                0x0000 => sni.clone(),
                0x0010 => alpn.clone(),
                0x000d => u16s(2, &sigs),
                0x002b => u16s(1, &[0x3a3a, 0x0304, 0x0303]),
                _ => vec![],
            };
            extensions.push((e, data));
        }
        extensions.push((0x4a4a, vec![0]));
        hello_record(&ciphers, &extensions)
    }

    #[test]
    fn the_specification_example() {
        // The spec's own hashes, part by part.
        assert_eq!(hash12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"), "8daaf6152771");
        assert_eq!(hash12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"), "e5627efa2ab1");
        assert_eq!(hash12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"), "6d807ffa2a79");
        // And whole, from a hello with GREASE in it.
        assert_eq!(of_record(&spec_example()).as_deref(), Some("t13d1516h2_8daaf6152771_e5627efa2ab1"));
    }

    #[test]
    fn the_details() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa) && !is_grease(0x0a1a) && !is_grease(0x1301));
        let base = |extensions: &[(u16, Vec<u8>)]| fingerprint(&read(&hello_record(&[0x1301], extensions)).unwrap());
        // No SNI: "i"; no ALPN: "00"; TLS 1.2 by the hello's own version.
        assert!(base(&[(0x0017, vec![])]).starts_with("t12i010100_"));
        // An ALPN value that is not alphanumeric at its ends: hex.
        let alpn = |v: &[u8]| {
            let list = [vec![v.len() as u8], v.to_vec()].concat();
            vec![(0x0010u16, [(list.len() as u16).to_be_bytes().to_vec(), list].concat())]
        };
        assert_eq!(&base(&alpn(&[0xab, 0xcd]))[8..10], "ad");
        assert_eq!(&base(&alpn(&[0x30, 0xab, 0xcd, 0x31]))[8..10], "01");
        assert_eq!(&base(&alpn(b"h"))[8..10], "hh");
        assert_eq!(&base(&alpn(b"http/1.1"))[8..10], "h1");
        // No extensions but SNI and ALPN: c is zeros; no ciphers: b is zeros.
        assert!(base(&alpn(b"h2")).ends_with("_000000000000"));
        assert_eq!(fingerprint(&read(&hello_record(&[], &[])).unwrap()), "t12i000000_000000000000_000000000000");
        // Not a hello.
        assert_eq!(of_record(b"GET / HTTP/1.1\r\n\r\n"), None);
        let whole = spec_example();
        for cut in [5, 40, whole.len() - 1] {
            assert_eq!(of_record(&whole[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn lists() {
        let ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1".to_string();
        assert!(listed(&ja4, std::slice::from_ref(&ja4)));
        assert!(listed(&ja4, &["t13d1516h2_*".into()]));
        assert!(!listed(&ja4, &["t13d1516h1_*".into(), "t13d".into()]));
        assert!(check_patterns(&[ja4, "t13d*".into()]).is_ok());
        assert!(check_patterns(&["T13D".into()]).is_err() && check_patterns(&["*".into()]).is_err());
    }
}
