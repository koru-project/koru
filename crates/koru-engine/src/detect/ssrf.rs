//! Server-side request forgery: a parameter that is a URL pointing the
//! server at itself, its private network or a cloud metadata service, or
//! using a scheme no application should be told to fetch.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::util::hit;
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Ssrf;

/// Schemes that speak raw protocols or reach into the JVM.
const DANGEROUS_SCHEMES: &[&str] = &["gopher", "dict", "tftp", "ldap", "ldaps", "jar", "netdoc", "sftp", "imap", "pop3", "smtp", "telnet", "rmi", "iiop"];

const METADATA_HOSTS: &[&str] = &["metadata.google.internal", "metadata.tencentyun.com", "metadata.azure.com", "instance-data", "metadata", "kubernetes.default.svc", "kubernetes.default"];

/// Names that only resolve inside a container host or a cluster.
const CONTAINER_HOSTS: &[&str] = &[
    "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal", "host.containers.internal",
    "kubernetes.default.svc.cluster.local", "metadata.packet.net", "metadata.platformequinix.com",
    "metadata.oraclecloud.com", "rancher-metadata",
];

/// Names for the machine itself.
const LOOPBACK_NAMES: &[&str] =
    &["localhost", "localhost.localdomain", "localhost4", "localhost4.localdomain4", "localhost6", "ip6-localhost", "ipv6-localhost", "ip6-loopback"];

const REBINDING: &[&str] = &[".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me", ".vcap.me", ".lacolhost.com", ".burpcollaborator.net", ".oastify.com", ".interact.sh", ".dnslog.cn", ".ceye.io"];

/// Parse an IPv4 address the way `inet_aton` does: 1 to 4 parts, each
/// decimal, octal (`0177`) or hex (`0x7f`). Returns the address and whether
/// the spelling was the ordinary dotted-decimal one.
fn parse_ipv4(host: &str) -> Option<(Ipv4Addr, bool)> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut nums = Vec::with_capacity(4);
    let mut canonical = parts.len() == 4;
    for p in &parts {
        let (digits, radix) = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            (h, 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        canonical &= radix == 10;
        nums.push(u64::from_str_radix(digits, radix).ok()?);
    }
    let (last, firsts) = nums.split_last()?;
    if firsts.iter().any(|&n| n > 255) {
        return None;
    }
    let tail_bits = 8 * (4 - firsts.len()) as u32;
    if *last >= 1u64 << tail_bits {
        return None;
    }
    let mut v: u64 = 0;
    for n in firsts {
        v = (v << 8) | n;
    }
    v = (v << tail_bits) | last;
    Some((Ipv4Addr::from(v as u32), canonical))
}

#[derive(PartialEq)]
enum Zone {
    Metadata,
    Loopback,
    Private,
    Public,
}

fn zone_v4(ip: Ipv4Addr) -> Zone {
    let o = ip.octets();
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200) || ip == Ipv4Addr::new(192, 0, 0, 192) {
        Zone::Metadata
    } else if o[0] == 127 || o[0] == 0 {
        Zone::Loopback
    } else if o[0] == 10 || (o[0] == 172 && (16..32).contains(&o[1])) || (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64..128).contains(&o[1])) {
        Zone::Private
    } else {
        Zone::Public
    }
}

fn zone_v6(ip: Ipv6Addr) -> Zone {
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4().filter(|_| ip.segments()[..5] == [0; 5] && !ip.is_loopback() && !ip.is_unspecified())) {
        return zone_v4(v4);
    }
    let s = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() {
        Zone::Loopback
    } else if s[0] == 0xfd00 && s[1] == 0x0ec2 {
        Zone::Metadata
    } else if s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfe80 {
        Zone::Private
    } else {
        Zone::Public
    }
}

impl ValueDetector for Ssrf {
    fn name(&self) -> &'static str {
        "ssrf"
    }

    fn applies(&self, kind: Kind) -> bool {
        (kind.is_parameter() && kind != Kind::RefererQuery) || kind == Kind::QueryName
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        // Apache mod_proxy: `unix:<padding>|http://backend/` reroutes the
        // request; the padding makes it long.
        if bytes.len() >= 12 && bytes[..5].eq_ignore_ascii_case(b"unix:") {
            let l = bytes[..bytes.len().min(64 * 1024)].to_ascii_lowercase();
            if super::util::has(&l, "|http://") || super::util::has(&l, "|https://") {
                return hit(Category::Ssrf, Severity::Critical, "unix: socket prefix rerouting a proxied request");
            }
        }
        if bytes.len() < 6 || bytes.len() > 4096 {
            return None;
        }
        // A parameter name is only read for the one payload that has no value.
        if kind == Kind::QueryName && !bytes[..5].eq_ignore_ascii_case(b"unix:") {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?.trim();
        // URL parsers disagree about `\`: browsers read it as `/`, others
        // keep or drop it. Judge both readings and keep the worse.
                let mut clean: String = text.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
        // `localhost/admin`, `host.docker.internal/`: a URL given without a scheme.
        if let Some((host, _)) = clean.split_once('/') {
            let host = host.to_ascii_lowercase();
            if LOOPBACK_NAMES.contains(&host.as_str()) || CONTAINER_HOSTS.contains(&host.as_str()) || matches!(host.as_str(), "localtest.me" | "lvh.me") {
                clean = format!("http://{clean}");
            }
        }
        let slashed = judge(&clean.replace('\\', "/"));
        if !clean.contains('\\') {
            return slashed;
        }
        let dropped = judge(&clean.replace('\\', ""));
        match (slashed, dropped) {
            (Some(a), Some(b)) => Some(if b.severity > a.severity { b } else { a }),
            (a, b) => a.or(b),
        }
    }
}

fn judge(url: &str) -> Option<Hit> {
    {
        let cat = Category::Ssrf;

        let (scheme, rest) = match url.split_once(':') {
            Some((s, r)) if !s.is_empty() && s.len() <= 12 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) => (s.to_ascii_lowercase(), r),
            _ if url.starts_with("//") => (String::new(), url),
            _ => return None,
        };
        if DANGEROUS_SCHEMES.contains(&scheme.as_str()) && (rest.starts_with("//") || scheme == "jar" || scheme == "netdoc") {
            return hit(cat, Severity::Critical, format!("{scheme}: URL, a scheme used to make the server speak raw protocols"));
        }
        if !matches!(scheme.as_str(), "" | "http" | "https" | "ftp" | "ws" | "wss") {
            return None;
        }
        // `http:127.0.0.1`: some clients accept the URL without slashes.
        let Some(rest) = rest.strip_prefix("//") else {
            let host = rest.split(['/', '?', '#', ':']).next().unwrap_or(rest);
            let internal = parse_ipv4(host).is_some_and(|(ip, _)| zone_v4(ip) != Zone::Public) || LOOPBACK_NAMES.contains(&host);
            return if internal && scheme.starts_with("http") { hit(cat, Severity::Critical, format!("URL without slashes points at an internal address ({host})")) } else { None };
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        // What follows the last `@` is where the request really goes.
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let host = if let Some(v6) = hostport.strip_prefix('[') {
            v6.split(']').next().unwrap_or(v6)
        } else {
            hostport.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(hostport, |(h, _)| h)
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }

        let (zone, odd_spelling) = if hostport.starts_with('[') {
            match host.parse::<Ipv6Addr>() {
                Ok(ip) => (zone_v6(ip), ip.to_ipv4_mapped().is_some()),
                Err(_) => return None,
            }
        } else if host.matches(':').count() >= 2 && host.split('/').next().is_some_and(|h| h.parse::<Ipv6Addr>().is_ok()) {
            // An IPv6 literal without brackets: not valid, but accepted by some clients.
            (Zone::Public, true)
        } else if let Some((ip, canonical)) = parse_ipv4(&host) {
            (zone_v4(ip), !canonical)
        } else if METADATA_HOSTS.contains(&host.as_str()) || CONTAINER_HOSTS.contains(&host.as_str()) {
            (Zone::Metadata, false)
        } else if LOOPBACK_NAMES.contains(&host.as_str()) || host.ends_with(".localhost") {
            (Zone::Loopback, false)
        } else {
            // Helper domains that resolve to an address named in the host.
            let rebinding = REBINDING.iter().any(|d| host.ends_with(d));
            if rebinding {
                return hit(cat, Severity::High, format!("URL host {host} is a DNS helper domain used for callbacks or rebinding"));
            }
            (Zone::Public, false)
        };

        let tricked = userinfo.is_some_and(|u| u.contains('.') || u.contains(':'));
        // `https://1.2.3.4:7888@other.example`: the part a person reads as
        // the host is really a user name.
        let fake_host = userinfo.is_some_and(|u| {
            u.rsplit_once(':').is_some_and(|(h, p)| h.contains('.') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        });
        if fake_host && zone == Zone::Public {
            return hit(cat, Severity::Critical, format!("URL shows one host but goes to another ({host})"));
        }
        match zone {
            Zone::Metadata => hit(cat, Severity::Critical, format!("URL points at a cloud metadata service ({host})")),
            Zone::Public => {
                // Remote file inclusion: a script fetched from a bare IP
                // address, or a URL ending in `?` to cut off what the
                // application appends.
                let path = rest[authority.len()..].split('#').next().unwrap_or("");
                let file = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
                let script = [".php", ".txt", ".jsp", ".asp", ".aspx", ".sh", ".pl", ".py", ".cgi", ".phtml", ".inc"].iter().any(|e| file.ends_with(e));
                let by_ip = hostport.starts_with('[') || parse_ipv4(&host).is_some();
                let cut = path.ends_with('?') && path.len() > 1;
                match (by_ip, script, cut) {
                    (true, true, _) | (_, true, true) => hit(Category::PathTraversal, Severity::Critical, format!("URL of a remote script to include ({host})")),
                    (true, _, true) => hit(Category::PathTraversal, Severity::High, format!("URL to a bare IP address ending in `?` ({host})")),
                    _ => None,
                }
            }
            // An address written in octal, hex, as one number, or hidden
            // behind `user@`, is written that way to get past a filter.
            _ if odd_spelling => hit(cat, Severity::Critical, format!("URL host {host} is an internal address in disguised notation")),
            _ if tricked => hit(cat, Severity::Critical, format!("URL hides an internal host ({host}) behind credentials")),
            // Plain internal URLs are common in development callbacks.
            Zone::Loopback => hit(cat, Severity::High, format!("URL points at the server itself ({host})")),
            Zone::Private => hit(cat, Severity::Medium, format!("URL points at a private network address ({host})")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str) -> u32 {
        Ssrf.detect(v.as_bytes(), Kind::QueryValue).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn urls() {
        for v in [
            "gopher://127.0.0.1:25/xHELO%20localhost",
            "dict://127.0.0.1:6379/info",
            "ldap://evil.example/a",
            "jar:http://x.example/a.jar!/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://2852039166/latest/",
            "http://0xa9.0xfe.0xa9.0xfe/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://100.100.100.200/latest/meta-data",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/admin",
            "http://0x7f000001/",
            "http://allowed.example.com@127.0.0.1/",
            "http://allowed.example.com\\@10.0.0.5/",
            "//169.254.169.254/x",
            "https://47.104.188.110:7888@acs.example.com",
        ] {
            assert_eq!(score(v), 5, "{v}");
        }
        assert_eq!(score("http://127.0.0.1:8080/admin"), 4);
        assert_eq!(score("http://localhost:3000/callback"), 4);
        assert_eq!(score("http://[::1]/"), 4);
        assert_eq!(score("http://10.0.0.5/internal"), 3);
        assert_eq!(score("http://192.168.1.1/"), 3);
        assert_eq!(score("http://127.0.0.1.nip.io/"), 4);
    }

    #[test]
    fn benign() {
        for v in ["https://example.com/a?b=1", "http://8.8.8.8/", "ftp://files.example.org/x", "mailto:a@example.com", "example.com", "10.0.0.1", "time: 10:30", "http://user@example.com/", "https://1.2.3.4.example.com/", "urn:isbn:123", "//cdn.example.com/a.js", "http://256.1.1.1/"] {
            assert_eq!(score(v), 0, "{v}");
        }
    }
}
