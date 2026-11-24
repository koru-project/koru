//! Which country an address is in, from a MaxMind-format database
//! (GeoLite2-Country, DB-IP's free country database, or any other with a
//! `country.iso_code`).

use std::net::IpAddr;

use serde::Deserialize;

#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow)]
    country: Option<Place<'a>>,
    #[serde(borrow)]
    registered_country: Option<Place<'a>>,
}

#[derive(Deserialize)]
struct Place<'a> {
    iso_code: Option<&'a str>,
}

/// Check a list of two-letter country codes; they are stored upper-case.
pub fn parse_countries(list: &[String]) -> Result<Vec<String>, String> {
    list.iter()
        .map(|c| {
            let code = c.trim().to_ascii_uppercase();
            if code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) { Ok(code) } else { Err(format!("{c:?} is not a two-letter country code such as \"TR\"")) }
        })
        .collect()
}

pub struct GeoIp {
    reader: maxminddb::Reader<Vec<u8>>,
    /// What the file says it is, for the log.
    pub description: String,
}

impl std::fmt::Debug for GeoIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoIp").field("description", &self.description).finish_non_exhaustive()
    }
}

impl GeoIp {
    /// Read the whole database into memory (a country database is a few MB).
    pub fn open(path: &str) -> Result<Self, String> {
        let reader = maxminddb::Reader::open_readfile(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let meta = reader.metadata();
        let description = format!("{}, built {}", meta.database_type, crate::observe::events::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(meta.build_epoch)).split('T').next().unwrap_or_default());
        Ok(Self { reader, description })
    }

    /// The two-letter country code for an address, when the database has one.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        // `::ffff:a.b.c.d` is an IPv4 client on an IPv6 socket.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let record: Record<'_> = self.reader.lookup(ip).ok()?.decode().ok()??;
        let code = record.country.and_then(|c| c.iso_code).or(record.registered_country.and_then(|c| c.iso_code))?;
        (code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic())).then(|| code.to_ascii_uppercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by `scripts/make-test-mmdb.py`.
    pub const TEST_DB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test-country.mmdb");

    #[test]
    fn looks_up_countries() {
        let geo = GeoIp::open(TEST_DB).unwrap();
        assert_eq!(geo.description, "koru-test-Country, built 2026-11-18");
        let country = |ip: &str| geo.country(ip.parse().unwrap());
        assert_eq!(country("203.0.113.9").as_deref(), Some("TR"));
        assert_eq!(country("198.51.100.200").as_deref(), Some("DE"));
        assert_eq!(country("192.0.2.1").as_deref(), Some("US"));
        assert_eq!(country("2001:db8::1").as_deref(), Some("NL"));
        assert_eq!(country("::ffff:203.0.113.9").as_deref(), Some("TR"));
        assert_eq!(country("127.0.0.1"), None);
        assert_eq!(country("203.0.114.1"), None);
        assert_eq!(country("2001:db9::1"), None);
    }

    #[test]
    fn country_lists() {
        assert_eq!(parse_countries(&["tr".into(), " De ".into()]).unwrap(), ["TR", "DE"]);
        assert!(parse_countries(&["Turkey".into()]).unwrap_err().contains("two-letter"));
        assert!(parse_countries(&["T1".into()]).is_err());
    }

    #[test]
    fn bad_files_are_reported() {
        assert!(GeoIp::open("/nonexistent-koru.mmdb").unwrap_err().contains("cannot read"));
        assert!(GeoIp::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).is_err());
    }
}
