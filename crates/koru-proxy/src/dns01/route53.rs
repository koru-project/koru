//! AWS Route 53. Requests are signed (Signature Version 4) and bodies are
//! XML; all TXT values of a name are one record set, which is read,
//! changed and written back whole.
//!
//! Credentials: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and
//! `AWS_SESSION_TOKEN` for temporary ones. `AWS_HOSTED_ZONE_ID` names the
//! zone when it should not be looked up (several zones of one name, or a
//! policy that does not allow listing).

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::{Api, Backend, Record, fqdn, percent, zone_candidates};

const API: &str = "https://route53.amazonaws.com";
const REGION: &str = "us-east-1";
const SERVICE: &str = "route53";
const NAMESPACE: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
const TTL: u32 = 60;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC takes a key of any length.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else { return Vec::new() };
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// The key a day's requests to one service in one region are signed with.
fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    [date, region, service, "aws4_request"].iter().fold(format!("AWS4{secret}").into_bytes(), |key, part| hmac(&key, part.as_bytes()))
}

/// What is signed, and with what.
pub(crate) struct Signing<'a> {
    pub key_id: &'a str,
    pub secret: &'a str,
    pub session_token: Option<&'a str>,
    pub region: &'a str,
    pub service: &'a str,
    /// `YYYYMMDDTHHMMSSZ`.
    pub time: &'a str,
}

/// The `Authorization` header for a request, by Signature Version 4.
/// `query` is the query string as sent: `name=value` pairs, percent-encoded,
/// sorted by name. The headers signed are `host`, `x-amz-date` and, with
/// temporary credentials, `x-amz-security-token`.
pub(crate) fn authorization(s: &Signing<'_>, method: &str, host: &str, path: &str, query: &str, body: &[u8]) -> String {
    let date = &s.time[..8.min(s.time.len())];
    let mut headers = format!("host:{host}\nx-amz-date:{}\n", s.time);
    let mut signed = "host;x-amz-date".to_string();
    if let Some(token) = s.session_token {
        headers.push_str(&format!("x-amz-security-token:{token}\n"));
        signed.push_str(";x-amz-security-token");
    }
    let request = format!("{method}\n{path}\n{query}\n{headers}\n{signed}\n{}", hex(&Sha256::digest(body)));
    let scope = format!("{date}/{}/{}/aws4_request", s.region, s.service);
    let to_sign = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", s.time, hex(&Sha256::digest(request.as_bytes())));
    let signature = hex(&hmac(&signing_key(s.secret, date, s.region, s.service), to_sign.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}", s.key_id)
}

/// Now, as `YYYYMMDDTHHMMSSZ`.
fn amz_time(now: std::time::SystemTime) -> String {
    let secs = now.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (secs / 86400, secs % 86400);
    // Days since 1970 to a date (Howard Hinnant's civil_from_days).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// The text of the first `<tag>…</tag>` in `xml`.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = xml[start..].find(&format!("</{tag}>"))?;
    Some(&xml[start..start + end])
}

/// The text of every `<tag>…</tag>` in `xml`, in order.
fn elements<'a>(mut xml: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut found = Vec::new();
    while let Some(start) = xml.find(&open) {
        let rest = &xml[start + open.len()..];
        let Some(end) = rest.find(&close) else { break };
        found.push(&rest[..end]);
        xml = &rest[end + close.len()..];
    }
    found
}

fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// What an error answer says: `<Message>` wherever it is.
fn refusal(status: u16, xml: &str) -> String {
    let said: Vec<String> = elements(xml, "Message").into_iter().map(unescape).collect();
    let code = element(xml, "Code").map(|c| format!("{c}: ")).unwrap_or_default();
    format!("Route 53 API: status {status}: {code}{}", if said.is_empty() { "request refused".to_string() } else { said.join("; ") })
}

/// The id of the public zone called `zone` in a `ListHostedZonesByName` answer.
fn zone_id(xml: &str, zone: &str) -> Option<String> {
    elements(xml, "HostedZone").into_iter().find(|z| element(z, "Name") == Some(fqdn(zone).as_str()) && element(z, "PrivateZone") != Some("true")).and_then(|z| element(z, "Id")).map(|id| id.trim_start_matches("/hostedzone/").to_string())
}

/// The TXT values at `name` in a `ListResourceRecordSets` answer, as
/// written there (in quotes), and their TTL.
fn txt_values(xml: &str, name: &str) -> (Vec<String>, u32) {
    let set = elements(xml, "ResourceRecordSet").into_iter().find(|s| element(s, "Name").map(str::to_ascii_lowercase).as_deref() == Some(fqdn(name).as_str()) && element(s, "Type") == Some("TXT"));
    match set {
        Some(set) => (elements(set, "Value").into_iter().map(unescape).collect(), element(set, "TTL").and_then(|t| t.parse().ok()).unwrap_or(TTL)),
        None => (Vec::new(), TTL),
    }
}

/// The body of a change: `action` on the TXT set at `name` with `values`.
fn change(action: &str, name: &str, values: &[String], ttl: u32) -> String {
    let records: String = values.iter().map(|v| format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", escape(v))).collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ChangeResourceRecordSetsRequest xmlns=\"{NAMESPACE}\"><ChangeBatch><Comment>koru ACME challenge</Comment><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name><Type>TXT</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
        fqdn(name)
    )
}

pub struct Route53 {
    pub api: Api,
}

impl Route53 {
    /// One signed call; the answer's body when it is a success.
    async fn call(&self, method: &str, path: &str, query: &[(&str, &str)], body: Option<String>) -> Result<String, String> {
        let creds = &self.api.credentials;
        let (key_id, secret, session) = (creds.get("AWS_ACCESS_KEY_ID")?, creds.get("AWS_SECRET_ACCESS_KEY")?, creds.find("AWS_SESSION_TOKEN")?);
        let base = self.api.base(API);
        // An API given with a path (a gateway in front of it): the path is
        // part of what is asked for, and so of what is signed.
        let authority = base.split_once("://").map_or(base, |(_, rest)| rest);
        let (host, prefix) = authority.find('/').map_or((authority, ""), |i| authority.split_at(i));
        let path = &format!("{prefix}{path}");
        let base = &base[..base.len() - prefix.len()];
        let mut pairs: Vec<String> = query.iter().map(|(n, v)| format!("{}={}", percent(n), percent(v))).collect();
        pairs.sort();
        let query = pairs.join("&");
        let time = amz_time(std::time::SystemTime::now());
        let signing = Signing { key_id: &key_id, secret: &secret, session_token: session.as_deref(), region: REGION, service: SERVICE, time: &time };
        let mut headers = vec![("Authorization", authorization(&signing, method, host, path, &query, body.as_deref().unwrap_or_default().as_bytes())), ("X-Amz-Date", time.clone())];
        if let Some(token) = session {
            headers.push(("X-Amz-Security-Token", token));
        }
        if body.is_some() {
            headers.push(("Content-Type", "application/xml".to_string()));
        }
        let url = format!("{base}{path}{}{query}", if query.is_empty() { "" } else { "?" });
        let reply = self.api.send(method, &url, &headers, body).await.map_err(|e| format!("Route 53 API: {e}"))?;
        let text = String::from_utf8_lossy(&reply.body).into_owned();
        if (200..300).contains(&reply.status) { Ok(text) } else { Err(refusal(reply.status, &text)) }
    }

    async fn zone_of(&self, name: &str) -> Result<String, String> {
        if let Some(id) = self.api.credentials.find("AWS_HOSTED_ZONE_ID")? {
            return Ok(id.trim_start_matches("/hostedzone/").to_string());
        }
        for zone in zone_candidates(name) {
            // The listing starts at the name asked for; zones of the same
            // name (a private twin) come together.
            let listed = self.call("GET", "/2013-04-01/hostedzonesbyname", &[("dnsname", zone), ("maxitems", "10")], None).await?;
            if let Some(id) = zone_id(&listed, zone) {
                return Ok(id);
            }
        }
        Err(format!("no public Route 53 zone holds {name}; may these credentials list hosted zones (route53:ListHostedZonesByName)? AWS_HOSTED_ZONE_ID names the zone without a lookup"))
    }

    async fn values(&self, zone: &str, name: &str) -> Result<(Vec<String>, u32), String> {
        let listed = self.call("GET", &format!("/2013-04-01/hostedzone/{zone}/rrset"), &[("name", &fqdn(name)), ("type", "TXT"), ("maxitems", "1")], None).await?;
        Ok(txt_values(&listed, name))
    }

    async fn write(&self, zone: &str, action: &str, name: &str, values: &[String], ttl: u32) -> Result<(), String> {
        self.call("POST", &format!("/2013-04-01/hostedzone/{zone}/rrset/"), &[], Some(change(action, name, values, ttl))).await.map(|_| ())
    }
}

#[async_trait]
impl Backend for Route53 {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let zone = self.zone_of(name).await?;
        let (mut values, _) = self.values(&zone, name).await?;
        let quoted = format!("\"{value}\"");
        if !values.contains(&quoted) {
            values.push(quoted);
            self.write(&zone, "UPSERT", name, &values, TTL).await?;
        }
        Ok(Record { name: name.to_string(), value: value.to_string(), zone, id: String::new() })
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        let (values, ttl) = self.values(&record.zone, &record.name).await?;
        let quoted = format!("\"{}\"", record.value);
        if !values.contains(&quoted) {
            return Ok(());
        }
        let rest: Vec<String> = values.iter().filter(|v| **v != quoted).cloned().collect();
        // A set cannot be empty: the last value goes with the set, which
        // must be named exactly as it is.
        if rest.is_empty() { self.write(&record.zone, "DELETE", &record.name, &values, ttl).await } else { self.write(&record.zone, "UPSERT", &record.name, &rest, ttl).await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of AWS's Signature Version 4 documentation.
    #[test]
    fn signs_as_aws_documents() {
        assert_eq!(hex(&signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam")), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d");
        // "get-vanilla" of the signature test suite.
        let s = Signing { key_id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", session_token: None, region: "us-east-1", service: "service", time: "20150830T123600Z" };
        assert_eq!(
            authorization(&s, "GET", "example.amazonaws.com", "/", "", b""),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        // A session token is a signed header.
        let temporary = Signing { session_token: Some("tok"), ..s };
        assert!(authorization(&temporary, "GET", "example.amazonaws.com", "/", "", b"").contains("SignedHeaders=host;x-amz-date;x-amz-security-token,"));
    }

    #[test]
    fn dates() {
        let at = |secs: u64| amz_time(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
        assert_eq!(at(0), "19700101T000000Z");
        assert_eq!(at(1_440_938_160), "20150830T123600Z");
        assert_eq!(at(1_709_251_199), "20240229T235959Z");
        assert_eq!(at(4_102_444_800), "21000101T000000Z");
    }

    #[test]
    fn reads_what_route53_answers() {
        let zones = "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZPRIVATE</Id><Name>example.com.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/Z111</Id><Name>example.com.</Name><Config><Comment>x</Comment><PrivateZone>false</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/Z222</Id><Name>example.org.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>";
        assert_eq!(zone_id(zones, "example.com").as_deref(), Some("Z111"), "the public one of the name");
        assert_eq!(zone_id(zones, "example.org").as_deref(), Some("Z222"));
        // The listing starts at the name asked for: what follows is another zone.
        assert_eq!(zone_id(zones, "example.net"), None);
        let sets = "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>120</TTL><ResourceRecords><ResourceRecord><Value>&quot;a&quot;</Value></ResourceRecord><ResourceRecord><Value>\"b\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>";
        assert_eq!(txt_values(sets, "_acme-challenge.example.com"), (vec!["\"a\"".to_string(), "\"b\"".to_string()], 120));
        // The listing starts at the name asked for: the next name is not it.
        assert_eq!(txt_values(sets, "_acme-challenge.a.example.com"), (vec![], TTL));
        assert_eq!(refusal(403, "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User is not authorized</Message></Error></ErrorResponse>"), "Route 53 API: status 403: AccessDenied: User is not authorized");
        assert_eq!(refusal(400, "<InvalidChangeBatch><Messages><Message>one</Message><Message>two</Message></Messages></InvalidChangeBatch>"), "Route 53 API: status 400: one; two");
    }

    #[test]
    fn writes_changes() {
        let body = change("UPSERT", "_acme-challenge.example.com", &["\"a\"".into(), "\"b\"".into()], 60);
        assert!(body.contains("<Action>UPSERT</Action><ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL>"));
        assert!(body.contains("<ResourceRecord><Value>&quot;a&quot;</Value></ResourceRecord><ResourceRecord><Value>&quot;b&quot;</Value></ResourceRecord>"));
        assert!(body.contains(NAMESPACE));
    }
}
