//! Certificates: files, ACME (HTTP-01, TLS-ALPN-01, DNS-01 and its providers), on-demand issuing, and choosing one per connection.

pub mod acme;
pub mod dns01;
pub mod export;
pub mod ondemand;
pub mod tls;

/// An event about a certificate, for the event log and the admin
/// interface: `tls-issued`, `tls-renewed`, `tls-failed` and, for on-demand
/// names, `tls-refused`, `tls-rate-limited`, `tls-dropped`. `site` is
/// `acme` for configured certificates and `on-demand` for the others.
pub fn event(what: &str, site: &str, hosts: &[String], reason: String) -> serde_json::Value {
    serde_json::json!({
        "event_id": uuid::Uuid::new_v4().simple().to_string(),
        "action": format!("tls-{what}"),
        "site": site,
        "host": hosts.join(", "),
        "hosts": hosts,
        "reason": reason,
        "score": 0,
    })
}
