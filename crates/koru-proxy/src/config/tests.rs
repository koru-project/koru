//! Tests of the configuration as a whole.

use super::*;
use crate::certs::acme::LETS_ENCRYPT;

const BASE: &str = r#"
[server]
listen_http = ["127.0.0.1:8080"]

[[site]]
hosts = ["Example.com", "*.example.com"]
upstreams = ["http://127.0.0.1:9000", "https://backend.internal"]
mode = "block"

[[site]]
hosts = ["*.api.example.com"]
upstreams = ["http://[::1]:9001"]
"#;

#[test]
fn parses_and_routes() {
    let c = Config::parse(BASE).unwrap();
    let s = c.sites.lookup("EXAMPLE.com:8080").unwrap();
    assert_eq!(s.mode, Mode::Block);
    assert_eq!(s.threshold, 5);
    let pool = s.pool(None).unwrap();
    assert_eq!(*pool.upstream(1), Upstream { host: "backend.internal".into(), port: 443, tls: true, http2: false, ip: None });
    assert_eq!(pool.upstream(0).ip, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(c.sites.iter().count(), 2);
    assert_eq!(c.upstream_names, ["backend.internal"]);
    assert_eq!(c.sites.lookup("a.example.com").unwrap().name, "Example.com");
    assert_eq!(c.sites.lookup("x.api.example.com").unwrap().name, "*.api.example.com");
    assert_eq!(c.sites.lookup("x.api.example.com").unwrap().pool(None).unwrap().upstream(0).host, "::1");
    assert!(c.sites.lookup("other.org").is_none());
    assert!(c.sites.lookup("notexample.com").is_none());
}

#[test]
fn default_site_catches_unknown_hosts() {
    let c = Config::parse(
        "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"*\"]\nupstreams=[\"http://a\"]\n",
    )
    .unwrap();
    let s = c.sites.lookup("anything").unwrap();
    assert_eq!(s.mode, Mode::Detect);
    assert_eq!(s.pool(None).unwrap().upstream(0).port, 80);
    assert_eq!((s.connect_timeout.as_secs(), s.read_timeout, s.max_body_size), (5, None, None));
}

#[test]
fn policy_options() {
    let c = Config::parse(
        r#"
[server]
listen_http = ["127.0.0.1:1"]
trusted_proxies = ["10.0.0.0/8"]

[[site]]
hosts = ["a"]
upstreams = ["http://a"]
allowed_methods = ["get", "POST"]
ip_deny = ["203.0.113.0/24"]
ip_trust = ["192.0.2.1"]

[site.rate_limit]
requests = 100
window_secs = 10

[[site.exclude]]
path = "/api/paste/*"
detectors = ["xss"]

[[site]]
hosts = ["b"]
upstreams = ["http://b"]
"#,
    )
    .unwrap();
    let a = c.sites.lookup("a").unwrap();
    assert_eq!(a.allowed_methods, ["GET", "POST"]);
    assert!(a.ip_deny.contains("203.0.113.5".parse().unwrap()));
    assert!(a.ip_trust.contains("192.0.2.1".parse().unwrap()));
    assert_eq!(a.rate_limits[0].requests, 100);
    assert_eq!(a.exclusions.len(), 1);
    assert!(c.trusted_proxies.contains("10.9.9.9".parse().unwrap()));
    let b = c.sites.lookup("b").unwrap();
    assert!(b.rate_limits.is_empty() && b.exclusions.is_empty());
    assert!(b.allowed_methods.contains(&"DELETE".to_string()));
}

#[test]
fn round_robin() {
    let c = Config::parse(BASE).unwrap();
    let s = c.sites.lookup("example.com").unwrap();
    let pool = s.pool(None).unwrap();
    let ports: Vec<u16> = (0..3).map(|_| pool.upstream(pool.pick(&[], &crate::upstreams::balance::Hint::default()).unwrap()).port).collect();
    assert_eq!(ports, [9000, 443, 9000]);
}

#[test]
fn routes_and_proxy_settings() {
    let c = Config::parse(
        r#"
[server]
listen_http = ["127.0.0.1:1"]
access_log = "/tmp/access.jsonl"

[[site]]
hosts = ["a"]
upstreams = ["http://web:3000"]
connect_timeout_secs = 2
read_timeout_secs = 30
max_body_size = "10MB"

[site.response_headers]
Strict-Transport-Security = "max-age=31536000"

[site.health_check]
path = "/healthz"

[[site.route]]
path = "/api/*"
upstreams = ["http://api-1:4000", "http://api-2:4000"]
strip_prefix = "/api"

[[site.route]]
path = "/old/*"
redirect = "/new{path}"
redirect_status = 301

[[site.route]]
path = "/static/*"
[site.route.response_headers]
Cache-Control = "public, max-age=86400"

[[site]]
hosts = ["www.a"]
redirect = "https://a{uri}"
"#,
    )
    .unwrap();
    assert_eq!(c.access_log.as_deref(), Some("/tmp/access.jsonl"));
    assert_eq!(c.upstream_names, ["web", "api-1", "api-2"]);
    let a = c.sites.lookup("a").unwrap();
    assert_eq!((a.connect_timeout.as_secs(), a.read_timeout.map(|d| d.as_secs()), a.write_timeout, a.max_body_size), (2, Some(30), None, Some(10 << 20)));
    assert_eq!(a.health_check.as_ref().unwrap().path, "/healthz");
    assert_eq!(a.route_for(b"/api/users"), Some(0));
    assert_eq!(a.route_for(b"/x/../api/users"), Some(0));
    assert_eq!(a.route_for(b"/old/page"), Some(1));
    assert_eq!(a.route_for(b"/"), None);
    assert_eq!(a.pool(Some(0)).unwrap().len(), 2);
    assert_eq!(a.pool(Some(2)).unwrap().upstream(0).host, "web", "a route without upstreams uses the site's");
    assert_eq!(a.pool_ids(), [None, Some(0)]);
    assert_eq!((a.mode(None), a.mode(Some(0))), (Mode::Detect, Mode::Detect));
    assert_eq!(a.log_privacy_of(b"/api/users"), (true, None));
    let private = Config::parse("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"p\"]\nupstreams=[\"http://a\"]\n[[site.route]]\npath=\"/share/*\"\nlog_path=\"prefix\"\n[[site.route]]\npath=\"/cal/*\"\nlog_query=false\n").unwrap();
    let p = private.sites.lookup("p").unwrap();
    assert_eq!(p.log_privacy_of(b"/share/abc/file"), (true, Some("/share/*".to_string())));
    assert_eq!(p.log_privacy_of(b"/cal/feed"), (false, None));
    assert_eq!(p.log_privacy_of(b"/other"), (true, None));
    assert_eq!(p.log_privacy_of(b"/share/abc/../../etc/passwd"), (true, Some("/share/*".to_string())), "what was sent still has the id in it");
    assert_eq!(p.log_privacy_of(b"/x/../cal/feed"), (false, None), "and what it resolves to counts too");
    assert_eq!(p.log_privacy_of(b"/%73hare/abc/../../etc/passwd").1, Some("/share/*".to_string()), "however it is spelled");
    let modes = Config::parse("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"m\"]\nupstreams=[\"http://a\"]\nmode=\"block\"\n[[site.route]]\npath=\"/webhook\"\nmode=\"off\"\n[[site.route]]\npath=\"/beta/*\"\nmode=\"detect\"\n").unwrap();
    let m = modes.sites.lookup("m").unwrap();
    assert_eq!((m.mode(None), m.mode(m.route_for(b"/webhook")), m.mode(m.route_for(b"/beta/x")), m.mode(m.route_for(b"/other"))), (Mode::Block, Mode::Off, Mode::Detect, Mode::Block));
    let www = c.sites.lookup("www.a").unwrap();
    assert!(www.redirect.is_some() && www.pool(None).is_none() && www.pool_ids().is_empty());

    let site = |body: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\n{body}");
    let up = "upstreams=[\"http://a\"]\n";
    assert!(err(&site("")).contains("upstreams must not be empty"));
    assert!(err(&site(&format!("{up}redirect=\"/x\"\n"))).contains("answers by itself"));
    assert!(err(&site("redirect=\"{path}\"\n")).contains("must start with"));
    assert!(err(&site(&format!("{up}redirect_status=301\n"))).contains("needs redirect"));
    assert!(err(&site(&format!("{up}connect_timeout_secs=0\n"))).contains("connect_timeout_secs"));
    assert!(err(&site(&format!("{up}max_body_size=\"lots\"\n"))).contains("max_body_size"));
    assert!(err(&site(&format!("{up}[site.health_check]\npath=\"x\"\n"))).contains("health_check"));
    assert!(err(&site(&format!("{up}[site.request_headers]\nConnection=\"close\"\n"))).contains("request_headers"));

    // Weights, and each pool with its own health check.
    let w = Config::parse(&site(
        "upstreams=[\"http://a:1\", { url = \"http://b:1\", weight = 3 }]\n[site.health_check]\npath=\"/healthz\"\n\
         [[site.route]]\npath=\"/api/*\"\nupstreams=[\"http://api:1\"]\n[site.route.health_check]\npath=\"/ping\"\ninterval_secs=5\n\
         [[site.route]]\npath=\"/ws/*\"\nupstreams=[\"http://ws:1\"]\nhealth_check=false\n\
         [[site.route]]\npath=\"/admin/*\"\nupstreams=[\"http://adm:1\"]\n",
    ))
    .unwrap();
    let a = w.sites.lookup("a").unwrap();
    assert_eq!(a.pool(None).unwrap().status().iter().map(|m| m.weight).collect::<Vec<_>>(), [1, 3]);
    let path = |route| a.pool(route).unwrap().health_check().map(|c| c.path.clone());
    assert_eq!(path(None).as_deref(), Some("/healthz"));
    assert_eq!(path(Some(0)).as_deref(), Some("/ping"), "a route's own");
    assert_eq!(a.pool(Some(0)).unwrap().health_check().unwrap().interval.as_secs(), 5);
    assert_eq!(path(Some(1)), None, "none for this route");
    assert_eq!(path(Some(2)).as_deref(), Some("/healthz"), "the site's, unless the route says otherwise");
    assert!(err(&site("upstreams=[{ url = \"http://a\", weight = 0 }]\n")).contains("weight must be 1 to 100"));
    assert!(err(&site("upstreams=[{ url = \"http://a\", weight = 101 }]\n")).contains("weight must be 1 to 100"));
    assert!(err(&site("upstreams=[\"http://a\", \"http://a:80\"]\n")).contains("listed twice"));
    assert!(err(&site(&format!("{up}[[site.route]]\npath=\"/x\"\nhealth_check=false\n"))).contains("for its own `upstreams`"));
    assert!(err(&site(&format!("{up}[[site.route]]\npath=\"/x\"\nupstreams=[\"http://b\"]\nhealth_check=true\n"))).contains("says nothing"));
    assert!(err(&site(&format!("{up}[[site.route]]\npath=\"api\"\n"))).contains("must start with /"));
    assert!(err(&site(&format!("{up}[[site.route]]\npath=\"/a\"\nupstreams=[\"ftp://x\"]\n"))).contains("http://"));
    assert!(Config::parse(&site(&format!("{up}max_body_size=0\n"))).unwrap().sites.lookup("a").unwrap().max_body_size.is_none());
}

#[test]
fn countries() {
    let db = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test-country.mmdb");
    let file = |server: &str, site: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n{server}\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n{site}");
    let geo = format!("geoip_db=\"{db}\"");
    let c = Config::parse(&file(&geo, "country_deny=[\"ru\"]\ncountry_allow=[\"TR\",\"de\"]\n")).unwrap();
    let a = c.sites.lookup("a").unwrap();
    assert_eq!((a.country_deny.clone(), a.country_allow.clone()), (vec!["RU".to_string()], vec!["TR".to_string(), "DE".to_string()]));
    assert!(c.geoip.is_some());
    assert!(err(&file("", "country_deny=[\"RU\"]\n")).contains("need server.geoip_db"));
    assert!(err(&file("", "[[site.rule]]\nname=\"x\"\naction=\"block\"\ncountry=[\"RU\"]\n")).contains("need server.geoip_db"));
    assert!(Config::parse(&file(&geo, "[[site.rule]]\nname=\"x\"\naction=\"block\"\ncountry=[\"RU\"]\n")).is_ok());
    assert!(err(&file(&geo, "country_allow=[\"Turkey\"]\n")).contains("country_allow"));
}

#[test]
fn dns_challenge_and_shared_certificates() {
    let file = |acme: &str, rest: &str| format!("[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\n{acme}\n{rest}\n[[site]]\nhosts=[\"app.home.example\"]\nupstreams=[\"http://a\"]\n");
    let wild = "[[server.acme.certificate]]\nhosts=[\"*.home.example\",\"home.example\"]";
    // No listen_http is needed: nothing is proved over HTTP.
    let c = Config::parse(&file("dns=\"cloudflare\"\ndns_resolvers=[\"127.0.0.1:8053\"]", wild)).unwrap();
    let dns = c.acme.as_ref().unwrap().dns.as_ref().unwrap();
    assert_eq!((dns.api.as_ref(), dns.credentials.token_file.as_ref(), dns.resolvers.len()), (None, None, 1));
    assert_eq!(dns.provider, crate::certs::dns01::Provider::Rest("cloudflare".into()));
    assert_eq!(c.tls.len(), 1);
    assert_eq!((c.tls[0].hosts.len(), c.tls[0].acme, c.tls[0].cert.as_str()), (2, true, "/tmp/x/certs/_.home.example.crt"));
    assert_eq!(Config::parse(&file("dns=\"cloudflare\"", wild)).unwrap().acme.unwrap().dns.unwrap().resolvers.len(), 2, "public resolvers by default");
    assert!(err(&file("", wild)).contains("a wildcard certificate needs dns"));
    assert!(err(&file("dns=\"bind\"", wild)).contains("not a supported provider (supported: azure, cloudflare, digitalocean"));
    assert!(err(&file("cloudflare_token_file=\"/x\"", "")).contains("are for dns = \"cloudflare\""));
    assert!(err(&file("dns_api=\"https://x\"", "")).contains("need `dns`"));
    assert_eq!(Config::parse(&file("dns=\"linode\"\ndns_wait_secs=900", wild)).unwrap().acme.unwrap().dns.unwrap().wait, Duration::from_secs(900));
    assert_eq!(dns.wait, Duration::from_secs(120));
    assert!(err(&file("dns=\"linode\"\ndns_wait_secs=0", wild)).contains("1 to 3600"));
    for name in ["route53", "gcloud", "azure", "ovh", "hetzner", "digitalocean", "godaddy", "gandi", "linode", "vultr"] {
        assert!(Config::parse(&file(&format!("dns=\"{name}\""), wild)).is_ok(), "{name}");
    }
    assert_eq!(Config::parse(&file("dns=\"hetzner\"\ndns_api=\"http://127.0.0.1:9/v1/\"", wild)).unwrap().acme.unwrap().dns.unwrap().api.as_deref(), Some("http://127.0.0.1:9/v1"));
    assert!(err(&file("dns=\"hetzner\"\ndns_api=\"api.example\"", wild)).contains("must be a URL"));
    assert!(err(&file("dns=\"hetzner\"\ndns_credentials_file=\"/nonexistent-koru\"", wild)).contains("is not a file"));
    assert!(err(&file("dns=\"route53\"\ndns_token_file=\"/etc/hostname\"", wild)).contains("more than one secret"));
    assert!(err(&file("dns=\"cloudflare\"\ndns_token_file=\"/etc/hostname\"\ncloudflare_token_file=\"/etc/hostname\"", wild)).contains("not both"));
    assert!(err(&file("dns=\"cloudflare\"\ncloudflare_token_file=\"/nonexistent-koru\"", wild)).contains("is not a file"));
    assert!(err(&file("dns=\"cloudflare\"\ndns_resolvers=[\"one.one.one.one\"]", wild)).contains("ip:port"));
    assert!(err(&file("dns=\"cloudflare\"", "[[server.acme.certificate]]\nhosts=[]")).contains("hosts must not be empty"));
    assert!(err(&file("dns=\"cloudflare\"", "[[server.acme.certificate]]\nhosts=[\"*\"]")).contains("not a host name"));
    // With DNS-01 a site's own certificate may be a wildcard too.
    let own = "[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\ndns=\"cloudflare\"\n[[site]]\nhosts=[\"*.a.example\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n";
    assert_eq!(Config::parse(own).unwrap().tls[0].hosts, ["*.a.example"]);
}

#[test]
fn streams() {
    let file = |rest: &str| format!("[server]\nlisten_https=[\"127.0.0.1:2\"]\n[[stream]]\nhosts=[\"turn.example\",\"*.sfu.example\"]\nupstream=\"coturn:5349\"\nproxy_protocol=\"v2\"\n{rest}");
    // Pass-through alone is a valid configuration: no site, no certificate.
    let c = Config::parse(&file("")).unwrap();
    assert_eq!((c.streams.len(), c.sites.len()), (1, 0));
    assert!(c.streams[0].matches("a.sfu.example"));
    assert_eq!(c.upstream_names, ["coturn"]);
    let site = "[[site]]\nhosts=[\"turn.example\"]\nupstreams=[\"http://a\"]\ntls={cert=\"c\",key=\"k\"}\n";
    assert!(err(&file(site)).contains("both a [[stream]] host and a site's"));
    assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[stream]]\nhosts=[\"a\"]\nupstream=\"b:1\"\n").contains("needs server.listen_https"));
    assert!(err(&file("[[stream]]\nhosts=[\"x\"]\nupstream=\"nope\"\n")).contains("stream #2"));
}

#[test]
fn host_normalisation() {
    assert_eq!(normalize_host("A.B:443"), "a.b");
    assert_eq!(normalize_host("[::1]:80"), "::1");
    assert_eq!(normalize_host("a.b."), "a.b");
}

#[test]
fn admin_settings() {
    let base = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a.example\"]\nupstreams=[\"http://a\"]\n";
    let with = |admin: &str| format!("{base}[admin]\ndb=\"x.db\"\n{admin}");
    let ok = Config::parse(&with("listen=\"127.0.0.1:9\"")).unwrap().admin.unwrap();
    assert_eq!(ok.tls, None);
    assert!(err(&with("listen=\"0.0.0.0:9\"")).contains("needs admin.tls"));
    assert!(Config::parse(&with("listen=\"0.0.0.0:9\"\ninsecure_plain_http=true")).is_ok());
    let s = Config::parse(&with("listen=\"0.0.0.0:9\"\ntls=\"self-signed\"")).unwrap();
    assert_eq!(s.admin.unwrap().tls, Some(AdminTls::SelfSigned));
    assert!(err(&with("listen=\"0.0.0.0:9\"\ntls=\"self-signed\"\ninsecure_plain_http=true")).contains("contradict"));
    assert!(err(&with("listen=\"0.0.0.0:9\"\ntls=\"acme\"\nhosts=[\"admin.example\"]")).contains("[server.acme]"));
    let acme = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[server.acme]\ndir=\"/tmp/acme\"\n[[site]]\nhosts=[\"a.example\"]\nupstreams=[\"http://a\"]\n[admin]\ndb=\"x.db\"\nlisten=\"0.0.0.0:9\"\ntls=\"acme\"\n".to_string();
    assert!(err(&acme).contains("needs admin.hosts"));
    assert!(err(&format!("{acme}hosts=[\"a.example\"]")).contains("also a site's host"));
    let c = Config::parse(&format!("{acme}hosts=[\"admin.example\"]")).unwrap();
    assert!(matches!(c.admin.unwrap().tls, Some(AdminTls::Acme { .. })));
    assert_eq!((c.tls.len(), c.tls[0].acme), (1, true));
    assert!(err(&with("listen=\"127.0.0.1:9\"\ntls=\"auto\"")).contains("admin.tls must be"));
}

#[test]
fn oidc_settings() {
    let file = |oidc: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[admin]\nlisten=\"127.0.0.1:9\"\ndb=\"x.db\"\n[admin.oidc]\n{oidc}");
    let base = "issuer=\"https://id.example/\"\nclient_id=\"koru\"\nredirect_url=\"https://waf.example/api/v1/auth/oidc/callback\"\n";
    let o = Config::parse(&file(&format!("{base}allowed_groups=[\"admins\"]"))).unwrap().admin.unwrap().oidc.unwrap();
    assert_eq!((o.issuer.as_str(), o.user_claim.as_str(), o.groups_claim.as_str(), o.name.as_str()), ("https://id.example", "preferred_username", "groups", "single sign-on"));
    assert_eq!(o.scopes, ["openid", "profile", "email"]);
    assert!(err(&file(base)).contains("allowed_users or allowed_groups"));
    assert!(err(&file(&base.replace("https://id.example/", "http://id.example"))).contains("issuer must be"));
    assert!(err(&file(&base.replace("https://waf.example", "http://waf.example"))).contains("redirect_url must be an https"));
    assert!(err(&file(&base.replace("/api/v1/auth/oidc/callback", "/callback"))).contains("followed by"));
    assert!(err(&file(&format!("{base}allowed_users=[\"a\"]\nscopes=[\"profile\"]"))).contains("openid"));
    assert!(err(&file(&format!("{base}allowed_users=[\"a\"]\nclient_secret_file=\"/nonexistent-koru\""))).contains("not a file"));
    // A provider on this machine may be plain HTTP (development, tests).
    let local = base.replace("https://id.example/", "http://127.0.0.1:9000").replace("https://waf.example", "http://localhost:9090");
    assert!(Config::parse(&file(&format!("{local}allowed_users=[\"a\"]"))).is_ok());
    assert!(err(&file(&format!("{}allowed_users=[\"a\"]", base.replace("https://id.example/", "http://127.0.0.1.evil.example")))).contains("issuer must be"));
}

#[test]
fn client_certificates() {
    let dir = std::env::temp_dir().join(format!("koru-config-mtls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, crate::access::mtls::testing::authority("staff").pem()).unwrap();
    let ca = ca.display();
    let head = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
    let site = |host: &str, extra: &str| format!("[[site]]\nhosts=[\"{host}\"]\nupstreams=[\"http://a\"]\ntls={{cert=\"c\",key=\"k\"}}\n{extra}\n");
    let one = Config::parse(&format!("{head}{}{}", site("a", &format!("client_ca=\"{ca}\"")), site("b", ""))).unwrap();
    assert_eq!(one.client_cas.len(), 1);
    assert!(!one.client_cert_required, "site b takes anyone, so the listener cannot insist");
    assert!(one.sites.lookup("a").unwrap().client_ca.is_some() && one.sites.lookup("b").unwrap().client_ca.is_none());
    let all = Config::parse(&format!("{head}{}{}", site("a", &format!("client_ca=\"{ca}\"")), site("b", &format!("client_ca=\"{ca}\"")))).unwrap();
    assert_eq!(all.client_cas.len(), 1, "the same authority is loaded once");
    assert!(all.client_cert_required);
    assert!(err(&format!("{head}{}", site("a", "client_crl=[\"x\"]"))).contains("client_crl needs client_ca"));
    assert!(err(&format!("{head}{}", site("a", "client_ca=\"/nonexistent.pem\""))).contains("cannot read"));
    let no_tls = format!("{head}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\nclient_ca=\"{ca}\"\n{}", site("b", ""));
    assert!(err(&no_tls).contains("client_ca needs tls"));
    let admin = |extra: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[admin]\nlisten=\"127.0.0.1:9\"\ndb=\"x.db\"\n{extra}");
    assert!(err(&admin(&format!("client_ca=\"{ca}\""))).contains("needs admin.tls"));
    let ok = Config::parse(&admin(&format!("tls=\"self-signed\"\nclient_ca=\"{ca}\""))).unwrap();
    assert_eq!(ok.admin.unwrap().client_ca.as_deref(), Some(ca.to_string().as_str()));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn err(text: &str) -> String {
    Config::parse(text).unwrap_err().to_string()
}

#[test]
fn dns_providers() {
    let head = "[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\n";
    let tail = "[[server.acme.certificate]]\nhosts=[\"*.a.example\"]\n[[site]]\nhosts=[\"x.a.example\"]\nupstreams=[\"http://a\"]\n";
    let provider = |dns: &str| Config::parse(&format!("{head}{dns}\n{tail}")).map(|c| c.acme.unwrap().dns.unwrap().provider);
    assert_eq!(provider("dns=\"exec\"\ndns_exec=[\"/usr/local/bin/hook\", \"--zone\", \"a\"]").unwrap(), crate::certs::dns01::Provider::Exec(vec!["/usr/local/bin/hook".into(), "--zone".into(), "a".into()]));
    assert_eq!(provider("dns=\"httpreq\"\ndns_httpreq=\"http://127.0.0.1:8080\"").unwrap(), crate::certs::dns01::Provider::HttpReq { url: "http://127.0.0.1:8080".into(), auth_file: None });
    let e = |dns: &str| provider(dns).unwrap_err().to_string();
    assert!(e("dns=\"exec\"").contains("needs dns_exec"));
    assert!(e("dns=\"httpreq\"\ndns_httpreq=\"ftp://x\"").contains("needs dns_httpreq"));
    assert!(e("dns=\"exec\"\ndns_exec=[\"/x\"]\ndns_api=\"https://x\"").contains("nothing of the other providers"));
    assert!(e("dns_exec=[\"/x\"]").contains("need `dns`"));
    assert!(e("dns=\"bind\"").contains("exec, gandi, gcloud, godaddy, hetzner, httpreq"));
    assert_eq!(provider("dns=\"route53\"").unwrap(), crate::certs::dns01::Provider::Route53);
}

#[test]
fn rate_limit_zones() {
    let head = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n";
    let limit = |terms: &str| format!("[site.route.rate_limit]\n{terms}\n");
    let text = format!(
        "{head}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[[site.route]]\npath=\"/login\"\n{}[[site.route]]\npath=\"/signup\"\n{}[[site.route]]\npath=\"/other\"\n{}[[site]]\nhosts=[\"b\"]\nupstreams=[\"http://b\"]\n[site.rate_limit]\nrequests=5\nwindow_secs=60\nburst=10\nzone=\"auth\"\n",
        limit("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\""),
        limit("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\""),
        limit("requests=5\nwindow_secs=60\nburst=10"),
    );
    let c = Config::parse(&text).unwrap();
    let a = c.sites.lookup("a").unwrap();
    let of = |i: usize| a.routes[i].rate_limits[0].clone();
    assert!(Arc::ptr_eq(&of(0), &of(1)), "one counter for both routes");
    assert!(!Arc::ptr_eq(&of(0), &of(2)), "no zone: its own");
    assert!(Arc::ptr_eq(&of(0), &c.sites.lookup("b").unwrap().rate_limits[0]), "and across sites");
    assert_eq!(of(0).burst, Some(10));
    let differs = text.replacen("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\"", "requests=6\nwindow_secs=60\nburst=10\nzone=\"auth\"", 1);
    assert!(err(&differs).contains("a zone is one limit"));
    assert!(err(&text.replace("burst=10", "burst=0")).contains("at least 1"));

    // Limits by key, several at once.
    let keyed = Config::parse(&format!(
        "{head}[[site]]\nhosts=[\"k\"]\nupstreams=[\"http://k\"]\nrate_limit=[{{ requests=100, window_secs=60 }}, {{ requests=10, window_secs=60, key=\"header:X-Api-Key\" }}]\n\
         [[site.route]]\npath=\"/s\"\n[site.route.rate_limit]\nrequests=5\nwindow_secs=1\nkey=\"cookie:sid\"\n"
    ))
    .unwrap();
    let k = keyed.sites.lookup("k").unwrap();
    use crate::access::policy::LimitKey;
    assert_eq!(k.rate_limits(None).iter().map(|l| l.key.clone()).collect::<Vec<_>>(), [LimitKey::Client, LimitKey::Header("x-api-key".into())]);
    assert_eq!(k.rate_limits(Some(0)).len(), 1, "a route's own limits replace the site's");
    assert_eq!(k.rate_limits(Some(0))[0].key, LimitKey::Cookie("sid".into()));
    let one = |key: &str| err(&format!("{head}[[site]]\nhosts=[\"k\"]\nupstreams=[\"http://k\"]\n[site.rate_limit]\nrequests=1\nwindow_secs=1\nkey=\"{key}\"\n"));
    assert!(one("user").contains("must be \"client\""));
    assert!(one("header:").contains("must be"));
    assert!(one("header:a b").contains("must be"));
    assert!(err(&format!("{head}[[site]]\nhosts=[\"k\"]\nupstreams=[\"http://k\"]\nrate_limit=[]\n")).contains("empty list"));
    // A zone is one limit: the same key too.
    let zoned = |key: &str| format!("{head}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[site.rate_limit]\nrequests=1\nwindow_secs=1\nzone=\"z\"\n[[site]]\nhosts=[\"b\"]\nupstreams=[\"http://b\"]\n[site.rate_limit]\nrequests=1\nwindow_secs=1\nzone=\"z\"\nkey=\"{key}\"\n");
    assert!(Config::parse(&zoned("client")).is_ok());
    assert!(err(&zoned("header:x")).contains("a zone is one limit"));
}

#[test]
fn tcp_and_udp_ports() {
    let base = "[server]\nlisten_http=[\"0.0.0.0:80\"]\n[admin]\nlisten=\"127.0.0.1:9090\"\ndb=\"/tmp/x.db\"\n";
    let ok = Config::parse("[server]\n[[tcp]]\nlisten=\"0.0.0.0:3478\"\nupstream=\"turn:3478\"\n[[udp]]\nlisten=\"0.0.0.0:3478\"\nupstream=\"turn:3478\"\n").unwrap();
    assert_eq!((ok.tcp.len(), ok.udp.len()), (1, 1), "TCP and UDP on one port number; ports alone are enough");
    assert!(ok.upstream_names.contains(&"turn".to_string()));
    assert!(err(&format!("{base}[[tcp]]\nlisten=\"127.0.0.1:80\"\nupstream=\"a:1\"\n")).contains("already used by listener 0.0.0.0:80"));
    assert!(err(&format!("{base}[[tcp]]\nlisten=\"0.0.0.0:9090\"\nupstream=\"a:1\"\n")).contains("already used by admin.listen"));
    assert!(err("[server]\n[[tcp]]\nlisten=\"0.0.0.0:25\"\nupstream=\"a:1\"\n[[tcp]]\nlisten=\"10.0.0.1:25\"\nupstream=\"b:1\"\n").contains("already used by tcp 0.0.0.0:25"));
    assert!(err("[server]\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"a:1\"\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"b:1\"\nname=\"two\"\n").contains("udp two"));
    assert!(err("[server]\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"a:1\"\nproxy_protocol=\"v1\"\n").contains("udp #1"));
}

#[test]
fn on_demand_settings() {
    let https = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
    let site = "[[site]]\nhosts=[\"*\"]\nupstreams=[\"http://a\"]\ntls=\"on-demand\"\n";
    assert!(err(&format!("{https}{site}")).contains("[server.acme.on_demand]"));
    let acme = "[server.acme]\ndir=\"/tmp/x\"\n[server.acme.on_demand]\n";
    let c = Config::parse(&format!("{https}{acme}ask=\"http://backend/ok\"\nallowed_suffixes=[\".Customers.Example\"]\n{site}")).unwrap();
    let od = c.acme.unwrap().on_demand.unwrap();
    assert_eq!(od.allowed_suffixes, ["customers.example"]);
    assert_eq!(od.challenges, [crate::certs::ondemand::Challenge::TlsAlpn01, crate::certs::ondemand::Challenge::Http01]);
    assert!(c.sites.lookup("anything.example").unwrap().on_demand_tls);
    assert!(c.tls.is_empty(), "no certificate files for an on-demand site");
    assert!(err(&format!("{https}{acme}ask=\"ftp://x\"\n{site}")).contains("ask must be"));
    assert!(err(&format!("{https}{acme}ask=\"http://x\"\nchallenges=[\"dns-01\"]\n{site}")).contains("not \"tls-alpn-01\""));
    assert!(err(&format!("{https}{acme}ask=\"http://x\"\nallowed_suffixes=[\"10.0.0.1\"]\n{site}")).contains("IP address"));
    assert!(err(&format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n{acme}ask=\"http://x\"\n{site}")).contains("needs server.listen_https"));
}

#[test]
fn rejects_bad_configs() {
    assert!(err("[server]\nlisten_http=[]\n").contains("at least one address"));
    let https = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
    assert!(err(&format!("{https}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).contains("[server.acme]"));
    assert!(err(&format!("{https}[server.acme]\ndir=\"/tmp/x\"\n[[site]]\nhosts=[\"*.a\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).contains("wildcard"));
    assert!(err(&format!("{https}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\ntls=\"auto\"\n")).contains("must be"));
    let ok = Config::parse(&format!("{https}[server.acme]\ndir=\"/tmp/x\"\n[[site]]\nhosts=[\"A.example\",\"b.example\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).unwrap();
    assert_eq!((ok.tls[0].cert.as_str(), ok.tls[0].acme), ("/tmp/x/certs/a.example.crt", true));
    assert_eq!(ok.acme.unwrap().directory, LETS_ENCRYPT);
    assert!(err("[server]\nlisten_https=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n").contains("no site has"));
    assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\nhttps_redirect=true\n").contains("https_redirect needs"));
    assert!(err("[server]\nlisten_http=[\"localhost\"]\n").contains("ip:port"));
    assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n").contains("at least one [[site]]"));
    let site = |body: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\n{body}");
    assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"ftp://a\"]\n")).contains("http://"));
    assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a/path\"]\n")).contains("path"));
    assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nmode=\"nope\"\n")).contains("invalid configuration"));
    assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\ntypo=1\n")).contains("invalid configuration"));
    assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nthreshold=0\n")).contains("threshold"));
    let ok = "hosts=[\"a\"]\nupstreams=[\"http://a\"]\n";
    assert!(err(&site(&format!("{ok}ip_deny=[\"nope\"]\n"))).contains("ip_deny"));
    assert!(err(&site(&format!("{ok}allowed_methods=[]\n"))).contains("allowed_methods"));
    assert!(err(&site(&format!("{ok}[site.rate_limit]\nrequests=0\nwindow_secs=1\n"))).contains("rate_limit"));
    assert!(err(&site(&format!("{ok}[[site.exclude]]\ndetectors=[\"nosuch\"]\n"))).contains("unknown detector"));
    assert!(err(&site(&format!("{ok}[[site.exclude]]\n"))).contains("disable inspection"));
    assert!(err(&site(&format!("{ok}[[site.exclude]]\npath=\"x\"\n"))).contains("must start with /"));
    let two = format!("{}[[site]]\nhosts=[\"A\"]\nupstreams=[\"http://b\"]\n", site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\n"));
    assert!(err(&two).contains("more than one site"));
}

#[test]
fn routes_by_method_header_query_and_cookie() {
    let c = Config::parse(
        r#"
[server]
listen_http = ["127.0.0.1:1"]

[[site]]
hosts = ["a"]
upstreams = ["http://web:1"]

[[site.route]]
path = "/api/*"
upstreams = ["http://api-v2:1"]
[[site.route.when]]
field = "header:x-api-version"
equals = "2"

[[site.route]]
path = "/api/*"
methods = ["post", "PUT"]
upstreams = ["http://writer:1"]

[[site.route]]
path = "/api/*"
upstreams = ["http://api:1"]

[[site.route]]
upstreams = ["http://canary:1"]
[[site.route.when]]
field = "cookie:canary"
equals = "yes"

[[site.route]]
path = "/search"
upstreams = ["http://beta:1"]
when = [{ field = "query:beta", exists = true }]
"#,
    )
    .unwrap();
    let a = c.sites.lookup("a").unwrap();
    let req = |method: &str, target: &str, headers: &[(&str, &str)]| {
        let mut r = pingora::http::RequestHeader::build(method, target.as_bytes(), None).unwrap();
        for (n, v) in headers {
            r.insert_header(n.to_string(), *v).unwrap();
        }
        a.route_of(&r, "a")
    };
    assert_eq!(req("GET", "/api/x", &[("X-Api-Version", "2")]), Some(0));
    assert_eq!(req("POST", "/api/x", &[("X-Api-Version", "2")]), Some(0), "the first that matches");
    assert_eq!(req("POST", "/api/x", &[]), Some(1));
    assert_eq!(req("GET", "/api/x", &[("X-Api-Version", "1")]), Some(2));
    assert_eq!(req("GET", "/other", &[("Cookie", "a=1; canary=yes")]), Some(3), "a route without a path: every path");
    assert_eq!(req("GET", "/other", &[]), None);
    assert_eq!(req("GET", "/search?q=x&beta", &[]), Some(4));
    assert_eq!(req("GET", "/search?q=x", &[]), None);
    assert_eq!(req("GET", "/x/../api/x", &[]), Some(2), "the path as it resolves");
    assert_eq!(a.route_for(b"/api/x"), Some(2), "by path alone: only routes without conditions");

    let head = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[[site.route]]\n";
    assert!(err(&format!("{head}upstreams=[\"http://b\"]\n")).contains("needs a `path`"));
    assert!(err(&format!("{head}methods=[\"GE T\"]\n")).contains("method names"));
    assert!(err(&format!("{head}when=[{{ field = \"body\", contains = \"x\" }}]\n")).contains("a route's condition"));
    assert!(err(&format!("{head}when=[{{ field = \"ja4\", equals = \"x\" }}]\n")).contains("a route's condition"));
}
