//! Edits to the configuration file that keep everything the change does not
//! touch exactly as it was written: comments, order and layout.

use std::io::Write;
use std::path::Path;

use koru_proxy::config::Config;
use serde_json::{Map, Value};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table};

pub type Result<T> = std::result::Result<T, String>;

/// Identifies a version of the file, for detecting concurrent edits.
pub fn version(text: &str) -> String {
    use sha2::Digest;
    crate::db::hex(&sha2::Sha256::digest(text.as_bytes())[..12])
}

/// The file as JSON, for the interface.
pub fn to_json(text: &str) -> Result<Value> {
    let table: toml::Table = toml::from_str(text).map_err(|e| format!("invalid configuration: {}", e.to_string().trim_end()))?;
    serde_json::to_value(table).map_err(|e| e.to_string())
}

/// Parse and check a configuration the way `koru run` would.
pub fn validate(text: &str) -> Result<Config> {
    let config = Config::parse(text).map_err(|e| koru_proxy::describe(&e))?;
    if !config.listen_https.is_empty() {
        koru_proxy::certs::tls::CertTable::load(&config.tls)?;
    }
    Ok(config)
}

/// Keys in the order new entries are written.
const SITE_ORDER: &[&str] = &[
    "hosts",
    "upstreams",
    "root",
    "index",
    "fallback",
    "browse",
    "compress",
    "substitute",
    "substitute_all",
    "substitute_types",
    "cache",
    "redirect",
    "redirect_status",
    "connect_timeout_secs",
    "read_timeout_secs",
    "write_timeout_secs",
    "max_body_size",
    "upstream_tls_verify",
    "inspect_body",
    "log_query",
    "log_path",
    "mode",
    "threshold",
    "block_status",
    "block_contact",
    "on_error",
    "body_inspect_limit",
    "oversize_body",
    "body_timeout_secs",
    "capture",
    "tls",
    "https_redirect",
    "allowed_methods",
    "ip_deny",
    "ip_allow",
    "ip_trust",
    "country_deny",
    "country_allow",
    "rate_limit",
    "health_check",
    "request_headers",
    "response_headers",
    "error_pages",
    "basic_auth",
    "forward_auth",
    "route",
    "exclude",
    "rule",
    // Inside rules, conditions, exclusions and rate limits.
    "name",
    "action",
    "status",
    "path",
    "methods",
    "ip",
    "not_ip",
    "country",
    "not_country",
    "when",
    "field",
    "contains",
    "equals",
    "prefix",
    "suffix",
    "regex",
    "exists",
    "not",
    "detectors",
    "locations",
    "requests",
    "window_secs",
    "burst",
    "zone",
    "key",
];

/// Objects written as `[section]` tables rather than inline `{ … }`.
const TABLE_KEYS: &[&str] = &["rate_limit", "health_check", "request_headers", "response_headers", "error_pages", "basic_auth", "forward_auth"];

/// Lists of tables that are left out when empty.
const LIST_KEYS: &[&str] = &["exclude", "rule", "route"];

const ROUTE_ORDER: &[&str] = &["path", "path_regex", "methods", "upstreams", "balance", "retry", "health_check", "root", "index", "fallback", "browse", "strip_prefix", "rewrite", "redirect", "redirect_status", "request_headers", "response_headers", "basic_auth", "forward_auth", "upstream_tls_verify", "mode", "inspect_body", "compress", "substitute", "substitute_all", "cache", "connect_timeout_secs", "read_timeout_secs", "write_timeout_secs", "max_body_size", "log_query", "log_path", "rate_limit"];
const FORWARD_ORDER: &[&str] = &["url", "copy_headers", "timeout_secs", "tls_verify"];
const AUTH_ORDER: &[&str] = &["realm", "users"];
const HEALTH_ORDER: &[&str] = &["path", "interval_secs", "timeout_secs", "unhealthy_after", "healthy_after"];

/// The key order inside the table (or tables) under `key`.
fn order_in(key: &str) -> &'static [&'static str] {
    match key {
        "route" => ROUTE_ORDER,
        "health_check" => HEALTH_ORDER,
        "basic_auth" => AUTH_ORDER,
        "forward_auth" => FORWARD_ORDER,
        _ => SITE_ORDER,
    }
}

/// A value that stands for "not set": an empty list of tables or an empty section.
fn is_unset(key: &str, v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.is_empty() && LIST_KEYS.contains(&key),
        Value::Object(o) => o.is_empty() && TABLE_KEYS.contains(&key),
        _ => false,
    }
}

fn value(v: &Value) -> Result<toml_edit::Value> {
    Ok(match v {
        Value::String(s) => s.as_str().into(),
        Value::Bool(b) => (*b).into(),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i.into(),
            (None, Some(f)) => f.into(),
            _ => return Err(format!("number {n} is out of range")),
        },
        Value::Array(a) => {
            let mut arr = toml_edit::Array::new();
            for x in a {
                arr.push(value(x)?);
            }
            arr.into()
        }
        Value::Object(o) => {
            let mut t = toml_edit::InlineTable::new();
            for (k, x) in o {
                if !x.is_null() {
                    t.insert(k, value(x)?);
                }
            }
            t.into()
        }
        Value::Null => return Err("null is not a configuration value".into()),
    })
}

fn is_table_list(v: &Value) -> bool {
    matches!(v, Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_object))
}

/// Lists whose entries may be tables but stay on one line:
/// `upstreams = ["http://a", { url = "http://b", weight = 3 }]`.
const INLINE_LISTS: &[&str] = &["upstreams"];

/// The item a JSON value becomes as the value of `key` inside a table.
fn item(key: &str, v: &Value) -> Result<Item> {
    match v {
        Value::Array(a) if is_table_list(v) && !INLINE_LISTS.contains(&key) => {
            let mut aot = ArrayOfTables::new();
            for x in a {
                aot.push(table(x.as_object().into_iter().flatten(), order_in(key))?);
            }
            Ok(Item::ArrayOfTables(aot))
        }
        Value::Object(o) if TABLE_KEYS.contains(&key) => Ok(Item::Table(table(o.iter(), order_in(key))?)),
        _ => Ok(Item::Value(value(v)?)),
    }
}

fn table<'a>(entries: impl Iterator<Item = (&'a String, &'a Value)>, order: &[&str]) -> Result<Table> {
    let mut entries: Vec<_> = entries.filter(|(k, v)| !is_unset(k, v)).collect();
    entries.sort_by_key(|(k, _)| order.iter().position(|o| o == k).unwrap_or(usize::MAX));
    let mut t = Table::new();
    for (k, v) in entries {
        t.insert(k, item(k, v)?);
    }
    Ok(t)
}

fn parse_doc(text: &str) -> Result<DocumentMut> {
    text.parse::<DocumentMut>().map_err(|e| format!("invalid configuration: {}", e.to_string().trim_end()))
}

/// The entries the interface edits whole: `[[site]]` and `[[stream]]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    Site,
    Stream,
    Tcp,
    Udp,
}

const STREAM_ORDER: &[&str] = &["hosts", "upstream", "tls", "proxy_protocol", "connect_timeout_secs", "idle_timeout_secs"];
const PORT_ORDER: &[&str] = &["name", "listen", "upstream", "proxy_protocol", "proxy_protocol_framing", "connect_timeout_secs", "idle_timeout_secs", "max_sessions", "ip_allow", "ip_deny"];

impl List {
    fn key(self) -> &'static str {
        match self {
            List::Site => "site",
            List::Stream => "stream",
            List::Tcp => "tcp",
            List::Udp => "udp",
        }
    }

    fn order(self) -> &'static [&'static str] {
        match self {
            List::Site => SITE_ORDER,
            List::Stream => STREAM_ORDER,
            List::Tcp | List::Udp => PORT_ORDER,
        }
    }
}

fn entries_mut(doc: &mut DocumentMut, list: List) -> Result<&mut ArrayOfTables> {
    let key = list.key();
    if !doc.contains_key(key) {
        doc.insert(key, Item::ArrayOfTables(ArrayOfTables::new()));
    }
    doc[key].as_array_of_tables_mut().ok_or_else(|| format!("{key}s must be written as [[{key}]] sections to be edited here"))
}

fn entry_object(list: List, v: &Value) -> Result<&Map<String, Value>> {
    v.as_object().ok_or_else(|| format!("a {} must be an object", list.key()))
}

/// Replace entry `index` of `list` with `v`, rewriting only the keys that changed.
pub fn replace_entry(text: &str, list: List, index: usize, v: &Value) -> Result<String> {
    let key = list.key();
    let new = entry_object(list, v)?;
    let current = to_json(text)?;
    let old = current.get(key).and_then(|s| s.get(index)).and_then(Value::as_object).ok_or_else(|| format!("there is no {key} #{index}"))?;
    let mut doc = parse_doc(text)?;
    let entries = entries_mut(&mut doc, list)?;
    let t = entries.get_mut(index).ok_or_else(|| format!("there is no {key} #{index}"))?;
    for k in old.keys() {
        if new.get(k).is_none_or(|v| is_unset(k, v)) {
            t.remove(k);
        }
    }
    let mut keys: Vec<&String> = new.keys().collect();
    keys.sort_by_key(|k| list.order().iter().position(|o| o == k).unwrap_or(usize::MAX));
    for k in keys {
        let v = &new[k];
        if is_unset(k, v) || old.get(k) == Some(v) {
            continue;
        }
        let mut fresh = item(k, v)?;
        // Keep a trailing comment such as `mode = "detect"   # off | detect | block`.
        if let (Some(Item::Value(before)), Item::Value(after)) = (t.get(k), &mut fresh) {
            *after.decor_mut() = before.decor().clone();
        }
        t.insert(k, fresh);
    }
    Ok(doc.to_string())
}

/// Append an entry to `list`.
pub fn add_entry(text: &str, list: List, v: &Value) -> Result<String> {
    let new = entry_object(list, v)?;
    let mut doc = parse_doc(text)?;
    let t = table(new.iter(), list.order())?;
    entries_mut(&mut doc, list)?.push(t);
    Ok(doc.to_string())
}

/// Remove entry `index` of `list`.
pub fn remove_entry(text: &str, list: List, index: usize) -> Result<String> {
    let key = list.key();
    let mut doc = parse_doc(text)?;
    let entries = entries_mut(&mut doc, list)?;
    if index >= entries.len() {
        return Err(format!("there is no {key} #{index}"));
    }
    entries.remove(index);
    Ok(doc.to_string())
}

/// The `[server]` settings the interface edits: those a reload applies.
/// Listeners, threads and ACME stay in the file.
pub const SERVER_KEYS: &[&str] = &["block_contact", "trusted_proxies", "proxy_protocol_from", "health_path", "metrics_path", "metrics_allow", "geoip_db", "event_log", "access_log", "max_connections", "max_connections_per_client", "handshake_timeout_secs", "header_timeout_secs"];

/// Set (or, with null or "" or [], remove) some of `[server]`'s settings,
/// leaving the rest of the section as it is.
pub fn set_server(text: &str, settings: &Value) -> Result<String> {
    let new = settings.as_object().ok_or_else(|| "the server settings must be an object".to_string())?;
    if let Some(k) = new.keys().find(|k| !SERVER_KEYS.contains(&k.as_str())) {
        return Err(format!("{k} cannot be changed here; edit the file"));
    }
    let mut doc = parse_doc(text)?;
    if !doc.contains_key("server") {
        doc.insert("server", Item::Table(Table::new()));
    }
    let t = doc["server"].as_table_mut().ok_or_else(|| "[server] must be a section to be edited here".to_string())?;
    for k in SERVER_KEYS {
        let Some(v) = new.get(*k) else { continue };
        let empty = match v {
            Value::Null => true,
            Value::String(s) => s.trim().is_empty(),
            Value::Array(a) => a.is_empty(),
            _ => false,
        };
        if empty {
            t.remove(k);
            continue;
        }
        let mut fresh = Item::Value(value(v)?);
        if let (Some(Item::Value(before)), Item::Value(after)) = (t.get(k), &mut fresh) {
            if before.to_string().trim() == after.to_string().trim() {
                continue;
            }
            *after.decor_mut() = before.decor().clone();
        }
        t.insert(k, fresh);
    }
    Ok(doc.to_string())
}

pub fn replace_site(text: &str, index: usize, site: &Value) -> Result<String> {
    replace_entry(text, List::Site, index, site)
}

pub fn add_site(text: &str, site: &Value) -> Result<String> {
    add_entry(text, List::Site, site)
}

pub fn remove_site(text: &str, index: usize) -> Result<String> {
    remove_entry(text, List::Site, index)
}

/// Replace the file so that readers see the old or the new text, never a
/// mix, keeping its permissions (and owner, when we may).
pub fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let path = std::fs::canonicalize(path)?;
    let meta = std::fs::metadata(&path)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.koru-tmp"));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        let _ = std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()));
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FILE: &str = r#"# koru
[server]
listen_http = ["127.0.0.1:8080"]   # where we listen

# The main site.
[[site]]
hosts = ["a.example"]
upstreams = ["http://127.0.0.1:3000"]
mode = "detect"                     # off | detect | block

[[site.exclude]]
path = "/api/*"
detectors = ["xss"]

# Second site.
[[site]]
hosts = ["b.example"]
upstreams = ["http://127.0.0.1:4000"]
"#;

    #[test]
    fn edits_keep_the_rest_of_the_file() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][0].clone();
        site["mode"] = json!("block");
        site["rate_limit"] = json!({"requests": 100, "window_secs": 60});
        let out = replace_site(FILE, 0, &site).unwrap();
        assert!(out.contains("mode = \"block\"                     # off | detect | block"), "{out}");
        assert!(out.contains("# The main site.") && out.contains("# Second site.") && out.contains("# where we listen"));
        assert!(out.contains("[site.rate_limit]\nrequests = 100"), "{out}");
        assert!(out.contains("[[site.exclude]]\npath = \"/api/*\""));
        let c = validate(&out).unwrap();
        assert_eq!(c.site_names, ["a.example", "b.example"]);
        // Unchanged: byte for byte.
        assert_eq!(replace_site(FILE, 1, &json["site"][1]).unwrap(), FILE);
    }

    #[test]
    fn streams_are_added_edited_and_removed() {
        let stream = json!({"upstream": "10.0.0.5:3478", "hosts": ["turn.a.example"], "proxy_protocol": "v2"});
        let out = add_entry(FILE, List::Stream, &stream).unwrap();
        assert!(out.contains("[[stream]]\nhosts = [\"turn.a.example\"]\nupstream = \"10.0.0.5:3478\"\nproxy_protocol = \"v2\""), "{out}");
        assert!(out.contains("# The main site."), "the rest is kept");
        // (Not validated: a stream needs listen_https, which FILE lacks.)
        assert_eq!(to_json(&out).unwrap()["stream"][0]["upstream"], "10.0.0.5:3478");
        let mut changed = stream.clone();
        changed.as_object_mut().unwrap().remove("proxy_protocol");
        changed["connect_timeout_secs"] = json!(3);
        let edited = replace_entry(&out, List::Stream, 0, &changed).unwrap();
        assert!(!edited.contains("proxy_protocol") && edited.contains("connect_timeout_secs = 3"), "{edited}");
        let removed = remove_entry(&edited, List::Stream, 0).unwrap();
        assert!(!removed.contains("turn.a.example"));
        assert!(remove_entry(&removed, List::Stream, 0).unwrap_err().contains("no stream #0"));
    }

    #[test]
    fn server_settings() {
        let out = set_server(FILE, &json!({"block_contact": "security@a.example", "trusted_proxies": ["10.0.0.1"]})).unwrap();
        assert!(out.contains("listen_http = [\"127.0.0.1:8080\"]   # where we listen"), "the rest of [server] is kept: {out}");
        assert!(out.contains("block_contact = \"security@a.example\""), "{out}");
        validate(&out).unwrap();
        let cleared = set_server(&out, &json!({"block_contact": "", "trusted_proxies": []})).unwrap();
        assert!(!cleared.contains("block_contact") && !cleared.contains("trusted_proxies"), "{cleared}");
        assert!(set_server(FILE, &json!({"listen_http": ["0.0.0.0:80"]})).unwrap_err().contains("edit the file"));
        assert_eq!(set_server(FILE, &json!({})).unwrap(), FILE, "nothing asked, nothing changed");
    }

    #[test]
    fn removing_keys_and_lists() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][0].clone();
        site.as_object_mut().unwrap().remove("mode");
        site["exclude"] = json!([]);
        let out = replace_site(FILE, 0, &site).unwrap();
        assert!(!out.contains("mode =") && !out.contains("site.exclude"), "{out}");
        validate(&out).unwrap();
    }

    #[test]
    fn rules_become_nested_sections() {
        let site = json!({
            "upstreams": ["http://127.0.0.1:5000"],
            "hosts": ["c.example"],
            "rule": [{"name": "ua", "action": "block", "path": "/login", "when": [{"field": "header:user-agent", "regex": "(?i)^curl"}]}],
            "tls": null
        });
        let out = add_site(FILE, &site).unwrap();
        assert!(out.contains("\n[[site]]\nhosts = [\"c.example\"]\nupstreams"), "{out}");
        assert!(out.contains("[[site.rule]]\nname = \"ua\""), "{out}");
        assert!(out.contains("[[site.rule.when]]\nfield = \"header:user-agent\""), "{out}");
        let c = validate(&out).unwrap();
        assert_eq!(c.site_names.len(), 3);
        let out = remove_site(&out, 0).unwrap();
        assert_eq!(validate(&out).unwrap().site_names, ["b.example", "c.example"]);
        assert!(out.contains("# where we listen"));
    }

    #[test]
    fn routes_with_conditions() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][1].clone();
        site["route"] = json!([
            {"when": [{"field": "header:x-api-version", "equals": "2"}], "path": "/api/*", "upstreams": ["http://127.0.0.1:4002"], "methods": ["GET"]},
            {"when": [{"field": "cookie:canary", "equals": "yes"}], "upstreams": ["http://127.0.0.1:4003"]}
        ]);
        let out = replace_site(FILE, 1, &site).unwrap();
        assert!(out.contains("[[site.route]]\npath = \"/api/*\"\nmethods = [\"GET\"]\nupstreams = [\"http://127.0.0.1:4002\"]"), "{out}");
        assert!(out.contains("[[site.route.when]]\nfield = \"header:x-api-version\"\nequals = \"2\""), "{out}");
        let c = validate(&out).unwrap();
        let s = c.sites.lookup(&c.site_names[1]).unwrap();
        assert_eq!((s.routes.len(), s.routes[0].when.len(), s.routes[1].when.len()), (2, 1, 1));
    }

    #[test]
    fn several_rate_limits() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][1].clone();
        site["rate_limit"] = json!([{"window_secs": 60, "requests": 100}, {"key": "header:X-Api-Key", "requests": 10, "window_secs": 60}]);
        let out = replace_site(FILE, 1, &site).unwrap();
        assert!(out.contains("[[site.rate_limit]]\nrequests = 100\nwindow_secs = 60\n"), "{out}");
        assert!(out.contains("[[site.rate_limit]]\nrequests = 10\nwindow_secs = 60\nkey = \"header:X-Api-Key\""), "{out}");
        let c = validate(&out).unwrap();
        assert_eq!(c.sites.lookup(&c.site_names[1]).unwrap().rate_limits.len(), 2);
    }

    #[test]
    fn weighted_upstreams_stay_on_one_line() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][1].clone();
        site["upstreams"] = json!([{"url": "http://127.0.0.1:4000", "weight": 3}, {"url": "http://127.0.0.1:4002", "weight": 2}]);
        site["route"] = json!([{"path": "/api/*", "upstreams": ["http://127.0.0.1:4001"], "health_check": false},
                               {"path": "/ws/*", "upstreams": [{"url": "http://127.0.0.1:4003", "weight": 2}, "http://127.0.0.1:4004"], "health_check": {"path": "/ping"}}]);
        let out = replace_site(FILE, 1, &site).unwrap();
        assert!(out.contains("upstreams = [{ url = \"http://127.0.0.1:4000\", weight = 3 }, { url = \"http://127.0.0.1:4002\", weight = 2 }]"), "{out}");
        assert!(!out.contains("[[site.upstreams]]"), "{out}");
        assert!(out.contains("upstreams = [\"http://127.0.0.1:4001\"]\nhealth_check = false"), "{out}");
        assert!(out.contains("[site.route.health_check]\npath = \"/ping\""), "{out}");
        validate(&out).unwrap();
    }

    #[test]
    fn routes_and_proxy_settings() {
        let json = to_json(FILE).unwrap();
        let mut site = json["site"][1].clone();
        site["read_timeout_secs"] = json!(30);
        site["max_body_size"] = json!("10MB");
        site["health_check"] = json!({"interval_secs": 5, "path": "/healthz"});
        site["response_headers"] = json!({"Strict-Transport-Security": "max-age=31536000", "Server": ""});
        site["request_headers"] = json!({});
        site["route"] = json!([
            {"upstreams": ["http://127.0.0.1:4001"], "strip_prefix": "/api", "path": "/api/*", "request_headers": {"X-Api": "1"}},
            {"redirect_status": 301, "redirect": "/new{path}", "path": "/old/*"}
        ]);
        let out = replace_site(FILE, 1, &site).unwrap();
        assert!(out.contains("upstreams = [\"http://127.0.0.1:4000\"]\nread_timeout_secs = 30\nmax_body_size = \"10MB\""), "{out}");
        assert!(out.contains("[site.health_check]\npath = \"/healthz\"\ninterval_secs = 5"), "{out}");
        assert!(out.contains("[site.response_headers]\nServer = \"\"\nStrict-Transport-Security"), "{out}");
        assert!(out.contains("[[site.route]]\npath = \"/api/*\"\nupstreams = [\"http://127.0.0.1:4001\"]\nstrip_prefix = \"/api\""), "{out}");
        assert!(out.contains("[site.route.request_headers]\nX-Api = \"1\""), "{out}");
        assert!(out.contains("[[site.route]]\npath = \"/old/*\"\nredirect = \"/new{path}\"\nredirect_status = 301"), "{out}");
        assert!(!out.contains("site.request_headers]\n\n") && !out.contains("[site.request_headers]"), "{out}");
        let c = validate(&out).unwrap();
        assert_eq!(c.sites.lookup("b.example").unwrap().routes.len(), 2);
        // Saving what was read changes nothing; emptying takes the sections out.
        let again = to_json(&out).unwrap()["site"][1].clone();
        assert_eq!(replace_site(&out, 1, &again).unwrap(), out);
        // Files, pages and passwords.
        let hash = koru_proxy::access::auth::hash_password("x").unwrap();
        let page = std::env::temp_dir().join(format!("koru-edit-page-{}.html", std::process::id()));
        std::fs::write(&page, "gone").unwrap();
        let mut files = to_json(FILE).unwrap()["site"][1].clone();
        files.as_object_mut().unwrap().remove("upstreams");
        files["root"] = json!("/tmp");
        files["fallback"] = json!("/index.html");
        files["compress"] = json!(true);
        files["error_pages"] = json!({"404": page.display().to_string()});
        files["basic_auth"] = json!({"users": {"alice": hash}, "realm": "Staff"});
        files["route"] = json!([{"path": "/api/*", "upstreams": ["http://127.0.0.1:4001"], "basic_auth": {"users": {"bob": hash}}}]);
        let served = replace_site(FILE, 1, &files).unwrap();
        assert!(served.contains("hosts = [\"b.example\"]\nroot = \"/tmp\"\nfallback = \"/index.html\"\ncompress = true"), "{served}");
        assert!(served.contains("[site.error_pages]\n404 = "), "{served}");
        assert!(served.contains(&format!("[site.basic_auth]\nrealm = \"Staff\"\nusers = {{ alice = \"{hash}\" }}")), "{served}");
        assert!(served.contains("[site.route.basic_auth]\nusers = { bob = "), "{served}");
        let c = validate(&served).unwrap();
        let b = c.sites.lookup("b.example").unwrap();
        assert!(b.files(None).is_some() && b.files(Some(0)).is_none() && b.compress && b.basic_auth(Some(0)).is_some());
        assert_eq!(replace_site(&served, 1, &to_json(&served).unwrap()["site"][1]).unwrap(), served);
        std::fs::remove_file(page).unwrap();

        let mut cleared = again;
        cleared["route"] = json!([]);
        cleared["health_check"] = Value::Null;
        cleared["response_headers"] = json!({});
        let out = replace_site(&out, 1, &cleared).unwrap();
        assert!(!out.contains("site.route") && !out.contains("health_check") && !out.contains("response_headers"), "{out}");
        validate(&out).unwrap();
    }

    #[test]
    fn bad_edits_are_refused() {
        assert!(replace_site(FILE, 5, &json!({})).unwrap_err().contains("no site"));
        assert!(add_site(FILE, &json!([1])).is_err());
        assert!(add_site(FILE, &json!({"hosts": [null]})).is_err());
        assert!(remove_site(FILE, 2).is_err());
        // The edit applies, but validation catches the bad value.
        let out = add_site(FILE, &json!({"hosts": ["a.example"], "upstreams": ["http://x"]})).unwrap();
        assert!(validate(&out).unwrap_err().contains("more than one site"));
        assert!(validate("[server\n").unwrap_err().contains("line 1"));
    }

    #[test]
    fn versions_and_atomic_writes() {
        assert_eq!(version("a"), version("a"));
        assert_ne!(version("a"), version("b"));
        let dir = std::env::temp_dir().join(format!("koru-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("koru.toml");
        std::fs::write(&path, "old").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
