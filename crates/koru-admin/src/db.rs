//! The admin database (SQLite): users, sessions, events, configuration
//! history and the audit trail.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;

/// Bumped when the schema changes; older databases are upgraded in `open`.
const SCHEMA_VERSION: i64 = 3;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,           -- SHA-256 of the cookie value, hex
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    time INTEGER NOT NULL,            -- milliseconds since the epoch
    site TEXT NOT NULL,
    host TEXT,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    score INTEGER NOT NULL,
    client TEXT,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    target TEXT NOT NULL,
    detectors TEXT NOT NULL,          -- ',xss,sqli,' for filtering
    findings TEXT NOT NULL            -- JSON array
);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_site_time ON events(site, time);
CREATE INDEX IF NOT EXISTS events_client_time ON events(client, time);
CREATE TABLE IF NOT EXISTS config_history (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    user TEXT NOT NULL,
    note TEXT NOT NULL,
    text TEXT NOT NULL                -- the file as it was before the change
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    user TEXT NOT NULL,
    client TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
";

pub type Result<T> = std::result::Result<T, String>;

fn db_err(e: rusqlite::Error) -> String {
    format!("database: {e}")
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

pub fn now_millis() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

/// Create the tables, and bring those of an older koru up to date.
fn create_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA).map_err(db_err)?;
    // Schema 2: the client's country on events. Older events have none.
    let has_country = conn.prepare("SELECT 1 FROM pragma_table_info('events') WHERE name = 'country'").and_then(|mut st| st.exists([])).map_err(db_err)?;
    if !has_country {
        conn.execute_batch("ALTER TABLE events ADD COLUMN country TEXT").map_err(db_err)?;
    }
    // Schema 3: the client's TLS fingerprint (JA4).
    let has_ja4 = conn.prepare("SELECT 1 FROM pragma_table_info('events') WHERE name = 'ja4'").and_then(|mut st| st.exists([])).map_err(db_err)?;
    if !has_ja4 {
        conn.execute_batch("ALTER TABLE events ADD COLUMN ja4 TEXT").map_err(db_err)?;
    }
    // Schema 4: the whole request, on sites that keep it (`capture`).
    let has_request = conn.prepare("SELECT 1 FROM pragma_table_info('events') WHERE name = 'request'").and_then(|mut st| st.exists([])).map_err(db_err)?;
    if !has_request {
        conn.execute_batch("ALTER TABLE events ADD COLUMN request TEXT").map_err(db_err)?;
    }
    conn.execute_batch("CREATE INDEX IF NOT EXISTS events_captured ON events(time) WHERE request IS NOT NULL").map_err(db_err)?;
    Ok(())
}

/// Open (creating if needed) the database, readable by its owner only.
pub fn open(path: &str) -> Result<Connection> {
    let p = Path::new(path);
    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    if !p.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).map_err(|e| format!("cannot create {path}: {e}"))?;
    }
    let conn = Connection::open(p).map_err(|e| format!("cannot open {path}: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(db_err)?;
    conn.pragma_update(None, "journal_mode", "WAL").map_err(db_err)?;
    conn.pragma_update(None, "foreign_keys", true).map_err(db_err)?;
    conn.pragma_update(None, "synchronous", "NORMAL").map_err(db_err)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(db_err)?;
    if version > SCHEMA_VERSION {
        return Err(format!("{path} was written by a newer koru (schema {version}, this build knows {SCHEMA_VERSION})"));
    }
    create_schema(&conn)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(db_err)?;
    Ok(conn)
}

// ---------------------------------------------------------------- users

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct User {
    pub id: i64,
    pub name: String,
    /// Seconds since the epoch.
    pub created: i64,
}

pub const MIN_PASSWORD: usize = 12;

pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return Err("user names are 1 to 64 letters, digits, '.', '_' or '-'".into());
    }
    Ok(())
}

pub fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("passwords must be at least {MIN_PASSWORD} characters"));
    }
    if password.len() > 1024 {
        return Err("passwords must be at most 1024 bytes".into());
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| format!("no randomness: {e}"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| e.to_string())?;
    argon2::Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    PasswordHash::new(hash).is_ok_and(|h| argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// A hash to verify against when the user does not exist, so that a wrong
/// name takes as long as a wrong password.
pub fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash_password("not a real password, never matches").unwrap_or_default())
}

pub fn add_user(conn: &Connection, name: &str, password: &str) -> Result<()> {
    check_name(name)?;
    check_password(password)?;
    let hash = hash_password(password)?;
    match conn.execute("INSERT INTO users (name, password, created) VALUES (?1, ?2, ?3)", params![name, hash, now_secs()]) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => Err(format!("user {name:?} already exists")),
        Err(e) => Err(db_err(e)),
    }
}

/// Replace a user's password and end all of their sessions.
pub fn set_password(conn: &Connection, name: &str, password: &str) -> Result<()> {
    check_password(password)?;
    let hash = hash_password(password)?;
    let n = conn.execute("UPDATE users SET password = ?1 WHERE name = ?2", params![hash, name]).map_err(db_err)?;
    if n == 0 {
        return Err(format!("no user {name:?}"));
    }
    conn.execute("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE name = ?1)", params![name]).map_err(db_err)?;
    Ok(())
}

/// The account of someone the identity provider vouched for, created on
/// their first sign-in. It has no password: `!` is not a hash, so nothing
/// verifies against it.
pub fn oidc_user(conn: &Connection, name: &str) -> Result<User> {
    conn.execute("INSERT OR IGNORE INTO users (name, password, created) VALUES (?1, '!', ?2)", params![name, now_secs()]).map_err(db_err)?;
    find_user(conn, name)?.map(|(user, _)| user).ok_or_else(|| format!("no user {name:?}"))
}

pub fn delete_user(conn: &Connection, name: &str) -> Result<()> {
    let n = conn.execute("DELETE FROM users WHERE name = ?1", params![name]).map_err(db_err)?;
    if n == 0 { Err(format!("no user {name:?}")) } else { Ok(()) }
}

/// A user as the admin's user list shows them.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct UserEntry {
    pub id: i64,
    pub name: String,
    /// Seconds since the epoch.
    pub created: i64,
    /// Signs in through the identity provider (OIDC), with no password here.
    pub sso: bool,
}

pub fn list_users(conn: &Connection) -> Result<Vec<UserEntry>> {
    let mut st = conn.prepare("SELECT id, name, created, password = '!' FROM users ORDER BY name").map_err(db_err)?;
    st.query_map([], |r| Ok(UserEntry { id: r.get(0)?, name: r.get(1)?, created: r.get(2)?, sso: r.get(3)? })).map_err(db_err)?.collect::<std::result::Result<_, _>>().map_err(db_err)
}

pub fn user_count(conn: &Connection) -> Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).map_err(db_err)
}

/// The user and their password hash.
pub fn find_user(conn: &Connection, name: &str) -> Result<Option<(User, String)>> {
    conn.query_row("SELECT id, name, created, password FROM users WHERE name = ?1", params![name], |r| {
        Ok((User { id: r.get(0)?, name: r.get(1)?, created: r.get(2)? }, r.get(3)?))
    })
    .optional()
    .map_err(db_err)
}

// ---------------------------------------------------------------- sessions

/// A session ends after this long without a request…
pub const SESSION_IDLE: i64 = 12 * 3600;
/// …and after this long in any case.
pub const SESSION_MAX: i64 = 7 * 24 * 3600;

fn token_key(token: &str) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(token.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Start a session; returns the cookie value. Only its hash is stored.
pub fn create_session(conn: &Connection, user_id: i64) -> Result<String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("no randomness: {e}"))?;
    let token = hex(&raw);
    let now = now_secs();
    conn.execute("INSERT INTO sessions (token, user_id, created, seen) VALUES (?1, ?2, ?3, ?3)", params![token_key(&token), user_id, now]).map_err(db_err)?;
    Ok(token)
}

/// The user of a live session, refreshing its last-seen time.
pub fn session_user(conn: &Connection, token: &str) -> Result<Option<User>> {
    let key = token_key(token);
    let now = now_secs();
    let found = conn
        .query_row(
            "SELECT u.id, u.name, u.created, s.seen FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1 AND s.seen > ?2 AND s.created > ?3",
            params![key, now - SESSION_IDLE, now - SESSION_MAX],
            |r| Ok((User { id: r.get(0)?, name: r.get(1)?, created: r.get(2)? }, r.get::<_, i64>(3)?)),
        )
        .optional()
        .map_err(db_err)?;
    let Some((user, seen)) = found else { return Ok(None) };
    // One write a minute per session is plenty.
    if now - seen >= 60 {
        conn.execute("UPDATE sessions SET seen = ?1 WHERE token = ?2", params![now, key]).map_err(db_err)?;
    }
    Ok(Some(user))
}

pub fn delete_session(conn: &Connection, token: &str) -> Result<()> {
    conn.execute("DELETE FROM sessions WHERE token = ?1", params![token_key(token)]).map_err(db_err)?;
    Ok(())
}

pub fn prune_sessions(conn: &Connection) -> Result<usize> {
    let now = now_secs();
    conn.execute("DELETE FROM sessions WHERE seen <= ?1 OR created <= ?2", params![now - SESSION_IDLE, now - SESSION_MAX]).map_err(db_err)
}

// ---------------------------------------------------------------- events

/// Store a batch of events as the proxy wrote them.
/// Store events; with captured requests among them, only the newest
/// `max_captured` events keep theirs, so a flood of large attack bodies
/// cannot fill the disk.
pub fn insert_events(conn: &mut Connection, batch: &[(i64, Value)], max_captured: u64) -> Result<()> {
    let captures = batch.iter().any(|(_, e)| e.get("request").is_some_and(Value::is_object));
    let tx = conn.transaction().map_err(db_err)?;
    {
        let mut st = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO events (id, time, site, host, action, reason, score, client, method, path, target, detectors, findings, country, ja4, request)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )
            .map_err(db_err)?;
        for (time, e) in batch {
            let s = |k: &str| e.get(k).and_then(Value::as_str);
            let Some(id) = s("event_id") else { continue };
            let target = s("target").unwrap_or_default();
            let path = target.split('?').next().unwrap_or_default();
            let findings = e.get("findings").cloned().unwrap_or_else(|| Value::Array(vec![]));
            let mut detectors: Vec<&str> = findings.as_array().map(|a| a.iter().filter_map(|f| f.get("source").and_then(Value::as_str)).collect()).unwrap_or_default();
            detectors.sort_unstable();
            detectors.dedup();
            let detectors = if detectors.is_empty() { String::new() } else { format!(",{},", detectors.join(",")) };
            st.execute(params![
                id,
                time,
                s("site").unwrap_or_default(),
                s("host"),
                s("action").unwrap_or_default(),
                s("reason").unwrap_or_default(),
                e.get("score").and_then(Value::as_i64).unwrap_or_default(),
                s("client"),
                s("method").unwrap_or_default(),
                path,
                target,
                detectors,
                findings.to_string(),
                s("country"),
                s("ja4"),
                e.get("request").filter(|r| r.is_object()).map(Value::to_string),
            ])
            .map_err(db_err)?;
        }
    }
    if captures {
        tx.execute(
            "UPDATE events SET request = NULL WHERE request IS NOT NULL AND time <= (SELECT time FROM events WHERE request IS NOT NULL ORDER BY time DESC LIMIT 1 OFFSET ?1)",
            params![max_captured as i64],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)
}

/// Drop events older than `days` and beyond the newest `max`.
pub fn prune_events(conn: &Connection, days: u32, max: u64) -> Result<usize> {
    let cutoff = now_millis() - i64::from(days) * 86_400_000;
    let mut n = conn.execute("DELETE FROM events WHERE time < ?1", params![cutoff]).map_err(db_err)?;
    n += conn
        .execute("DELETE FROM events WHERE time <= (SELECT time FROM events ORDER BY time DESC LIMIT 1 OFFSET ?1)", params![max as i64])
        .map_err(db_err)?;
    Ok(n)
}

#[derive(Debug, Default, Clone, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventQuery {
    pub site: Option<String>,
    /// block, detect, pass or log.
    pub action: Option<String>,
    pub client: Option<String>,
    /// Two-letter country code of the client, such as `TR`.
    pub country: Option<String>,
    /// The client's TLS fingerprint (JA4), exactly.
    pub ja4: Option<String>,
    /// A detector name such as `sqli`.
    pub detector: Option<String>,
    /// Text found in the target, reason or event id.
    pub q: Option<String>,
    /// Only events at or after this time (ms since the epoch).
    pub since: Option<i64>,
    /// Cursor from the previous page: `<time>:<id>`.
    pub before: Option<String>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Event {
    pub id: String,
    /// Milliseconds since the epoch.
    pub time: i64,
    pub site: String,
    pub host: Option<String>,
    pub action: String,
    pub reason: String,
    pub score: i64,
    pub client: Option<String>,
    /// Two-letter country code, when a GeoIP database is configured.
    pub country: Option<String>,
    /// The JA4 fingerprint of the client's TLS hello; none over plain HTTP.
    pub ja4: Option<String>,
    pub method: String,
    pub target: String,
    pub detectors: Vec<String>,
    #[schema(value_type = Vec<Object>)]
    pub findings: Value,
    /// The whole request was kept (`capture` on the site).
    pub captured: bool,
    /// The request itself, on an event read on its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub request: Option<Value>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EventPage {
    pub events: Vec<Event>,
    /// Pass as `before` for the next page; absent on the last page.
    pub next: Option<String>,
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

fn row_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    let detectors: String = r.get(10)?;
    let findings: String = r.get(11)?;
    Ok(Event {
        id: r.get(0)?,
        time: r.get(1)?,
        site: r.get(2)?,
        host: r.get(3)?,
        action: r.get(4)?,
        reason: r.get(5)?,
        score: r.get(6)?,
        client: r.get(7)?,
        method: r.get(8)?,
        target: r.get(9)?,
        detectors: detectors.split(',').filter(|d| !d.is_empty()).map(str::to_string).collect(),
        findings: serde_json::from_str(&findings).unwrap_or(Value::Null),
        country: r.get(12)?,
        ja4: r.get(13)?,
        captured: r.get(14)?,
        // Only an event read on its own carries it.
        request: r.get::<_, Option<String>>(15).ok().flatten().and_then(|t| serde_json::from_str(&t).ok()),
    })
}

const EVENT_COLUMNS: &str = "id, time, site, host, action, reason, score, client, method, target, detectors, findings, country, ja4, request IS NOT NULL";

pub fn query_events(conn: &Connection, q: &EventQuery) -> Result<EventPage> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
    let mut sql = format!("SELECT {EVENT_COLUMNS} FROM events WHERE 1=1");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    let mut add = |clause: &str, v: rusqlite::types::Value| {
        args.push(v);
        sql.push_str(&clause.replace('?', &format!("?{}", args.len())));
    };
    if let Some(v) = q.site.as_deref().filter(|v| !v.is_empty()) {
        add(" AND site = ?", v.to_string().into());
    }
    if let Some(v) = q.action.as_deref().filter(|v| !v.is_empty()) {
        add(" AND action = ?", v.to_string().into());
    }
    if let Some(v) = q.client.as_deref().filter(|v| !v.is_empty()) {
        add(" AND client = ?", v.to_string().into());
    }
    if let Some(v) = q.ja4.as_deref().filter(|v| !v.is_empty()) {
        add(" AND ja4 = ?", v.to_string().into());
    }
    if let Some(v) = q.country.as_deref().filter(|v| !v.is_empty()) {
        add(" AND country = ?", v.to_ascii_uppercase().into());
    }
    if let Some(v) = q.detector.as_deref().filter(|v| !v.is_empty()) {
        add(" AND detectors LIKE ? ESCAPE '\\'", format!("%,{},%", like_escape(v)).into());
    }
    if let Some(v) = q.q.as_deref().filter(|v| !v.is_empty()) {
        let pat = format!("%{}%", like_escape(v));
        add(" AND (target LIKE ? ESCAPE '\\'", pat.clone().into());
        add(" OR reason LIKE ? ESCAPE '\\'", pat.into());
        // A pasted event id, perhaps with spaces around it or in capitals.
        add(" OR id = ?)", v.trim().to_ascii_lowercase().into());
    }
    if let Some(v) = q.since {
        add(" AND time >= ?", v.into());
    }
    if let Some((t, id)) = q.before.as_deref().and_then(|c| c.split_once(':')) {
        let t: i64 = t.parse().map_err(|_| "bad cursor".to_string())?;
        add(" AND (time < ?", t.into());
        add(" OR (time = ?", t.into());
        add(" AND id < ?))", id.to_string().into());
    }
    sql.push_str(&format!(" ORDER BY time DESC, id DESC LIMIT {}", limit + 1));
    let mut st = conn.prepare(&sql).map_err(db_err)?;
    let mut events: Vec<Event> = st.query_map(rusqlite::params_from_iter(args), row_event).map_err(db_err)?.collect::<std::result::Result<_, _>>().map_err(db_err)?;
    let next = if events.len() > limit {
        events.truncate(limit);
        events.last().map(|e| format!("{}:{}", e.time, e.id))
    } else {
        None
    };
    Ok(EventPage { events, next })
}

pub fn get_event(conn: &Connection, id: &str) -> Result<Option<Event>> {
    conn.query_row(&format!("SELECT {EVENT_COLUMNS}, request FROM events WHERE id = ?1"), params![id], row_event).optional().map_err(db_err)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Bucket {
    /// Start of the hour, seconds since the epoch.
    pub at: i64,
    pub block: i64,
    pub detect: i64,
    pub log: i64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Top {
    pub key: String,
    pub count: i64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EventStats {
    /// Hourly counts, oldest first, every hour present.
    pub hourly: Vec<Bucket>,
    pub detectors: Vec<Top>,
    pub sites: Vec<Top>,
    pub clients: Vec<Top>,
    /// By two-letter country code; empty without a GeoIP database.
    pub countries: Vec<Top>,
    pub paths: Vec<Top>,
    pub total: i64,
}

/// Counts over the last `hours`, for attacks (block and detect).
pub fn event_stats(conn: &Connection, hours: i64) -> Result<EventStats> {
    let now_hour = now_secs() / 3600;
    let first = now_hour - hours + 1;
    let since = first * 3_600_000;
    let mut hourly: Vec<Bucket> = (first..=now_hour).map(|h| Bucket { at: h * 3600, block: 0, detect: 0, log: 0 }).collect();
    let mut st = conn.prepare_cached("SELECT time / 3600000 AS h, action, COUNT(*) FROM events WHERE time >= ?1 GROUP BY h, action").map_err(db_err)?;
    let rows = st.query_map(params![since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))).map_err(db_err)?;
    for row in rows {
        let (h, action, n) = row.map_err(db_err)?;
        if let Some(b) = hourly.get_mut((h - first) as usize) {
            match action.as_str() {
                "block" => b.block += n,
                "detect" => b.detect += n,
                "log" => b.log += n,
                _ => {}
            }
        }
    }
    let top = |sql: &str| -> Result<Vec<Top>> {
        let mut st = conn.prepare_cached(sql).map_err(db_err)?;
        st.query_map(params![since], |r| Ok(Top { key: r.get::<_, Option<String>>(0)?.unwrap_or_default(), count: r.get(1)? }))
            .map_err(db_err)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db_err)
    };
    const ATTACKS: &str = "action IN ('block', 'detect')";
    Ok(EventStats {
        hourly,
        detectors: top(&format!(
            "SELECT json_extract(f.value, '$.source') AS d, COUNT(DISTINCT e.id) AS n FROM events e, json_each(e.findings) f
             WHERE e.time >= ?1 AND e.{ATTACKS} GROUP BY d ORDER BY n DESC, d LIMIT 10"
        ))?,
        sites: top(&format!("SELECT site, COUNT(*) AS n FROM events WHERE time >= ?1 AND {ATTACKS} GROUP BY site ORDER BY n DESC, site LIMIT 10"))?,
        clients: top(&format!("SELECT client, COUNT(*) AS n FROM events WHERE time >= ?1 AND {ATTACKS} AND client IS NOT NULL GROUP BY client ORDER BY n DESC, client LIMIT 10"))?,
        countries: top(&format!("SELECT country, COUNT(*) AS n FROM events WHERE time >= ?1 AND {ATTACKS} AND country IS NOT NULL GROUP BY country ORDER BY n DESC, country LIMIT 10"))?,
        paths: top(&format!("SELECT path, COUNT(*) AS n FROM events WHERE time >= ?1 AND {ATTACKS} GROUP BY path ORDER BY n DESC, path LIMIT 10"))?,
        total: conn.query_row(&format!("SELECT COUNT(*) FROM events WHERE time >= ?1 AND {ATTACKS}"), params![since], |r| r.get(0)).map_err(db_err)?,
    })
}

// ---------------------------------------------------------------- history and audit

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HistoryEntry {
    pub id: i64,
    pub time: i64,
    pub user: String,
    pub note: String,
}

pub fn save_history(conn: &Connection, user: &str, note: &str, previous_text: &str) -> Result<()> {
    conn.execute("INSERT INTO config_history (time, user, note, text) VALUES (?1, ?2, ?3, ?4)", params![now_secs(), user, note, previous_text]).map_err(db_err)?;
    // Keep the last 200 versions.
    conn.execute("DELETE FROM config_history WHERE id <= (SELECT id FROM config_history ORDER BY id DESC LIMIT 1 OFFSET 200)", []).map_err(db_err)?;
    Ok(())
}

pub fn list_history(conn: &Connection) -> Result<Vec<HistoryEntry>> {
    let mut st = conn.prepare("SELECT id, time, user, note FROM config_history ORDER BY id DESC LIMIT 200").map_err(db_err)?;
    st.query_map([], |r| Ok(HistoryEntry { id: r.get(0)?, time: r.get(1)?, user: r.get(2)?, note: r.get(3)? }))
        .map_err(db_err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(db_err)
}

pub fn history_text(conn: &Connection, id: i64) -> Result<Option<String>> {
    conn.query_row("SELECT text FROM config_history WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(db_err)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditEntry {
    pub id: i64,
    pub time: i64,
    pub user: String,
    pub client: Option<String>,
    pub action: String,
    pub detail: String,
}

pub fn audit(conn: &Connection, user: &str, client: Option<&str>, action: &str, detail: &str) -> Result<()> {
    conn.execute("INSERT INTO audit (time, user, client, action, detail) VALUES (?1, ?2, ?3, ?4, ?5)", params![now_secs(), user, client, action, detail]).map_err(db_err)?;
    Ok(())
}

/// The newest entries, or with `before` those older than that entry.
pub fn list_audit(conn: &Connection, limit: u32, before: Option<i64>) -> Result<Vec<AuditEntry>> {
    let mut st = conn.prepare("SELECT id, time, user, client, action, detail FROM audit WHERE id < ?2 ORDER BY id DESC LIMIT ?1").map_err(db_err)?;
    st.query_map(params![limit.clamp(1, 500), before.unwrap_or(i64::MAX)], |r| Ok(AuditEntry { id: r.get(0)?, time: r.get(1)?, user: r.get(2)?, client: r.get(3)?, action: r.get(4)?, detail: r.get(5)? }))
        .map_err(db_err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(db_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn memory() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        create_schema(&conn).unwrap();
        create_schema(&conn).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn
    }

    #[test]
    fn users_and_sessions() {
        let conn = memory();
        assert!(add_user(&conn, "admin", "short").is_err());
        assert!(add_user(&conn, "bad name", "long enough password").is_err());
        add_user(&conn, "admin", "long enough password").unwrap();
        assert!(add_user(&conn, "admin", "long enough password").unwrap_err().contains("exists"));
        let (user, hash) = find_user(&conn, "admin").unwrap().unwrap();
        assert!(verify_password(&hash, "long enough password"));
        assert!(!verify_password(&hash, "wrong password!!"));
        assert!(!verify_password(dummy_hash(), "long enough password"));

        let token = create_session(&conn, user.id).unwrap();
        assert_eq!(session_user(&conn, &token).unwrap().unwrap().name, "admin");
        assert!(session_user(&conn, "nope").unwrap().is_none());
        // A new password ends every session.
        set_password(&conn, "admin", "another long password").unwrap();
        assert!(session_user(&conn, &token).unwrap().is_none());
        let token = create_session(&conn, user.id).unwrap();
        delete_session(&conn, &token).unwrap();
        assert!(session_user(&conn, &token).unwrap().is_none());
        // Expired sessions do not count and are pruned.
        let token = create_session(&conn, user.id).unwrap();
        conn.execute("UPDATE sessions SET seen = seen - ?1", params![SESSION_IDLE + 1]).unwrap();
        assert!(session_user(&conn, &token).unwrap().is_none());
        assert_eq!(prune_sessions(&conn).unwrap(), 1);
        delete_user(&conn, "admin").unwrap();
        assert_eq!(user_count(&conn).unwrap(), 0);
    }

    fn event(id: &str, action: &str, detectors: &[&str]) -> Value {
        let findings: Vec<Value> = detectors.iter().map(|d| json!({"source": d, "category": d, "severity": 5})).collect();
        json!({"event_id": id, "site": "a.example", "host": "a.example", "action": action, "reason": "attack detected",
               "score": 5, "client": "192.0.2.1", "method": "GET", "target": format!("/x?id={id}"), "findings": findings})
    }

    #[test]
    fn events_filter_page_and_count() {
        let mut conn = memory();
        let now = now_millis();
        let batch: Vec<(i64, Value)> = (0..5)
            .map(|i| (now - i, event(&format!("e{i}"), if i % 2 == 0 { "block" } else { "detect" }, if i == 0 { &["sqli", "xss"] } else { &["sqli"] })))
            .collect();
        insert_events(&mut conn, &batch, 10).unwrap();
        // Inserting the same event again is harmless.
        insert_events(&mut conn, &batch[..1], 10).unwrap();

        let page = query_events(&conn, &EventQuery { limit: Some(2), ..Default::default() }).unwrap();
        assert_eq!(page.events.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["e0", "e1"]);
        let next = query_events(&conn, &EventQuery { limit: Some(2), before: page.next, ..Default::default() }).unwrap();
        assert_eq!(next.events[0].id, "e2");
        assert_eq!(query_events(&conn, &EventQuery { action: Some("block".into()), ..Default::default() }).unwrap().events.len(), 3);
        assert_eq!(query_events(&conn, &EventQuery { detector: Some("xss".into()), ..Default::default() }).unwrap().events.len(), 1);
        assert_eq!(query_events(&conn, &EventQuery { q: Some("id=e3".into()), ..Default::default() }).unwrap().events.len(), 1);
        // LIKE wildcards in the search are taken literally.
        assert_eq!(query_events(&conn, &EventQuery { q: Some("%".into()), ..Default::default() }).unwrap().events.len(), 0);
        let e = get_event(&conn, "e0").unwrap().unwrap();
        assert_eq!(e.detectors, ["sqli", "xss"]);
        assert_eq!(e.findings.as_array().unwrap().len(), 2);

        let stats = event_stats(&conn, 24).unwrap();
        assert_eq!(stats.hourly.len(), 24);
        assert_eq!(stats.total, 5);
        assert_eq!(stats.hourly.last().unwrap().block + stats.hourly.last().unwrap().detect, 5);
        assert_eq!((stats.detectors[0].key.as_str(), stats.detectors[0].count), ("sqli", 5));
        assert_eq!(stats.paths[0].key, "/x");
        assert!(stats.countries.is_empty() && e.country.is_none(), "no GeoIP database: no countries");

        // With a TLS fingerprint: kept, and searched by.
        let mut printed = event("ja4e", "block", &["sqli"]);
        printed["ja4"] = json!("t13d1516h2_8daaf6152771_e5627efa2ab1");
        insert_events(&mut conn, &[(now, printed)], 10).unwrap();
        assert_eq!(get_event(&conn, "ja4e").unwrap().unwrap().ja4.as_deref(), Some("t13d1516h2_8daaf6152771_e5627efa2ab1"));
        let by_ja4 = query_events(&conn, &EventQuery { ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()), ..Default::default() }).unwrap();
        assert_eq!(by_ja4.events.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["ja4e"]);
        assert!(e.ja4.is_none());
        conn.execute("DELETE FROM events WHERE id = 'ja4e'", []).unwrap();

        // With the whole request: flagged in lists, given on its own.
        let mut kept = event("cap", "block", &["sqli"]);
        kept["request"] = json!({"method": "POST", "target": "/x", "headers": [["host", "a"]], "body": "id=1'"});
        insert_events(&mut conn, &[(now, kept)], 10).unwrap();
        let listed = query_events(&conn, &EventQuery { q: Some("cap".into()), ..Default::default() }).unwrap();
        assert!(listed.events[0].captured && listed.events[0].request.is_none());
        assert_eq!(get_event(&conn, "cap").unwrap().unwrap().request.unwrap()["body"], "id=1'");
        assert!(!e.captured && get_event(&conn, "e0").unwrap().unwrap().request.is_none());
        conn.execute("DELETE FROM events WHERE id = 'cap'", []).unwrap();

        // Only the newest keep their request; the events themselves stay.
        let flood: Vec<(i64, Value)> = (0..5)
            .map(|i| {
                let mut e = event(&format!("f{i}"), "block", &["xss"]);
                e["request"] = json!({"body": "x".repeat(100)});
                (now - 100 + i, e)
            })
            .collect();
        insert_events(&mut conn, &flood, 2).unwrap();
        let kept: Vec<bool> = (0..5).map(|i| get_event(&conn, &format!("f{i}")).unwrap().unwrap().captured).collect();
        assert_eq!(kept, [false, false, false, true, true]);
        conn.execute("DELETE FROM events WHERE id LIKE 'f%'", []).unwrap();

        // With a country (and an older database brought up to date).
        let mut located = event("geo1", "block", &["sqli"]);
        located["country"] = json!("TR");
        insert_events(&mut conn, &[(now, located)], 10).unwrap();
        assert_eq!(get_event(&conn, "geo1").unwrap().unwrap().country.as_deref(), Some("TR"));
        assert_eq!(query_events(&conn, &EventQuery { country: Some("tr".into()), ..Default::default() }).unwrap().events.len(), 1);
        let stats = event_stats(&conn, 24).unwrap();
        assert_eq!((stats.countries[0].key.as_str(), stats.countries[0].count), ("TR", 1));
        conn.execute("DELETE FROM events WHERE id = 'geo1'", []).unwrap();

        assert_eq!(prune_events(&conn, 30, 3).unwrap(), 2);
        assert_eq!(query_events(&conn, &EventQuery::default()).unwrap().events.len(), 3);
    }

    #[test]
    fn history_keeps_previous_texts() {
        let conn = memory();
        save_history(&conn, "admin", "edit site", "old text").unwrap();
        let h = list_history(&conn).unwrap();
        assert_eq!(h[0].note, "edit site");
        assert_eq!(history_text(&conn, h[0].id).unwrap().unwrap(), "old text");
        audit(&conn, "admin", Some("127.0.0.1"), "login", "").unwrap();
        let all = list_audit(&conn, 10, None).unwrap();
        assert_eq!(all[0].action, "login");
        assert!(list_audit(&conn, 10, Some(all[all.len() - 1].id)).unwrap().is_empty());
        assert_eq!(list_audit(&conn, 10, Some(all[0].id)).unwrap().len(), all.len() - 1);
    }
}
