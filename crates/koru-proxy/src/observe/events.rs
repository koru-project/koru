//! Where events go: one JSON object per line, to a file or to the log.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// The destination for event lines: a file or the process log, and
/// syslog too when it is set up.
#[derive(Default)]
pub struct EventSink {
    file: Option<Mutex<File>>,
    /// Without a file: to the process log, or (`false`) nowhere but syslog.
    to_log: bool,
    syslog: Option<(std::sync::Arc<crate::observe::syslog::Sender>, crate::observe::syslog::Kind)>,
}

impl std::fmt::Debug for EventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSink").field("file", &self.file.is_some()).field("syslog", &self.syslog.is_some()).finish()
    }
}

impl EventSink {
    /// Append to `path`, creating it if needed. Opening again after the file
    /// was renamed starts a new one, which is what log rotation needs.
    pub fn open(path: &str) -> Result<Self, String> {
        let file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("cannot open event log {path}: {e}"))?;
        Ok(Self { file: Some(Mutex::new(file)), to_log: false, syslog: None })
    }

    /// Without a file, events go to the process log under `koru::event`.
    pub fn to_log() -> Self {
        Self { to_log: true, ..Self::default() }
    }

    /// Nowhere but syslog (set with [`EventSink::with_syslog`]).
    pub fn nowhere() -> Self {
        Self::default()
    }

    /// Send each line to syslog as well, as `kind`.
    pub fn with_syslog(mut self, sender: Option<std::sync::Arc<crate::observe::syslog::Sender>>, kind: crate::observe::syslog::Kind) -> Self {
        self.syslog = sender.filter(|s| s.settings.send.contains(&kind)).map(|s| (s, kind));
        self
    }

    /// Whether lines go anywhere.
    pub fn is_open(&self) -> bool {
        self.file.is_some() || self.to_log || self.syslog.is_some()
    }

    pub fn write(&self, mut event: serde_json::Value) {
        stamp(&mut event);
        if let Some((sender, kind)) = &self.syslog {
            // Warning for what refused or failed, notice for the other
            // events, informational for the access log.
            let severity = match kind {
                crate::observe::syslog::Kind::Access => 6,
                crate::observe::syslog::Kind::Events => match event.get("action").and_then(|a| a.as_str()) {
                    Some("block" | "ban" | "tls-failed") => 4,
                    _ => 5,
                },
            };
            // A captured request is too large for syslog (and holds what
            // the site's own log is for): it is sent without it.
            match event.get("request") {
                Some(_) => {
                    let mut short = event.clone();
                    if let Some(map) = short.as_object_mut() {
                        map.remove("request");
                        map.insert("request_captured".into(), true.into());
                    }
                    sender.send(*kind, severity, short.to_string());
                }
                None => sender.send(*kind, severity, event.to_string()),
            }
        }
        let Some(file) = &self.file else {
            if self.to_log {
                log::warn!(target: "koru::event", "{event}");
            }
            return;
        };
        let mut line = event.to_string();
        line.push('\n');
        let mut file = file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // One write call per line keeps lines whole when several processes append.
        if let Err(e) = file.write_all(line.as_bytes()) {
            log::error!("event log: {e}; event was {}", line.trim_end());
        }
    }
}

/// Give an event its `time`, unless it has one.
pub fn stamp(event: &mut serde_json::Value) {
    if let Some(map) = event.as_object_mut()
        && !map.contains_key("time")
    {
        map.insert("time".into(), rfc3339(SystemTime::now()).into());
    }
}

/// UTC time as `2026-11-23T09:30:25.123Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let since = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3_600, rem % 3_600 / 60, rem % 60, since.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_millis(951_782_400_123)), "2000-02-29T00:00:00.123Z");
        assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_secs(1_795_426_225)), "2026-11-23T09:30:25.000Z");
        assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_secs(1_735_689_599)), "2024-12-31T23:59:59.000Z");
    }

    #[test]
    fn writes_lines_to_a_file() {
        let path = std::env::temp_dir().join(format!("koru-events-{}.jsonl", std::process::id()));
        let sink = EventSink::open(path.to_str().unwrap()).unwrap();
        sink.write(serde_json::json!({"action": "block"}));
        sink.write(serde_json::json!({"action": "pass"}));
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["action"], "block");
        assert!(lines[1]["time"].as_str().unwrap().ends_with('Z'));
    }
}
