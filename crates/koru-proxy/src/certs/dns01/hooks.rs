//! Publishing through something of yours: a command (`dns = "exec"`) or
//! an HTTP endpoint (`dns = "httpreq"`). Both follow lego's providers of
//! those names, so that scripts and services written for lego (and,
//! wrapped, acme.sh's DNS hooks) work as they are.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use super::{Api, Backend, Record, fqdn};

/// How long a command or an endpoint may take.
const HOOK_TIMEOUT: Duration = Duration::from_secs(120);

/// Run `command present|cleanup <fqdn.> <value>` and wait for it.
async fn exec(command: &[String], action: &'static str, name: &str, value: &str) -> Result<(), String> {
    let Some((program, args)) = command.split_first() else { return Err("dns_exec names no command".into()) };
    let shown = command.join(" ");
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .args([action, &fqdn(name), value])
        .env("KORU_DNS_ACTION", action)
        .env("KORU_DNS_FQDN", fqdn(name))
        .env("KORU_DNS_VALUE", value)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().map_err(|e| format!("dns_exec `{shown}`: {e}"))?;
        let deadline = std::time::Instant::now() + HOOK_TIMEOUT;
        loop {
            match child.try_wait().map_err(|e| format!("dns_exec `{shown}`: {e}"))? {
                Some(status) if status.success() => return Ok(()),
                Some(status) => {
                    let mut err = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
                    }
                    let tail: String = err.trim().chars().rev().take(300).collect::<String>().chars().rev().collect();
                    return Err(format!("dns_exec `{shown} {action}` ended with {status}{}", if tail.is_empty() { String::new() } else { format!(": {tail}") }));
                }
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("dns_exec `{shown} {action}` did not finish in {}s", HOOK_TIMEOUT.as_secs()));
                }
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?
}


/// `dns = "exec"`.
pub struct Exec {
    pub command: Vec<String>,
}

#[async_trait]
impl Backend for Exec {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        exec(&self.command, "present", name, value).await?;
        Ok(Record::new(name, value))
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        exec(&self.command, "cleanup", &record.name, &record.value).await
    }
}

/// `dns = "httpreq"`: `POST <url>/present` and `/cleanup`.
pub struct HttpReq {
    pub url: String,
    pub auth_file: Option<PathBuf>,
    pub api: Api,
}

impl HttpReq {
    async fn call(&self, action: &str, name: &str, value: &str) -> Result<(), String> {
        let mut headers = vec![("Content-Type", "application/json".to_string())];
        if let Some(file) = &self.auth_file {
            use base64::Engine;
            let auth = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            headers.push(("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(auth.trim()))));
        }
        let body = bytes::Bytes::from(json!({ "fqdn": fqdn(name), "value": value }).to_string());
        let target = format!("{}/{action}", self.url.trim_end_matches('/'));
        let reply = self.api.client.send("POST", &target, &headers, Some(body), HOOK_TIMEOUT).await.map_err(|e| format!("dns_httpreq {target}: {e}"))?;
        if reply.status >= 300 {
            return Err(format!("dns_httpreq {target}: status {}", reply.status));
        }
        Ok(())
    }
}

#[async_trait]
impl Backend for HttpReq {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        self.call("present", name, value).await?;
        Ok(Record::new(name, value))
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        self.call("cleanup", &record.name, &record.value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_command_is_told_what_to_do() {
        let dir = std::env::temp_dir().join(format!("koru-dns-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (script, log) = (dir.join("hook.sh"), dir.join("log"));
        std::fs::write(&script, format!("#!/bin/sh\necho \"$1 $2 $3 env=$KORU_DNS_ACTION extra=$EXTRA\" >> {}\n[ \"$3\" = bad ] && {{ echo 'provider said no' >&2; exit 3; }}\nexit 0\n", log.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = vec![script.display().to_string()];
        exec(&command, "present", "_acme-challenge.example.com", "abc").await.unwrap();
        exec(&command, "cleanup", "_acme-challenge.example.com.", "abc").await.unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "present _acme-challenge.example.com. abc env=present extra=\ncleanup _acme-challenge.example.com. abc env=cleanup extra=\n");
        // A failure carries the command's own words.
        let err = exec(&command, "present", "_acme-challenge.example.com", "bad").await.unwrap_err();
        assert!(err.contains("exit status: 3") && err.contains("provider said no"), "{err}");
        assert!(exec(&["/nonexistent/koru-hook".to_string()], "present", "a.example", "v").await.unwrap_err().contains("dns_exec"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
