//! Copies of a certificate for other services: a mail server or a TURN
//! relay that cannot read koru's store, or expects the names certbot uses.
//!
//! `[[server.acme.certificate]] export = { dir, owner, mode }` keeps
//! `fullchain.pem` and `privkey.pem` in `dir`, the same as the stored
//! certificate. Each file is written beside its place and renamed into
//! it, the key first, so a reader never sees half a file, nor a new
//! certificate with an old key for longer than the moment between the two
//! renames.
//!
//! Until koru holds a certificate of its own for the names, what is in
//! `dir` is left alone: files another ACME client put there keep serving
//! while koru gets its first one.

use std::path::{Path, PathBuf};

use serde::Deserialize;

pub const CHAIN_FILE: &str = "fullchain.pem";
pub const KEY_FILE: &str = "privkey.pem";

/// `export = { … }` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawExport {
    dir: String,
    /// `user:group`, as names or numbers.
    owner: Option<String>,
    /// Octal, such as "0640"; "0600" unless set.
    mode: Option<String>,
}

/// Where a certificate is copied to, and for whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub dir: PathBuf,
    /// User and group ids the files are given to; koru's own unless set.
    pub owner: Option<(u32, u32)>,
    pub mode: u32,
}

/// The number of the user or group `name` in a file like /etc/passwd; a
/// number is itself.
fn id_of(name: &str, file: &str, what: &str) -> Result<u32, String> {
    if let Ok(id) = name.parse() {
        return Ok(id);
    }
    let found = std::fs::read_to_string(file).ok().and_then(|text| {
        text.lines().find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some(name)).then(|| fields.nth(1).and_then(|id| id.parse().ok())).flatten()
        })
    });
    found.ok_or_else(|| format!("{what} {name:?} is not in {file}; give its number"))
}

impl RawExport {
    pub fn parse(&self) -> Result<Export, String> {
        if !self.dir.starts_with('/') {
            return Err(format!("export.dir {:?} must be an absolute path", self.dir));
        }
        let owner = match self.owner.as_deref().map(|o| o.split_once(':')) {
            None => None,
            Some(Some((user, group))) => Some((id_of(user, "/etc/passwd", "user")?, id_of(group, "/etc/group", "group")?)),
            Some(None) => return Err("export.owner must be user:group, as names or numbers (\"65532:65532\")".into()),
        };
        let mode = match &self.mode {
            None => 0o600,
            Some(m) => {
                let n = u32::from_str_radix(m.trim_start_matches("0o"), 8).map_err(|_| format!("export.mode {m:?} must be octal, such as \"0640\""))?;
                if n & !0o777 != 0 || n & 0o400 != 0o400 || n & 0o111 != 0 {
                    return Err(format!("export.mode {m:?}: the owner must be able to read, and nothing is executable (0400, 0600, 0640, 0644)"));
                }
                n
            }
        };
        Ok(Export { dir: self.dir.trim_end_matches('/').into(), owner, mode })
    }
}

impl Export {
    /// One file, whole or not at all, already with its owner and mode
    /// when it appears under its name.
    fn put(&self, name: &str, contents: &[u8]) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let (path, tmp) = (self.dir.join(name), self.dir.join(format!(".{name}.koru-tmp")));
        let at = |what: &str, e: std::io::Error| format!("{}: {what}: {e}", path.display());
        let written = (|| {
            // Left over from a write that was cut short: not ours to trust.
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| at("cannot be written", e))?;
            f.write_all(contents).and_then(|()| f.sync_all()).map_err(|e| at("cannot be written", e))?;
            // The owner first, then the mode that lets a group read: never
            // readable by anyone it was not meant for.
            if let Some((uid, gid)) = self.owner {
                std::os::unix::fs::chown(&tmp, Some(uid), Some(gid)).map_err(|e| at(&format!("cannot be given to {uid}:{gid} (koru must run as that user, as root, or with CAP_CHOWN)"), e))?;
            }
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(self.mode)).map_err(|e| at("mode", e))?;
            std::fs::rename(&tmp, &path).map_err(|e| at("cannot be put in place", e))
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }

    /// Make the copies the same as the stored certificate. True when
    /// something was written; false when they were the same already, or
    /// koru has no certificate yet (what is there is then left alone).
    pub fn sync(&self, cert: &Path, key: &Path) -> Result<bool, String> {
        let (Ok(chain), Ok(private)) = (std::fs::read(cert), std::fs::read(key)) else { return Ok(false) };
        let same = |name: &str, contents: &[u8]| std::fs::read(self.dir.join(name)).is_ok_and(|there| there == contents);
        if same(CHAIN_FILE, &chain) && same(KEY_FILE, &private) {
            return Ok(false);
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        // Key first: a certificate without its key would be picked up as broken.
        self.put(KEY_FILE, &private)?;
        self.put(CHAIN_FILE, &chain)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn parse(text: &str) -> Result<Export, String> {
        toml::from_str::<RawExport>(text).map_err(|e| e.to_string())?.parse()
    }

    #[test]
    fn settings() {
        let e = parse("dir = '/certs/'\nowner = '65532:65532'\nmode = '0640'").unwrap();
        assert_eq!(e, Export { dir: "/certs".into(), owner: Some((65532, 65532)), mode: 0o640 });
        assert_eq!(parse("dir = '/certs'").unwrap(), Export { dir: "/certs".into(), owner: None, mode: 0o600 });
        // Names are looked up; root is in every /etc/passwd and /etc/group.
        assert_eq!(parse("dir = '/c'\nowner = 'root:root'").unwrap().owner, Some((0, 0)));
        assert!(parse("dir = 'certs'").unwrap_err().contains("absolute"));
        assert!(parse("dir = '/c'\nowner = '65532'").unwrap_err().contains("user:group"));
        assert!(parse("dir = '/c'\nowner = 'no-such-user-koru:0'").unwrap_err().contains("/etc/passwd"));
        assert!(parse("dir = '/c'\nmode = '0755'").unwrap_err().contains("executable"));
        assert!(parse("dir = '/c'\nmode = '0200'").unwrap_err().contains("read"));
        assert!(parse("dir = '/c'\npath = '/x'").is_err());
    }

    #[test]
    fn copies_follow_the_store() {
        let root = std::env::temp_dir().join(format!("koru-export-{}", std::process::id()));
        let (store, out) = (root.join("store"), root.join("out"));
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let (cert, key) = (store.join("a.crt"), store.join("a.key"));
        let export = Export { dir: out.clone(), owner: None, mode: 0o640 };
        let read = |name: &str| std::fs::read_to_string(out.join(name)).unwrap();
        // Another client's files, and no certificate of koru's yet: left alone.
        std::fs::write(out.join(CHAIN_FILE), "certbot chain").unwrap();
        std::fs::write(out.join(KEY_FILE), "certbot key").unwrap();
        assert_eq!(export.sync(&cert, &key), Ok(false));
        std::fs::write(&key, "key 1").unwrap();
        assert_eq!(export.sync(&cert, &key), Ok(false), "a key without its certificate is no certificate");
        assert_eq!(read(CHAIN_FILE), "certbot chain");
        // Koru's first certificate replaces them.
        std::fs::write(&cert, "chain 1").unwrap();
        assert_eq!(export.sync(&cert, &key), Ok(true));
        assert_eq!((read(CHAIN_FILE), read(KEY_FILE)), ("chain 1".into(), "key 1".into()));
        assert_eq!(std::fs::metadata(out.join(KEY_FILE)).unwrap().permissions().mode() & 0o777, 0o640);
        // Nothing new: nothing written (a watcher of the directory is not woken).
        let before = std::fs::metadata(out.join(CHAIN_FILE)).unwrap().ino();
        assert_eq!(export.sync(&cert, &key), Ok(false));
        assert_eq!(std::fs::metadata(out.join(CHAIN_FILE)).unwrap().ino(), before);
        // A renewal: both again, and nothing temporary left behind.
        std::fs::write(&cert, "chain 2").unwrap();
        std::fs::write(&key, "key 2").unwrap();
        assert_eq!(export.sync(&cert, &key), Ok(true));
        assert_eq!((read(CHAIN_FILE), read(KEY_FILE)), ("chain 2".into(), "key 2".into()));
        let mut names: Vec<String> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, [CHAIN_FILE, KEY_FILE]);
        // A directory that is not there is made; one that cannot be is said.
        let deeper = Export { dir: out.join("a/b"), owner: None, mode: 0o600 };
        assert_eq!(deeper.sync(&cert, &key), Ok(true));
        std::fs::write(root.join("file"), "").unwrap();
        assert!(Export { dir: root.join("file/x"), owner: None, mode: 0o600 }.sync(&cert, &key).is_err());
        // An owner koru cannot give files to (unless the tests run as root).
        if rustix::process::geteuid().as_raw() != 0 {
            std::fs::write(&cert, "chain 3").unwrap();
            let err = Export { dir: out.clone(), owner: Some((0, 0)), mode: 0o600 }.sync(&cert, &key).unwrap_err();
            assert!(err.contains("cannot be given to 0:0"), "{err}");
            assert_eq!(read(KEY_FILE), "key 2", "what was there stays");
            assert!(!out.join(format!(".{KEY_FILE}.koru-tmp")).exists());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
