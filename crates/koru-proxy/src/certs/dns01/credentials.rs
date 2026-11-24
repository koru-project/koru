//! Where a DNS provider's secrets come from.
//!
//! Each secret has a name, the one lego uses for it (`AWS_ACCESS_KEY_ID`,
//! `OVH_CONSUMER_KEY`, …). It is looked for in `dns_credentials_file`, a
//! file of `NAME=value` lines, and then in the environment. A provider
//! that needs one token only can have it alone in `dns_token_file`.
//!
//! Files are read at each use, so a secret can be replaced without a
//! restart.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Credentials {
    /// `NAME=value` lines; `#` starts a comment.
    pub file: Option<PathBuf>,
    /// One token and nothing else.
    pub token_file: Option<PathBuf>,
}

impl Credentials {
    fn in_file(&self, name: &str) -> Result<Option<String>, String> {
        let Some(file) = &self.file else { return Ok(None) };
        let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        Ok(parse(&text).into_iter().find(|(n, _)| n == name).map(|(_, v)| v))
    }

    /// The secret called `name`, if it is given anywhere.
    pub fn find(&self, name: &str) -> Result<Option<String>, String> {
        if let Some(value) = self.in_file(name)? {
            return Ok(Some(value));
        }
        Ok(std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
    }

    /// The secret called `name`; an error that says where to put it otherwise.
    pub fn get(&self, name: &str) -> Result<String, String> {
        self.find(name)?.ok_or_else(|| format!("{name} is not set: put `{name}=…` in the file named by dns_credentials_file in [server.acme], or in the environment"))
    }

    /// A provider's one token: `dns_token_file`, else the first of `names` that is set.
    pub fn token(&self, names: &[String]) -> Result<String, String> {
        let token = match &self.token_file {
            Some(file) => std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?.trim().to_string(),
            None => {
                let mut found = None;
                for name in names {
                    found = self.find(name)?;
                    if found.is_some() {
                        break;
                    }
                }
                found.ok_or_else(|| format!("no API token: set dns_token_file in [server.acme], or {} in the environment", names.first().map_or("the provider's variable", String::as_str)))?
            }
        };
        if token.is_empty() || token.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err("the API token is empty or not a token".into());
        }
        Ok(token)
    }
}

/// The `NAME=value` lines of a credentials file. Quotes around a value are
/// taken off; `export ` in front of a name is allowed, so that a file for
/// the shell works too.
fn parse(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("export ").unwrap_or(line).split_once('='))
        .map(|(name, value)| {
            let value = value.trim();
            let unquoted = [('"', '"'), ('\'', '\'')].iter().find_map(|(a, b)| value.strip_prefix(*a)?.strip_suffix(*b)).unwrap_or(value);
            (name.trim().to_string(), unquoted.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_of_names_and_values() {
        let pairs = parse("# AWS\nAWS_ACCESS_KEY_ID=AKIA1\nexport AWS_SECRET_ACCESS_KEY = \"a=b/c\"\n\nQUOTED='x y'\nnot a pair\n");
        assert_eq!(pairs, [("AWS_ACCESS_KEY_ID".to_string(), "AKIA1".to_string()), ("AWS_SECRET_ACCESS_KEY".into(), "a=b/c".into()), ("QUOTED".into(), "x y".into())]);
    }

    #[test]
    fn where_secrets_are_looked_for() {
        let dir = std::env::temp_dir().join(format!("koru-dns-cred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, token) = (dir.join("creds"), dir.join("token"));
        std::fs::write(&file, "KORU_TEST_DNS_A=from-file\n").unwrap();
        let c = Credentials { file: Some(file.clone()), token_file: None };
        assert_eq!(c.get("KORU_TEST_DNS_A").unwrap(), "from-file");
        assert!(c.get("KORU_TEST_DNS_MISSING").unwrap_err().contains("dns_credentials_file"));
        // One token: its own file first, else the first name that is set.
        assert_eq!(c.token(&["KORU_TEST_DNS_MISSING".into(), "KORU_TEST_DNS_A".into()]).unwrap(), "from-file");
        std::fs::write(&token, "  abc123_-\n").unwrap();
        let with_token = Credentials { file: Some(file.clone()), token_file: Some(token.clone()) };
        assert_eq!(with_token.token(&["KORU_TEST_DNS_A".into()]).unwrap(), "abc123_-");
        std::fs::write(&token, "two words").unwrap();
        assert!(with_token.token(&[]).unwrap_err().contains("not a token"));
        assert!(Credentials::default().token(&["KORU_TEST_DNS_MISSING".into()]).unwrap_err().contains("KORU_TEST_DNS_MISSING"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(c.get("KORU_TEST_DNS_A").unwrap_err().contains("cannot read"));
    }
}
