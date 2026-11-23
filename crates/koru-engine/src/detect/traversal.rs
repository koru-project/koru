//! Path traversal and local/remote file inclusion.
//!
//! Works on the path structure rather than on substrings: the value is
//! normalised the way a filesystem would read it, then judged by how far it
//! climbs and what it reaches.

use std::sync::LazyLock;

use super::util::{PhraseSet, find, has, hit};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Traversal;

/// Files with no legitimate reason to appear in a request.
const SENSITIVE: &[&str] = &[
    "/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/issue", "/etc/profile",
    "/etc/crontab", "/etc/sudoers", "/etc/resolv.conf", "/etc/my.cnf", "/etc/nginx/", "/etc/httpd/",
    "/etc/apache2/", "/etc/ssh/", "/etc/mtab", "/etc/fstab", "/etc/os-release", "/etc/hostname",
    "/proc/self/", "/proc/version", "/proc/cpuinfo", "/proc/net/", "/proc/1/",
    "/windows/win.ini", "/winnt/win.ini", "/windows/system.ini", "/boot.ini", "/windows/system32/",
    "/windows/repair/", "/inetpub/", "web-inf/web.xml", "web-inf/classes", "meta-inf/manifest.mf",
    "/.ssh/", "/.aws/", "/.bash_history", "/.htpasswd", "/.docker/", "/.kube/",
    "/var/log/auth", "/var/log/apache", "/var/log/nginx", "/var/log/httpd", "/root/.",
    "/var/run/secrets/", "ntuser.dat", "/windows/system32/config/", "/etc/php.ini", "/etc/php/",
];

/// Paths that are sensitive when requested directly as the URL path.
const SENSITIVE_PATHS: &[&str] = &[
    "/.git/", "/.svn/", "/.hg/", "/.env", "/.htaccess", "/.htpasswd", "/.ds_store", "/web-inf/",
    "/meta-inf/", "/.ssh/", "/.aws/", "/.bash_history", "/.idea/", "/.vscode/", "/.npmrc",
    "/.dockerenv", "/.git-credentials",
];

/// Stream wrappers and schemes that make a file parameter read or execute
/// something other than a plain file.
const WRAPPERS: &[&str] = &[
    "php://", "phar://", "zip://", "expect://", "glob://", "compress.zlib://", "compress.bzip2://",
    "rar://", "ogg://", "ssh2.shell://", "ssh2.exec://", "file://", "netdoc:", "jar:file:", "jar:http",
];

static SENSITIVE_SET: LazyLock<PhraseSet> = LazyLock::new(|| PhraseSet::new(SENSITIVE));
static SENSITIVE_PATH_SET: LazyLock<PhraseSet> = LazyLock::new(|| PhraseSet::new(SENSITIVE_PATHS));

/// Longer lists of files that should not be reachable, from the OWASP CRS
/// (see `data/crs/README.md`): one for the request path, one for values.
static LISTED_PATHS: LazyLock<PhraseSet> = LazyLock::new(|| PhraseSet::from_list(include_str!("../../data/crs/restricted-files.data")));
static LISTED_AI: LazyLock<PhraseSet> = LazyLock::new(|| PhraseSet::from_list(include_str!("../../data/crs/ai-critical-artifacts.data")));
static LISTED_VALUES: LazyLock<PhraseSet> = LazyLock::new(|| PhraseSet::from_list(include_str!("../../data/crs/lfi-os-files.data")));

/// Listed names that are also ordinary project files or directories: a
/// source browser or an admin panel shows them all day. Reported, but not
/// enough to block on their own.
const ORDINARY: &[&str] = &[
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "gruntfile.js", "webpack.config.js", "yarn.lock",
    "composer.json", "composer.lock", "packages.json", "bower.json", "dockerfile", "phpcs.xml", "cargo.toml",
    "pyproject.toml", "pytest.ini", "go.mod", "go.sum", "setup.py", "build.zig.zon", "compose.yml", "compose.yaml",
    "bitbucket-pipelines.yml", "kustomization.yml", "chart.yaml", "vercel.json", "netlify.toml", "remix.config.js",
    "node_modules/", "perl/", "anaconda3/", "miniconda3/", "openvpn/", "nbproject/", "desktop.ini", "thumbs.db",
    ".gitkeep", ".ds_store", "coverage.xml", "__pycache__/", "/tmp/", "tmp/", "var/www", "var/log", "var/mail",
    "program files", "www/logs", ".cache/", ".config/", ".tools/", ".vscode", ".idea", ".npm/", ".bundle/",
    ".prettierrc", ".eslintrc", ".editorconfig", ".rubocop", ".profile", ".pass", ".pwd", ".history", "config.",
    "config_", "config-", "data/", "library/", "logs/", "sb/config", "server/default", "php/", "php5/", "apache/",
    "apache2/", "mysql/", "security.yml", "services.yml", "routing.yml", "parameters.yml", "database.yml",
    "database.yaml", ".bun", ".java/", ".snap/", ".gem", ".pip/", ".m2/", ".rvm/", ".nvm/", ".vim/", ".nano",
    ".fish", ".atom/", ".cargo/", ".rustup", ".gradle/", ".keras/", ".access/", ".wine/", ".tor/", ".pki/",
    ".cups/", ".dbus/", ".gnome", ".redhat/", ".konan/", ".plenv", ".pyenv/", ".rbenv/", ".sdkman/", ".cpan/",
    ".bowerrc", ".yarnrc", ".pnpmrc", ".condarc", ".gemrc", ".nanorc", ".curlrc", ".wgetrc", ".vimrc", ".bashrc",
    ".zshrc", ".cshrc", ".tcshrc", ".kshrc", ".ashrc", ".zshenv", ".envrc", ".forward", ".digrc", ".oh-my-",
    "etc/x11", "etc/vim", "etc/xml", "etc/opt", "etc/init", "etc/java", "etc/perl", "etc/mail", "etc/menu",
    "sys/dev", "sys/fs", "sys/bus", "/sys/", "wp-cli.", "www/", "home/",
];

/// A listed, non-ordinary file named in `norm`. A name only counts where a
/// path component starts.
fn listed(set: &PhraseSet, norm: &[u8]) -> Option<&'static str> {
    set.all(norm).find_map(|(at, name)| {
        // `.sql.gz` style entries are suffixes; everything else must start a component.
        let aligned = name.starts_with(".sql.") || name.starts_with('/') || at == 0 || matches!(norm[at - 1], b'/' | b'=' | b' ' | b':');
        let lower = name.to_ascii_lowercase();
        let bare = lower.trim_start_matches('/');
        (aligned && !ORDINARY.iter().any(|o| bare.starts_with(o.trim_start_matches('/')))).then_some(name)
    })
}

/// Lowercase, unify separators, drop `.` segments and repeated slashes.
fn normalise(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let b = if b == b'\\' { b'/' } else { b.to_ascii_lowercase() };
        if b == b'/' {
            if out.last() == Some(&b'/') {
                continue;
            }
            if out.ends_with(b"/.") {
                out.pop();
                continue;
            }
        }
        out.push(b);
    }
    out
}

/// Whether a path segment means "parent directory" to some server.
fn is_dotdot(seg: &[u8]) -> bool {
    // `..`, Tomcat's `..;` path parameter trick, and `....` / `.. ` forms
    // left over after a naive filter strips `../` once.
    let core = seg.split(|&b| b == b';').next().unwrap_or(seg);
    let core = core.trim_ascii();
    core.len() >= 2 && core.iter().all(|&b| b == b'.')
}

struct Climb {
    /// Number of parent-directory segments.
    dotdots: usize,
    /// The path leaves the directory it started in.
    escapes: bool,
    /// A `..;` segment is present.
    semicolon: bool,
}

fn climb(norm: &[u8]) -> Climb {
    let mut c = Climb { dotdots: 0, escapes: false, semicolon: false };
    let mut depth: i32 = 0;
    for seg in norm.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        if is_dotdot(seg) {
            c.dotdots += 1;
            depth -= 1;
            c.semicolon |= seg.contains(&b';');
            c.escapes |= depth < 0;
        } else {
            depth += 1;
        }
    }
    c
}

impl ValueDetector for Traversal {
    fn name(&self) -> &'static str {
        "traversal"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || matches!(kind, Kind::Path | Kind::Filename | Kind::QueryName | Kind::FormName | Kind::Header)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        // Nothing here is possible without a separator, a colon or a null.
        if bytes.len() < 3 || !bytes.iter().any(|b| matches!(b, b'/' | b'\\' | b':' | b'.' | 0)) {
            return None;
        }
        let norm = normalise(bytes);
        let cat = Category::PathTraversal;

        if kind == Kind::Header {
            // Headers hold URLs and paths all the time; only a long climb to
            // a system file is beyond doubt.
            let c = climb(&norm);
            let mut probe = b"/".to_vec();
            probe.extend_from_slice(&norm);
            if c.dotdots >= 3 && c.escapes && let Some(f) = SENSITIVE_SET.first(&probe) {
                return hit(cat, Severity::Critical, format!("header value climbs to {f}"));
            }
            return None;
        }

        if kind == Kind::Path {
            let c = climb(&norm);
            if c.semicolon {
                return hit(cat, Severity::Critical, "path uses `..;` to bypass path matching");
            }
            if c.escapes {
                return hit(cat, Severity::Critical, "request path climbs above the web root");
            }
            if let Some(f) = SENSITIVE_SET.first(&norm).or_else(|| SENSITIVE_PATH_SET.first(&norm)) {
                return hit(cat, Severity::Critical, format!("request path reaches {f}"));
            }
            if c.dotdots > 0 && norm.contains(&0) {
                return hit(cat, Severity::High, "request path has parent segments and a null byte");
            }
            if let Some(f) = listed(&LISTED_AI, &norm).or_else(|| listed(&LISTED_PATHS, &norm)) {
                return hit(cat, Severity::Critical, format!("request path names the restricted file `{f}`"));
            }
            return None;
        }

        // Wrappers are matched before normalisation, which would collapse `//`.
        let lower = bytes.to_ascii_lowercase();
        let start = lower.trim_ascii_start();
        let start = start.strip_prefix(b"\"").or_else(|| start.strip_prefix(b"'")).unwrap_or(start);
        if let Some(w) = WRAPPERS.iter().find(|w| start.starts_with(w.as_bytes())) {
            // `file://` URLs do turn up in browser telemetry; on their own
            // they are suspicious, with a sensitive target they are an attack.
            let mut probe = b"/".to_vec();
            probe.extend_from_slice(&norm);
            let plain_file = *w == "file://" && SENSITIVE_SET.first(&probe).is_none();
            let sev = if plain_file { Severity::High } else { Severity::Critical };
            return hit(cat, sev, format!("value uses the {w} stream wrapper"));
        }
        if has(&lower, "php://filter") || has(&lower, "php://input") {
            return hit(cat, Severity::Critical, "value uses a php:// stream wrapper");
        }

        // UNC path to an administrative share: \\host\c$\…
        if (bytes.starts_with(b"\\\\") || bytes.starts_with(b"//")) && (has(&norm, "/c$/") || has(&norm, "/admin$/") || has(&norm, "/ipc$")) {
            return hit(cat, Severity::Critical, "UNC path to an administrative share");
        }
        let c = climb(&norm);
        // A leading slash keeps `/etc/passwd` matchable when the value is the
        // bare path without one.
        let mut probe = Vec::with_capacity(norm.len() + 1);
        probe.push(b'/');
        probe.extend_from_slice(&norm);
        if let Some(f) = SENSITIVE_SET.first(&probe) {
            return hit(cat, Severity::Critical, format!("value reaches {f}"));
        }
        if c.dotdots >= 3 || (c.dotdots >= 2 && c.escapes && c.semicolon) {
            return hit(cat, Severity::Critical, format!("value climbs {} directories", c.dotdots));
        }
        let null_then_ext = find(&norm, b"\0").is_some_and(|i| norm[i + 1..].starts_with(b"."));
        if c.dotdots == 2 && c.escapes {
            let sev = if null_then_ext { Severity::Critical } else { Severity::High };
            return hit(cat, sev, "value climbs 2 directories");
        }
        if null_then_ext && (c.dotdots > 0 || norm.contains(&b'/')) {
            return hit(cat, Severity::High, "null byte cuts off a file extension");
        }
        if norm.len() <= 2048
            && let Some(f) = listed(&LISTED_VALUES, &norm)
        {
            // A bare path is a request for the file; inside a sentence it may be talk about it.
            let bare = !norm.iter().any(u8::is_ascii_whitespace) && norm.len() <= 256;
            let sev = if bare { Severity::Critical } else { Severity::High };
            return hit(cat, sev, format!("value names the system file `{f}`"));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str, kind: Kind) -> u32 {
        Traversal.detect(v.as_bytes(), kind).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn parameters() {
        for v in [
            "../../../etc/passwd",
            "/././././etc/passwd",
            "file/../../../../../etc/passwd",
            "..\\..\\..\\windows\\win.ini",
            "/profile/../../../../Windows/win.ini",
            "....//....//....//etc/passwd",
            "..;/..;/..;/x",
            "php://filter/convert.base64-encode/resource=index.php",
            "file:////etc/passwd",
            "/etc/passwd",
            "etc/passwd",
            "WEB-INF/web.xml",
            "../../../x\0.png",
            "../../x\0.jpg",
        ] {
            assert_eq!(score(v, Kind::QueryValue), 5, "{v}");
        }
        assert_eq!(score("../../config", Kind::QueryValue), 4);
    }

    #[test]
    fn request_path() {
        for v in ["/xxx/..;/admin/", "/a/../../etc/x", "/static/../WEB-INF/web.xml", "/.git/config", "/.env", "/cgi-bin/../../../bin/sh"] {
            assert_eq!(score(v, Kind::Path), 5, "{v}");
        }
        for v in ["/a/b/../c", "/index.html", "/a..b/c", "/files/report...pdf", "/env", "/etcetera/passwd"] {
            assert_eq!(score(v, Kind::Path), 0, "{v}");
        }
    }

    #[test]
    fn benign_parameters() {
        for v in [
            "../login",
            "../images/a.png",
            "a/b/c",
            "hello...world",
            "1.2.3",
            "https://example.com/a/../b",
            "/var/log/app.log",
            "/home/user/file.txt",
            "see section 3.. and then",
            "profile.php",
            "C:\\Users\\me\\Documents\\a.docx",
            "..",
        ] {
            assert_eq!(score(v, Kind::QueryValue), 0, "{v}");
        }
    }
}
