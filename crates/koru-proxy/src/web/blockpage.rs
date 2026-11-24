//! The page a browser gets when koru refuses a request and the site has no
//! page of its own for that status.
//!
//! It says what happened without saying why (the reason helps an attacker
//! more than a visitor), and shows the event id prominently: a visitor who
//! was blocked by mistake sends it to the site's administrator, who finds
//! the event in the admin interface or the event log by that id.
//!
//! In the browser's language when koru has it (Accept-Language), else
//! English. The wording lives in `locales/blockpage/<code>.toml`, one file
//! per language, built into the binary. Self-contained: no scripts, no
//! external resources, light and dark.

use std::sync::LazyLock;

use serde::Deserialize;

/// The languages of the page: code and wording. English first, the default.
const LOCALES: &[(&str, &str)] = &[
    ("en", include_str!("../../locales/blockpage/en.toml")),
    ("tr", include_str!("../../locales/blockpage/tr.toml")),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Words {
    blocked_title: String,
    blocked_text: String,
    busy_title: String,
    busy_text: String,
    ask: String,
    event_id: String,
    time: String,
    contact: String,
    pub(crate) footer: String,
    pub(crate) challenge_title: String,
    pub(crate) challenge_text: String,
    pub(crate) challenge_noscript: String,
}

/// The wording in a language, for the other pages koru writes.
pub(crate) fn words(lang: Lang) -> &'static Words {
    lang.words()
}

static WORDS: LazyLock<Vec<(&'static str, Words)>> = LazyLock::new(|| {
    LOCALES.iter().map(|(code, text)| (*code, toml::from_str(text).unwrap_or_else(|e| panic!("locales/blockpage/{code}.toml: {e}")))).collect()
});

/// A language of the page: an index into `LOCALES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lang(usize);

impl Lang {
    pub const DEFAULT: Lang = Lang(0);

    /// Its code, such as "en".
    pub fn code(self) -> &'static str {
        LOCALES[self.0].0
    }

    /// The first language in an Accept-Language header that we have.
    pub fn from_accept(header: Option<&str>) -> Lang {
        let Some(header) = header else { return Lang::DEFAULT };
        let mut tags: Vec<(f32, &str)> = header
            .split(',')
            .filter_map(|part| {
                let mut it = part.split(';');
                let tag = it.next()?.trim();
                let q = it.find_map(|p| p.trim().strip_prefix("q=")).and_then(|q| q.parse().ok()).unwrap_or(1.0);
                Some((q, tag))
            })
            .collect();
        // Stable: equal weights keep the client's order.
        tags.sort_by(|a, b| b.0.total_cmp(&a.0));
        tags.iter()
            .filter(|(q, _)| *q > 0.0)
            .find_map(|(_, tag)| {
                let primary = tag.split('-').next().unwrap_or("");
                LOCALES.iter().position(|(code, _)| code.eq_ignore_ascii_case(primary)).map(Lang)
            })
            .unwrap_or(Lang::DEFAULT)
    }

    fn words(self) -> &'static Words {
        &WORDS[self.0].1
    }
}

/// What goes on the page.
pub struct Details<'a> {
    pub status: u16,
    pub event_id: &'a str,
    /// The site's host name as the client gave it.
    pub host: &'a str,
    /// When, as RFC 3339 UTC.
    pub time: &'a str,
    /// The site's `block_contact`, if any.
    pub contact: Option<&'a str>,
}

/// Escape text for HTML content and attribute values.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// The page, as HTML.
pub fn render(lang: Lang, d: &Details) -> String {
    let w = lang.words();
    let busy = d.status == 429;
    let (title, explain) = if busy { (&w.busy_title, &w.busy_text) } else { (&w.blocked_title, &w.blocked_text) };
    let host = escape(d.host);
    let explain = escape(explain).replace("{host}", &format!("<strong>{host}</strong>"));
    let time = escape(d.time.trim_end_matches('Z').replacen('T', " ", 1).split('.').next().unwrap_or(""));
    let contact = d.contact.filter(|c| !c.trim().is_empty()).map(|c| format!("<p class=\"contact\">{}: {}</p>", escape(&w.contact), linkify(c))).unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{status} · {title}</title>
<style>
:root {{ color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --ink: #1d2430; --muted: #5d6675; --line: #dde1e7; --accent: #b3261e; --id: #eef1f5; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg: #12151a; --card: #1b2028; --ink: #e6e9ee; --muted: #9aa3b1; --line: #2c333e; --accent: #f2867d; --id: #242b35; }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--ink); font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
main {{ width: 100%; max-width: 560px; background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 28px; }}
.status {{ margin: 0 0 4px; color: var(--accent); font-weight: 600; font-size: 14px; letter-spacing: .04em; }}
h1 {{ margin: 0 0 12px; font-size: 24px; line-height: 1.25; }}
p {{ margin: 0 0 14px; }}
.ask {{ color: var(--muted); margin-top: 20px; }}
dl {{ margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; }}
dt {{ color: var(--muted); font-size: 14px; }}
dd {{ margin: 0; overflow-wrap: anywhere; }}
.id {{ font: 600 15px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--id); border-radius: 6px; padding: 2px 8px; user-select: all; -webkit-user-select: all; }}
.contact {{ margin-top: 18px; }}
a {{ color: inherit; }}
footer {{ margin-top: 22px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 13px; }}
</style>
</head>
<body>
<main>
<p class="status">{status}</p>
<h1>{title}</h1>
<p>{explain}</p>
<p class="ask">{ask}</p>
<dl>
<dt>{id_label}</dt><dd><span class="id">{event_id}</span></dd>
<dt>{when}</dt><dd>{time}</dd>
</dl>
{contact}<footer>{footer}</footer>
</main>
</body>
</html>
"#,
        lang = lang.code(),
        status = d.status,
        title = escape(title),
        explain = explain,
        ask = escape(&w.ask),
        id_label = escape(&w.event_id),
        event_id = escape(d.event_id),
        when = escape(&w.time),
        time = time,
        contact = contact,
        footer = escape(&w.footer),
    )
}

/// The contact as text, with an e-mail address or a web address made a link.
fn linkify(contact: &str) -> String {
    let c = contact.trim();
    let safe = escape(c);
    if c.starts_with("https://") || c.starts_with("http://") {
        format!("<a href=\"{safe}\">{safe}</a>")
    } else if c.contains('@') && !c.contains(char::is_whitespace) {
        format!("<a href=\"mailto:{safe}\">{safe}</a>")
    } else {
        safe
    }
}

/// Whether a client would rather have a page than JSON: a browser asks for
/// text/html first; API clients and scripts don't.
pub fn wants_html(accept: Option<&str>) -> bool {
    accept.is_some_and(|a| a.split(',').any(|t| t.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("text/html"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn details<'a>(status: u16, host: &'a str, contact: Option<&'a str>) -> Details<'a> {
        Details { status, event_id: "57b0d7ebdabf436fb5fcc4ddda331b25", host, time: "2026-11-24T05:34:51.123Z", contact }
    }

    fn lang(header: Option<&str>) -> &'static str {
        Lang::from_accept(header).code()
    }

    #[test]
    fn every_locale_loads() {
        assert_eq!(WORDS.len(), LOCALES.len());
        assert_eq!(Lang::DEFAULT.code(), "en");
    }

    #[test]
    fn languages() {
        assert_eq!(lang(None), "en");
        assert_eq!(lang(Some("tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7")), "tr");
        assert_eq!(lang(Some("de-DE,de;q=0.9,tr;q=0.8,en;q=0.7")), "tr");
        assert_eq!(lang(Some("en-GB,tr;q=0.5")), "en");
        assert_eq!(lang(Some("en;q=0.3,tr;q=0.9")), "tr");
        assert_eq!(lang(Some("TR")), "tr");
        assert_eq!(lang(Some("tr;q=0,fr")), "en");
        assert_eq!(lang(Some("*")), "en");
    }

    #[test]
    fn page() {
        let html = render(Lang::DEFAULT, &details(403, "app.example.com", Some("security@example.com")));
        assert!(html.contains("This request was blocked"));
        assert!(html.contains("<span class=\"id\">57b0d7ebdabf436fb5fcc4ddda331b25</span>"));
        assert!(html.contains("<strong>app.example.com</strong>"));
        assert!(html.contains("2026-11-24 05:34:51"));
        assert!(html.contains("<a href=\"mailto:security@example.com\">"));
        assert!(!html.contains("<script"), "no scripts");
        let tr = render(Lang::from_accept(Some("tr")), &details(429, "app.example.com", None));
        assert!(tr.contains("Çok fazla istek") && tr.contains("lang=\"tr\"") && !tr.contains("class=\"contact\""));
    }

    #[test]
    fn nothing_from_the_request_is_markup() {
        let html = render(Lang::DEFAULT, &details(403, "<img src=x onerror=alert(1)>", Some("<b>x</b>")));
        assert!(!html.contains("<img") && !html.contains("<b>x"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert_eq!(linkify("javascript:alert(1)"), "javascript:alert(1)", "only http(s) and mail become links");
    }

    #[test]
    fn browsers_get_html() {
        assert!(wants_html(Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")));
        assert!(!wants_html(Some("application/json")));
        assert!(!wants_html(Some("*/*")), "curl and most API clients");
        assert!(!wants_html(None));
    }
}
