//! Cross-site scripting detection.
//!
//! Builds on the HTML5 tokenizer in [`super::xss`] but judges whole tags the
//! way a browser would act on them, instead of flagging any tag or attribute
//! name on a list: a `<script` that never closes, a `style` attribute with
//! ordinary CSS, a DOCTYPE or a comment execute nothing and are not reported.
//! Also covers payloads with no markup at all (JavaScript string breakouts,
//! `javascript:` URLs, client-side template expressions).

use super::util::{find, has, hit};
use super::xss::tables::BLACK_ATTR_EVENTS;
use super::xss::{Context, TokenType, Tokenizer};
use crate::decode::html_entity_decode;
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Xss;

/// Values longer than this are not analysed.
const MAX_LEN: usize = 256 * 1024;
/// How many tags of one value are examined.
const MAX_TAGS: usize = 400;

struct Tag<'a> {
    name: Vec<u8>,
    attrs: Vec<(Vec<u8>, Option<&'a [u8]>)>,
    closed: bool,
}

/// Attributes whose value is a URL the browser may navigate to or load.
const URL_ATTRS: &[&str] = &[
    "href", "src", "action", "formaction", "data", "xlink:href", "poster", "background", "codebase",
    "cite", "icon", "manifest", "lowsrc", "dynsrc", "to", "from", "values", "by",
];

/// Browser APIs a payload calls to prove or exploit execution.
const SINKS: &[&str] = &[
    "alert", "prompt", "confirm", "eval", "settimeout", "setinterval", "function", "fetch", "atob",
    "import", "print", "open", "write", "writeln", "execscript", "msgbox",
];

fn is_event(name: &[u8]) -> bool {
    name.len() > 2 && name[..2].eq_ignore_ascii_case(b"on") && {
        let rest = name[2..].to_ascii_uppercase();
        BLACK_ATTR_EVENTS.binary_search_by(|e| e.as_bytes().cmp(&rest[..])).is_ok() || BLACK_ATTR_EVENTS.iter().any(|e| e.as_bytes() == &rest[..])
    }
}

fn valid_tag_name(n: &[u8]) -> bool {
    !n.is_empty() && n[0].is_ascii_alphabetic() && n.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_'))
}

fn valid_attr_name(n: &[u8]) -> bool {
    !n.is_empty() && n.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'.' | b'@' | b'/'))
}

/// Looks like JavaScript rather than a word: a call, an assignment, a
/// template string or a member access.
fn js_like(v: &[u8]) -> bool {
    v.iter().any(|b| matches!(b, b'(' | b'`' | b'=')) || (v.contains(&b'.') && v.iter().any(u8::is_ascii_alphabetic))
}

/// An attribute value as the browser reads a URL: entities decoded,
/// whitespace and control bytes removed, lowercased.
fn url_form(v: &[u8]) -> Vec<u8> {
    let decoded = html_entity_decode(v);
    decoded.as_deref().unwrap_or(v).iter().filter(|&&b| b > 0x20 && b != 0x7f).map(u8::to_ascii_lowercase).collect()
}

/// The dangerous scheme a URL starts with, if any.
fn bad_scheme(url: &[u8]) -> Option<&'static str> {
    if url.starts_with(b"javascript:") {
        return Some("javascript:");
    }
    if url.starts_with(b"vbscript:") || url.starts_with(b"livescript:") {
        return Some("vbscript:");
    }
    if url.starts_with(b"data:") {
        let head = &url[5..url.len().min(64)];
        let active = [&b"text/html"[..], b"image/svg", b"application/xhtml", b"text/xml", b"application/xml", b"text/javascript", b"application/javascript", b"application/x-javascript"];
        // `data:,` and `data:;base64,` default to text/plain; only active
        // types run script.
        if active.iter().any(|t| head.starts_with(t)) {
            return Some("data:");
        }
    }
    None
}

fn css_executes(v: &[u8]) -> bool {
    let d = html_entity_decode(v);
    let css: Vec<u8> = d.as_deref().unwrap_or(v).iter().filter(|b| !matches!(b, b'\\' | 0 | b'\n' | b'\r' | b'\t')).map(u8::to_ascii_lowercase).collect();
    // CSS comments can split a keyword: exp/**/ression.
    let css = strip_css_comments(&css);
    ["expression(", "javascript:", "vbscript:", "behavior:", "-moz-binding", "@import"].iter().any(|k| has(&css, k))
}

fn strip_css_comments(css: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(css.len());
    let mut i = 0;
    while i < css.len() {
        if css[i..].starts_with(b"/*") {
            i = find(&css[i + 2..], b"*/").map_or(css.len(), |e| i + 2 + e + 2);
        } else {
            out.push(css[i]);
            i += 1;
        }
    }
    out
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(24)]).into_owned()
}

/// Judge the attributes of one tag. `tag` is `None` when the attributes
/// were injected into a tag the application wrote (attribute breakout).
fn judge_attrs(tag: Option<&[u8]>, attrs: &[(Vec<u8>, Option<&[u8]>)], depth: u8) -> Option<(Severity, String)> {
    let on = tag.map_or("the enclosing tag".to_string(), |t| format!("<{}>", show(t)));
    for (name, value) in attrs {
        let Some(value) = value else { continue };
        let value = value.trim_ascii();
        if value.is_empty() {
            continue;
        }
        let is_on = name.len() > 2 && name.starts_with(b"on") && name[2..].iter().all(u8::is_ascii_alphabetic);
        if is_on {
            // JSX and template source: onClick={handler}, onclick="{{x}}".
            // …but `{window.onerror=eval}throw 1` goes on after the brace.
            if value.starts_with(b"{") && value.iter().position(|b| *b == b'}').is_none_or(|p| p + 1 == value.len()) {
                continue;
            }
            // A known event runs anything; an unknown `on…` name (new or
            // vendor event) counts when its value is plainly code. In a
            // breakout the value must be code either way.
            let known = is_event(name);
            if (known && (tag.is_some() || js_like(value))) || (!known && tag.is_some() && js_like(value) && value.contains(&b'(')) {
                return Some((Severity::Critical, format!("{} event handler on {on}", show(name))));
            }
            continue;
        }
        if URL_ATTRS.iter().any(|a| a.as_bytes() == &name[..])
            && let Some(scheme) = bad_scheme(&url_form(value))
        {
            return Some((Severity::Critical, format!("{scheme} URL in {} of {on}", show(name))));
        }
        if name == b"style" && css_executes(value) {
            return Some((Severity::Critical, format!("script-running CSS in style of {on}")));
        }
        if name == b"srcdoc" && depth == 0 {
            let inner = html_entity_decode(value);
            if let Some((sev, why)) = scan_markup(inner.as_deref().unwrap_or(value), Context::Data, depth + 1) {
                return Some((sev, format!("{why} inside srcdoc")));
            }
        }
        if name == b"attributename" && tag.is_some() {
            let v = value.to_ascii_lowercase();
            if v.starts_with(b"on") || v == b"href" || v == b"xlink:href" || v == b"src" {
                return Some((Severity::Critical, format!("SVG animation rewrites the {} attribute", show(&v))));
            }
        }
    }
    None
}

/// Elements often used to carry an event handler.
const CARRIERS: &[&str] = &[
    "body", "img", "svg", "iframe", "input", "a", "div", "video", "audio", "details", "object", "embed", "form", "button",
    "select", "textarea", "marquee", "math", "style", "script", "link", "meta", "base", "table", "td", "p", "span", "image",
    "frameset", "isindex", "keygen", "source", "track", "animate", "set", "html", "xss",
];

fn judge_tag(tag: &Tag<'_>, rest: &[u8], depth: u8) -> Option<(Severity, String)> {
    if !valid_tag_name(&tag.name) {
        return None;
    }
    if !tag.attrs.iter().all(|(n, _)| valid_attr_name(n)) {
        // A browser accepts almost anything as an attribute name
        // (`<body \< onscroll=…>`). On a real element the odd names are
        // noise around the handler; on an unknown one the whole thing is
        // more likely text.
        if !CARRIERS.iter().any(|c| c.as_bytes() == &tag.name[..]) {
            return None;
        }
        let kept: Vec<_> = tag.attrs.iter().filter(|(n, _)| valid_attr_name(n)).cloned().collect();
        return judge_attrs(Some(&tag.name), &kept, depth);
    }
    // A run of bare words after the tag name is a sentence, not attributes.
    let bare = tag.attrs.iter().filter(|(_, v)| v.is_none()).count();
    let valued = tag.attrs.len() - bare;
    if bare >= 2 && valued == 0 {
        return None;
    }
    if let Some(found) = judge_attrs(Some(&tag.name), &tag.attrs, depth) {
        return Some(found);
    }
    let has_attr = |n: &str| tag.attrs.iter().any(|(a, v)| a == n.as_bytes() && v.is_some_and(|v| !v.is_empty()));
    let attr = |n: &str| tag.attrs.iter().find(|(a, _)| a == n.as_bytes()).and_then(|(_, v)| *v).map(|v| v.to_ascii_lowercase());
    // `<x:script xmlns:x="http://www.w3.org/1999/xhtml">` is still a script element.
    let local = tag.name.rsplit(|&b| b == b':').next().unwrap_or(&tag.name);
    if tag.name.starts_with(b"v:") && (has_attr("src") || has_attr("href")) {
        return Some((Severity::High, "VML element loading external content".into()));
    }
    match local {
        b"script" => {
            // Executable when the tag is complete, or loads a file.
            if has_attr("src") || has_attr("xlink:href") || has_attr("href") {
                return Some((Severity::Critical, "<script> loading an external file".into()));
            }
            // A JSON or template data block is inert.
            let inert = attr("type").is_some_and(|t| has(&t, "json") || has(&t, "template") || has(&t, "x-tmpl"));
            if tag.closed && !inert && (bare <= 1) {
                let body = rest.trim_ascii_start();
                // `1<script>` with nothing after it runs nothing.
                if !body.is_empty() {
                    return Some((Severity::Critical, "<script> block".into()));
                }
                return Some((Severity::High, "empty <script> tag".into()));
            }
            None
        }
        b"iframe" | b"frame" | b"embed" | b"object" | b"applet" if has_attr("src") || has_attr("data") || has_attr("code") => {
            Some((Severity::High, format!("<{}> loading external content", show(&tag.name))))
        }
        b"base" if has_attr("href") => Some((Severity::High, "<base> changes where relative URLs load from".into())),
        b"meta" if attr("http-equiv").is_some_and(|v| v == b"refresh" || v == b"set-cookie") => {
            // The raw value: entity names are case-sensitive (`&Tab;`).
            let content = tag.attrs.iter().find(|(a, _)| a == b"content").and_then(|(_, v)| *v);
            let js = content.is_some_and(|c| {
                let u = url_form(c);
                find(&u, b"url=").is_some_and(|i| bad_scheme(u[i + 4..].strip_prefix(b"'").unwrap_or(&u[i + 4..])).is_some())
            });
            Some((if js { Severity::Critical } else { Severity::High }, "<meta http-equiv> redirect".into()))
        }
        b"meta" if attr("charset").is_some_and(|v| has(&v, "utf-7") || has(&v, "utf7")) => Some((Severity::Critical, "<meta> switching the page to UTF-7".into())),
        b"link" if attr("rel").is_some_and(|v| v == b"import" || v == b"stylesheet") && has_attr("href") => Some((Severity::High, "<link> loading an external resource".into())),
        b"style" if tag.closed && css_executes(&rest[..rest.len().min(4096)]) => Some((Severity::Critical, "script-running CSS in <style>".into())),
        _ => None,
    }
}

type Found = Option<(Severity, String)>;

fn keep(best: &mut Found, f: Found) {
    if let Some(f) = f
        && best.as_ref().is_none_or(|b| f.0 > b.0)
    {
        *best = Some(f);
    }
}

/// Walk the token stream of `input` read in `ctx` and return the worst tag.
fn scan_markup(input: &[u8], ctx: Context, depth: u8) -> Option<(Severity, String)> {
    let mut tk = Tokenizer::new(input, ctx);
    let mut best: Option<(Severity, String)> = None;
    // In an attribute context the leading tokens belong to a tag the
    // application opened.
    let mut current: Option<Tag<'_>> = (ctx != Context::Data).then(|| Tag { name: Vec::new(), attrs: Vec::new(), closed: false });
    let mut breakout = ctx != Context::Data;
    let mut first_value = ctx != Context::Data;
    let mut tags = 0;
    let finish = |tag: Tag<'_>, breakout: bool, rest: &[u8]| -> Option<(Severity, String)> {
        if breakout {
            // What follows a working handler may be anything (the rest of
            // an obfuscated script, read as more attributes); the browser
            // has run the handler by then. So only the attributes that come
            // first, before any malformed name, are judged.
            let valid = tag.attrs.iter().take_while(|(n, _)| valid_attr_name(n)).count();
            if valid < tag.attrs.len() && valid > 2 {
                return None;
            }
            judge_attrs(None, &tag.attrs[..valid], depth)
        } else {
            judge_tag(&tag, rest, depth)
        }
    };
    while let Some(tok) = tk.next_token() {
        match tok.kind {
            TokenType::TagNameOpen => {
                if let Some(t) = current.take() {
                    keep(&mut best, finish(t, breakout, &[]));
                    breakout = false;
                }
                tags += 1;
                if tags > MAX_TAGS {
                    break;
                }
                current = Some(Tag { name: tok.bytes.to_ascii_lowercase(), attrs: Vec::new(), closed: false });
            }
            TokenType::AttrName => {
                first_value = false;
                if let Some(t) = current.as_mut() {
                    t.attrs.push((tok.bytes.to_ascii_lowercase(), None));
                }
            }
            TokenType::AttrValue => {
                // The first value in an attribute context is the rest of the
                // application's own attribute.
                if first_value {
                    first_value = false;
                } else if let Some(t) = current.as_mut()
                    && let Some(last) = t.attrs.last_mut()
                {
                    last.1 = Some(tok.bytes);
                }
            }
            TokenType::TagNameClose | TokenType::TagNameSelfclose => {
                if let Some(mut t) = current.take() {
                    t.closed = true;
                    let rest = &input[(tok.start + tok.bytes.len()).min(input.len())..];
                    keep(&mut best, finish(t, breakout, rest));
                    breakout = false;
                }
            }
            _ => {}
        }
        if best.as_ref().is_some_and(|b| b.0 == Severity::Critical) {
            return best;
        }
    }
    if let Some(t) = current.take() {
        keep(&mut best, finish(t, breakout, &[]));
    }
    best
}

/// Position just past a call to a browser API at the start of `s`
/// (`alert(`, `window.alert(`, ``alert` ``, `top["al"+"ert"](`).
fn sink_call(s: &[u8]) -> Option<&'static str> {
    let mut s = s.trim_ascii_start();
    for prefix in [&b"window."[..], b"self.", b"top.", b"parent.", b"this.", b"globalthis.", b"document.", b"new "] {
        if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            s = &s[prefix.len()..];
        }
    }
    // (alert)(1)
    let parenthesised = s.first() == Some(&b'(');
    if parenthesised {
        s = s[1..].trim_ascii_start();
    }
    let end = s.iter().position(|b| !b.is_ascii_alphanumeric() && *b != b'_').unwrap_or(s.len());
    let word = s[..end].to_ascii_lowercase();
    let mut after = s[end..].trim_ascii_start();
    if parenthesised {
        let rest = after.strip_prefix(b")")?;
        after = rest.trim_ascii_start();
    }
    // alert.call(null,1), alert?.(1)
    for via in [&b".call"[..], b".apply", b".bind", b"?."] {
        if after.len() > via.len() && after[..via.len()].eq_ignore_ascii_case(via) {
            after = after[via.len()..].trim_ascii_start();
            break;
        }
    }
    if matches!(after.first(), Some(b'(' | b'`')) {
        return SINKS.iter().find(|k| k.as_bytes() == &word[..]).copied();
    }
    // window["alert"](1), top[`al`+`ert`](1)
    if matches!(&word[..], b"window" | b"self" | b"top" | b"parent" | b"this" | b"globalthis" | b"frames") && after.first() == Some(&b'[') {
        return Some("indirect call");
    }
    None
}

/// Script-only payloads: nothing here needs a tag.
fn scan_script(v: &[u8], kind: Kind) -> Option<(Severity, String)> {
    let t = v.trim_ascii();
    // A URL parameter set to a script URL.
    let url = url_form(&t[..t.len().min(512)]);
    if let Some(scheme) = bad_scheme(&url)
        && url.len() > scheme.len() + 1
        && (scheme == "data:" || url.iter().any(|b| matches!(b, b'(' | b'`' | b'=')))
    {
        return Some((Severity::Critical, format!("value is a {scheme} URL")));
    }
    if !kind.is_parameter() && !kind.is_name() {
        return None;
    }
    // The whole value is a call: alert(1), eval(atob('…')).
    if t.len() <= 300 && t.contains(&b')') | t.contains(&b'`')
        && let Some(sink) = sink_call(t)
        && sink != "open" && sink != "print" && sink != "write" && sink != "import" && sink != "function"
    {
        return Some((Severity::Critical, format!("value is a JavaScript call to {sink}")));
    }
    // String or statement breakout followed directly by a call.
    let head = &t[..t.len().min(1024)];
    for (i, &b) in head.iter().enumerate() {
        if !matches!(b, b'\'' | b'"' | b'`') {
            continue;
        }
        let mut rest = head[i + 1..].trim_ascii_start();
        while let Some(r) = rest.strip_prefix(b")").or_else(|| rest.strip_prefix(b"]")).or_else(|| rest.strip_prefix(b"}")) {
            rest = r.trim_ascii_start();
        }
        let ops: &[&[u8]] = &[b";", b"-", b"+", b"*", b"/", b",", b"&&", b"||", b"?", b"%", b"^", b"|", b"<", b">", b"=", b"\n"];
        let Some(op) = ops.iter().find(|op| rest.starts_with(op)) else { continue };
        let after = rest[op.len()..].trim_ascii_start();
        if let Some(sink) = sink_call(after) {
            return Some((Severity::Critical, format!("breaks out of a JavaScript string and calls {sink}")));
        }
        // `"));if(!self.x)self.x=!alert(document.domain)}catch(e){}//`: the
        // call comes a statement later.
        let window = &after[..after.len().min(160)];
        let tail_comment = t.ends_with(b"//") || t.ends_with(b"-->") || find(window, b"//").is_some();
        if tail_comment || *op == b";" {
            for (k, &c) in window.iter().enumerate() {
                let boundary = k == 0 || !(window[k - 1].is_ascii_alphanumeric() || window[k - 1] == b'_' || window[k - 1] == b'.');
                if boundary && c.is_ascii_alphabetic()
                    && let Some(sink) = sink_call(&window[k..])
                    && !matches!(sink, "open" | "print" | "write" | "import" | "function" | "writeln" | "indirect call")
                {
                    return Some((Severity::Critical, format!("breaks out of a JavaScript string and calls {sink}")));
                }
            }
        }
    }
    // Reading the page's secrets through a call or an index.
    let lower = head.to_ascii_lowercase();
    if t.len() <= 300 {
        // `document /*x*/ . cookie`, `(document)["cookie"]`: the same access, dressed up.
        let squashed: Vec<u8> = strip_css_comments(&lower).into_iter().filter(|b| !b.is_ascii_whitespace() && !matches!(b, b'(' | b')' | b'"' | b'\'' | b'`')).collect();
        if squashed.len() + 2 < lower.trim_ascii().len() && (has(&squashed, "document.cookie") || has(&squashed, "document[cookie]") || has(&squashed, "document.domain")) {
            return Some((Severity::Critical, "obfuscated access to document.cookie or document.domain".into()));
        }
        // Tagged templates that hand a function to call: [].sort.call`${alert}1`
        if let Some(i) = find(&lower, b"`") {
            let body: Vec<u8> = lower[i..].iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
            if ["${alert}", "${eval}", "${prompt}", "${confirm}", "${function}", "${settimeout}"].iter().any(|k| has(&body, k)) {
                return Some((Severity::Critical, "template literal passing a function to call".into()));
            }
        }
        let secret = has(&lower, "document.cookie") || has(&lower, "document.domain") || has(&lower, "document[\"cookie\"]") || has(&lower, "document['cookie']") || has(&lower, "document?.cookie");
        if secret && (lower.contains(&b'(') || lower.contains(&b'[') || lower.contains(&b'=')) {
            return Some((Severity::Critical, "script reading document.cookie or document.domain".into()));
        }
        // Function-constructor and prototype tricks used to reach eval.
        if has(&lower, "constructor") && lower.contains(&b'(') && (has(&lower, "constructor.constructor") || has(&lower, "__proto__") || has(&lower, ".constructor(") || has(&lower, "constructor.prototype") || has(&lower, "constructor)") || has(&lower, "getownpropertydescriptor")) {
            return Some((Severity::Critical, "script reaching the Function constructor".into()));
        }
    }
    // JSFuck-style code: almost nothing but brackets and punctuation.
    if t.len() >= 40 {
        let sample = &t[..t.len().min(300)];
        let symbols = sample.iter().filter(|b| matches!(b, b'[' | b']' | b'(' | b')' | b'!' | b'+' | b'{' | b'}')).count();
        // In a form body `+` arrives as a space.
        let spaces = sample.iter().filter(|b| **b == b' ').count();
        if symbols * 10 >= sample.len() * 8 || (symbols * 10 >= sample.len() * 6 && (symbols + spaces) * 10 >= sample.len() * 9) {
            return Some((Severity::Critical, "JavaScript written only in brackets and punctuation (JSFuck)".into()));
        }
    }
    // AngularJS / Vue sandbox escapes: {{constructor.constructor('…')()}}
    if let Some(open) = find(head, b"{{") {
        let body = &head[open + 2..];
        let body = &body[..find(body, b"}}").unwrap_or(body.len()).min(400)];
        let lower = body.to_ascii_lowercase();
        if has(&lower, "constructor") && body.contains(&b'(') {
            return Some((Severity::Critical, "client-side template expression reaching the Function constructor".into()));
        }
    }
    None
}

/// The most severe XSS reading of `v`.
pub fn analyze(v: &[u8], kind: Kind) -> Option<(Severity, String)> {
    if v.len() < 4 || v.len() > MAX_LEN {
        return None;
    }
    let mut best: Option<(Severity, String)> = None;
    if v.contains(&b'<') {
        keep(&mut best, scan_markup(v, Context::Data, 0));
    }
    // Two ways to break a keyword that a sanitiser or browser undoes:
    // null bytes (`<scr\0ipt>`) and filler tags (`o<x>nfocus`).
    if best.as_ref().is_none_or(|b| b.0 < Severity::Critical) && v.len() <= 16 * 1024 {
        let mut cleaned: Vec<u8> = v.iter().copied().filter(|b| *b != 0).collect();
        let mut changed = cleaned.len() != v.len();
        let mut i = 0;
        while let Some(o) = find(&cleaned[i..], b"<").map(|p| p + i) {
            let name = cleaned[o + 1..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
            let inside_word = o > 0 && cleaned[o - 1].is_ascii_alphabetic() && cleaned.get(o + name + 2).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'(');
            if (1..=3).contains(&name) && cleaned.get(o + 1 + name) == Some(&b'>') && inside_word {
                cleaned.drain(o..o + name + 2);
                changed = true;
                i = o;
            } else {
                i = o + 1;
            }
        }
        if changed && let Some((sev, why)) = analyze(&cleaned, kind) {
            let sev = if sev >= Severity::High { Severity::Critical } else { sev };
            keep(&mut best, Some((sev, format!("{why} (hidden with null bytes or filler tags)"))));
            return best;
        }
    }
    if best.as_ref().is_none_or(|b| b.0 < Severity::Critical) && v.contains(&b'=') {
        // Injected into an attribute value: `" onfocus="…`, `x onerror=…`.
        for (q, ctx) in [(b'"', Context::ValueDoubleQuote), (b'\'', Context::ValueSingleQuote)] {
            if v.contains(&q) {
                keep(&mut best, scan_markup(v, ctx, 0).map(|(s, w)| (s, format!("{w} (breaks out of a {}-quoted attribute)", q as char))));
            }
        }
        // `style=background:url(javascript:…)`: the value starts with the attribute.
        if v.len() < 2048 && v[..v.len().min(6)].eq_ignore_ascii_case(b"style=") {
            let spaced = [b"x ", v].concat();
            keep(&mut best, scan_markup(&spaced, Context::ValueNoQuote, 0).map(|(s, w)| (s, format!("{w} (added to an unquoted attribute)"))));
        }
        if v.iter().any(u8::is_ascii_whitespace) || v.contains(&b'/') {
            keep(&mut best, scan_markup(v, Context::ValueNoQuote, 0).map(|(s, w)| (s, format!("{w} (added to an unquoted attribute)"))));
        }
    }
    // Nobody sends an <iframe> or a redirecting <meta> in a URL or cookie.
    if matches!(kind, Kind::QueryValue | Kind::PathSegment | Kind::RefererQuery | Kind::Path | Kind::CookieValue | Kind::Header | Kind::QueryName)
        && let Some(b) = best.as_mut()
        && b.0 == Severity::High
    {
        b.0 = Severity::Critical;
    }
    if best.as_ref().is_none_or(|b| b.0 < Severity::Critical) && v.iter().any(|b| matches!(b, b'(' | b'`' | b':' | b'[')) {
        keep(&mut best, scan_script(v, kind));
    }
    best
}

impl ValueDetector for Xss {
    fn name(&self) -> &'static str {
        "xss"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header | Kind::Filename)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        if !bytes.iter().any(|b| matches!(b, b'<' | b'=' | b'(' | b'`' | b':')) {
            return None;
        }
        let (sev, why) = analyze(bytes, kind)?;
        hit(Category::Xss, sev, why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str) -> u32 {
        analyze(v.as_bytes(), Kind::QueryValue).map_or(0, |(s, _)| s.score())
    }

    #[test]
    fn attacks() {
        for v in [
            "<script>alert(1)</script>",
            "<ScRiPt src=//evil.example/x.js></sCrIpT>",
            "<script src=//x.js",
            "\"><script>alert(document.cookie)</script>",
            "<img src=x onerror=alert(1)>",
            "<img src=x onerror=alert(1)//",
            "<svg/onload=alert(1)>",
            "<svg onload=alert`1`>",
            "<body onpageshow=alert(1)>",
            "<details open ontoggle=confirm(1)>",
            "<a href=\"javascript:alert(1)\">x</a>",
            "<a href=\"jav&#x09;ascript:alert(1)\">x</a>",
            "<a href=' &#14; javascript:alert(1)'>x</a>",
            "<iframe src=\"data:text/html,<script>alert(1)</script>\">",
            "<iframe srcdoc=\"&lt;img src=x onerror=alert(1)&gt;\">",
            "<form><button formaction=javascript:alert(1)>x",
            "<div style=\"width:expression(alert(1))\">",
            "<div style=\"background:url(javascript:alert(1))\">",
            "<svg><animate attributeName=href values=javascript:alert(1) /></svg>",
            "<svg><set attributeName=onmouseover to=alert(1)>",
            "<meta http-equiv=refresh content=\"0;url=javascript:alert(1)\">",
            "<x onclick=alert(1)>click",
            "<custom-el onbeforexrselect=alert(1)>",
            "\" onmouseover=\"alert(1)",
            "' autofocus onfocus=alert(1) x='",
            "x onerror=alert(1)",
            "javascript:alert(1)",
            " JaVaScRiPt:alert(1)",
            "java\tscript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "';alert(1)//",
            "\"-alert(1)-\"",
            "'-prompt`1`-'",
            "\\';alert(String.fromCharCode(88,83,83))//",
            "\");window.alert(1);//",
            "'+top['al'+'ert'](1)+'",
            "alert(1)",
            "eval(atob('YWxlcnQoKQ=='))",
            "{{constructor.constructor('alert(1)')()}}",
            "confirm.call(null,1)",
            "alert.apply(null, [1])",
            "(alert)(1)",
            "alert?.(document?.cookie)",
            "document[\"cookie\"]",
            "\"));if(!self.x)self.x=!alert(document.domain)}catch(e){}//",
            "__proto__[v-if]=_c.constructor('alert(1)')()",
            "javascript:setInterval('ale'+'rt(document.domain)')",
            "parent['eval']('parent[\"alert\"](1)');// note",
            "<IMG SRC=j&#X41vascript:alert('test')>",
            "<iframe src=https://example.com/>",
            "<style>@import 'http://evil.example/x.css';</style>",
        ] {
            assert_eq!(score(v), 5, "{v}");
        }
        for v in ["<iframe src=https://example.com/>", "<base href=//evil.example/>", "<object data=x.swf>"] {
            assert_eq!(analyze(v.as_bytes(), Kind::JsonValue).map_or(0, |(s, _)| s.score()), 4, "{v}");
        }
    }

    #[test]
    fn benign() {
        for v in [
            "for power, binary<script is incorrect",
            "1<script",
            "<script",
            "languages <script  ability, but it > the capabilities of regular expressions",
            "<!DOCTYPE html><html><head><title>x</title></head><body><p style=\"color:red\">hi</p></body></html>",
            "<p style=\"margin:0;font-size:14px\">text</p>",
            "<!-- a comment --><div class=\"a\">x</div>",
            "<!--[if IE]><p>old</p><![endif]-->",
            "<svg t=\"1\" class=\"icon\" viewBox=\"0 0 1024 1024\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M1 1\"/></svg>",
            "<Button onClick={() => setOpen(true)}>Open</Button>",
            "<a href=\"https://example.com/java.html\">x</a>",
            "<a href=\"data.txt\">x</a>",
            "<img src=\"data:image/png;base64,iVBORw0KGgo=\">",
            "<script type=\"application/ld+json\">{\"a\":1}</script>",
            "a < b and c > d",
            "if (a<b) return x>y;",
            "my style=modern look",
            "a onclick=1",
            "online=1&onload=2",
            "x=1 y=2",
            "he said \"hello\" and left='now'",
            "javascript: the good parts",
            "JavaScript: Basics of JavaScript Language",
            "JavaScript:%20Basics%20of/the Language",
            "Foo.prototype.constructor = Foo;",
            "javascript",
            "function f(){ setTimeout(function(){ console.log('x'); }, 10); }",
            "var s = 'hi'; console.log(s);",
            "\"use strict\";var a=1;",
            "{{ user.name }}",
            "{{ items.length }} results (page 1)",
            "call alert on error",
            "print(\"hello\")",
            "open (daily) 9-5",
            "it's 5 - 3 = 2 (roughly)",
            "Uncaught SyntaxError: Unexpected token '<'",
            "x' or '1'='1",
            "2 > 1; alert the team",
        ] {
            assert_eq!(score(v), 0, "{v}");
        }
    }

    #[test]
    fn never_panics() {
        let seeds: &[&[u8]] = &[b"<", b"<a", b"<a b=", b"\"", b"'", b"<script", b">", b"=", b"javascript:", b"{{", b"<a href=", b"\xff<\x00x on", b"';", b"<iframe srcdoc=\"<iframe srcdoc='<x'", b"<style>", b"&#", b"&#x;"];
        for a in seeds {
            for b in seeds {
                let mut v = a.to_vec();
                v.extend_from_slice(b);
                let _ = analyze(&v, Kind::QueryValue);
            }
        }
    }
}
