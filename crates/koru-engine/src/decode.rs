//! Decoders and the variant search.
//!
//! An attacker picks the encoding; the application decodes it. For each value
//! we therefore try every decoder repeatedly and keep each distinct result
//! with the chain that produced it, so detectors can look at all of them and
//! a finding can say how the payload was hidden.

/// One form of a value: the bytes and the decoders applied to get them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub bytes: Vec<u8>,
    /// Decoder names, first applied first. Empty for the value as received.
    pub chain: Vec<&'static str>,
}

/// Bounds for the variant search.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: usize,
    pub max_variants: usize,
    /// Values longer than this are inspected as received only.
    pub max_decode_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_depth: 4, max_variants: 12, max_decode_len: 256 * 1024 }
    }
}

type Decoder = fn(&[u8]) -> Option<Vec<u8>>;

const DECODERS: &[(&str, Decoder)] = &[
    ("url", |b| url_decode(b, false)),
    ("html", html_entity_decode),
    ("js", js_unescape),
    ("utf8", utf8_normalize),
    ("base64", base64_decode),
    ("hex", hex_decode),
    ("utf7", utf7_decode),
    ("base64-part", base64_part),
];

/// All distinct decodings of `initial`, breadth first, `initial` included.
pub fn variants(initial: Vec<u8>, initial_chain: Vec<&'static str>, limits: &Limits) -> Vec<Variant> {
    let mut out = vec![Variant { bytes: initial, chain: initial_chain }];
    if out[0].bytes.len() > limits.max_decode_len {
        return out;
    }
    // Large values get a narrower search: the cost of every extra variant is
    // paid again in each detector.
    let max_variants = if out[0].bytes.len() > 16 * 1024 { limits.max_variants.min(4) } else { limits.max_variants };
    let base_depth = out[0].chain.len();
    let mut i = 0;
    while i < out.len() && out.len() < max_variants {
        if out[i].chain.len() - base_depth < limits.max_depth {
            for (name, decode) in DECODERS {
                let Some(bytes) = decode(&out[i].bytes) else { continue };
                if bytes.is_empty() || out.iter().any(|v| v.bytes == bytes) {
                    continue;
                }
                let mut chain = out[i].chain.clone();
                chain.push(name);
                out.push(Variant { bytes, chain });
                if out.len() >= max_variants {
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_run(b: &[u8], max: usize) -> (u32, usize) {
    let mut v = 0u32;
    let mut n = 0;
    while n < max && n < b.len() {
        let Some(d) = hex_val(b[n]) else { break };
        v = (v << 4) | u32::from(d);
        n += 1;
    }
    (v, n)
}

fn push_code_point(out: &mut Vec<u8>, cp: u32) {
    match char::from_u32(cp) {
        Some(c) => {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        None => out.push(b'?'),
    }
}

/// Percent-decoding: `%XX` and the non-standard `%uXXXX`. Invalid escapes are
/// kept as they are. Returns `None` when nothing changed.
pub fn url_decode(input: &[u8], plus_as_space: bool) -> Option<Vec<u8>> {
    if !input.contains(&b'%') && !(plus_as_space && input.contains(&b'+')) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' {
            let rest = &input[i + 1..];
            if rest.first().is_some_and(|c| c.eq_ignore_ascii_case(&b'u')) {
                let (cp, n) = hex_run(&rest[1..], 4);
                if n == 4 {
                    push_code_point(&mut out, cp);
                    i += 6;
                    changed = true;
                    continue;
                }
            }
            let (v, n) = hex_run(rest, 2);
            if n == 2 {
                out.push(v as u8);
                i += 3;
                changed = true;
                continue;
            }
        } else if b == b'+' && plus_as_space {
            out.push(b' ');
            i += 1;
            changed = true;
            continue;
        }
        out.push(b);
        i += 1;
    }
    changed.then_some(out)
}

const NAMED_ENTITIES: &[(&str, &str)] = &[
    ("lt", "<"), ("gt", ">"), ("amp", "&"), ("quot", "\""), ("apos", "'"), ("nbsp", " "),
    ("colon", ":"), ("lpar", "("), ("rpar", ")"), ("Tab", "\t"), ("NewLine", "\n"),
    ("sol", "/"), ("bsol", "\\"), ("equals", "="), ("semi", ";"), ("comma", ","),
    ("period", "."), ("excl", "!"), ("quest", "?"), ("num", "#"), ("dollar", "$"),
    ("percnt", "%"), ("ast", "*"), ("plus", "+"), ("lsqb", "["), ("rsqb", "]"),
    ("lbrack", "["), ("rbrack", "]"), ("lcub", "{"), ("rcub", "}"), ("lbrace", "{"),
    ("rbrace", "}"), ("verbar", "|"), ("vert", "|"), ("grave", "`"), ("lowbar", "_"),
    ("hat", "^"), ("commat", "@"), ("hyphen", "-"), ("dash", "-"), ("LT", "<"), ("GT", ">"),
    ("AMP", "&"), ("QUOT", "\""),
];

/// HTML character references: `&#60;`, `&#x3c;` (semicolon optional, as
/// browsers accept) and the named ones that produce ASCII punctuation.
pub fn html_entity_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'&') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'&' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let rest = &input[i + 1..];
        if rest.first() == Some(&b'#') {
            let (cp, n, skip) = if rest.get(1).is_some_and(|c| c.eq_ignore_ascii_case(&b'x')) {
                let (v, n) = hex_run(&rest[2..], 8);
                (v, n, 2)
            } else {
                let digits = rest[1..].iter().take(16).take_while(|c| c.is_ascii_digit()).count();
                let v = rest[1..1 + digits].iter().fold(0u32, |a, c| a.saturating_mul(10).saturating_add(u32::from(c - b'0')));
                (v, digits, 1)
            };
            if n > 0 {
                push_code_point(&mut out, cp);
                i += 1 + skip + n;
                if input.get(i) == Some(&b';') {
                    i += 1;
                }
                changed = true;
                continue;
            }
        } else {
            let len = rest.iter().take(10).take_while(|c| c.is_ascii_alphanumeric()).count();
            let name = &rest[..len];
            // Named references need the semicolon here, to avoid rewriting
            // ordinary text such as `a&lt=1` query strings.
            if rest.get(len) == Some(&b';')
                && let Some((_, rep)) = NAMED_ENTITIES.iter().find(|(n, _)| n.as_bytes() == name)
            {
                out.extend_from_slice(rep.as_bytes());
                i += 1 + len + 1;
                changed = true;
                continue;
            }
        }
        out.push(b'&');
        i += 1;
    }
    changed.then_some(out)
}

/// JavaScript / JSON / C style escapes: `\xHH`, `\uHHHH`, `\u{H..}`, octal
/// and the single-character ones.
pub fn js_unescape(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' || i + 1 >= input.len() {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let rest = &input[i + 2..];
        let (consumed, ok) = match input[i + 1] {
            b'x' => {
                let (v, n) = hex_run(rest, 2);
                if n == 2 {
                    out.push(v as u8);
                }
                (2, n == 2)
            }
            b'u' if rest.first() == Some(&b'{') => {
                let (v, n) = hex_run(&rest[1..], 6);
                let ok = n > 0 && rest.get(1 + n) == Some(&b'}');
                if ok {
                    push_code_point(&mut out, v);
                }
                (n + 2, ok)
            }
            b'u' => {
                let (v, n) = hex_run(rest, 4);
                if n == 4 {
                    push_code_point(&mut out, v);
                }
                (4, n == 4)
            }
            b'0'..=b'7' => {
                let digits = input[i + 1..].iter().take(3).take_while(|c| (b'0'..=b'7').contains(c)).count();
                let v = input[i + 1..i + 1 + digits].iter().fold(0u32, |a, c| a * 8 + u32::from(c - b'0'));
                out.push(v as u8);
                (digits - 1, true)
            }
            c @ (b'n' | b't' | b'r' | b'\\' | b'\'' | b'"' | b'/' | b'`') => {
                out.push(match c {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    other => other,
                });
                (0, true)
            }
            _ => (0, false),
        };
        if ok {
            i += 2 + consumed;
            changed = true;
        } else {
            out.push(b'\\');
            i += 1;
        }
    }
    changed.then_some(out)
}

/// Fold UTF-8 tricks back to ASCII: overlong encodings (`C0 AF` for `/`) and
/// fullwidth forms (U+FF01..U+FF5E), which some backends normalise.
pub fn utf8_normalize(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        let cont = |k: usize| input.get(i + k).filter(|c| *c & 0xC0 == 0x80).map(|c| u32::from(c & 0x3F));
        if (b == 0xC0 || b == 0xC1)
            && let Some(c1) = cont(1)
        {
            out.push(((u32::from(b & 0x1F) << 6) | c1) as u8);
            i += 2;
            changed = true;
            continue;
        }
        if b == 0xE0
            && let (Some(c1), Some(c2)) = (cont(1), cont(2))
            && c1 < 0x20
        {
            let cp = (c1 << 6) | c2;
            if cp < 0x80 {
                out.push(cp as u8);
                i += 3;
                changed = true;
                continue;
            }
        }
        if b == 0xEF
            && let (Some(c1), Some(c2)) = (cont(1), cont(2))
        {
            let cp = 0xF000 | (c1 << 6) | c2;
            if (0xFF01..=0xFF5E).contains(&cp) {
                out.push((cp - 0xFF01 + 0x21) as u8);
                i += 3;
                changed = true;
                continue;
            }
        }
        // Angle quotation marks, which "best fit" conversions turn into < and >.
        let fold = match (b, input.get(i + 1), input.get(i + 2)) {
            (0xC2, Some(0xAB), _) => Some((b'<', 2)),
            (0xC2, Some(0xBB), _) => Some((b'>', 2)),
            (0xE2, Some(0x80), Some(0xB9)) => Some((b'<', 3)),
            (0xE2, Some(0x80), Some(0xBA)) => Some((b'>', 3)),
            _ => None,
        };
        if let Some((c, n)) = fold {
            out.push(c);
            i += n;
            changed = true;
            continue;
        }
        out.push(b);
        i += 1;
    }
    changed.then_some(out)
}

fn mostly_text(b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    let printable = b.iter().filter(|c| matches!(c, 0x20..=0x7E | b'\n' | b'\r' | b'\t')).count();
    // UTF-8 text is fine too, as long as it is valid.
    printable * 10 >= b.len() * 9 || (printable * 2 >= b.len() && std::str::from_utf8(b).is_ok())
}

/// Base64 (standard or URL-safe alphabet, padding optional) of a whole value,
/// accepted only when the result is text: random tokens also look like
/// base64, and decoding those would feed noise to the detectors.
pub fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let s = input.trim_ascii();
    let s = s.strip_suffix(b"==").or_else(|| s.strip_suffix(b"=")).unwrap_or(s);
    if s.len() < 8 || s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    mostly_text(&out).then_some(out)
}

fn base64_raw(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// UTF-7 shifted sequences (`+ADw-` for `<`), which old browsers and some
/// mail and XML stacks honour.
pub fn utf7_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.windows(2).any(|w| w[0] == b'+' && w[1] == b'A') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'+' {
            // `+` ends the run, so a base64 blob full of `+` stays linear.
            let run = input[i + 1..].iter().take(512).take_while(|c| c.is_ascii_alphanumeric() || **c == b'/').count();
            let units = base64_raw(&input[i + 1..i + 1 + run]).filter(|d| run >= 3 && d.len() >= 2);
            if let Some(d) = units {
                let chars: Vec<u16> = d.as_chunks::<2>().0.iter().map(|p| u16::from_be_bytes(*p)).collect();
                if let Ok(text) = String::from_utf16(&chars)
                    && text.chars().all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
                {
                    out.extend_from_slice(text.as_bytes());
                    i += 1 + run;
                    if input.get(i) == Some(&b'-') {
                        i += 1;
                    }
                    changed = true;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    changed.then_some(out)
}

/// A base64 token inside a larger value (`s:16:"L2V0Yy9wYXNzd2Q="`,
/// `user[I3RoaXM…]`): the decoded token on its own.
pub fn base64_part(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 14 || input.len() > 8192 {
        return None;
    }
    let is_delim = |b: u8| matches!(b, b'"' | b'\'' | b'[' | b']' | b'=' | b':' | b',' | b' ' | b'{' | b'}');
    let mut i = 0;
    while i < input.len() {
        let run = input[i..].iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-')).count();
        if run >= 12 && run < input.len() && (i == 0 || is_delim(input[i - 1])) {
            let token = &input[i..i + run];
            // Words and hex ids are not base64: want mixed case or digits.
            let mixed = token.iter().any(u8::is_ascii_uppercase) && token.iter().any(u8::is_ascii_lowercase);
            if mixed && run % 4 != 1
                && let Some(d) = base64_raw(token).filter(|d| mostly_text(d))
            {
                return Some(d);
            }
        }
        i += run.max(1);
    }
    None
}

/// A whole value written as hex digits (optionally `0x` prefixed).
pub fn hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    let s = input.trim_ascii();
    let s = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")).unwrap_or(s);
    if s.len() < 8 || !s.len().is_multiple_of(2) {
        return None;
    }
    let out: Option<Vec<u8>> = s.chunks(2).map(|p| Some((hex_val(p[0])? << 4) | hex_val(p[1])?)).collect();
    out.filter(|o| mostly_text(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Option<Vec<u8>>) -> Option<String> {
        v.map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    #[test]
    fn url() {
        assert_eq!(s(url_decode(b"a%27b%2", false)), Some("a'b%2".into()));
        assert_eq!(s(url_decode(b"%u003cx%U003E", false)), Some("<x>".into()));
        assert_eq!(s(url_decode(b"a+b", true)), Some("a b".into()));
        assert_eq!(url_decode(b"a+b", false), None);
        assert_eq!(url_decode(b"100%", false), None);
        assert_eq!(url_decode(b"%zz%", false), None);
    }

    #[test]
    fn html() {
        assert_eq!(s(html_entity_decode(b"&#60;&#x3C;&lt;&#106")), Some("<<<j".into()));
        assert_eq!(s(html_entity_decode(b"java&Tab;script&colon;")), Some("java\tscript:".into()));
        assert_eq!(s(html_entity_decode(b"x&colon;y")), Some("x:y".into()));
        assert_eq!(html_entity_decode(b"a&lt=1&b=2"), None);
        assert_eq!(html_entity_decode(b"&#;&#x;&"), None);
        assert_eq!(s(html_entity_decode(b"&#99999999999;")), Some("?".into()));
    }

    #[test]
    fn js() {
        assert_eq!(s(js_unescape(br"\x3cs\u0063r\u{69}pt\76\n")), Some("<script>\n".into()));
        assert_eq!(s(js_unescape(br"\'\/\\")), Some("'/\\".into()));
        assert_eq!(js_unescape(br"C:\dir\q"), None);
        assert_eq!(js_unescape(b"trailing\\"), None);
        assert_eq!(js_unescape(br"\xZZ\u12"), None);
    }

    #[test]
    fn utf8() {
        assert_eq!(s(utf8_normalize(b"..\xC0\xAF..\xE0\x80\xAF")), Some("../../".into()));
        assert_eq!(s(utf8_normalize("＜script＞".as_bytes())), Some("<script>".into()));
        assert_eq!(utf8_normalize("héllo".as_bytes()), None);
        assert_eq!(utf8_normalize(b"\xC0"), None);
    }

    #[test]
    fn utf7_and_embedded_base64() {
        assert_eq!(s(utf7_decode(b"+ADw-script+AD4-alert(1)+ADw-/script+AD4-")), Some("<script>alert(1)</script>".into()));
        assert_eq!(utf7_decode(b"a+b=c"), None);
        assert_eq!(utf7_decode(b"1 +Apple pie"), None);
        assert_eq!(s(base64_part(b"s:16:\"L2V0Yy9wYXNzd2Q=\";")), Some("/etc/passwd".into()));
        assert_eq!(base64_part(b"name=administrator_account"), None);
    }

    #[test]
    fn base64_and_hex() {
        assert_eq!(s(base64_decode(b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")), Some("<script>alert(1)</script>".into()));
        assert_eq!(s(base64_decode(b"PHNjcmlwdD4")), Some("<script>".into()));
        assert_eq!(base64_decode(b"administrator"), None);
        assert_eq!(base64_decode(b"hello world!"), None);
        assert_eq!(base64_decode(b"abc"), None);
        assert_eq!(s(hex_decode(b"0x756e696f6e2073656c656374")), Some("union select".into()));
        assert_eq!(hex_decode(b"deadbeefcafe"), None);
    }

    #[test]
    fn variant_search_finds_nested_encodings_and_stops() {
        // "<script>" -> base64 -> url-encoded twice
        let v = variants(b"PHNjcmlwdD4%253D".to_vec(), vec![], &Limits::default());
        let hit = v.iter().find(|x| x.bytes == b"<script>").expect("decoded");
        assert_eq!(hit.chain, ["url", "url", "base64"]);
        assert_eq!(v[0].chain.len(), 0);

        let plain = variants(b"hello".to_vec(), vec![], &Limits::default());
        assert_eq!(plain.len(), 1);

        // A value that keeps decoding must be cut off by the limits.
        let mut deep = b"x'".to_vec();
        for _ in 0..40 {
            deep = deep.iter().flat_map(|b| format!("%{b:02x}").into_bytes()).collect();
            if deep.len() > 100_000 {
                break;
            }
        }
        let lim = Limits::default();
        let v = variants(deep, vec![], &lim);
        assert!(v.len() <= lim.max_variants);
        assert!(v.iter().all(|x| x.chain.len() <= lim.max_depth));
    }

    #[test]
    fn oversized_values_are_not_decoded() {
        let lim = Limits { max_decode_len: 8, ..Limits::default() };
        assert_eq!(variants(b"%41%41%41%41".to_vec(), vec![], &lim).len(), 1);
    }
}
