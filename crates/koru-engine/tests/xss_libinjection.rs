//! Tests for the libinjection XSS port that need nothing but the repository:
//! the reference tokenizer test files, verdicts recorded from the C library,
//! table sizes, and robustness on arbitrary bytes.
//!
//! The full differential test against the C code is `xss_differential.rs`.

use std::fs;
use std::path::PathBuf;

use koru_engine::detect::xss::{self, Context, Reason, TokenType, Tokenizer, XssMatch, tables};

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/libinjection-xss")
}

/// `modp_rtrim` from the reference test driver.
fn rtrim(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\n' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

/// What `strcat`/`strlen`/`%s` see of a byte string: everything before the
/// first NUL.
fn c_str(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())]
}

/// Evaluates one `test-html5-*.txt` file the way `read_file()` in
/// libinjection's `src/testdriver.c` does (test type 3). Returns
/// (input, expected, actual).
fn run_html5_file(content: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut sections: [Vec<u8>; 3] = Default::default(); // test, input, expected
    let mut count = 0;
    for line in content.split_inclusive(|&b| b == b'\n') {
        if count == 0 && line == b"--TEST--\n" {
            count = 1;
        } else if count == 1 && line == b"--INPUT--\n" {
            count = 2;
        } else if count == 2 && line == b"--EXPECTED--\n" {
            count = 3;
        } else {
            assert!(count > 0, "content before --TEST--");
            sections[count - 1].extend_from_slice(c_str(line));
        }
    }
    assert_eq!(count, 3, "malformed test file");
    let [_, input, expected] = sections;
    let input = rtrim(&input).to_vec();
    let expected = rtrim(&expected).to_vec();

    let mut actual = Vec::new();
    for token in Tokenizer::new(&input, Context::Data) {
        // sprintf("%s,%d,%s\n", type, (int)token_len, token)
        actual.extend_from_slice(token.kind.as_str().as_bytes());
        actual.extend_from_slice(format!(",{},", token.bytes.len()).as_bytes());
        actual.extend_from_slice(c_str(token.bytes));
        actual.push(b'\n');
    }
    let actual = rtrim(c_str(&actual)).to_vec();
    (input, expected, actual)
}

#[test]
fn html5_reference_test_files() {
    let mut files: Vec<PathBuf> = fs::read_dir(data_dir().join("html5"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("test-html5-")
        })
        .collect();
    files.sort();
    assert_eq!(
        files.len(),
        167,
        "expected all 167 libinjection test-html5 files"
    );

    let mut failures = Vec::new();
    for path in &files {
        let (input, expected, actual) = run_html5_file(&fs::read(path).unwrap());
        if expected != actual {
            failures.push(format!(
                "{}\n  input:    {:?}\n  expected: {:?}\n  actual:   {:?}",
                path.display(),
                String::from_utf8_lossy(&input),
                String::from_utf8_lossy(&expected),
                String::from_utf8_lossy(&actual)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} files failed:\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("golden file: bad hex"))
        .collect()
}

/// Verdicts recorded from the C library (overall and per context) for corpus
/// lines and generated mutations.
#[test]
fn golden_verdicts_from_c_reference() {
    let golden = fs::read_to_string(data_dir().join("golden-verdicts.tsv")).unwrap();
    let mut checked = 0;
    let mut positives = 0;
    for (lineno, line) in golden.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let input = unhex(cols.next().unwrap());
        let overall = cols.next().unwrap() == "1";
        let per_ctx = cols.next().unwrap();
        assert_eq!(per_ctx.len(), 5);

        let got = xss::detect(&input);
        assert_eq!(
            got.is_some(),
            overall,
            "overall verdict, line {}",
            lineno + 1
        );
        let mut first = None;
        for (ctx, want) in Context::ALL.into_iter().zip(per_ctx.bytes()) {
            let hit = xss::detect_in(&input, ctx);
            assert_eq!(
                hit.is_some(),
                want == b'1',
                "{ctx:?} verdict, line {}",
                lineno + 1
            );
            if first.is_none() {
                first = hit;
            }
        }
        // detect() reports the first matching context, in reference order.
        assert_eq!(got, first, "line {}", lineno + 1);
        assert!(!matches!(
            got,
            Some(XssMatch {
                reason: Reason::ParserError,
                ..
            })
        ));
        checked += 1;
        positives += usize::from(overall);
    }
    assert!(checked > 5000, "golden file truncated? {checked} lines");
    assert!(
        positives > 2000 && checked - positives > 2000,
        "golden file is one-sided"
    );
}

#[test]
fn table_sizes_match_c_source() {
    // Counted in libinjection_xss.c (excluding the NULL terminators).
    assert_eq!(tables::BLACK_ATTR_EVENTS.len(), 432);
    assert_eq!(tables::BLACK_ATTRS.len(), 20);
    assert_eq!(tables::BLACK_TAGS.len(), 20);
    assert_eq!(tables::BLACK_ATTR_EVENTS.first(), Some(&"ABORT"));
    assert_eq!(tables::BLACK_ATTR_EVENTS.last(), Some(&"ZOOM"));
    assert_eq!(tables::BLACK_ATTRS.first().map(|e| e.0), Some("ACTION"));
    assert_eq!(tables::BLACK_ATTRS.last().map(|e| e.0), Some("XLINK:HREF"));
    assert_eq!(tables::BLACK_TAGS.first(), Some(&"APPLET"));
    assert_eq!(tables::BLACK_TAGS.last(), Some(&"XSS"));
    // The comparison upper-cases the input side only.
    let names = tables::BLACK_ATTR_EVENTS
        .iter()
        .chain(&tables::BLACK_TAGS)
        .copied()
        .chain(tables::BLACK_ATTRS.iter().map(|e| e.0));
    for name in names {
        assert!(
            !name.is_empty() && !name.bytes().any(|b| b.is_ascii_lowercase() || b == 0),
            "{name}"
        );
    }
}

fn hit(context: Context, reason: Reason) -> Option<XssMatch> {
    Some(XssMatch { context, reason })
}

#[test]
fn reasons_and_contexts() {
    use Context::*;
    assert_eq!(
        xss::detect(b"<script>alert(1)</script>"),
        hit(Data, Reason::Tag("script".into()))
    );
    assert_eq!(
        xss::detect(b"<SvGfoo>"),
        hit(Data, Reason::Tag("SvGfoo".into()))
    );
    assert_eq!(
        xss::detect(b"<sc\0ript>"),
        hit(Data, Reason::Tag("sc\0ript".into()))
    );
    assert_eq!(xss::detect(b"<!DOCTYPE html>"), hit(Data, Reason::Doctype));
    assert_eq!(
        xss::detect(b"<p onclick=alert(1)>"),
        hit(Data, Reason::Attribute("onclick".into()))
    );
    assert_eq!(
        xss::detect(b"<p xmlns:x=y>"),
        hit(Data, Reason::Attribute("xmlns:x".into()))
    );
    assert_eq!(
        xss::detect(b"<a href=\"javascript:alert(1)\">"),
        hit(Data, Reason::UrlScheme("java".into()))
    );
    assert_eq!(
        xss::detect(b"<a href=' &#x6a;&#97;v&Tab;asc&#10;ript:alert(1)'>"),
        hit(Data, Reason::UrlScheme("java".into()))
    );
    assert_eq!(
        xss::detect(b"<a href=data:text/html,x>"),
        hit(Data, Reason::UrlScheme("data".into()))
    );
    assert_eq!(
        xss::detect(b"<a href=vbscript:x>"),
        hit(Data, Reason::UrlScheme("vbscript".into()))
    );
    assert_eq!(
        xss::detect(b"<a href=view-source:x>"),
        hit(Data, Reason::UrlScheme("view-source".into()))
    );
    assert_eq!(xss::detect(b"<p style=\"x\">"), hit(Data, Reason::Style));
    assert_eq!(
        xss::detect(b"<set attributeName=onload to=x>"),
        hit(Data, Reason::IndirectAttribute("onload".into()))
    );
    assert_eq!(
        xss::detect(b"<!--[if IE]>x<![endif]-->"),
        hit(Data, Reason::Comment)
    );
    assert_eq!(xss::detect(b"<?import x?>"), hit(Data, Reason::Comment));

    // Break-outs are found in the context they break out of.
    let breakout = b"\" onmouseover=alert(1) x=\"";
    assert_eq!(xss::detect_in(breakout, Data), None);
    assert_eq!(
        xss::detect(breakout),
        hit(ValueNoQuote, Reason::Attribute("onmouseover".into()))
    );
    assert_eq!(
        xss::detect_in(breakout, ValueDoubleQuote),
        hit(ValueDoubleQuote, Reason::Attribute("onmouseover".into()))
    );
    assert_eq!(xss::detect_in(breakout, ValueSingleQuote), None);
    assert_eq!(
        xss::detect(b"' onfocus=alert(1) '"),
        hit(ValueNoQuote, Reason::Attribute("onfocus".into()))
    );
    assert_eq!(
        xss::detect_in(b"` onfocus=alert(1) `", ValueBackQuote),
        hit(ValueBackQuote, Reason::Attribute("onfocus".into()))
    );

    // Benign, or outside what libinjection models.
    for benign in [
        &b""[..],
        b"hello world",
        b"a < b and c > d",
        b"<b>bold</b>",
        b"';alert(1)//",
        b"javascript:alert(1)",
    ] {
        assert_eq!(
            xss::detect(benign),
            None,
            "{:?}",
            String::from_utf8_lossy(benign)
        );
    }
    // Entity references above 0xFF must not be truncated into ASCII letters.
    assert_eq!(xss::detect(b"<a href=&#330;avascript:x>"), None);
    // &tab; (wrong case) and &Tab (no semicolon) are not decoded.
    assert_eq!(xss::detect(b"<a href=ja&tab;vascript:x>"), None);
    assert_eq!(xss::detect(b"<a href=ja&Tabvascript:x>"), None);
}

#[test]
fn tokenizer_api() {
    let input = b"<a href=\"x\">hi</a><!-- c --><br/>";
    let tokens: Vec<(TokenType, &[u8], usize)> = Tokenizer::new(input, Context::Data)
        .map(|t| (t.kind, t.bytes, t.start))
        .collect();
    use TokenType::*;
    assert_eq!(
        tokens,
        vec![
            (TagNameOpen, &b"a"[..], 1),
            (AttrName, b"href", 3),
            (AttrValue, b"x", 9),
            (TagNameClose, b">", 11),
            (DataText, b"hi", 12),
            (TagClose, b"a", 16),
            (TagComment, b" c ", 22),
            (TagNameOpen, b"br", 29),
            (TagNameSelfclose, b"/>", 31),
        ]
    );
    for t in Tokenizer::new(input, Context::Data) {
        assert_eq!(&input[t.range()], t.bytes);
    }
    let mut tok = Tokenizer::new(b"", Context::ValueSingleQuote);
    assert_eq!(
        tok.next_token().map(|t| (t.kind, t.bytes.len())),
        Some((AttrValue, 0))
    );
    assert_eq!(tok.next_token(), None);
    assert!(!tok.is_error());
}

/// Arbitrary bytes must never panic, hang, or yield a token outside the
/// input; the internal error state must stay unreachable.
#[test]
fn robustness_on_arbitrary_bytes() {
    let mut state = 0x243F_6A88_85A3_08D3u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let alphabet = b"<>/='\"`\0 \t\n-!%?][&#;:xXaonlOdscriptSVGhrefDATjv0169\x7f\x80\xff";
    let mut input = Vec::new();
    for round in 0..30_000 {
        input.clear();
        let len = (next() % 48) as usize;
        for _ in 0..len {
            let r = next();
            input.push(if round % 3 == 0 {
                (r >> 24) as u8
            } else {
                alphabet[(r % alphabet.len() as u64) as usize]
            });
        }
        for ctx in Context::ALL {
            let mut tok = Tokenizer::new(&input, ctx);
            let mut count = 0;
            while let Some(t) = tok.next_token() {
                assert_eq!(input.get(t.range()), Some(t.bytes));
                count += 1;
                assert!(count <= 2 * input.len() + 4, "token flood on {input:?}");
            }
            assert!(!tok.is_error(), "error state on {input:?}");
            assert!(tok.next_token().is_none(), "tokens after end on {input:?}");
            let verdict = xss::detect_in(&input, ctx);
            assert!(!matches!(
                verdict,
                Some(XssMatch {
                    reason: Reason::ParserError,
                    ..
                })
            ));
        }
        // Every prefix of the input, too (truncation is where C over-reads live).
        for cut in 0..input.len() {
            let _ = xss::detect(&input[..cut]);
        }
    }
}
