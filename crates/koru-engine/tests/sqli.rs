//! Runs libinjection's own SQLi test files (copied verbatim into
//! `tests/data/libinjection-sqli/`) and compares against `--EXPECTED--`
//! exactly as the reference `src/testdriver.c` does.

#![allow(clippy::unwrap_used)] // test code: a panic is the failure report

use std::fs;
use std::path::PathBuf;

use koru_engine::detect::sqli::{self, Flags};

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/libinjection-sqli")
}

/// C: `modp_rtrim`.
fn rtrim(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\n' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

struct Case {
    input: Vec<u8>,
    expected: Vec<u8>,
}

/// C: the section state machine in `read_file`.
fn parse_case(raw: &[u8]) -> Option<Case> {
    let mut sections: [Vec<u8>; 3] = Default::default();
    let mut count = 0usize;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        if count == 0 && line == b"--TEST--\n" {
            count = 1;
        } else if count == 1 && line == b"--INPUT--\n" {
            count = 2;
        } else if count == 2 && line == b"--EXPECTED--\n" {
            count = 3;
        } else {
            sections[count.checked_sub(1)?].extend_from_slice(line);
        }
    }
    if count != 3 {
        return None;
    }
    let [_, input, expected] = sections;
    Some(Case {
        input: rtrim(&input).to_vec(),
        expected: rtrim(&expected).to_vec(),
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Tokens,
    Folding,
    Sqli,
}

fn actual(kind: Kind, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match kind {
        Kind::Tokens => {
            for t in sqli::tokenize(input, Flags::QUOTE_NONE | Flags::SQL_ANSI) {
                t.write_testdriver(&mut out);
            }
        }
        Kind::Folding => {
            for t in sqli::fold(input, Flags::QUOTE_NONE | Flags::SQL_ANSI) {
                t.write_testdriver(&mut out);
            }
        }
        Kind::Sqli => {
            if let Some(m) = sqli::detect(input) {
                out.extend_from_slice(m.fingerprint.as_bytes());
            }
        }
    }
    rtrim(&out).to_vec()
}

fn run_kind(kind: Kind, prefix: &str, expected_files: usize) {
    let mut names: Vec<String> = fs::read_dir(data_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix) && n.ends_with(".txt"))
        .collect();
    names.sort();
    assert_eq!(names.len(), expected_files, "number of {prefix}* files");

    let mut failures = Vec::new();
    for name in &names {
        let raw = fs::read(data_dir().join(name)).unwrap();
        let case = parse_case(&raw).unwrap_or_else(|| panic!("malformed test file {name}"));
        let got = actual(kind, &case.input);
        if got != case.expected {
            failures.push(format!(
                "{name}\n  input:    {:?}\n  expected: {:?}\n  got:      {:?}",
                String::from_utf8_lossy(&case.input),
                String::from_utf8_lossy(&case.expected),
                String::from_utf8_lossy(&got),
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} {prefix}* cases failed:\n{}",
        failures.len(),
        names.len(),
        failures.join("\n")
    );
}

#[test]
fn libinjection_test_tokens() {
    run_kind(Kind::Tokens, "test-tokens-", 249);
}

#[test]
fn libinjection_test_folding() {
    run_kind(Kind::Folding, "test-folding-", 119);
}

#[test]
fn libinjection_test_sqli() {
    run_kind(Kind::Sqli, "test-sqli-", 53);
}

#[test]
fn detect_reports_context() {
    use sqli::{CommentMode, Context};

    let m = sqli::detect(b"1 UNION SELECT password FROM users").unwrap();
    assert_eq!(
        (m.context, m.comment_mode),
        (Context::AsIs, CommentMode::Ansi)
    );

    let m = sqli::detect(b"x' OR 1=1 -- ").unwrap();
    assert_eq!(m.fingerprint, "s&1c");
    assert_eq!(m.context, Context::SingleQuote);

    let m = sqli::detect(b"x\" OR 1=1 -- ").unwrap();
    assert_eq!(m.context, Context::DoubleQuote);

    assert_eq!(sqli::detect(b""), None);
    assert_eq!(sqli::detect(b"hello world"), None);
}

#[test]
fn fingerprint_length_is_bounded_by_max_tokens() {
    let fp = sqli::fingerprint(b"1 union select 1,2,3,4,5 from t where a=b", Flags::NONE);
    assert_eq!(fp.len(), sqli::MAX_TOKENS);
}

/// Cheap in-tree robustness check (the heavy differential fuzzing lives in
/// `sqli_differential.rs`): every 1- and 2-byte input, plus a deterministic
/// soup of SQL-ish fragments, in every context, must neither panic nor hang.
#[test]
fn never_panics_on_small_and_odd_inputs() {
    let all_flags = [
        Flags::QUOTE_NONE | Flags::SQL_ANSI,
        Flags::QUOTE_NONE | Flags::SQL_MYSQL,
        Flags::QUOTE_SINGLE | Flags::SQL_ANSI,
        Flags::QUOTE_SINGLE | Flags::SQL_MYSQL,
        Flags::QUOTE_DOUBLE | Flags::SQL_MYSQL,
    ];
    let exercise = |input: &[u8]| {
        let _ = sqli::detect(input);
        for f in all_flags {
            let _ = sqli::tokenize(input, f);
            let _ = sqli::fold(input, f);
            let _ = sqli::fingerprint(input, f);
        }
    };

    for a in 0..=255u8 {
        exercise(&[a]);
        for b in 0..=255u8 {
            exercise(&[a, b]);
        }
    }

    const FRAGMENTS: &[&[u8]] = &[
        b"'", b"\"", b"`", b"\\", b"--", b"#", b"/*", b"*/", b"/*!", b"$", b"$$", b"$a$", b"@",
        b"@@", b"{", b"}", b"(", b")", b"[", b"]", b",", b".", b";", b":", b"::", b"<=>", b"1",
        b"1.e", b"0x", b"0b1", b"q'(", b"nq'[", b"N'", b"U&'", b"x'", b"b'0", b"E'", b"\\N", b" ",
        b"\0", b"\xa0", b"\xff", b"\n", b"select", b"union", b"in", b"not", b"like", b"collate",
        b"a_b", b"user", b"if", b"or", b"1f", b"+", b"-", b"!", b"~", b"=", b"|",
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut buf = Vec::new();
    for _ in 0..20_000 {
        buf.clear();
        for _ in 0..(next() % 12) {
            buf.extend_from_slice(FRAGMENTS[(next() % FRAGMENTS.len() as u64) as usize]);
        }
        exercise(&buf);
    }
}
