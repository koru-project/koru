//! Differential test of the XSS port against the real libinjection C code.
//!
//! Ignored by default because it needs the reference checkout and a C
//! compiler. Run it with:
//!
//! ```text
//! KORU_LIBINJECTION_DIR=/path/to/libinjection \
//!   cargo test --release -p koru-engine --test xss_differential -- --ignored --nocapture
//! ```
//!
//! Environment:
//! - `KORU_LIBINJECTION_DIR` (required): root of the libinjection checkout.
//! - `KORU_XSS_DIFF_DIR`: scratch directory for the C build and temp files
//!   (default: `<system temp>/koru-xss-diff`). Nothing is written to the repo.
//! - `KORU_XSS_REF_BIN`: use this prebuilt `xss_ref_cli` instead of compiling
//!   `tests/data/libinjection-xss/diff/xss_ref_cli.c` with `cc`.
//! - `KORU_XSS_DIFF_N`: number of generated inputs (default 300000).
//! - `KORU_XSS_DIFF_SEED`: PRNG seed (default fixed, so runs are repeatable).
//! - `KORU_XSS_GOLDEN_OUT`: if set, write a sample of inputs with the C
//!   verdicts to this file (used to refresh `golden-verdicts.tsv`).
//!
//! What is compared, for every input: the overall verdict, the verdict for
//! each of the five contexts, and the complete HTML5 token stream (type,
//! offset, length) for each of the five contexts.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use koru_engine::detect::xss::{self, Context, TokenType, Tokenizer, tables};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to a String cannot fail");
    }
    out
}

fn type_code(kind: TokenType) -> u8 {
    // enum html5_type order in libinjection_html5.h
    match kind {
        TokenType::DataText => 0,
        TokenType::TagNameOpen => 1,
        TokenType::TagNameClose => 2,
        TokenType::TagNameSelfclose => 3,
        TokenType::TagData => 4,
        TokenType::TagClose => 5,
        TokenType::AttrName => 6,
        TokenType::AttrValue => 7,
        TokenType::TagComment => 8,
        TokenType::Doctype => 9,
    }
}

/// The port's rendering of one input, in the exact format `xss_ref_cli`
/// prints after the first (echo) column.
fn render(input: &[u8], out: &mut String) {
    out.clear();
    let overall = xss::detect(input);
    let per_ctx: Vec<bool> = Context::ALL
        .iter()
        .map(|&c| xss::detect_in(input, c).is_some())
        .collect();
    // detect() must be exactly "first context that matches".
    let first = Context::ALL
        .iter()
        .zip(&per_ctx)
        .find(|(_, hit)| **hit)
        .map(|(c, _)| *c);
    assert_eq!(
        overall.as_ref().map(|m| m.context),
        first,
        "detect() order for {}",
        hex(input)
    );
    if let Some(m) = &overall {
        assert_eq!(xss::detect_in(input, m.context).as_ref(), Some(m));
    }

    out.push(if overall.is_some() { '1' } else { '0' });
    out.push('\t');
    for hit in &per_ctx {
        out.push(if *hit { '1' } else { '0' });
    }
    out.push('\t');
    for (i, &ctx) in Context::ALL.iter().enumerate() {
        if i > 0 {
            out.push('|');
        }
        let mut tok = Tokenizer::new(input, ctx);
        let mut guard = 0usize;
        while let Some(t) = tok.next_token() {
            assert_eq!(t.range().len(), t.bytes.len());
            assert_eq!(input.get(t.range()), Some(t.bytes));
            write!(out, "{}:{}:{},", type_code(t.kind), t.start, t.bytes.len())
                .expect("writing to a String cannot fail");
            guard += 1;
            assert!(
                guard <= 2 * input.len() + 4,
                "token flood for {}",
                hex(input)
            );
        }
        out.push('=');
        out.push(if tok.is_error() { 'E' } else { '0' });
    }
}

/// Port of the line handling in libinjection's `src/reader.c`
/// (`test_positive`): `fgets` into an 8192-byte buffer, `strlen`, right
/// trim, skip empty and `#` lines, then `modp_url_decode`.
fn reader_inputs(file: &[u8]) -> Vec<Vec<u8>> {
    let mut inputs = Vec::new();
    let mut pos = 0;
    while pos < file.len() {
        // fgets: at most 8191 bytes, stopping after a newline.
        let window = &file[pos..file.len().min(pos + 8191)];
        let take = window
            .iter()
            .position(|&b| b == b'\n')
            .map_or(window.len(), |i| i + 1);
        let chunk = &window[..take];
        pos += take;
        // strlen: the C string ends at the first NUL.
        let mut line = &chunk[..chunk.iter().position(|&b| b == 0).unwrap_or(chunk.len())];
        while let [rest @ .., b' ' | b'\n' | b'\t' | b'\r'] = line {
            line = rest;
        }
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        inputs.push(url_decode(line));
    }
    inputs
}

/// Port of `modp_url_decode` from `src/reader.c`.
fn url_decode(s: &[u8]) -> Vec<u8> {
    fn nibble(ch: u8) -> Option<u8> {
        (ch as char).to_digit(16).map(|d| d as u8)
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() => match (nibble(s[i + 1]), nibble(s[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// xorshift64*: small deterministic PRNG, no dependencies.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const FRAGMENTS: &[&[u8]] = &[
    b"<",
    b">",
    b"/",
    b"=",
    b"'",
    b"\"",
    b"`",
    b"\0",
    b" ",
    b"\t",
    b"\n",
    b"\x0b",
    b"\x0c",
    b"\r",
    b"<",
    b">",
    b"=",
    b"\0",
    b"-",
    b"!",
    b"%",
    b"?",
    b"]",
    b"[",
    b"&",
    b";",
    b"#",
    b":",
    b"<!--",
    b"-->",
    b"--!>",
    b"-\0->",
    b"--",
    b"<![CDATA[",
    b"]]>",
    b"]]",
    b"<!DOCTYPE",
    b"<!doctype html>",
    b"<!",
    b"<%",
    b"%>",
    b"<?",
    b"?>",
    b"</",
    b"/>",
    b"</>",
    b"<a",
    b"</a",
    b"<p ",
    b"<x/",
    b"script",
    b"SCRIPT",
    b"<script>",
    b"</script>",
    b"sc\0ript",
    b"svg",
    b"<svg",
    b"SvGfoo",
    b"xsl",
    b"xss",
    b"xml",
    b"iframe",
    b"object",
    b"embed",
    b"style",
    b"link",
    b"meta",
    b"base",
    b"import",
    b"IMPORT ",
    b"entity",
    b"ENTITY ",
    b"[if",
    b"[IF ",
    b"im\0port",
    b"noscript",
    b"vmlframe",
    b"comment",
    b"isindex",
    b"onload",
    b"onerror",
    b"ONCLICK",
    b"on",
    b"onx",
    b"onloadx",
    b"onlo",
    b"o\0nload",
    b"onlo\0ad",
    b"onzoom",
    b"onwebkitcurrentplaybacktargetiswirelesschanged",
    b"onabort",
    b"onaccesskeynotfound",
    b"href",
    b"HREF",
    b"src",
    b"action",
    b"formaction",
    b"background",
    b"poster",
    b"to",
    b"by",
    b"from",
    b"values",
    b"xlink:href",
    b"xlink",
    b"xmlns",
    b"xmlns:x",
    b"XmLnS",
    b"style",
    b"filter",
    b"datasrc",
    b"dataformatas",
    b"attributename",
    b"attributeName=",
    b"folder",
    b"handler",
    b"lowsrc",
    b"dynsrc",
    b"hr\0ef",
    b"s\0rc",
    b"st\0yle",
    b"javascript:",
    b"JaVa",
    b"java",
    b"jav",
    b"data:",
    b"DATA",
    b"vbscript:",
    b"view-source:",
    b"VIEW-",
    b"j\0ava",
    b"ja\tva",
    b"ja\nva",
    b"ja\rva",
    b" \x01\x7f\x80\xffjava",
    b"\xff",
    b"\x80",
    b"\x7f",
    b"\x20",
    b"&#x6a;",
    b"&#x6A",
    b"&#106;",
    b"&#106",
    b"&#x4a;",
    b"&#74",
    b"&#x",
    b"&#X",
    b"&#",
    b"&#;",
    b"&#x;",
    b"&Tab;",
    b"&NewLine;",
    b"&tab;",
    b"&Tab",
    b"&NewLine",
    b"&amp;",
    b"&#9;",
    b"&#10;",
    b"&#13;",
    b"&#0;",
    b"&#x09",
    b"&#x0a;",
    b"&#x0000006a;",
    b"&#0000106;",
    b"&#330;",
    b"&#x14a;",
    b"&#x1000ff;",
    b"&#x100100;",
    b"&#1114366;",
    b"&#99999999999;",
    b"&#xffffffffff;",
    b"&#x6a&#x61;&#x76&#x61",
    b"&#32;",
    b"&#x20",
    b"&#100;&#97;&#116;&#97;",
    b"&#x76;&#x62;",
    b"&#x41",
    b"&#xg",
    b"&#a",
    b"&x",
    b"&#x6",
    b"&#1",
    b"=\"",
    b"='",
    b"=`",
    b"= ",
    b"\">",
    b"'>",
    b"`>",
    b" >",
    b"/ >",
    b"//",
    b"/ /",
    b"a",
    b"A",
    b"z",
    b"Z",
    b"0",
    b"9",
    b"alert(1)",
    b"x",
    b"1",
];

fn random_bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.below(max + 1);
    (0..n).map(|_| rng.byte()).collect()
}

fn soup(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.below(14) {
        if rng.below(12) == 0 {
            out.push(rng.byte());
        } else {
            out.extend_from_slice(rng.pick(FRAGMENTS));
        }
    }
    out
}

fn mutate(rng: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
    let mut v = rng.pick(corpus).clone();
    for _ in 0..1 + rng.below(4) {
        match rng.below(11) {
            0 => {
                // bit flip
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] ^= 1 << rng.below(8);
                }
            }
            1 => {
                // replace with a random byte
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] = rng.byte();
                }
            }
            2 => v.truncate(rng.below(v.len() + 1)),
            3 => {
                // drop a prefix
                let i = rng.below(v.len() + 1);
                v.drain(..i);
            }
            4 => {
                // splice with another corpus line
                let other = rng.pick(corpus);
                let cut_a = rng.below(v.len() + 1);
                let cut_b = rng.below(other.len() + 1);
                v.truncate(cut_a);
                v.extend_from_slice(&other[cut_b..]);
            }
            5..=7 => {
                // insert an interesting fragment
                let i = rng.below(v.len() + 1);
                let frag = rng.pick(FRAGMENTS);
                v.splice(i..i, frag.iter().copied());
            }
            8 => {
                // delete a range
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    let n = 1 + rng.below((v.len() - i).min(8));
                    v.drain(i..i + n);
                }
            }
            9 => {
                // flip the case of a run
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    let n = 1 + rng.below(8);
                    for b in v.iter_mut().skip(i).take(n) {
                        if b.is_ascii_alphabetic() {
                            *b ^= 0x20;
                        }
                    }
                }
            }
            _ => {
                // insert a NUL
                let i = rng.below(v.len() + 1);
                v.insert(i, 0);
            }
        }
    }
    v
}

fn generate(rng: &mut Rng, xss_corpus: &[Vec<u8>], other_corpus: &[Vec<u8>]) -> Vec<u8> {
    match rng.below(20) {
        0 | 1 => random_bytes(rng, 64),
        2 => {
            // random bytes from a small, markup-heavy alphabet
            let alphabet = b"<>/='\"`\0 \t-!%?][&#;:xXaAoOnN0169sScCrRiIpPtTvVgGlLjJ\x80\xff";
            (0..rng.below(40)).map(|_| *rng.pick(alphabet)).collect()
        }
        3..=6 => soup(rng),
        7..=9 => mutate(rng, other_corpus),
        _ => mutate(rng, xss_corpus),
    }
}

struct Reference {
    bin: PathBuf,
    work: PathBuf,
}

impl Reference {
    fn prepare(libinjection: &Path) -> Reference {
        let work = std::env::var_os("KORU_XSS_DIFF_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("koru-xss-diff"));
        fs::create_dir_all(&work).expect("differential harness: unexpected failure");
        if let Some(bin) = std::env::var_os("KORU_XSS_REF_BIN") {
            return Reference {
                bin: PathBuf::from(bin),
                work,
            };
        }
        let src = libinjection.join("src");
        let cli = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/libinjection-xss/diff/xss_ref_cli.c");
        let bin = work.join("xss_ref_cli");
        let status = Command::new("cc")
            .arg("-O2")
            .arg("-I")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .arg(&cli)
            .arg(src.join("libinjection_xss.c"))
            .arg(src.join("libinjection_html5.c"))
            .status()
            .expect("failed to run cc");
        assert!(status.success(), "building the reference CLI failed");
        Reference { bin, work }
    }

    /// Runs the reference CLI over `stdin_file` and calls `on_line` with
    /// (index, echo column, rest of line) for each output line.
    fn run(
        &self,
        mode: &str,
        stdin_file: &Path,
        mut on_line: impl FnMut(usize, &str, &str),
    ) -> usize {
        let mut child = Command::new(&self.bin)
            .arg(mode)
            .stdin(Stdio::from(
                fs::File::open(stdin_file).expect("differential harness: unexpected failure"),
            ))
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to start the reference CLI");
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .expect("differential harness: unexpected failure"),
        );
        let mut count = 0;
        for line in stdout.lines() {
            let line = line.expect("differential harness: unexpected failure");
            let (echo, rest) = line.split_once('\t').expect("malformed reference output");
            on_line(count, echo, rest);
            count += 1;
        }
        assert!(
            child
                .wait()
                .expect("differential harness: unexpected failure")
                .success(),
            "reference CLI failed"
        );
        count
    }
}

#[derive(Default)]
struct Mismatches {
    count: usize,
    shown: usize,
}

impl Mismatches {
    fn check(&mut self, what: &str, input: &[u8], expected: &str, actual: &str) {
        if expected != actual {
            self.count += 1;
            if self.shown < 20 {
                self.shown += 1;
                eprintln!(
                    "MISMATCH [{what}]\n  input: {}\n  lossy: {:?}\n  C:    {expected}\n  rust: {actual}",
                    hex(input),
                    String::from_utf8_lossy(input)
                );
            }
        }
    }
}

/// (name, C `attribute_t` enumerator) pairs.
type TypedNames = Vec<(String, String)>;

/// Parses the three blacklist tables out of `libinjection_xss.c`.
fn c_tables(source: &str) -> (TypedNames, TypedNames, Vec<String>) {
    fn strip_comments(mut s: &str) -> String {
        let mut out = String::new();
        while let Some(i) = s.find("/*") {
            out.push_str(&s[..i]);
            let rest = &s[i..];
            s = &rest[rest.find("*/").expect("unterminated comment") + 2..];
        }
        out.push_str(s);
        out
    }
    fn body(source: &str, decl: &str) -> String {
        let start = source
            .find(decl)
            .unwrap_or_else(|| panic!("{decl} not found"));
        let rest = &source[start + decl.len()..];
        strip_comments(
            &rest[..rest
                .find("};")
                .expect("differential harness: unexpected failure")],
        )
    }
    fn strings(body: &str) -> Vec<String> {
        body.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }
    fn pairs(body: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for entry in body.split('{').skip(1) {
            let entry = &entry[..entry
                .find('}')
                .expect("differential harness: unexpected failure")];
            if !entry.contains('"') {
                continue; // the {NULL, TYPE_NONE} terminator
            }
            let name = strings(entry).remove(0);
            let kind = entry
                .rsplit(',')
                .next()
                .expect("differential harness: unexpected failure")
                .trim()
                .to_owned();
            out.push((name, kind));
        }
        out
    }
    (
        pairs(&body(source, "static stringtype_t BLACKATTREVENT[] = {")),
        pairs(&body(source, "static stringtype_t BLACKATTR[] = {")),
        strings(&body(source, "static const char *BLACKTAG[] = {")),
    )
}

fn kind_name(kind: tables::AttributeKind) -> &'static str {
    match kind {
        tables::AttributeKind::None => "TYPE_NONE",
        tables::AttributeKind::Black => "TYPE_BLACK",
        tables::AttributeKind::Url => "TYPE_ATTR_URL",
        tables::AttributeKind::Style => "TYPE_STYLE",
        tables::AttributeKind::Indirect => "TYPE_ATTR_INDIRECT",
    }
}

#[test]
#[ignore = "needs KORU_LIBINJECTION_DIR and a C compiler"]
fn differential_against_libinjection() {
    let libinjection = PathBuf::from(
        std::env::var_os("KORU_LIBINJECTION_DIR")
            .expect("set KORU_LIBINJECTION_DIR to the libinjection checkout"),
    );

    // 1. Tables: entry for entry, in order.
    let source = fs::read_to_string(libinjection.join("src/libinjection_xss.c"))
        .expect("differential harness: unexpected failure");
    let (events, attrs, tags) = c_tables(&source);
    let rust_events: Vec<(String, String)> = tables::BLACK_ATTR_EVENTS
        .iter()
        .map(|n| (n.to_string(), "TYPE_BLACK".to_owned()))
        .collect();
    let rust_attrs: Vec<(String, String)> = tables::BLACK_ATTRS
        .iter()
        .map(|(n, k)| (n.to_string(), kind_name(*k).to_owned()))
        .collect();
    let rust_tags: Vec<String> = tables::BLACK_TAGS.iter().map(|n| n.to_string()).collect();
    assert_eq!(events, rust_events, "BLACKATTREVENT differs");
    assert_eq!(attrs, rust_attrs, "BLACKATTR differs");
    assert_eq!(tags, rust_tags, "BLACKTAG differs");
    println!(
        "tables: {} events, {} attributes, {} tags: identical",
        events.len(),
        attrs.len(),
        tags.len()
    );

    let reference = Reference::prepare(&libinjection);
    let mut mismatches = Mismatches::default();
    let mut rendered = String::new();
    let mut golden: Vec<(Vec<u8>, String)> = Vec::new();

    // 2. Corpus files, read the way reader.c reads them.
    let mut files: Vec<PathBuf> = fs::read_dir(libinjection.join("data"))
        .expect("differential harness: unexpected failure")
        .map(|e| e.expect("differential harness: unexpected failure").path())
        .filter(|p| {
            let name = p
                .file_name()
                .expect("differential harness: unexpected failure")
                .to_string_lossy()
                .into_owned();
            name.ends_with(".txt")
                && (name.starts_with("xss-")
                    || name.starts_with("sqli-")
                    || name == "false_positives.txt")
        })
        .collect();
    files.sort();

    let mut xss_corpus: Vec<Vec<u8>> = Vec::new();
    let mut other_corpus: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    let (mut xss_total, mut xss_hit) = (0usize, 0usize);
    let (mut sqli_total, mut sqli_hit) = (0usize, 0usize);
    println!(
        "{:<52} {:>7} {:>7} {:>8}",
        "file", "inputs", "flagged", "rate"
    );
    for path in &files {
        let name = path
            .file_name()
            .expect("differential harness: unexpected failure")
            .to_string_lossy()
            .into_owned();
        let inputs =
            reader_inputs(&fs::read(path).expect("differential harness: unexpected failure"));
        let mut flagged = 0usize;
        let seen = reference.run("corpus", path, |i, echo, rest| {
            let Some(input) = inputs.get(i) else {
                return; // count mismatch is reported below
            };
            mismatches.check("corpus decode", input, echo, &hex(input));
            render(input, &mut rendered);
            mismatches.check(&name, input, rest, &rendered);
            if rendered.starts_with('1') {
                flagged += 1;
            }
            let keep = if name == "xss-shazzer.txt" {
                i % 160 == 0
            } else {
                !name.starts_with("sqli-") || i % 100 == 0
            };
            if keep {
                golden.push((input.clone(), rest[..7].to_owned()));
            }
        });
        assert_eq!(
            seen,
            inputs.len(),
            "{name}: reference read a different number of lines"
        );
        total += seen;
        let is_xss = name.starts_with("xss-");
        if is_xss || name == "false_positives.txt" {
            println!(
                "{:<52} {:>7} {:>7} {:>7.2}%",
                name,
                seen,
                flagged,
                100.0 * flagged as f64 / seen.max(1) as f64
            );
        }
        if is_xss {
            xss_total += seen;
            xss_hit += flagged;
            xss_corpus.extend(inputs);
        } else {
            if name.starts_with("sqli-") {
                sqli_total += seen;
                sqli_hit += flagged;
            }
            other_corpus.extend(inputs);
        }
    }
    println!(
        "{:<52} {:>7} {:>7} {:>7.2}%",
        "xss-* total",
        xss_total,
        xss_hit,
        100.0 * xss_hit as f64 / xss_total as f64
    );
    println!(
        "{:<52} {:>7} {:>7} {:>7.2}%",
        "sqli-* total",
        sqli_total,
        sqli_hit,
        100.0 * sqli_hit as f64 / sqli_total as f64
    );
    println!(
        "corpus inputs compared: {total}, mismatches so far: {}",
        mismatches.count
    );

    // 3. Generated inputs.
    let n: usize = std::env::var("KORU_XSS_DIFF_N")
        .ok()
        .map(|v| v.parse().expect("differential harness: unexpected failure"))
        .unwrap_or(300_000);
    let seed: u64 = std::env::var("KORU_XSS_DIFF_SEED")
        .ok()
        .map(|v| v.parse().expect("differential harness: unexpected failure"))
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut rng = Rng(seed | 1);
    let generated: Vec<Vec<u8>> = (0..n)
        .map(|_| generate(&mut rng, &xss_corpus, &other_corpus))
        .collect();
    let hex_path = reference
        .work
        .join(format!("generated-{}.hex", std::process::id()));
    {
        let mut f = std::io::BufWriter::new(
            fs::File::create(&hex_path).expect("differential harness: unexpected failure"),
        );
        for input in &generated {
            writeln!(f, "{}", hex(input)).expect("write failed");
        }
        f.flush().expect("differential harness: unexpected failure");
    }
    let before = mismatches.count;
    let mut gen_flagged = 0usize;
    let seen = reference.run("hex", &hex_path, |i, _echo, rest| {
        let input = &generated[i];
        render(input, &mut rendered);
        mismatches.check("generated", input, rest, &rendered);
        if rendered.starts_with('1') {
            gen_flagged += 1;
        }
        if i % (n / 2000).max(1) == 0 && input.len() <= 200 {
            golden.push((input.clone(), rest[..7].to_owned()));
        }
    });
    fs::remove_file(&hex_path).ok();
    assert_eq!(
        seen, n,
        "reference processed a different number of generated inputs"
    );
    println!(
        "generated inputs compared: {n} (seed {seed:#x}, {gen_flagged} flagged), mismatches: {}",
        mismatches.count - before
    );

    // 4. Throughput of detect() on the corpus (meaningful in --release only).
    let all: Vec<&Vec<u8>> = xss_corpus.iter().chain(&other_corpus).collect();
    let bytes: usize = all.iter().map(|v| v.len()).sum();
    let rounds = 5;
    let start = Instant::now();
    let mut hits = 0usize;
    for _ in 0..rounds {
        for input in &all {
            hits += usize::from(
                std::hint::black_box(xss::detect(std::hint::black_box(input))).is_some(),
            );
        }
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "throughput ({}): {:.0} inputs/s, {:.1} MB/s over {} corpus inputs x {rounds} ({} hits/round)",
        if cfg!(debug_assertions) {
            "DEBUG build"
        } else {
            "release build"
        },
        (all.len() * rounds) as f64 / secs,
        (bytes * rounds) as f64 / secs / 1e6,
        all.len(),
        hits / rounds
    );

    if let Some(path) = std::env::var_os("KORU_XSS_GOLDEN_OUT") {
        let mut out = String::from(
            "# Verdicts of the libinjection C reference, produced by tests/xss_differential.rs.\n\
             # <hex input>\\t<overall>\\t<data,noquote,single,double,backquote>\n",
        );
        for (input, verdict) in &golden {
            writeln!(out, "{}\t{verdict}", hex(input)).expect("write failed");
        }
        fs::write(&path, out).expect("differential harness: unexpected failure");
        println!(
            "wrote {} golden lines to {}",
            golden.len(),
            PathBuf::from(path).display()
        );
    }

    println!(
        "TOTAL inputs compared: {}, mismatches: {}",
        total + n,
        mismatches.count
    );
    assert_eq!(mismatches.count, 0, "port and reference disagree");
}
