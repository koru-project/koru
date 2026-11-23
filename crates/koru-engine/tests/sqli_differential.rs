//! Differential test of the SQLi port against the real libinjection C code,
//! plus corpus statistics. Everything here is `#[ignore]`d because it needs
//! the reference checkout and `gcc`:
//!
//! ```text
//! KORU_LIBINJECTION_DIR=/path/to/libinjection \
//! KORU_SQLI_DIFF_DIR=/some/scratch/dir \
//!   cargo test --release -p koru-engine --test sqli_differential -- --ignored --nocapture
//! ```
//!
//! `KORU_SQLI_DIFF_DIR` (default: `$TMPDIR/koru-sqli-diff`) receives the C
//! driver source, its binary and the generated input file. Nothing is written
//! inside the repository. `KORU_SQLI_DIFF_SCALE` multiplies the number of
//! generated inputs (default 1 => 560k).
//!
//! For every input the C driver and the port each print one line containing
//! the `libinjection_is_sqli` verdict and final fingerprint and, for each of
//! the five (quote, comment) contexts, the token count and a hash of every
//! raw token, the folded token count and hash, the fingerprint, the
//! `check_fingerprint` verdict and the token/fold statistics. Lines must be
//! byte-identical.

#![allow(clippy::unwrap_used)] // test code: a panic is the failure report

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use koru_engine::detect::sqli::{self, Flags, State, Token};

const DRIVER_C: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libinjection.h"
#include "libinjection_sqli.h"

/* ---- copied verbatim from libinjection src/reader.c ---- */
static int urlcharmap(char ch) {
    switch (ch) {
    case '0': return 0;
    case '1': return 1;
    case '2': return 2;
    case '3': return 3;
    case '4': return 4;
    case '5': return 5;
    case '6': return 6;
    case '7': return 7;
    case '8': return 8;
    case '9': return 9;
    case 'a': case 'A': return 10;
    case 'b': case 'B': return 11;
    case 'c': case 'C': return 12;
    case 'd': case 'D': return 13;
    case 'e': case 'E': return 14;
    case 'f': case 'F': return 15;
    default: return 256;
    }
}

static size_t modp_url_decode(char *dest, const char *s, size_t len) {
    const char *deststart = dest;
    size_t i = 0;
    int d = 0;
    while (i < len) {
        switch (s[i]) {
        case '+':
            *dest++ = ' ';
            i += 1;
            break;
        case '%':
            if (i + 2 < len) {
                d = (urlcharmap(s[i + 1]) << 4) | urlcharmap(s[i + 2]);
                if (d < 256) {
                    *dest = (char)d;
                    dest++;
                    i += 3;
                } else {
                    *dest++ = '%';
                    i += 1;
                }
            } else {
                *dest++ = '%';
                i += 1;
            }
            break;
        default:
            *dest++ = s[i];
            i += 1;
        }
    }
    *dest = '\0';
    return (size_t)(dest - deststart);
}

static size_t modp_rtrim(char *str, size_t len) {
    while (len) {
        char c = str[len - 1];
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
            str[len - 1] = '\0';
            len -= 1;
        } else {
            break;
        }
    }
    return len;
}
/* ---- end of reader.c excerpts ---- */

static uint64_t g_h;
static void hb(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; ++i) {
        g_h ^= b[i];
        g_h *= 1099511628211ULL;
    }
}
static void hu(uint64_t v) { hb(&v, 8); }
static void hash_token(const stoken_t *t) {
    hu((uint64_t)t->pos);
    hu((uint64_t)t->len);
    hu((uint64_t)(int64_t)t->count);
    hu((uint64_t)(unsigned char)t->type);
    hu((uint64_t)(unsigned char)t->str_open);
    hu((uint64_t)(unsigned char)t->str_close);
    hb(t->val, sizeof(t->val));
}
static void hex(const char *s) {
    if (!*s) {
        putchar('-');
    }
    for (; *s; ++s) {
        printf("%02x", (unsigned char)*s);
    }
}

static const int g_flags[5] = {
    FLAG_QUOTE_NONE | FLAG_SQL_ANSI,   FLAG_QUOTE_NONE | FLAG_SQL_MYSQL,
    FLAG_QUOTE_SINGLE | FLAG_SQL_ANSI, FLAG_QUOTE_SINGLE | FLAG_SQL_MYSQL,
    FLAG_QUOTE_DOUBLE | FLAG_SQL_MYSQL};

static void run(const char *s, size_t len) {
    struct libinjection_sqli_state sf;
    int issqli, i, k, n;

    libinjection_sqli_init(&sf, s, len, 0);
    issqli = libinjection_is_sqli(&sf);
    printf("%d ", issqli);
    hex(sf.fingerprint);

    for (k = 0; k < 5; ++k) {
        libinjection_sqli_init(&sf, s, len, g_flags[k]);
        g_h = 14695981039346656037ULL;
        n = 0;
        while (libinjection_sqli_tokenize(&sf)) {
            hash_token(sf.current);
            n += 1;
        }
        printf(" | %d %016llx", n, (unsigned long long)g_h);

        libinjection_sqli_init(&sf, s, len, g_flags[k]);
        n = libinjection_sqli_fold(&sf);
        g_h = 14695981039346656037ULL;
        for (i = 0; i < n && i < 8; ++i) {
            hash_token(&sf.tokenvec[i]);
        }
        printf(" %d %016llx ", n, (unsigned long long)g_h);

        libinjection_sqli_init(&sf, s, len, g_flags[k]);
        hex(libinjection_sqli_fingerprint(&sf, g_flags[k]));
        printf(" %d %d %d", libinjection_sqli_check_fingerprint(&sf) ? 1 : 0,
               sf.stats_tokens, sf.stats_folds);
    }
    putchar('\n');
}

int main(int argc, char **argv) {
    int i;
    if (argc >= 3 && strcmp(argv[1], "lines") == 0) {
        /* same reading loop as reader.c test_positive() */
        static char linebuf[8192];
        for (i = 2; i < argc; ++i) {
            FILE *fd = fopen(argv[i], "r");
            if (fd == NULL) {
                fprintf(stderr, "cannot open %s\n", argv[i]);
                return 2;
            }
            while (fgets(linebuf, sizeof(linebuf), fd)) {
                size_t len = modp_rtrim(linebuf, strlen(linebuf));
                if (len == 0) {
                    continue;
                }
                if (linebuf[0] == '#') {
                    continue;
                }
                len = modp_url_decode(linebuf, linebuf, len);
                run(linebuf, len);
            }
            fclose(fd);
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "framed") == 0) {
        /* u32 little-endian length + raw bytes, repeated */
        FILE *fd = fopen(argv[2], "rb");
        unsigned char hdr[4];
        if (fd == NULL) {
            fprintf(stderr, "cannot open %s\n", argv[2]);
            return 2;
        }
        while (fread(hdr, 1, 4, fd) == 4) {
            size_t len = (size_t)hdr[0] | ((size_t)hdr[1] << 8) |
                         ((size_t)hdr[2] << 16) | ((size_t)hdr[3] << 24);
            /* exact-size heap copy so ASan sees any over-read */
            char *buf = (char *)malloc(len ? len : 1);
            if (buf == NULL || fread(buf, 1, len, fd) != len) {
                fprintf(stderr, "short read\n");
                return 2;
            }
            run(buf, len);
            free(buf);
        }
        fclose(fd);
        return 0;
    }
    fprintf(stderr, "usage: %s lines FILE... | framed FILE\n", argv[0]);
    return 2;
}
"#;

const ALL_FLAGS: [Flags; 5] = [
    Flags(Flags::QUOTE_NONE.0 | Flags::SQL_ANSI.0),
    Flags(Flags::QUOTE_NONE.0 | Flags::SQL_MYSQL.0),
    Flags(Flags::QUOTE_SINGLE.0 | Flags::SQL_ANSI.0),
    Flags(Flags::QUOTE_SINGLE.0 | Flags::SQL_MYSQL.0),
    Flags(Flags::QUOTE_DOUBLE.0 | Flags::SQL_MYSQL.0),
];

const FNV_OFFSET: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

fn hb(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(FNV_PRIME);
    }
}

fn hash_token(h: &mut u64, t: &Token) {
    hb(h, &(t.pos as u64).to_le_bytes());
    hb(h, &(t.len as u64).to_le_bytes());
    hb(h, &(i64::from(t.count) as u64).to_le_bytes());
    hb(h, &u64::from(t.kind).to_le_bytes());
    hb(h, &u64::from(t.str_open).to_le_bytes());
    hb(h, &u64::from(t.str_close).to_le_bytes());
    hb(h, &t.val);
}

fn hex(out: &mut String, s: &[u8]) {
    if s.is_empty() {
        out.push('-');
    }
    for b in s {
        write!(out, "{b:02x}").unwrap();
    }
}

/// The port's rendition of the C driver's `run()` output line.
fn rust_line(input: &[u8], out: &mut String) {
    let mut st = State::new(input, Flags::NONE);
    let is = st.is_sqli();
    write!(out, "{} ", u8::from(is)).unwrap();
    hex(out, st.fingerprint());

    for flags in ALL_FLAGS {
        let mut st = State::new(input, flags);
        let mut h = FNV_OFFSET;
        let mut n = 0usize;
        while st.tokenize() {
            hash_token(&mut h, st.current());
            n += 1;
        }
        write!(out, " | {n} {h:016x}").unwrap();

        let mut st = State::new(input, flags);
        let n = st.fold();
        let mut h = FNV_OFFSET;
        for i in 0..n.min(8) {
            hash_token(&mut h, st.token(i).unwrap());
        }
        write!(out, " {n} {h:016x} ").unwrap();

        let mut st = State::new(input, flags);
        st.compute_fingerprint(flags);
        hex(out, st.fingerprint());
        write!(
            out,
            " {} {} {}",
            u8::from(st.check_fingerprint()),
            st.stats_tokens(),
            st.stats_folds()
        )
        .unwrap();
    }
    out.push('\n');
}

fn reference_dir() -> PathBuf {
    let dir = std::env::var_os("KORU_LIBINJECTION_DIR")
        .expect("set KORU_LIBINJECTION_DIR to a libinjection checkout");
    PathBuf::from(dir)
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::var_os("KORU_SQLI_DIFF_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("koru-sqli-diff"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compile the C driver against the reference sources; returns the binary.
/// `tag` keeps concurrently running tests from clobbering each other.
fn build_driver(tag: &str) -> PathBuf {
    let reference = reference_dir();
    let scratch = scratch_dir();
    let src = scratch.join(format!("sqli_diff_driver_{tag}.c"));
    let bin = scratch.join(format!("sqli_diff_driver_{tag}"));
    fs::write(&src, DRIVER_C).unwrap();
    let mut cmd = Command::new("gcc");
    cmd.args(["-O1", "-g", "-std=c99", "-Wall"]);
    if std::env::var_os("KORU_SQLI_DIFF_ASAN").is_some() {
        cmd.args(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]);
    }
    let status = cmd
        .arg("-I")
        .arg(reference.join("src"))
        .arg("-o")
        .arg(&bin)
        .arg(&src)
        .arg(reference.join("src/libinjection_sqli.c"))
        .status()
        .expect("failed to run gcc");
    assert!(status.success(), "gcc failed");
    bin
}

fn corpus_files() -> Vec<PathBuf> {
    let data = reference_dir().join("data");
    let mut files: Vec<PathBuf> = fs::read_dir(&data)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("sqli-") && name.ends_with(".txt")
        })
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files
}

fn false_positives_file() -> PathBuf {
    reference_dir().join("data/false_positives.txt")
}

fn rtrim(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\n' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

/// Port of reader.c `modp_url_decode` (note: a `%XX` in the last three bytes
/// needs `i + 2 < len`, so a trailing `%XX` *is* decoded but `%X` is not).
fn url_decode(s: &[u8]) -> Vec<u8> {
    fn hexval(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() => match (hexval(s[i + 1]), hexval(s[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push((a << 4) | b);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Reads a corpus file the way reader.c does: `fgets` into an 8192-byte
/// buffer (so longer lines are split), C-string length (cut at the first
/// NUL), rtrim, skip empty and `#` lines, URL-decode.
fn read_corpus(path: &Path) -> Vec<Vec<u8>> {
    const CHUNK: usize = 8191;
    let raw = fs::read(path).unwrap();
    let mut out = Vec::new();
    for line in raw.split_inclusive(|&b| b == b'\n') {
        for chunk in line.chunks(CHUNK) {
            let end = chunk.iter().position(|&b| b == 0).unwrap_or(chunk.len());
            let trimmed = rtrim(&chunk[..end]);
            if trimmed.is_empty() || trimmed[0] == b'#' {
                continue;
            }
            out.push(url_decode(trimmed));
        }
    }
    out
}

fn show(input: &[u8]) -> String {
    input
        .iter()
        .flat_map(|&b| std::ascii::escape_default(b))
        .map(char::from)
        .collect()
}

/// Compare C output against the port for `inputs`; returns mismatch count.
fn compare(c_stdout: &[u8], inputs: &[Vec<u8>], label: &str) -> usize {
    let c_lines: Vec<&[u8]> = c_stdout.split(|&b| b == b'\n').collect();
    let c_lines = &c_lines[..c_lines.len() - 1]; // trailing empty piece
    assert_eq!(
        c_lines.len(),
        inputs.len(),
        "{label}: C driver produced a different line count"
    );

    let mut mismatches = 0usize;
    let mut line = String::new();
    for (input, c_line) in inputs.iter().zip(c_lines) {
        line.clear();
        rust_line(input, &mut line);
        if line.trim_end().as_bytes() != *c_line {
            mismatches += 1;
            if mismatches <= 20 {
                eprintln!(
                    "MISMATCH [{label}] input (len {}): {}\n  C:    {}\n  Rust: {}",
                    input.len(),
                    show(input),
                    String::from_utf8_lossy(c_line),
                    line.trim_end()
                );
            }
        }
    }
    eprintln!(
        "{label}: compared {} inputs, {mismatches} mismatches",
        inputs.len()
    );
    mismatches
}

#[test]
#[ignore = "needs KORU_LIBINJECTION_DIR and gcc"]
fn differential_corpus() {
    let bin = build_driver("corpus");
    let mut files = corpus_files();
    files.push(false_positives_file());

    let mut total = 0usize;
    let mut mismatches = 0usize;
    for file in &files {
        let out = Command::new(&bin).arg("lines").arg(file).output().unwrap();
        assert!(
            out.status.success(),
            "C driver failed on {}",
            file.display()
        );
        let inputs = read_corpus(file);
        total += inputs.len();
        let name = file.file_name().unwrap().to_string_lossy();
        mismatches += compare(&out.stdout, &inputs, &name);
    }
    eprintln!("differential_corpus: {total} inputs compared, {mismatches} mismatches");
    assert_eq!(mismatches, 0);
    assert!(total > 80_000, "corpus unexpectedly small: {total}");
}

/// xorshift64*; deterministic so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }
}

/// Fragments that steer inputs into the interesting corners of the tokenizer
/// and folder.
const FRAGMENTS: &[&[u8]] = &[
    b"'",
    b"\"",
    b"`",
    b"''",
    b"\"\"",
    b"\\'",
    b"\\\\",
    b"\\",
    b"\\N",
    b"--",
    b"-- ",
    b"--\n",
    b"#",
    b"/*",
    b"*/",
    b"/*!",
    b"/**/",
    b"/*/*",
    b";",
    b";;",
    b"(",
    b")",
    b"((",
    b"))",
    b"{",
    b"}",
    b"[",
    b"]",
    b"@",
    b"@@",
    b"@`",
    b"@'",
    b"$",
    b"$$",
    b"$a$",
    b"$1,0.0",
    b"$.",
    b",",
    b".",
    b":",
    b"::",
    b":=",
    b"<=>",
    b"<>",
    b"!=",
    b"!!",
    b"||",
    b"&&",
    b"|",
    b"&",
    b"^",
    b"~",
    b"!",
    b"+",
    b"-",
    b"*",
    b"/",
    b"%",
    b"=",
    b"<",
    b">",
    b"?",
    b"\0",
    b"\xa0",
    b"\x7f",
    b"\x80",
    b"\xff",
    b" ",
    b"\t",
    b"\n",
    b"\r",
    b"\x0b",
    b"\x0c",
    b"0",
    b"1",
    b"12",
    b"1.",
    b".1",
    b"1.e",
    b"1.e5",
    b"1e",
    b"1e+",
    b"1e-3",
    b"1f",
    b"1d ",
    b"1fu",
    b"0x",
    b"0x1f",
    b"0b",
    b"0b01",
    b"0xg",
    b"x'",
    b"x'1f'",
    b"X'zz'",
    b"b'",
    b"b'01'",
    b"B'2'",
    b"q'(",
    b"q'[a]'",
    b"Q'<",
    b"q'!",
    b"nq'{",
    b"Nq'x",
    b"n'",
    b"N'a'",
    b"e'",
    b"E'a\\''",
    b"u&'",
    b"U&'a'",
    b"sp_password",
    b"a_b",
    b"a.b",
    b"a`b",
    b"select.",
    b"select`",
    b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    b"1111111111111111111111111111111111111111",
];

const WORDS: &[&[u8]] = &[
    b"select",
    b"SELECT",
    b"union",
    b"UNION",
    b"all",
    b"distinct",
    b"from",
    b"where",
    b"and",
    b"or",
    b"xor",
    b"not",
    b"in",
    b"like",
    b"is",
    b"null",
    b"between",
    b"into",
    b"outfile",
    b"dumpfile",
    b"insert",
    b"update",
    b"delete",
    b"drop",
    b"table",
    b"values",
    b"set",
    b"group",
    b"order",
    b"by",
    b"having",
    b"limit",
    b"offset",
    b"case",
    b"when",
    b"then",
    b"else",
    b"end",
    b"if",
    b"IF",
    b"exec",
    b"execute",
    b"declare",
    b"waitfor",
    b"delay",
    b"sleep",
    b"benchmark",
    b"user",
    b"USER",
    b"user_id",
    b"user_name",
    b"database",
    b"password",
    b"current_user",
    b"current_date",
    b"current_time",
    b"current_timestamp",
    b"localtime",
    b"localtimestamp",
    b"version",
    b"concat",
    b"char",
    b"ascii",
    b"substring",
    b"cast",
    b"convert",
    b"as",
    b"int",
    b"varchar",
    b"binary",
    b"collate",
    b"latin1_bin",
    b"utf8",
    b"natural",
    b"join",
    b"left",
    b"right",
    b"inner",
    b"outer",
    b"cross",
    b"on",
    b"using",
    b"exists",
    b"any",
    b"some",
    b"div",
    b"mod",
    b"sounds",
    b"regexp",
    b"rlike",
    b"boolean",
    b"mode",
    b"for",
    b"own",
    b"next",
    b"value",
    b"at",
    b"time",
    b"zone",
    b"with",
    b"rollup",
    b"lock",
    b"share",
    b"begin",
    b"goto",
    b"print",
    b"shutdown",
    b"true",
    b"false",
    b"foo",
    b"bar",
    b"x",
    b"id",
    b"pg_sleep",
    b"load_file",
    b"is distinct",
    b"sp_password",
    b"intersect",
    b"except",
    b"minus",
    b"top",
    b"percent",
    b"create",
    b"alter",
    b"procedure",
];

const SQL_ALPHABET: &[u8] =
    b"  ''\"\"``\\()(){}[],,..;;::@@$$##--//**++==<>!~|&^%?01239aAbBeEfFdDnNqQuUxX_\n\0\xa0\xff";

fn mutate(rng: &mut Rng, pool: &[Vec<u8>]) -> Vec<u8> {
    let mut v = pool[rng.below(pool.len())].clone();
    let rounds = 1 + rng.below(3);
    for _ in 0..rounds {
        match rng.below(9) {
            // random byte flips / replacements
            0 | 1 => {
                for _ in 0..1 + rng.below(4) {
                    if v.is_empty() {
                        break;
                    }
                    let i = rng.below(v.len());
                    if rng.below(2) == 0 {
                        v[i] ^= 1 << rng.below(8);
                    } else {
                        v[i] = rng.next() as u8;
                    }
                }
            }
            // truncations
            2 => {
                let n = rng.below(v.len() + 1);
                v.truncate(n);
            }
            3 => {
                let n = rng.below(v.len() + 1);
                v.drain(..n);
            }
            // splice with another corpus line
            4 => {
                let other = &pool[rng.below(pool.len())];
                let a = rng.below(v.len() + 1);
                let b = rng.below(other.len() + 1);
                v.truncate(a);
                v.extend_from_slice(&other[b..]);
            }
            // quote / comment / odd-fragment insertions
            5 | 6 => {
                for _ in 0..1 + rng.below(3) {
                    let i = rng.below(v.len() + 1);
                    let frag = rng.pick(FRAGMENTS);
                    v.splice(i..i, frag.iter().copied());
                }
            }
            // delete a range
            7 => {
                if !v.is_empty() {
                    let a = rng.below(v.len());
                    let b = (a + 1 + rng.below(8)).min(v.len());
                    v.drain(a..b);
                }
            }
            // keyword insertion
            _ => {
                let i = rng.below(v.len() + 1);
                let mut frag = vec![b' '];
                frag.extend_from_slice(rng.pick(WORDS));
                frag.push(b' ');
                v.splice(i..i, frag);
            }
        }
    }
    v
}

fn generate(pool: &[Vec<u8>], scale: usize) -> Vec<Vec<u8>> {
    let mut rng = Rng(0x00c0_ffee_1234_5678);
    let mut inputs = Vec::new();

    // 1. mutations of corpus lines
    for _ in 0..300_000 * scale {
        inputs.push(mutate(&mut rng, pool));
    }
    // 2. pure random bytes (NUL and >= 0x80 included)
    for _ in 0..60_000 * scale {
        let n = rng.below(48);
        inputs.push((0..n).map(|_| rng.next() as u8).collect());
    }
    // 3. random strings over an SQL-heavy alphabet
    for _ in 0..80_000 * scale {
        let n = rng.below(40);
        inputs.push(
            (0..n)
                .map(|_| SQL_ALPHABET[rng.below(SQL_ALPHABET.len())])
                .collect(),
        );
    }
    // 4. token soup: words, numbers and fragments with optional separators;
    //    this is what exercises the folding rules hardest
    for _ in 0..120_000 * scale {
        let mut v = Vec::new();
        for _ in 0..1 + rng.below(14) {
            match rng.below(10) {
                0..=3 => v.extend_from_slice(rng.pick(WORDS)),
                4..=7 => v.extend_from_slice(rng.pick(FRAGMENTS)),
                8 => v.extend_from_slice(rng.below(1000).to_string().as_bytes()),
                _ => v.push(rng.next() as u8),
            }
            if rng.below(3) != 0 {
                v.push(b' ');
            }
        }
        inputs.push(v);
    }
    inputs
}

#[test]
#[ignore = "needs KORU_LIBINJECTION_DIR and gcc"]
fn differential_generated() {
    let bin = build_driver("generated");
    let scale: usize = std::env::var("KORU_SQLI_DIFF_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    let mut pool = Vec::new();
    for file in corpus_files() {
        pool.extend(read_corpus(&file));
    }
    pool.extend(read_corpus(&false_positives_file()));

    let inputs = generate(&pool, scale);
    let framed_path = scratch_dir().join("generated_inputs.bin");
    let mut framed = Vec::new();
    for input in &inputs {
        framed.extend_from_slice(&(input.len() as u32).to_le_bytes());
        framed.extend_from_slice(input);
    }
    fs::write(&framed_path, &framed).unwrap();

    let out = Command::new(&bin)
        .arg("framed")
        .arg(&framed_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "C driver failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mismatches = compare(&out.stdout, &inputs, "generated");

    let with_nul = inputs.iter().filter(|i| i.contains(&0)).count();
    let with_high = inputs
        .iter()
        .filter(|i| i.iter().any(|&b| b >= 0x80))
        .count();
    let flagged = inputs.iter().filter(|i| sqli::detect(i).is_some()).count();
    eprintln!(
        "differential_generated: {} inputs ({with_nul} with NUL, {with_high} with bytes >= 0x80, \
         {flagged} flagged as SQLi), {mismatches} mismatches",
        inputs.len()
    );
    assert_eq!(mismatches, 0);
    assert!(inputs.len() >= 200_000);
}

/// Detection rate per corpus file, false positives and throughput of the
/// port. Not a pass/fail test beyond sanity; run with `--release --nocapture`.
#[test]
#[ignore = "needs KORU_LIBINJECTION_DIR"]
fn corpus_stats() {
    let mut per_file = Vec::new();
    let mut all = Vec::new();
    for file in corpus_files() {
        let inputs = read_corpus(&file);
        let hits = inputs.iter().filter(|i| sqli::detect(i).is_some()).count();
        per_file.push((
            file.file_name().unwrap().to_string_lossy().into_owned(),
            hits,
            inputs.len(),
        ));
        all.extend(inputs);
    }
    let total: usize = per_file.iter().map(|f| f.2).sum();
    let hits: usize = per_file.iter().map(|f| f.1).sum();
    per_file.sort_by(|a, b| {
        (a.1 as f64 / a.2 as f64)
            .partial_cmp(&(b.1 as f64 / b.2 as f64))
            .unwrap()
    });
    eprintln!("detection rate, lowest first:");
    for (name, h, n) in &per_file {
        eprintln!(
            "  {:6.2}%  {h:>6}/{n:<6} {name}",
            100.0 * *h as f64 / *n as f64
        );
    }
    eprintln!(
        "overall: {hits}/{total} = {:.3}%",
        100.0 * hits as f64 / total as f64
    );

    let fps = read_corpus(&false_positives_file());
    let flagged: Vec<&Vec<u8>> = fps.iter().filter(|i| sqli::detect(i).is_some()).collect();
    eprintln!(
        "false_positives.txt: {} of {} flagged",
        flagged.len(),
        fps.len()
    );
    for f in &flagged {
        eprintln!("  FP: {}", show(f));
    }

    all.extend(fps);
    let bytes: usize = all.iter().map(Vec::len).sum();
    let rounds = 20;
    let start = Instant::now();
    let mut n = 0usize;
    for _ in 0..rounds {
        for input in &all {
            n += usize::from(sqli::detect(std::hint::black_box(input)).is_some());
        }
    }
    let secs = start.elapsed().as_secs_f64();
    let count = all.len() * rounds;
    eprintln!(
        "throughput: {:.0} inputs/s, {:.1} MB/s ({} inputs, avg {} bytes, {} detected/round, \
         single thread{})",
        count as f64 / secs,
        (bytes * rounds) as f64 / secs / 1e6,
        all.len(),
        bytes / all.len(),
        n / rounds,
        if cfg!(debug_assertions) {
            ", DEBUG BUILD"
        } else {
            ""
        },
    );
    assert!(hits > 0);
}
