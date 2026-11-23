# Koru design

Koru is an open-source web application firewall written in Rust, intended as a
replacement for Chaitin SafeLine: a reverse proxy that inspects every request
with an open, testable detection engine. Status: design agreed, implementation
starting (2026-11-22).

## Goals

1. Match or beat SafeLine "Balance" on the BlazeHTTP corpus (detection rate and
   false-positive rate), measured by us on the current corpus.
2. Every detection decision is explainable: which value, where in the request,
   after which decodings, which detector, what score.
3. One binary, one config file. No Redis, no Postgres, no nginx.
4. The engine is a pure library: no I/O, no async, fuzzable, benchmarkable.

Non-goals for now: web UI, clustering, response-body inspection, a ModSecurity
rule-language interpreter.

## Workspace

| Crate | Role |
|---|---|
| `koru-engine` | Parsing, decoding, detectors, rules, scoring. No I/O. |
| `koru-proxy` | Pingora `ProxyHttp` implementation, config, TLS, logging. |
| `koru-cli` | The `koru` binary: `run`, `check` (validate config), `inspect` (run the engine on a raw HTTP request file), `bench` (replay a corpus in-process). |
| `koru-admin` | Later: Axum API + static React UI, following kutup's conventions. |

`references/` (sibling directory, not in this repository) holds third-party
clones for study. GPL/AGPL sources there (SafeLine, BlazeHTTP, BunkerWeb) are
read for ideas and run as external tools only; no code or samples are copied
in. libinjection (BSD-3) and CRS/Coraza/Pingora (Apache-2.0) may be ported or
converted with attribution.

## Request flow

```
client ──TLS──> Pingora listener
  request_filter:
    1. site lookup by Host/SNI          -> 404/421 if unknown
    2. ACL (IP / CIDR allow, deny)      -> allow skips detection
    3. rate limit (pingora-limits)
    4. body: buffered before upstream connect (early_body_buffer),
       up to body_inspect_limit. A body declared larger than the limit is
       forwarded uninspected (oversize_body = "pass", default) or rejected
       with 413 ("reject"). A chunked body of unknown length that outgrows
       the limit is always rejected with 413.
    5. engine.inspect(&RequestView) -> Verdict
    6. mode: off | detect (log only) | block (403 + event id)
  upstream_peer -> forward
  logging: one structured event per request that scored > 0 or was blocked
```

Engine failures (panic, time budget exceeded) follow a per-site `on_error`
policy: `pass` (default) or `block`. The engine runs under a per-request time
budget; CPU-heavy inspection of large bodies moves to a blocking thread pool.

## Engine pipeline

### 1. Extraction: request -> located values

Each value carries a `Location` so every finding is attributable:
`Path`, `PathSegment(i)`, `QueryName(k)`, `QueryValue(k)`, `Header(name)`,
`CookieName(k)`, `CookieValue(k)`, `BodyForm(k)`, `BodyJson(pointer)`,
`BodyXmlText(path)`, `BodyXmlAttr(path)`, `MultipartField(name)`,
`MultipartFilename(name)`, `MultipartFile(name)`, `BodyRaw`.

Body parser is chosen from Content-Type, with sniffing as a fallback (a JSON
body sent as `text/plain` is still parsed as JSON). JSON keys are values too.
Hard limits on argument count, nesting depth, and total decoded bytes; hitting
a limit is itself a finding (`protocol/limit`), never a silent skip.

### 2. Decoding: value -> decode tree

For each value, try decoders and keep every distinct variant with its chain
(e.g. `url > base64 > json-unicode`), to a fixed point with depth and fan-out
limits. Decoders: URL (`%XX`, `+`, `%uXXXX`), HTML entities, JS/JSON escapes,
CSS escapes, base64 (strict + lenient, only if the result is mostly printable),
hex, UTF-8 overlong and fullwidth folding, UTF-7, null removal. Nested
structured content (a JSON string inside a form field, PHP serialized data) is
re-extracted. Detectors run on every variant; unlike old koru, the original
value is never destroyed (no comment stripping at this stage).

### 3. Detectors

Each implements `fn detect(&self, v: &Variant, cx: &Ctx, out: &mut Findings)`.

| Detector | Approach |
|---|---|
| SQLi | Rust port of libinjection's tokenizer, folding and fingerprint table, as the baseline. Then extend past its known limits: window beyond 5 tokens, unquoted tautologies, dialect functions. |
| XSS | HTML5 tokenizer in the five injection contexts (libinjection model), plus a JS lexer for event-handler and `javascript:` content. |
| Command injection | Shell tokenizer (separators, substitution, quoting, `$IFS`, globbing evasion) + command vocabulary; Windows cmd/PowerShell variants. |
| Path traversal / LFI | Path normalisation (both separators, encodings) + sensitive-file lists; applied to path-like values only, not to the request path prefix blindly. |
| SSRF | URL parser with IP canonicalisation (decimal, octal, hex, IPv4-mapped), metadata hosts, dangerous schemes. Not applied to Referer/Origin. |
| SSTI / EL / OGNL | Expression tokenizers for Jinja/Twig, Java EL/OGNL/SpEL, ERB, with intent rules rather than bare `{{`. |
| Code injection | PHP, Java (JNDI/log4j lookups), Node patterns. |
| Deserialization | Java, PHP, .NET, Python pickle signatures in raw and base64 variants. |
| XXE | DOCTYPE/ENTITY declarations with external identifiers. |
| File upload | Filename (extensions, double extensions, null bytes) + content sniffing. |
| Protocol | Request smuggling indicators, invalid encodings, CRLF injection, method/version sanity. |
| Rules | Data-driven patterns: CVE signatures and converted CRS rules (below). |

### 4. Rules

Native rule format (TOML), compiled at load into a `RegexSet` + Aho-Corasick
automata. A rule = id, category, severity, locations, decode requirement,
matcher (`regex` | `phrases` | `phrase_file`), optional second condition.

A build-time converter imports OWASP CRS: ~90% of PL1+PL2 attack rules
(158 of 176) are a single `@rx`/`@pm`/`@pmFromFile` over standard targets and
convert mechanically; CRS regexes are RE2-compatible, so they run on the
`regex` crate. The 18 chained rules are ported by hand or dropped. Converted
rules keep their CRS ids so the CRS regression suite can score us per rule.

### 5. Scoring and verdict

Findings carry category, severity (critical 5, high 4, medium 3, low 2),
confidence, location, decode chain and evidence span. Scores add across
detectors per request (old koru only summed within one detector). Each
category has a mode per site: `off | default | strict`. `Verdict` =
`Pass | Block { status, event_id }` plus the finding list; the proxy applies
the site mode (detect logs what would have been blocked).

## Configuration

One TOML file; `koru check` validates it. Sketch:

```toml
[server]
listen_http  = ["0.0.0.0:80"]
listen_https = ["0.0.0.0:443"]
client_ip    = "socket"            # or { header = "X-Forwarded-For", trusted = ["10.0.0.0/8"] }

[[site]]
hosts     = ["example.com", "*.example.com"]
upstreams = ["http://127.0.0.1:8080"]
tls       = { cert = "…", key = "…" }      # later: tls = "acme"
mode      = "detect"                        # off | detect | block
on_error  = "pass"
body_inspect_limit = "1MiB"

[site.policy]
threshold = 5
sqli = "default"
xss  = "strict"

[[site.rule]]                               # allow / deny / skip-detector
action = "allow"
when   = { path_prefix = "/health", src_ip = "10.0.0.0/8" }
```

Reload: `SIGHUP` re-reads the file, builds a new immutable `Arc<Runtime>`
(sites, policies, compiled rules) and swaps it with `arc-swap`; in-flight
requests finish on the old one. A config that fails validation is rejected and
the old one stays. Listener changes need Pingora's graceful upgrade.

## Proxy decisions (Pingora 0.9)

- **Pingora is pinned to a git revision**, not crates.io: `early_body_buffer`
  exists on main but not in the 0.9.1 release. Move to a release once it ships.
- **Body inspection before forwarding** uses the `early_body_buffer` feature
  (`early_request_body_buffer_limit` / `_timeout`, `get_buffered_body`). The
  limit is per HTTP/2 stream, so a concurrency cap and a finite timeout are
  mandatory.
- **TLS**: rustls (aws-lc-rs, as in kutup), per-SNI certificates through
  `TlsSettings::set_cert_resolver`, which is also the ACME hook later.
  Risk: Pingora labels its rustls backend experimental. If it fails our
  milestone-1 checks (HTTP/2, upgrade/websocket, reload), fall back to
  BoringSSL; nothing outside `koru-proxy::tls` may depend on the backend.
- **Config**: `Server::new_with_opt_and_conf`, so Pingora's own YAML is unused.
- **Storage**: events as JSON lines first; SQLite arrives with `koru-admin`.

## Measuring

| Suite | What it tells us | How |
|---|---|---|
| BlazeHTTP (658 attack / 33,219 normal on disk) | Head-to-head with SafeLine; false positives on real browser traffic | External Docker image against the running proxy. Judged on status code only. SafeLine and Coraza re-run by us on the same corpus. |
| CRS regression (5,314 cases) | Per-category coverage, per-rule for converted rules | Parse the YAML in Rust, run in-process. |
| GoTestWAF (~220 payloads x encoders x placements) | Encoding and placement evasions, API formats | Docker against the proxy. |
| libinjection corpora (~86k SQLi, ~82k XSS, 447 benign) | SQLi/XSS port correctness | In-process unit data. |
| kutup traffic | False positives on a real Rust + React application | Detect mode in front of kutup. |
| cargo-fuzz | No panics, bounded time on arbitrary input | Targets per parser and decoder. |

Published SafeLine numbers (71.65% / 0.07%) were taken on an older, smaller
corpus (575 / 33,094) and are not directly comparable.

## Known gaps

- `oversize_body = "pass"` is a bypass: padding a body past the limit skips
  body inspection. Closing it needs prefix inspection of streamed bodies
  (milestone 5); until then, sites that do not take large uploads should use
  `"reject"`.
- Block mode is implemented but has only been exercised by unit tests of the
  scoring; no detector exists yet to trigger it end to end.

## Milestones

Status: milestone 1 done except the external BlazeHTTP run, which needs a
detector first (BlazeHTTP refuses to start against a WAF that blocks nothing).
The in-process `koru bench` gives the baseline instead: 0 of 658 attacks,
0 of 33,219 false positives.

1. **Proxy skeleton**: config, site routing, forward, detect mode wired to an
   empty engine, `koru inspect`, BlazeHTTP harness producing a baseline.
2. **Extraction + decoding** with fuzz targets.
3. **SQLi + XSS** (libinjection port, then extensions).
4. **Remaining detectors + CRS conversion**; iterate on the three suites.
5. **Blocking, ACL, rate limiting, block page, event log.**
6. **TLS polish, ACME, graceful reload.**
7. **Bot challenge; admin API and UI.**

## Open questions

- Licence for koru: deliberately unset for now.

Decided against: a detector-only mode speaking SafeLine's T1K protocol.
