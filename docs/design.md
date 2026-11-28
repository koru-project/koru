# Koru design

Koru is an open-source web application firewall written in Rust, intended as a
replacement for Chaitin SafeLine: a reverse proxy that inspects every request
with an open, testable detection engine. This document says what was
decided and why, and where each part lives in the code.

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
| `koru-proxy` | Pingora `ProxyHttp` implementation, config, TLS, logging. Laid out by area; see below. |
| `koru-cli` | The `koru` binary: `run`, `check` (validate config), `dns-test` (try out the DNS provider), `health`, `admin user …` (admin accounts), `hash-password`, `ca …` (client certificates), `inspect` (run the engine on a raw HTTP request file), `bench` (replay a corpus in-process). |
| `koru-admin` | Admin API (Axum, OpenAPI via utoipa; `api/` has one file per section: `auth`, `config`, `events`, `status`, `users`) and the embedded web interface, in the koru process. SQLite for users, sessions, events, configuration history and the audit trail. |
| `koru-ca` | The authority for client certificates: issue, revoke, CRL. |

### Inside `koru-proxy`

One directory per area, so that a change has one obvious place:

| Directory | What is in it |
|---|---|
| `config/` | `koru.toml` into what the rest runs on. One file per part of the file, each with the part as written (`Raw…`), as run, and the checks between: `server.rs`, `acme.rs`, `admin.rs`, `site.rs`. `mod.rs` puts them together and checks what holds between parts. |
| `net/` | Connections, before there is a request: `listeners.rs` (ports that follow the configuration, connection limits), `stream.rs` (TLS, pass-through by server name, slow-connection timeouts, TCP ports), `udp.rs`, `proxyproto.rs`, `upgrade.rs`, `health.rs`. |
| `certs/` | Certificates: `tls.rs` (files, choosing one per connection), `acme.rs`, `ondemand.rs`, `export.rs`, and `dns01/` (a `Backend` trait with one module per kind of DNS provider). |
| `web/` | Requests and answers: `proxy/` (below), `route.rs`, `files.rs`, `blockpage.rs`. |
| `access/` | Who may come in: `policy.rs` (address lists, rate limits, exclusions), `ban.rs`, `challenge.rs`, `auth.rs`, `forward.rs`, `rules.rs`, `geo.rs`, `mtls.rs`. |
| `upstreams/` | Where requests go: `pool.rs`, `balance.rs`, `retry.rs`, `resolve.rs`, `client.rs`. |
| `observe/` | `events.rs` (event and access logs), `telemetry.rs` (counters, metrics). |
| `data.rs` and `data/` | Built-in lists as RON files: DNS providers (`data/dns/`), crawlers, content types. `data.rs` names every file; a test checks that each reads and that none is unnamed. |
| `server.rs` | Starting all of it, and reloading. |

`web/proxy/mod.rs` holds what a request carries (`Ctx`), the running
configuration (`Runtime`) and the hooks Pingora calls, each a few lines
that say which module does the work: `admit.rs` (every check before a
request is forwarded, in order), `inspect.rs` (the engine's verdict),
`gate.rs` (the browser challenge), `forward.rs` (choosing an upstream,
retries), `serve.rs` (files), `answer.rs` (koru's own answers),
`event.rs` (what is logged), `request.rs` (reading a request).

Where a change goes:

- **A setting for sites**: its field and checks in `config/site.rs`
  (and `web/route.rs` if routes may override it); what it does in the
  module of its area; a line in `koru.example.toml`; the site editor
  (`ui/src/pages/SiteEditor.tsx` for the form, `siteModel.ts` beside it
  for what the form does to a site, which is what the tests cover) and
  `SITE_ORDER` in
  `koru-admin/src/configedit.rs` if it should be editable in the browser.
- **A check on requests**: a module in `access/`, called from
  `web/proxy/admit.rs` at the place its cost and its trust belong (cheap
  and content-free first).
- **A DNS provider**: a file in `data/dns/` when it is three calls with a
  token; otherwise a module in `certs/dns01/` implementing `Backend`.
  Either way a stand-in in `scripts/dns-providers-test.sh`.
- **A balancing policy**: a variant in `upstreams/balance.rs` and its arm
  in `choose`.
- **A list of names** (crawlers, file types): the RON file in `data/`.
- **A detector**: a module in `koru-engine/src/detect/`; word lists go in
  `koru-engine/data/`.

Every feature has an end-to-end script in `scripts/` that starts koru and
throwaway upstreams; a change is done when its script and `cargo test`
pass.

`ui/` is the web interface: React 18, strict TypeScript, Vite, pnpm, English
and Turkish. `pnpm build` (in `ui/`)
writes `ui/dist`, which `koru-admin`'s build script embeds into the binary;
without it the API still works and `/` says how to build the interface.

Other projects were studied while koru was written. SafeLine, BlazeHTTP
and BunkerWeb were read for ideas and run as external tools only; no code
or samples are copied in. libinjection (BSD-3) and CRS/Coraza/Pingora
(Apache-2.0) may be ported or converted with attribution.

## Request flow

```
client ──TLS──> Pingora listener
  request_filter:
    1. site lookup by Host/SNI          -> 404/421 if unknown
    2. ACL (IP / CIDR allow, deny)      -> allow skips detection
    3. method, max_body_size (413), rate limit
    3a. route by path; a redirect (site or route) is answered here
    4. body: buffered before upstream connect (early_body_buffer),
       up to body_inspect_limit. A body declared larger than the limit is
       forwarded uninspected (oversize_body = "pass", default) or rejected
       with 413 ("reject"). A chunked body of unknown length that outgrows
       the limit is always rejected with 413.
    5. engine.inspect(&RequestView) -> Verdict
    6. mode: off | detect (log only) | block (403 + event id)
  upstream_peer -> the route's or site's pool, skipping upstreams that are down
  upstream_request_filter -> forwarding headers, path rewrite, request_headers
  response_filter -> response_headers
  logging: one structured event per request that scored > 0 or was blocked;
           one access-log line per request when access_log is set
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

One TOML file; `koru check` validates it. `koru.example.toml` documents
every key. What exists today:

```toml
[server]
listen_http     = ["0.0.0.0:8080"]
trusted_proxies = ["10.0.0.0/8"]           # whose X-Forwarded-For is believed

[[site]]
hosts     = ["example.com", "*.example.com"]
upstreams = ["http://127.0.0.1:3000"]
mode      = "block"                         # off | detect | block
threshold = 5
allowed_methods = ["GET", "HEAD", "POST"]
ip_deny  = ["203.0.113.0/24"]
ip_allow = []                               # when set, nobody else gets in
ip_trust = ["10.0.0.5"]                     # not inspected, not rate limited

[site.rate_limit]
requests    = 300
window_secs = 60

[[site.exclude]]                            # findings to ignore
path      = "/api/snippets/*"
detectors = ["xss"]
locations = ["json:/content"]
```

Order of checks for a request: host routing (404), denied / not-allowed
address (403), method (405), rate limit (429), the site's own rules, then
inspection. Each refusal
is logged as an event with its reason.

The client address is the TCP peer, unless the peer is in
`trusted_proxies`; then it is the right-most `X-Forwarded-For` entry that is
not itself a trusted proxy. A header sent by an untrusted peer is ignored.

An exclusion's `path` never matches a request path containing `..`, `//`,
`%`, `\` or `;`: the server behind koru may read such a path differently
from koru, and an attacker must not be able to borrow an exclusion by
spelling a path so that it only looks like the excluded one.

User-defined rules (`[[site.rule]]`) block, allow or log by path, method,
client address and conditions on the path, query, a query parameter, a
header, a cookie, the host or the buffered body (`contains`, `equals`,
`prefix`, `suffix`, `regex`, `exists`, each negatable). They are checked in
order and the first block or allow decides. The two actions match paths
differently on purpose: a block rule sees the path decoded, with `..`, `//`,
`;params` and case removed, so it cannot be dodged by respelling; an allow
rule sees the path exactly as sent and refuses ambiguous ones, so it cannot
be reached by a path that merely resolves to it. Rules apply in every mode,
including `off`, but not to `ip_trust` clients. A `body` condition only sees
a body that was buffered: nothing in mode `off`, and nothing for bodies over
`body_inspect_limit`.

Reload: `SIGHUP` re-reads the file, builds a new immutable `Arc<Runtime>`
and swaps it with `arc-swap`; in-flight requests finish on the old one. A
file that fails validation is rejected, logged, and the old configuration
stays. Listeners follow the reload too (ports are opened and closed);
only `[admin]` and `threads` need a restart.

TLS: `listen_https` plus `tls = { cert, key }` on a site. The certificate is
picked by SNI with the same host matching as routing (exact, then longest
wildcard, then the `*` site or the first certificate); HTTP/2 is offered.
`https_redirect = true` answers plain HTTP with a 308. Certificates are
re-read on SIGHUP, and a file that does not load leaves everything as it was.

The upstream receives `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and
`X-Forwarded-Host`. Values sent by the client are replaced unless the request
came through a trusted proxy, in which case the chain is extended.

Events (attacks found, requests refused by policy) are JSON lines: to the
file named by `[server] event_log`, or to the process log without it. The
file is reopened on SIGHUP, so log rotation is "rename, then signal".

Automatic certificates: `tls = "acme"` on a site, with a `[server.acme]`
section naming a state directory. koru keeps one account per authority,
orders a certificate for the site's host names, answers the HTTP-01
challenge itself (on `listen_http`, before routing or redirects), stores the
key and chain with mode 0600, and starts serving it without a restart.
Certificates are checked hourly and on reload, and renewed when under a
third of their lifetime remains (30 days of 90, 2 days of 6), so that
short-lived certificates are neither renewed on every check nor left late. A failed order backs off one hour, doubling to a day, because
authorities rate-limit failures. Wildcard hosts are refused at config time:
they need the DNS challenge, which is not implemented. Until a site's first
certificate arrives, TLS handshakes for it fail.

## Admin interface

Enabled by an `[admin]` section:

```toml
[admin]
listen = "0.0.0.0:9443"
db = "/var/lib/koru/admin.db"     # created with mode 0600
tls = "self-signed"               # or { cert, key }, or "acme"
hosts = ["waf-admin.example.com"]
```

It runs as a background service inside the koru process, so it reads live
counters and applies changes through the same reload as SIGHUP.

HTTPS on the admin listener (HTTP/1.1 and HTTP/2) comes from certificate
files (a public authority or your own CA), from ACME (issued and renewed by
the same manager as sites' certificates, checked by HTTP-01 on
`listen_http`; `hosts` must not be a site's), or from a self-signed
certificate koru generates next to the database (renewed when under 30 days
of its 397, re-created when `hosts` change, fingerprint logged). Renewed
files are picked up within a minute. Without `tls` the listener is plain
HTTP and must be on loopback unless `insecure_plain_http = true`. A plain
loopback listener can also be published through a koru site, which adds
inspection; behind that, the admin service takes the client address from
koru's `X-Real-IP`.
The first user is created on the server: `koru admin user add NAME -c
koru.toml` (password typed twice, or `KORU_PASSWORD`). After that, admins
add, reset and remove each other on the Account page; nobody can remove
themselves, and setting another's password ends their sessions. The command
line stays the way back in when nobody can sign in.

- **The configuration file stays the source of truth.** The interface edits
  it with `toml_edit`: only the keys that changed are rewritten, so comments,
  order and layout survive, and a changed value keeps its trailing comment.
  Every change carries the version (hash) of the file it was based on and is
  refused if the file changed meanwhile. The new text is validated as
  `koru check` would, written atomically (same mode and owner), and
  reloaded; if the reload fails (an event log that cannot be opened, for
  example) the old file is put back. The previous text is kept in the
  history for 200 changes. Server-wide settings are edited as raw TOML;
  sites, rules and exclusions also have forms.
- **Events** reach the database through a bounded queue and a writer thread
  that batches inserts; when the queue is full events are dropped and
  counted rather than slowing the proxy. They are pruned by age and count.
  Live per-minute counters (requests, blocked, detected) are kept in memory
  for 24 hours and reset on restart; event statistics come from the
  database and survive it.
- **"Ignore here"** on an event writes a `[[site.exclude]]` for that finding,
  narrowed by default to the exact path, the detector and the location.
- **Sessions**: a random 256-bit token in an `HttpOnly; SameSite=Strict`
  cookie (`Secure` over the admin listener's HTTPS, or when koru forwarded
  the request over HTTPS); only its
  SHA-256 is stored. Sessions end after 12 hours idle or 7 days. Passwords
  are Argon2id, at least 12 characters; unknown users cost as much as wrong
  passwords. Ten failed sign-ins from one address lock it out for 15
  minutes. A password change ends the user's other sessions.
- **Request guards**: mutating requests need `X-Koru: 1` and, when the
  browser sends `Origin`, the same host; there is no CORS. Every response
  has a strict CSP (`'self'` only, no inline code), `frame-ancestors 'none'`,
  `nosniff` and `no-referrer`.
- Sign-ins, changes, reloads and CLI user management go to an audit trail.
- The API is described at `/api/v1/openapi.json`.
- Tests: unit tests in `koru-admin` (database, config editing),
  `pnpm test` (in `ui/`) (locales complete in both languages, edit helpers),
  and `scripts/admin-test.sh` end to end.

### Countries and the request log

With `server.geoip_db` (a MaxMind-format country database; koru ships
none, the operator supplies GeoLite2-Country or DB-IP's free one), the
proxy looks up the country of the address a request is attributed to and
writes its two-letter code into events and access-log records. The lookup
is in the proxy, not the admin crate, so the lite build's logs have it
too. The database is read into memory with the configuration and replaced
on reload. The interface shows the flag and the country's name (from the
browser's own `Intl.DisplayNames`, so in the interface language), offers
a country filter on events, and lists the countries attacks came from.

The Requests page shows every request koru handled, not only those that
became events: the proxy keeps the latest 5,000 access-log records in
memory when the admin interface is running, and `GET /api/v1/requests`
filters them by site, status, country or text. They are not stored;
`server.access_log` is the permanent record.

Blocking by country builds on the same lookup: a site's `country_deny`
and `country_allow` are checked with the address lists (403, an event,
`ip_trust` exempt), and rules take `country` and `not_country` next to
`ip` and `not_ip`. An address the database cannot place is in no
country: it passes a deny list, fails an allow list, and matches
`not_country`. Using any of these without `server.geoip_db` is a
configuration error rather than a silently open site.

Country blocking is only as good as the database and the address:
clients behind a VPN or proxy appear where their exit is, and a stale
database misplaces reassigned networks. Not done: city or network-owner
(ASN) lookups.

### Signing in through an identity provider (OIDC)

`[admin.oidc]` adds a second way in, beside local passwords: the
authorization-code flow with PKCE against any OpenID Connect provider
that publishes a discovery document.

- The provider says who someone is; koru decides whether they may
  administer it, from `allowed_users` and `allowed_groups`. One of the two
  is required: without them everyone the provider knows would be an admin.
- The ID token must be signed by a key the provider publishes (RSA, ECDSA
  or EdDSA; never a shared secret or "none"), issued by the configured
  issuer for this client, unexpired, and carry the nonce of this attempt.
  Names and groups missing from the token are taken from the user-info
  endpoint, whose subject must match.
- An attempt lives ten minutes in memory and works once. It is tied to
  the browser that started it by a cookie scoped to the callback path, so
  nobody can be signed in to an account someone else chose.
- `redirect_url` is configuration, not derived from the request, and must
  be https (plain HTTP only for a provider and interface on this machine).
- The first sign-in creates a local user without a password; sessions,
  the audit trail and everything else then work as for any user.
  Removing someone means removing them at the provider, or from the lists,
  and ending their sessions (`koru admin user remove`).
- Local passwords keep working: the WAF's interface must stay reachable
  when the provider is down, not least because the provider may sit behind
  the WAF.

Tested by `scripts/oidc-test.sh` against a stand-in provider with a real
RSA key, not against a real one. Not done: roles (every admin may change
everything), back-channel logout, and a custom CA for a provider with a
private certificate (the system's trust store is used).

## Client certificates (mTLS)

`client_ca` (a PEM file with one or more CA certificates) and optional
`client_crl` (PEM revocation lists) on a site or on `[admin]` admit only
clients holding a certificate from that authority.

- **Admin listener**: the certificate is required in the TLS handshake;
  without one nobody reaches even the sign-in page. The CA and CRL files
  are re-read within a minute of changing. Sign-ins record the certificate
  subject in the audit trail. Passwords are still required.
- **Sites**: one HTTPS listener serves many sites and the certificate is
  asked for once per connection, before the site is known. The listener
  therefore asks for a certificate from any authority some site trusts
  (requiring one only when every site has `client_ca`), and checks the
  presented chain against all of them, revocation included. After the
  handshake the chain is kept with the connection, and every request is
  checked against its own site's authority (cached per connection), so a
  certificate from one site's CA never opens another site. Requests without
  an acceptable certificate get 403 before rules, inspection or the
  upstream. A request on a connection opened for another host (HTTP/2
  coalescing) gets 421 instead, so the browser retries on its own
  connection where it can present the right certificate.
- The verified identity is sent upstream as `X-Client-Cert-Subject`
  (non-printable bytes as `%XX`) and `X-Client-Cert-Fingerprint` (SHA-256 of
  the leaf); headers of those names from the client are always removed.
  Events carry `client_cert` (subject and fingerprint).
- Site CAs and CRLs are re-read on reload; plain HTTP to a site with
  `client_ca` is refused. Certificates must allow client authentication
  (extended key usage `clientAuth`) and be valid now.
- **koru's own authority** (`koru-ca` crate) for teams without a PKI:
  `koru ca init DIR --name …`, `koru ca issue DIR NAME` (a password-protected
  `.p12` with the new key, the certificate and the CA; AES-256/HMAC-SHA256,
  or `--legacy` 3DES/SHA-1 for older macOS and Windows), `koru ca list`,
  `koru ca revoke DIR SERIAL`, `koru ca crl`. ECDSA P-256 keys, 128-bit
  random serials, client certificates limited to `clientAuth` and to the
  authority's own lifetime, CA constrained to path length 0. Client keys are
  never stored. Revocation lists are valid 30 days and rewritten on every
  change and, by the admin service, when under 10 days remain. A file lock
  serialises the command line and the admin interface. The CLI works in
  both builds. In the admin interface ("Client certificates") an
  authority can be created next to the database, certificates issued (the
  `.p12` downloaded once, a generated password shown once) and revoked; a
  revocation reloads the sites and the admin listener at once. Only
  authorities the configuration uses, or that live under the admin
  directory, can be reached through the API. Tested by `scripts/ca-test.sh`.
- Tested by `scripts/mtls-test.sh` with an openssl CA: valid, revoked,
  another site's and an unknown authority's certificates, connection reuse,
  forged identity headers, the admin listener and reloads.

## Upstream names

Upstreams given by host name are resolved by koru (hickory, from
`/etc/resolv.conf` and `/etc/hosts`), never on the request path while an
answer is cached. Answers are kept for their DNS TTL, clamped to 5 s–5 min;
an expired one is still used while a single background lookup refreshes
it, and a failed refresh keeps the last good addresses (logged) and retries
after 5 s. Only the first request for a name waits, and concurrent first
requests share one lookup. Several addresses are used in turn; IPv4 is
preferred when a name has both, so services listening only on IPv4 work.
Names are looked up once at start so that a typo shows in the log at once.
The connection still uses the name for TLS SNI, certificate checks and
`Host`. Addresses written as IPs skip all this.

## Reverse proxy

What koru does besides inspecting, so that it can stand where nginx or
Caddy stood in front of an application. The target is Caddy's
reverse-proxy feature set; the settings are in `koru.example.toml`.

- **Routes** (`[[site.route]]`): a path (exact, or a prefix ending in `*`)
  with its own upstreams, `strip_prefix`, `rewrite`, headers or a
  `redirect`. The first match in file order wins. Paths are matched after
  percent-decoding and resolving `.`/`..`/`//` (case kept), which is how
  the upstream reads them, so `/x/../api/users` goes where `/api/users`
  goes. The path is forwarded as the client sent it; when `strip_prefix`
  cannot be applied to it literally (the prefix arrived encoded) the
  request gets 400 rather than a guess. Access policy, rules and the
  engine run before and regardless of routing, on the original path.
- **Inspection per route**: a route's `mode` (off, detect, block)
  overrides the site's for its paths, so a webhook can go uninspected or
  a new area can be watched before it is blocked. The route is found
  from the resolved path, so `/webhook/../admin` does not borrow the
  webhook's setting.
- **Bodies that are not inspected** (`inspect_body = false`, or a mode of
  `off`): nothing is held back before the upstream is contacted, so
  uploads stream through at any size and speed. The URL and headers are
  still inspected unless the mode is off. A route can also set its own
  `max_body_size` and connect, read and write timeouts (0 lifts the
  site's limit), for uploads and connections that last an hour.
- **Log privacy** (`log_query = false`, `log_path = "prefix"`, on a site
  or a route): for addresses that carry keys and ids. The query string is
  written as `?[redacted]` and the path as the route it fell under
  (`/share/*`). This is applied where a request is turned into a log
  record, so it holds for the access log, the in-memory request log,
  events and what is stored of them in the admin database, and for
  Pingora's own error lines (through `request_summary`). The referer is
  cut down the same way. Evidence that a detector found in the address
  is replaced by `[redacted]` (the detector and its message stay);
  evidence from a body, cookie or other header is kept. A request is
  private when it resolves to a private route or merely starts like one,
  in any encoding: `/share/<id>/../../x` is served as something else but
  still has the id in it. `scripts/privacy-test.sh` plants secrets in
  queries, paths and referers and searches every log, API answer and the
  database file for them.
- **Redirects**: a site or a route can answer with `redirect` (301, 302
  default, 303, 307, 308) built from `{scheme}`, `{host}`, `{path}`,
  `{query}`, `{uri}`. The configuration is refused unless the target's
  scheme and host, or its first path segment, are fixed text: a request
  must not be able to choose the site it is redirected to.
- **Headers**: `request_headers` and `response_headers` on a site or a
  route set a header, or remove it with an empty value; the route's are
  applied after the site's. Connection-level headers cannot be changed.
  A site's response headers are also put on what koru answers itself
  (blocks, refusals, redirects, upstream failures), so a security header
  set at the edge is on every response. Headers that are not named pass
  through as the upstream sent them.
- **Rate limits per route**: a route's `rate_limit` replaces the site's
  for its paths, with its own counters (sign-in at 10 a minute, an API
  at 50 a second).
- **Health** (`server.health_path`): 200 and a small JSON body on every
  listener and host, left out of the access log.
- **Timeouts and limits**: `connect_timeout_secs` (5), `read_timeout_secs`
  and `write_timeout_secs` (no limit by default, as in Caddy, so
  WebSocket and long polling work untouched), `max_body_size` (413; checked
  against the declared length and counted for chunked bodies). An upstream
  that is too slow gets 504, other upstream failures 502.
- **Failover**: when a connection to an upstream fails, nothing has been
  sent yet, so the request (with its body) is retried on the site's other
  upstreams, each once. The failed one is left alone for 10 seconds, then
  tried again by a real request. If every upstream is down one is tried
  anyway.
- **Health checks** (`[site.health_check]`): a background task requests a
  path from every upstream of the site and its routes; `unhealthy_after`
  failures in a row take an upstream out, `healthy_after` successes bring
  it back. State is per configuration: a reload starts every upstream as
  healthy and checks it at once. The admin overview shows each site's
  upstreams and which are out.
- **Access log** (`server.access_log`): one JSON line per request,
  including those koru refuses; reopened on SIGHUP for rotation.
- **WebSocket** passes through Pingora's upgrade handling, also on sites
  in block mode (the handshake request is inspected like any other).

- **Static files** (`root` on a site or a route, with `index` and
  `fallback`): GET and HEAD, content type by extension, `ETag` and
  `Last-Modified` with 304, single byte ranges with 206/416, a 308 to the
  trailing slash for directories, no listings. The path is decoded and
  cleared of `..` before it touches the disk; on top of that the resolved
  file must lie inside the root after following symbolic links, and no
  path segment may start with a dot (except `.well-known`). Requests for
  files pass access policy, rules and the engine like any other.

- **Floods of connections** (`listeners::Gate`, `stream::Router::serve`).
  What koru can do about a denial of service is at the level of
  connections and requests; an attack that fills the line or the
  kernel's tables never reaches it and is the network's to stop.
  - *Limits.* `max_connections` and `max_connections_per_client`,
    checked in the accept loop, so a connection over a limit is closed
    before a task, a TLS handshake or a parser is spent on it. One gate
    for every TCP listener (HTTP, HTTPS, `[[stream]]`, `[[tcp]]`). By
    the peer's address, /64 for IPv6; peers in `trusted_proxies` and
    `proxy_protocol_from` are exempt from the per-client limit, since
    their connections are other people's. Off unless set: behind
    carrier NAT thousands share an address, and a number that is right
    for one site cuts off another's visitors. Reloadable; open
    connections stay.
  - *Slow connections.* Pingora times out each read of a request head
    after a minute, but each read anew, so a byte every fifty seconds
    holds a connection for ever (slowloris), and its TLS handshake has
    no limit at all. koru times the handshake (`handshake_timeout_secs`,
    10) and the whole head of a connection's first request
    (`header_timeout_secs`, 30): the connection's future is dropped when
    the time is up and `early_request_filter` has not reported a head
    for that client address and port. On a connection kept open the
    next head has that time on top of the minute Pingora keeps an idle
    connection, because koru cannot see when its first byte arrives.
    For HTTP/2 the time covers the preface and the first request; an
    idle HTTP/2 connection is closed after three minutes
    (`h2_idle_timeout`, which Pingora leaves unset). Responses and
    request bodies are not timed here (bodies have
    `body_timeout_secs`).
  - Counted: `koru_connections`, `koru_connections_refused_total`,
    `koru_connections_slow_total`. Refusals are logged once in ten
    seconds at most. Not done: banning an address that keeps coming,
    switching the challenge on by itself under load, limits on HTTP/2
    streams beyond Pingora's and the h2 library's own. Tested by
    `scripts/limits-test.sh`.

- **The browser challenge** (`access/challenge.rs`): `challenge = "off" |
  "suspicious" | "always"` on a site, or a table; a route may set its own
  mode. Off unless set.
  - *The exchange.* A client without a valid pass that asks for a page
    (GET or HEAD accepting HTML) gets koru's page, 403 and never cached;
    its script (`/.koru/challenge.js`, a file so that a policy with
    `script-src 'self'` lets it run; the page's `<style>` carries the
    site's nonce) finds a nonce such that SHA-256(salt:nonce) starts with
    `difficulty` zero bits and sends the form to `/.koru/challenge`; koru
    answers 303 to where the visitor was going, with the pass in a cookie
    (`HttpOnly`, `SameSite=Lax`, `Secure` over TLS). Anything else
    without a pass (a script's request, a form post) is refused with 403
    and `X-Koru-Challenge: required`: a browser earns its pass on the
    page it loads first.
  - *Two kinds.* `pow`: 16 bits by default, 65,000 hashes on average, a
    fraction of a second in a browser (the hash is written in JavaScript:
    the browser's own is not available over plain HTTP). `js`: no zero
    bits asked; the script has to run and hash, which stops what does not
    run scripts and costs an attacker who does nothing.
  - *Nothing is stored.* The puzzle (salt, expiry in five minutes,
    difficulty) and the pass (expiry, difficulty solved) are each signed
    with HMAC-SHA256 together with the site and the client's network
    (/24, /48 for IPv6): not forgeable, no use on another site or from
    another network, while a phone that changes address inside its
    network keeps its pass. The key is `server.challenge_secret_file`,
    or one made at start (then a restart or an upgrade asks every
    browser again, and several instances need the file).
  - *Suspicious* means: more than `suspect_rate` requests a minute from
    one address to this site, or a request the engine found something
    in, even below the threshold or in detect mode. It lasts
    `suspect_secs`, per site and address, in memory. A suspect is asked
    for 4 bits more (16 times the work) than the site's difficulty, also
    when it already holds a pass earned at less.
  - *Who is not asked.* Routes with `challenge = "off"`; addresses in
    `ip_trust`; ACME challenges, health and metrics (answered earlier);
    and search-engine crawlers, when `allow_crawlers` (default) and the
    address is theirs by the test the engines publish: its reverse
    record names a host under the engine's domain and that name
    resolves back to the address (`Resolver::belongs_to`; one lookup an
    hour per address). The user agent alone opens nothing.
  - *What it does not do.* A real browser driven by a program passes.
    Clients without JavaScript cannot. No CAPTCHA and no third party.
  - Counted in the metrics (`koru_challenges_total`,
    `koru_challenges_passed_total`); a failed answer is an event. The
    admin interface has the settings in the site editor and a switch per
    site on the list ("Challenge everyone"). Tested by
    `scripts/challenge-test.sh`, which solves the puzzle with the script
    koru serves, run by node.

- **A nonce per response** (`route::Nonce`), for a
  Content-Security-Policy that allows inline `<style>` or `<script>`
  only by nonce. 128 bits from the system's random source, 32 hex
  digits, made when first asked for and held in the request's context,
  so that every use within one response gives the same value: `{nonce}`
  in `response_headers` (site and route), and `{nonce}` in `substitute`,
  which replaces a placeholder in the HTML pages of a `root` (each text
  once, at its first occurrence; pages up to 4 MiB, larger ones are
  served unchanged with a warning). A substituted page is the one kind
  of file that must never be reused: it is read whole and sent without
  `ETag`, `Last-Modified` or `Accept-Ranges`, conditional and range
  requests get the whole page with a new nonce, a precompressed copy is
  never used, and `Cache-Control: no-cache` is the default. Compression
  is done on the way out. Proxied responses can carry `{nonce}` in a
  header, but their bodies are not rewritten: an application that
  writes its own pages should write its own nonce. Pages koru writes
  itself (the block page, directory listings) get the nonce on their
  `<style>` when the site's headers use one; otherwise such a policy
  strips them bare.

- **Precompressed files** (`precompressed = true`): `app.js.br`,
  `.zst` or `.gz` beside `app.js` is sent to a client whose
  `Accept-Encoding` takes it (best first, `q=0` respected), with the
  original's content type, `Vary: Accept-Encoding`, its own length and
  `ETag`. The copy must be a file inside the root like any other. A
  range request gets the file itself. Without a copy, `compress` does
  it on the way out. The copy is not checked against the original:
  whoever builds the site keeps them in step.

- **`*` in a route's path** is one or more characters of one segment
  (`/files/*/ws`, `/*-wasm/*`, `/assets/*.js`); at the end, everything
  below. Paths with an inner `*` are compiled to a regular expression
  (linear time). Tested by `scripts/spa-test.sh`, which is laid out
  like Kutup's app hosts: a root and a policy per host, exact files
  beside the fallback, 404 for a host not listed.
- **Compression** (`compress = true`): Pingora's response compression, for
  upstream responses and files alike; it leaves images and other
  compressed types alone. Pingora compresses with the first encoding the
  client lists, and browsers list gzip first, so koru narrows
  `Accept-Encoding` to the best of zstd, brotli, gzip that the client
  accepts (the upstream sees the narrowed header and may compress itself).
  Ranges of files are sent uncompressed. Off by default: compressing
  pages that mix secrets with attacker-chosen text over TLS is what the
  BREACH attack needs.
- **Error pages** (`[site.error_pages]`): a file per status for the
  answers koru writes itself, loaded into memory with the configuration;
  `{status}` and `{event_id}` are filled in. Upstream responses are never
  replaced.
- **Basic authentication** (`[site.basic_auth]`, or on a route): Argon2id
  hashes from `koru hash-password` or the admin interface. A check costs
  tens of milliseconds by design and runs off the request threads; a
  password that passed is remembered for five minutes (as a digest), so
  only the first request pays. Unknown users cost the same as wrong
  passwords. It runs after the rate limit, which is what bounds password
  guessing; wrong passwords are events. The upstream gets `X-Remote-User`.

- **Forward authentication** (`[site.forward_auth]`, per route, or
  `forward_auth = false` on a route): a GET to the service with the
  request's headers and `X-Forwarded-Method/-Proto/-Host/-Uri/-For`. 2xx
  lets the request through and copies the listed answer headers to the
  upstream; anything else is passed to the client unchanged; a service
  that cannot be asked means 502, never "allowed". The headers the
  service sets are removed from what the client sent, both in the
  question to the service and on the way upstream, also on routes that
  opt out. The service is asked after access policy, rules and the
  engine, so it sees only what koru let through. Connections to it are
  kept alive between checks.
- **Upstream TLS** (`upstream_tls_verify = false` on a site or route): for
  upstreams with a self-signed certificate. There is no setting for a
  custom CA yet.
- **Streams**: responses are forwarded as they arrive. With `compress`
  on, event streams and newline-delimited JSON (`text/event-stream`,
  `application/x-ndjson`, gRPC) are left uncompressed, because the
  compressor would hold tokens back until the response ends. Other
  chunked responses are compressed, and so delivered in larger pieces.

- **TCP pass-through by server name** (`[[stream]]`): for services that
  must share port 443 with the web sites. All listeners are plain TCP to
  Pingora; koru's own connection handler sits in front of the HTTP proxy.
  On an HTTPS port it peeks at the first TLS record (Pingora's rewindable
  stream leaves the bytes in place), reads the server name from the
  ClientHello, and either copies bytes both ways to the stream's upstream,
  optionally after a PROXY protocol v1 or v2 header with the client's
  address, or runs the TLS handshake itself with the same acceptor as
  before and hands the connection to the HTTP proxy. Without `[[stream]]`
  sections nothing is peeked at. A hello that cannot be read, has no name,
  or names nothing configured goes to koru's own TLS; a client that sends
  no hello within 10 seconds is dropped. Passed-through connections are
  not inspected (koru never sees inside them) and get one access-log line
  each. Reloads change the names without dropping connections. With
  `tls` on a stream (`"acme"` or certificate files), koru ends the TLS
  itself, as nginx's `stream { ssl }` does, and forwards plain TCP: for
  upstreams whose TLS port cannot read a PROXY header (coturn, LiveKit).
  That handshake uses a TLS setup of its own with the same certificates
  and no ALPN list, so a client offering `stun.turn` is not refused as it
  would be by the HTTP listener's. `idle_timeout_secs` closes a quiet
  stream (nginx's `proxy_timeout`).

- **Metrics** (`server.metrics_path`): Prometheus's text format, written
  by hand from the counters koru keeps anyway (`telemetry.rs`), with no
  metrics library: requests, blocks and detections by site, answers by
  status class, response bytes, one request-duration histogram, upstream
  state. Served on the ordinary listeners, as the health path is, but only
  to `metrics_allow` (loopback unless set), judged by the connection's
  address (after the PROXY protocol, never X-Forwarded-For); others get the
  404 any unknown path would. No per-path or per-client labels: those grow
  without bound.

- **gRPC.** Needs HTTP/2 to the upstream: `h2c://` (prior knowledge,
  without TLS) and `h2://` (ALPN, with TLS) as upstream schemes set the
  peer's HTTP version; `http://` and `https://` stay HTTP/1.1. And a gRPC
  body cannot be held for inspection: it is a stream that may never end
  while the client waits for answers (reflection, any two-way stream), so
  holding it ran into `body_timeout_secs` and answered 408. A request with
  `Content-Type: application/grpc…` is therefore never held and its body
  never inspected (the engine could not read protobuf anyway); its path
  and headers are. Tested by `scripts/grpc-test.sh` against grpcbin with
  grpcurl: unary, both one-way streams, a two-way stream, an error status
  in trailers.

- **Listeners that follow the configuration** (`net/listeners.rs`). Pingora's
  listening service binds once, at start; nginx, Caddy and HAProxy all
  open a new port on reload, and koru should not be the one that needs a
  restart. Since `stream::Router` already does everything after `accept`
  itself, koru takes the binding and accepting too and uses Pingora for
  what follows (its HTTP proxy, through `ServerApp::process_new`), not as
  the server framework: `TcpService` runs one accept loop per address and
  a task per connection, as Pingora's service did, with the same socket
  options (no delay, Pingora's backlog). A change is two steps so that a
  reload is all or nothing: `Bound::prepare` binds every new address (a
  port in use, or one koru may not bind, fails here, and what it had bound
  is closed again), and `commit`, after the new configuration is in
  force, starts the new accept loops and ends the removed ones. Ending an
  accept loop closes the listening socket only: connections already
  accepted run in their own tasks until they end. Which listeners are
  HTTPS is read from the configuration in force, and the TLS acceptor
  always exists, so a reload can add the first HTTPS listener. UDP ports
  use the same `Bound` (`udp.rs`); removing one ends its sessions. Ports
  below 1024 need `CAP_NET_BIND_SERVICE` for as long as koru runs, not
  only at start. Only `[admin]` and `threads` still need a restart.
  Tested by `scripts/listeners-test.sh`.

- **Upgrades without dropped connections** (`upgrade.rs`), for servers.
  The way Pingora, nginx (USR2) and HAProxy (`expose-fd listeners`) do
  it: the new process receives the listening sockets from the old one
  over a Unix socket (`SCM_RIGHTS`), so the kernel's accept queues are
  never closed and no connection is refused. Pingora's own
  implementation is not used because koru binds and accepts itself
  (previous item) and Pingora's needs `unsafe`; koru's uses `rustix`'s
  safe API. The steps, in lockstep over `server.upgrade_socket`:
  1. The new koru (`koru run --upgrade`) loads its configuration first.
     One that does not load ends it there: the old koru never hears of it.
  2. It connects; the old koru checks that the caller is its own user
     (`SO_PEERCRED`; the socket is also mode 600) and sends each
     listening socket with its kind and address (`tcp`, `udp`, `admin`).
     The old one keeps accepting meanwhile.
  3. The new koru uses the sockets its configuration names, binds what
     is new, drops the rest, and once its services run says `ready`.
     If it dies before that, the old koru logs it and carries on.
  4. On `ready` the old koru stops accepting (`Bound::retire`; both were
     accepting until then, so nothing waits), keeps serving its open
     connections until none are left or `upgrade_drain_secs` pass, and
     ends itself. The new koru now owns the upgrade socket and can be
     taken over from in turn.
  `SIGUSR2` makes a koru start its replacement itself (same program path
  and arguments, taken at start, plus `--upgrade`), which keeps the new
  process inside a systemd service; it then tells systemd `MAINPID`
  (`Type=notify`, `NotifyAccess=all`; `deploy/systemd/koru.service`).
  The replacement is started through a go-between that exits at once
  (`upgrade::detach`), so that it is systemd's child and not the old
  koru's: systemd, on a stop, waits only for a main process that is its
  own child and kills any other outright (seen in a trial: `status=9/KILL`
  on the first `systemctl stop` after an upgrade). Tried under a transient
  `systemd --user` service: two upgrades, a reload, a clean stop.
  Not carried over: rate-limit counters, the in-memory request log, UDP
  sessions (a flow's next datagram opens a new session in the new koru),
  health-check state (re-learned at start). Two korus write the event
  and access logs for the drain period: lines are appended whole, so
  they interleave but do not mix. Not for containers: there the
  orchestrator starts the new one and stops the old. Systemd socket
  activation was the alternative; it needs systemd to know every
  listener, which fights listeners that follow the configuration.
  Tested by `scripts/upgrade-test.sh`: requests without a pause through
  three upgrades, a slow request and a long TCP connection in flight.

- **The PROXY protocol, against HAProxy's specification**
  (proxy-protocol.txt, read November 2026). Receiving, from
  `proxy_protocol_from` only (section 5: "they must only rely on a
  configuration parameter"), on HTTP, HTTPS, `[[tcp]]` and `[[udp]]`:
  v1 must end in CRLF within 107 bytes, with single spaces and no leading
  zeros in addresses or ports, and `UNKNOWN` ignores the rest of the line;
  v2 must have version 2 and command LOCAL or PROXY (else refused); the
  family must be one of UNSPEC, TCP or UDP over IPv4 or IPv6, or UNIX
  (else refused, except under LOCAL, where it is ignored); LOCAL, UNSPEC
  and UNIX keep the connection's own address; TLVs are walked and skipped,
  except CRC32C (0x03), which is verified (RFC 4960 CRC32C over the whole
  header with the field zeroed, compared in network byte order) and a
  mismatch refuses the connection; a header must arrive whole within 10
  seconds (the spec: at least 3). Sending: v1 or v2 on `[[stream]]` and
  `[[tcp]]`, v2 only on `[[udp]]` (v1 has no UDP form), with the DGRAM
  family bytes 0x12/0x22 there; on `[[stream]]` a v2 header also carries
  the TLS server name as an AUTHORITY TLV (0x02). Not sent: CRC32C,
  UNIQUE_ID, SSL and NETNS TLVs. UDP framing (every datagram or the first)
  is not in the spec: koru sends by `proxy_protocol_framing` and accepts
  either. Tested by `proxyproto.rs`'s unit tests (with the CRC32C check
  value) and `scripts/proxyproto-test.sh`, `stream-test.sh`, `ports-test.sh`.

- **TCP and UDP ports of their own** (`[[tcp]]`, `[[udp]]`): forwarded
  whole to an upstream, for what is not HTTP (TURN on 3478, mail ports).
  TCP listeners are added to the same Pingora service; the connection
  handler tells them apart by the local address, reads a balancer's PROXY
  header first if there is one, checks `ip_allow`/`ip_deny`, and copies
  both ways with an optional idle timeout (`stream::copy_both`), with the
  upstream code, PROXY header and access-log line of `[[stream]]`. Pingora
  has no UDP, so `udp::UdpService` binds the UDP sockets when koru starts
  (a port in use stops start-up) and runs one task per port: a session
  per client address, each with its own connected socket to the upstream
  so that replies go back to the right client, ending after
  `idle_timeout_secs` without a datagram (default 60), at most
  `max_sessions` (default 10,000; further clients' datagrams dropped), one
  access-log line per session. UDP upstreams see koru's address unless
  `proxy_protocol = "v2"`: the v2 header with the DGRAM transport (family
  bytes 0x12/0x22), put in the same datagram as the payload. HAProxy's
  specification defines that header but says nothing on its framing over
  UDP (its text is about connections), so `proxy_protocol_framing` chooses
  `every-datagram` (the default: a lost or reordered first datagram cannot
  hide the client from an upstream that keeps no state) or
  `first-datagram`. Version 1 has no UDP form and is refused. coturn reads
  neither. A port
  can be TCP and UDP at once; a TCP port cannot also be an HTTP or admin
  listener. Ports, upstreams, lists and limits all follow reloads.
  The admin's Sites page edits them. Tested by `scripts/ports-test.sh`.

- **The PROXY protocol from a load balancer** (`server.proxy_protocol_from`):
  the same handler, before anything else, reads the v1 or v2 header from a
  connection whose peer is a listed balancer, consuming exactly the header
  and nothing after it. The client it names replaces the peer address in
  the connection's socket digest, so every later step (site rules, limits,
  the access log, X-Real-IP, a pass-through's own PROXY header) sees the
  client. From a listed balancer the header is required (a connection
  without it is closed); from anyone else it is never read, so it cannot
  be used to claim an address. A v2 `LOCAL` header (a health check) keeps
  the balancer's address. A plain-HTTP connection's later requests are
  served by the handler itself, since Pingora would hand them back without
  the header. Tested by `scripts/proxyproto-test.sh`.

Tested end to end by `scripts/proxy-test.sh`, `scripts/static-test.sh`,
`scripts/gate-test.sh`, `scripts/privacy-test.sh` and
`scripts/stream-test.sh`.

Not yet: weights for upstreams, FastCGI (as needed).
Caching and HTTP/3 are out of scope for now.

### Several upstreams: sharing, retries, sticky sessions

Three small modules in `upstreams/`, each with one job, so that the
request handler only asks them questions:

- `balance.rs` chooses among the upstreams it is offered and knows
  nothing of health. Weights (`{ url, weight }`, 1 to 100) are honoured
  by every policy but `first`: in turn by nginx's smooth weighted round
  robin (weights 3, 1 give `a a b a`, not `a a a b`), computed once per
  pool, and computed again for the upstreams on offer when some are down
  or tried, so their turns are shared by weight and not handed to a
  neighbour; at random in proportion; by client address with weighted
  rendezvous hashing (weight / -ln(hash)), which keeps the property that
  only a departed upstream's clients move; and by fewest requests in
  progress for the weight. Policies: `round_robin` (default), `least_connections` (a
  counter per upstream, held by a guard in the request's context and
  released when the request ends or moves on; equals take turns, or an
  idle pool would send everything to its first upstream), `random`,
  `first` (the others are spares), `client_ip` and `cookie`.
  `client_ip` is rendezvous hashing: the upstream with the highest
  hash(client, upstream) wins, so when one goes only its own clients
  move, and they come back when it does. A /64 is one IPv6 client.
- `pool.rs` (`Pool`) knows which upstreams are up and which were
  tried for this request, and offers the rest. Each pool carries its own
  health check: the site's, or for a route with upstreams of its own the
  route's (`health_check = { … }`, or `false` for none), since a route's
  servers may not answer on the site's path. An upstream listed twice is
  refused; a weight says what listing it twice would have meant. When none of the rest is
  up it offers them anyway: a slow answer beats none.
- `retry.rs` says when a request an upstream failed goes to another.
  A connection that could not be made is always retried (nothing was
  sent). After that only where `retry` asks: on the statuses named
  (`upstream_response_filter` turns the answer down before any of it
  reaches the client, and Pingora's loop asks `upstream_peer` again), or
  on `"timeout"` (no answer in time, or the connection dropped before
  one). Safe by default: only idempotent methods unless
  `non_idempotent = true`, and never when Pingora no longer holds the
  whole request body (over 64 KiB) or part of an answer has been sent.
  The last upstream's answer is passed on as it is, so a site whose
  upstreams all say 503 answers 503, not a 502 of koru's making.

Sticky sessions (`balance = "cookie"`): the cookie's value is a tag,
the first 8 bytes of SHA-256 over the server's secret and the upstream's
address, so it names an upstream without showing where it is and cannot
be computed for a guessed address. It is a session cookie (`HttpOnly`,
`SameSite=Lax`, `Secure` over TLS), set when a browser has none, or has
one for an upstream that is gone or down. The secret is
`server.challenge_secret_file`; without it each process makes its own,
and browsers are placed afresh after a restart. Several koru in front of
the same upstreams need the same secret to agree on the tags.

Tested by `scripts/balance-test.sh`.

### TLS fingerprints (JA4)

`net/ja4.rs`: the fingerprint of the client's ClientHello, written from
FoxIO's specification. JA4 itself is BSD 3-Clause (checked at FoxIO's
repository on 2026-11-25; `NOTICE`); the rest of JA4+ (JA4H, JA4T, JA4S
…) is patent-pending under a non-commercial licence and is not
implemented.

- **Where it comes from**: every HTTPS connection's first record is
  peeked at before the handshake (`try_peek` is `read_exact` and rewind,
  so a hello split across TCP segments is waited for). The peek counts
  against `handshake_timeout`: a client that sends nothing is cut off at
  the same moment as before. A hello larger than one record has no
  fingerprint.
- **How it reaches the request**: Pingora fills a connection's TLS data
  only from the handshake-complete callback (`SslDigestExtension::set` is
  private), so the fingerprint is put in a task-local around the
  handshake and `mtls::KeepPeerCert` reads it there into `TlsClient`.
  The callback runs inside the handshake's future as long as Pingora's
  TLS offload is not used (koru does not use it); with it the
  fingerprint would be missing, not wrong. Nothing is kept by socket
  address, so the PROXY protocol, port reuse and keep-alive are no
  concern.
- **Used**: in the event and access logs (`ja4`), in the admin
  interface (an event's fingerprint links to every event with it), in
  rules (`field = "ja4"`), and by the browser challenge
  (`suspect_ja4`: clients with these fingerprints are suspect from their
  first request).
- **Tested**: the specification's worked example in unit tests, GREASE
  included; and `scripts/ja4-test.sh` captures the hellos of curl (with
  OpenSSL 3.5's post-quantum key share, over 1,000 bytes) and Python's
  ssl module, works out their JA4 with a separate Python reading of the
  specification, and checks that koru reports the same.
- **Limits**: behind a CDN or proxy that ends TLS, the fingerprint is
  the proxy's. Fingerprints change when a TLS library is updated (about
  yearly for browsers), so lists of them need looking after; the `*`
  form (`t13d1516h2_*`) matches a family.

### Syslog

`observe/syslog.rs`: `[server.syslog]` sends the event log, and the
access log if asked, to a collector as well. The message is the event
log's JSON line, so a SIEM parses one format whichever way it arrives.

- **Format**: RFC 5424 (`<PRI>1 TIME HOST koru PID event - {json}`, MSGID
  `event` or `access`) over UDP and TCP; the local short form
  (`<PRI>koru[PID]: {json}`) to a Unix socket such as `/dev/log`, which is
  what journald and rsyslog read there. Severity: warning for what was
  refused or failed (`block`, `ban`, `tls-failed`), notice for other
  events, informational for the access log.
- **TCP framing**: octet counting (RFC 6587) unless `framing =
  "newline"`: rsyslog's `imtcp` tells the two apart by itself, syslog-ng's
  `syslog()` source expects octet counting and its `network()` source
  newlines.
- **Never in the way**: `EventSink::write` hands the line to a bounded
  queue (8192) and returns; one thread sends. A full queue drops the line
  and counts it; a TCP connection that fails is opened again after 1, 2,
  4 … 30 seconds, and lines that come meanwhile are dropped rather than
  queued up. `koru_syslog_sent_total` and `koru_syslog_dropped_total` say
  how it goes. A reload with the same settings keeps the sender and its
  connection; other settings start a new one, and the old one's thread
  ends with the last configuration that used it.
- **Size**: a datagram is at most 8 KiB (rsyslog's default message
  size). A larger event is sent without its findings, marked
  `"truncated": true`; never cut into broken JSON.

Tested by `scripts/syslog-test.sh` with UDP, TCP and Unix-socket
receivers of its own, and once by hand against journald through
`/dev/log` (priority, facility, identifier, PID and the JSON message all
read correctly, 2026-11-25). Not yet against rsyslog, syslog-ng or a
SIEM: what is said above of their framing and message size is from their
documentation.

### Whole requests on events

`observe/capture.rs`: with `capture = "detected"` on a site, an event
about a request the engine found something in (blocked, detected, or
below the threshold) carries the request itself as `request`: method,
target, HTTP version, every header in order, and the body. Events koru
writes for its own policies (rules, rate limits, bans, wrong passwords)
carry none: their cause is in the event already.

- **The body** is what was held for inspection, up to `body` (64 KB
  unless set): a body longer than `body_inspect_limit` is streamed after
  its first part, and only that part exists to keep. `body_length` is the
  whole length, `body_truncated` says when less was kept. Text that is
  not UTF-8 is kept as base64 (`body_encoding`).
- **Masks**: `Authorization`, `Proxy-Authorization` and every cookie's
  value become `[masked]` unless `mask` says otherwise (`mask = []` keeps
  everything). A header or cookie a finding was in is kept as it was,
  since that is what the event is about. Bodies are not masked: a login
  form's password is kept as sent. That is why capture is off by
  default, and asked for per site.
- **Log privacy** holds: where `log_query` or `log_path` keep parts of an
  address out of the logs, the captured target and `Referer` leave them
  out the same way.
- **Where it goes**: the event log and the admin database (column
  `request`, schema 4; `GET /api/v1/events/{id}` gives it, lists only say
  `captured`), and the event view shows it as HTTP text to read or copy.
  Syslog gets the event without it, marked `"request_captured": true`:
  it would not fit a datagram, and a SIEM rarely wants bodies.
- **Size**: only the newest `admin.max_captured` events (10,000 unless
  set) keep their request in the database; older ones keep everything
  else. This is done as events are stored, not hourly with the rest of
  pruning, so a flood of large attack bodies holds the database to about
  `max_captured` × (`body` + headers), some 700 MB at the defaults. The
  event log file is not trimmed: rotate it as any log.

Tested by `scripts/capture-test.sh`.

### IP feeds

`access/feeds.rs`: `[[server.ip_feed]]` names a list at a URL or in a
file; `ip_deny` and the `ip` of block and log rules take it as
`"feed:<name>"`. Nothing that lets clients in or trusts them does
(`ip_allow`, `ip_trust`, `trusted_proxies`, allow rules): a remote list
should not decide who is trusted, and an allow list from a feed that
failed to load would refuse everyone. Nor does `not_ip`, which would
match every client while its feed is empty.

- **Tried on the real lists** (2026-11-25): koru fetched Spamhaus
  `drop_v4.json` (1,459 ranges), Tor's exit list (598 ranges, from 1,254
  addresses merged) and FireHOL level 1 (3,913 ranges, one too broad
  passed over) over HTTPS with its own client.
- **Formats**: one address or block a line, the first word of it, with
  `#` or `;` comments (Tor's exit list, Spamhaus `drop.txt`, FireHOL), or
  JSON lines with `cidr` (Spamhaus `drop_v4.json`, ending in a metadata
  line). Checked against the real lists on 2026-11-25. Blocks broader
  than /8 (IPv6 /16) are passed over and counted: no list means to refuse
  an eighth of the internet, and FireHOL's level 1 carries 224.0.0.0/3.
- **Private addresses never match**: FireHOL counts 10.0.0.0/8 and
  192.168.0.0/16 as bogons, and used as a deny list it would refuse
  koru's own network (load balancers, Docker networks, the office).
- **Lookup**: ranges merged and sorted in IPv6 space (IPv4 mapped), a
  binary search; the list in force is swapped whole (`ArcSwap`).
- **State**: a process-wide registry by name keeps a feed's addresses
  through a reload while its source is the same; `Config::parse` makes no
  network call, and `koru check` only reads what is on disk. With
  `ip_feed_dir` each fetched list is written there (beside its place and
  renamed) and read at the next start, so a restart does not open a gap
  until the first fetch.
- **Fetching**: every `refresh_secs` (default an hour, at least ten
  minutes, as the lists' terms ask), up to 32 MiB (a larger answer is an
  error, never cut short), following three redirects. An answer with no
  address in it (an error page) is a failure; a failure keeps the list
  before it and tries again in five minutes, or in thirty seconds while
  there is no list yet. A file is read again when it changes.
- **Seen**: the refusal names the feed ("client address is on the tor
  feed"); `koru_ip_feed_ranges` and `koru_ip_feed_age_seconds` in the
  metrics; the admin's Overview lists each feed, its size, age and last
  error.

Tested by `scripts/feeds-test.sh`.

### Response cache

`web/proxy/cache.rs`, on Pingora's cache layer (its `cache` feature),
not a cache of koru's own: a hit goes through the same `response_filter`,
body filter and compression as an answer from the upstream, so response
headers, `{nonce}`, `substitute` and `compress` apply to it unchanged,
and Pingora brings revalidation, HEAD from GET, ranges from the stored
whole, and a lock so that one request fills an entry while the others
wait. Checked in Pingora's source (2026-11-25): the lookup runs after
`request_filter` (every check runs on a hit), and the copy is taken after
`upstream_response_filter` and before `response_filter` (nothing per
response is stored).

- **What is kept**: only what the upstream marks cacheable (no default
  lifetime). Never answers with `Set-Cookie`, that vary by more than
  `Accept-Encoding` (Pingora ignores `Vary` unless told), or to requests
  with `Authorization`; nothing on a site or route behind `basic_auth`,
  `forward_auth` or client certificates; only GET and HEAD.
- **Key**: the site, its generation, the upstreams the request goes to,
  the host, and the path and query as forwarded. Routes chosen by a
  header or cookie on the same URL therefore never share an entry, and a
  reload that moves routes changes nothing.
- **Encoding**: the upstream is asked for a plain answer and the stored
  copy is plain; each client gets it compressed as it accepts. An answer
  compressed all the same is not stored.
- **Store**: Pingora's `MemCache` with its simple LRU eviction manager,
  bounded by `server.cache.size` (bodies; headers are not counted), and
  `max_object` per answer. Pingora marks `MemCache` as meant for tests;
  it is a map behind a lock, which is what koru's scale needs, and the
  bound is what it lacked on its own. Memory only: a restart starts
  empty, and the size is fixed at first use.
- **Purge**: per site, by moving it to a new generation (the admin's
  `POST /api/v1/cache/purge`, a button in the site editor); the old
  entries are never found again and age out of the LRU.
- **Seen**: `cache` (`hit`, `miss`, `stale`, `revalidated`) in the access
  log, `koru_cache_requests_total` in the metrics.

Tested by `scripts/cache-test.sh`.

### Rewriting proxied answers

`web/rewrite.rs` and `web/proxy/substitute.rs`: `substitute` on a site
or route that forwards rewrites what the upstream answers, as nginx's
`sub_filter` and Caddy's `replace` do (and as it already did for the
files of `root`, which now go through the same code).

- **Which answers**: those whose media type is in `substitute_types`
  (`text/html` unless set; `*` for any), not to HEAD, not 101, 204 or
  304. The upstream is asked for an uncompressed answer (`Accept-Encoding:
  identity`); one that comes compressed all the same is passed on as it
  is, since texts cannot be found in it. Pingora compresses for the
  client after the body filter, so `compress` still works.
- **Streaming**: the body is never held whole. A piece is passed on up
  to where a text could still begin, and at most one text's length less
  one byte is held for the next piece, so a text split between pieces is
  found (tested a byte at a time, and with a 2.6 MB page in 4 KiB
  pieces). Aho-Corasick finds all texts in one pass.
- **Headers**: `Content-Length` and `Accept-Ranges` go, an HTTP/1 client
  gets the body chunked, and a strong `ETag` becomes weak, as Pingora's
  own compression does.
- **Once or every time**: each text once at its first occurrence, as
  nginx does by default and as `substitute` on files always has; with
  `substitute_all`, every occurrence. `{nonce}` is the response's nonce,
  the same as in the response headers. A route's texts replace the
  site's.

Tested by `scripts/rewrite-test.sh`.

### Routes by method, header, query and cookie

A route is chosen by its path, and also by `methods` and `when`
conditions where it has them: the same conditions rules use
(`access::rules::When`), on a header, query parameter, cookie, host or
the path; not on the body (not read yet when a route is chosen) nor on
the JA4 fingerprint (the connection's, not the request's). A route with
conditions and no path takes every path. `Site::route_of` decides for a
request; `route_for`, by path alone, is left for what is logged of a
path and passes over routes with conditions.

### Rate limits by key

`rate_limit` counts by client address unless it has a `key`:
`header:<name>`, `cookie:<name>` or `query:<name>` (decoded, so `k%65y`
and `key` are one value). Each value gets its own counter, under a keyed
hash (a random key per process), so values cannot be picked to collide,
and with a bit no address uses, so a value never shares a counter with
an address. A request without the key is counted by its address under
the same limit: leaving the key out is no way around it. A client picks
its own key, so on its own a limit by key only shares fairly among
honest clients; `rate_limit` therefore takes a list, and every limit in
it applies (a request refused by the second has used its turn in the
first, as with nginx's `limit_req` lines). The key's value is never put
in an event; the reason names the header, cookie or parameter. A refusal
counted under a key does not count towards a ban (`[site.ban]`): a key
may be shared, or used up by someone else to have its users banned. A zone
is one limit, key included.

### Temporary bans

`access/ban.rs`: `[site.ban]` counts a client's refusals (firewall and rule
blocks, rate-limit refusals, wrong passwords; `count` picks) and, at
`after` within `within_secs`, refuses everything from it for `for_secs`
with 403 and `Retry-After`, before anything else is looked at. This is
what fail2ban does from logs, without the logs. The state is the
process's own and outlasts a reload; one event (`action: "ban"`) is
written when a ban starts and none for the requests refused under it,
which are only counted. `koru_banned_clients` is in the metrics; the
admin interface lists bans and lifts them (`/api/v1/bans`). Trusted
addresses are never counted. A /64 is one IPv6 client.

### Traps

`access/trap.rs` and `web/proxy/trap.rs`: `[site.trap]` names paths that
nothing real answers. Three lists, three answers: `common` (the built-in
`data/traps.ron`, in groups; 404), `paths` (the site's decoys; 401 with
`WWW-Authenticate: Bearer`) and `bait` (200 with a key). The answers are
written as an application would write them, not as koru refuses: no event
id, no `code`, the site's own 404 page where it has one. A trap is checked
after the address lists and bans and before everything else, on the path
as the upstream would read it (`/x/..%2f.env` is `/.env`).

A hit is an event (`action: "block"`, reason `trap`), makes the client
suspect for the challenge, and is a strike towards a ban (`Offence::Trap`).
Bringing credentials (an `Authorization` or `X-Api-Key` header, a field
named like a password in the query or body) weighs three strikes: nobody
mistypes their way into that.

A bait key is `ak_` + the first 20 hex digits of the id of the event about
the request it was given to + 12 hex digits of HMAC-SHA256 over them, with
the server's secret (`challenge_secret_file`; the process's own key
without one). Nothing is stored: where a site has bait, every request's
headers, target and held body are searched for `ak_` and what follows is
verified. A request that shows a key is refused with 401 whatever it asks
for, weighs three strikes, and its event names the event the key came
from, which says who took it and when.

Configuration is refused when a trap of the site's own lies under one of
its routes (other than `/*`); a built-in path there is silently no trap.
A site with no routes cannot be checked: `common` is opt-in, by group.

### The maze

`access/maze.rs` and `web/proxy/maze.rs`: `[site.maze]`, after Cloudflare's
AI Labyrinth, and with what Nepenthes taught: shown to the suspected and
not to everyone (a maze shown to search engines takes a site out of their
results), fast and small rather than slow (a tarpit holds our connections
as well as theirs), true text rather than babble, and a signal rather than
a wall.

- **Who is shown in.** Decided per request in `maze::enter`: never a
  client that names itself a search engine (`data/crawlers.ron`; no DNS
  check is needed, since a liar only loses the links), and then, with
  `show = "suspects"`, clients the challenge state holds suspect (the
  engine found something, a trap, the rate, which a site with a maze now
  records even without a challenge), a listed JA4, or a declared AI
  crawler (`data/ai_crawlers.ron`).
- **The links.** Two, in `<div hidden aria-hidden="true">` before
  `</body>`, `rel="nofollow" tabindex="-1"`. `hidden` and not a style: a
  site's Content-Security-Policy may refuse inline styles, and then the
  links would show. They ride the `substitute` rewriter as one more pair,
  so the body still streams, the upstream is asked for an uncompressed
  answer, and koru compresses for the client. Only `200 text/html`. The
  rewriting is on the way to the client, after the cache: what is stored
  is the upstream's page.
- **Addresses.** `/<10 hex>/` (HMAC of the site's name) is the way in;
  a page is `<prefix><depth:2><seed:12><net:8><mac:12>`, all hex. `net` is
  an HMAC of the client's /24 (or /48), `mac` signs the rest. A page is
  served to whoever has its address; depth is only counted for the client
  it was made for. Otherwise an image tag on someone else's site would
  mark that site's visitors. An address koru did not make is a plain 404.
- **Pages.** Written from the seed alone (SHA-256 as the source of
  choices) out of `data/maze.ron`: a subject, a few paragraphs of its
  sentences, six links one level deeper. `noindex, nofollow` in the page
  and in `X-Robots-Tag`. Nothing is stored and no page costs more than a
  few microseconds; a client is given 60 a minute.
- **What follows.** At `depth`, for the client the page was made for: the
  client becomes suspect, one event is written (`action: "log"`, again
  after an hour), and with `ban` each such page is a strike
  (`Offence::Trap`). The pages go on being served: nothing tells the
  crawler it was noticed until a ban does.
- **robots.txt.** With `robots` (the default) `Disallow: <prefix>` under
  `User-agent: *` is appended to the upstream's robots.txt on its way out,
  and koru answers one where the upstream answers 404.

Limits: files koru serves itself (`root`) get no links and no robots.txt
line; a crawler spread over many networks is served but never counted; a
crawler that renders pages and skips hidden elements never enters, except
by reading robots.txt and ignoring it. A robots.txt with a group for a
named crawler does not forbid that crawler the maze (a group of its own
replaces `*`); search engines are not shown the links in any case.

### DNS-01 providers

`certs/dns01/` holds a `Backend` trait (publish a value, remove that value)
and three kinds of provider behind it:

- **Described in a file** (`data/dns/*.ron`, read by `rest.rs`):
  Cloudflare, DigitalOcean, Hetzner, GoDaddy, Gandi, Linode, Vultr. Their
  APIs are the same three calls with a token (find the zone, create a
  record, delete it) and differ only in addresses, field names and where
  the new record's id is. A file says those; adding a provider of this
  kind is adding a file and its name to the list in `data.rs`. A unit
  test reads every file and checks that it removes a record by id or by
  value, never by name alone.
- **In a module of their own**, because they sign requests or keep all
  values of a name in one set that is read, changed and written back:
  `route53.rs` (Signature Version 4, XML; checked against AWS's
  published signing examples), `gcloud.rs` (a service account's key
  signs a token request; a change swaps the old set for the new one in
  one step that fails if the set changed meanwhile), `azure.rs` (client
  credentials; the zone and its resource group are found among the
  subscription's zones), `ovh.rs` (SHA-1 request signatures against
  OVH's clock; a refresh after each change).
- **Yours** (`hooks.rs`): `exec` and `httpreq`, below.

A wildcard certificate with its apex needs two values at one name at the
same time, so every provider adds one value and removes one value,
whatever else is there. Secrets are named as lego names them and come
from `dns_credentials_file` (`NAME=value` lines) or the environment;
single-token providers also take `dns_token_file`. Files are read at each
use. `koru dns-test` publishes two values, waits for them and removes
them: the way to find a wrong token before a renewal does.

`scripts/dns-providers-test.sh` runs every provider against a stand-in
written from the provider's documentation, which checks tokens,
signatures (AWS, OVH, Google's JWT with openssl), quoting and names. That
shows koru speaks each API as documented. None has been run against the
provider itself.

Not built in: Metunic. It has an API with DNS record calls, but only for
its partner accounts and without public documentation; what is known of
it comes from third parties and could not be tried. Until its
documentation is at hand: `exec` or `httpreq`, or a CNAME from
`_acme-challenge` to a zone at a provider above.

Rather than a plugin system for the providers that are not built in,
two generic providers hand the one thing a provider does (publish a
TXT record, remove it) to the operator: `dns = "exec"` runs a command,
without a shell, as `<command> present|cleanup <fqdn.> <value>`, with a
two-minute limit and its error output in koru's log; `dns = "httpreq"`
posts `{"fqdn", "value"}` to `<url>/present` and `/cleanup`, with optional
basic authentication. Both are lego's conventions for its providers of
the same names, so what exists for lego works unchanged, and acme.sh's DNS
hooks with a few lines of wrapper. The visibility check against
`dns_resolvers` runs for every provider. Tested against Pebble in
`scripts/acme-dns-test.sh`.

### Certificates other services use

A mail server or a TURN relay can use the certificates koru keeps, rather
than run ACME clients of their own (Kutup's lane-2 feedback):
`[server.acme] file_mode` and `group` make the files readable to them (the
group is set before the mode, on the temporary file, so a key is never
readable by a group it was not meant for; the account key stays 0600);
`hook` runs a command after each issue or renewal, without a shell, with
the event, names and file paths in its environment; `notify` posts the same
as JSON. Both run in the background and their failures are only logged.
`[[server.acme.certificate]] export = { dir, owner, mode }`
(`certs/export.rs`) keeps a copy as `fullchain.pem` and `privkey.pem` in a
directory of its own, for services that expect certbot's names or cannot
read the store: each file written beside its place and renamed into it,
the key first, with its owner and mode set before it appears. The copy
follows the store (checked on every pass, so a copy made by another koru
sharing the store, or one that could not be written, is caught up with),
and until the store has a certificate what is in the directory is left
alone: files from another ACME client serve until koru's first one is
there. The hook runs after the copy is in place and gets
`KORU_CERT_EXPORT_DIR`. They cover configured certificates, not on-demand
ones.

Each certificate's story is in the event log and on the admin's Events
page, with the site `acme` and the names as host: `tls-issued` and
`tls-renewed` (until when, and where it was copied), and `tls-failed` for
an order that failed (with the authority's or the DNS provider's words,
and when the next attempt is), a copy that could not be written (once
when it starts failing, not on every pass) and a hook that failed. A
renewal done by another koru sharing the store is that koru's event.
On-demand certificates have their own `tls-…` events (below); both go
through `Runtime::record`, as every event does.

And for a service that does run its own ACME client behind a route: `https_redirect` leaves
`/.well-known/acme-challenge/` alone, so the authority's check over plain
HTTP reaches it (koru's own challenges are answered before any of this).

### On-demand TLS

A certificate fetched during the first handshake for a name that is not in
the configuration: for services whose users point their own domains at
them. Designed with Kutup (November 2026) and built as designed, except as
noted at the end. Kutup does not need it yet: none of its names are on
customers' domains (no MTA-STS, WKD, BIMI or autoconfig there).

Code: `ondemand.rs` (names, asking, limits, single-flight orders, the memory
cache, renewal), `acme::OnDemandIssuer` and `acme::AlpnChallenges` (the
orders and the TLS-ALPN-01 certificates), `stream::Router` (the work before
the handshake), `tls::SniResolver` (the lookup during it). Tested by unit
tests in `ondemand.rs` and end to end by `scripts/ondemand-test.sh`
against Pebble.

Configuration:

```toml
[server.acme.on_demand]
ask = "http://backend:3000/api/internal/tls-allowed"   # ?name=<name>; 200 = issue
ask_timeout_secs = 3
allowed_suffixes = []          # optional pre-filter, checked before ask
max_certificates = 1000
max_concurrent_issuance = 4
issue_per_hour = 20
refusal_cache_secs = 600
# notify = "http://backend:3000/api/internal/tls-events"   # optional
# notify_secret_file = "/etc/koru/notify-secret"

[[site]]
hosts = ["*"]
tls = "on-demand"
upstreams = ["http://app:3000"]
```

- **The ask check is the security boundary, and fails closed.** Only a 200
  allows; any other status, a timeout, a connection error or a redirect
  (never followed) is a refusal. The full requested name is sent
  (`?name=openpgpkey.customer.com`), never a registered domain koru
  worked out: the backend decides on exact names, and koru does not split
  names into domains and labels. Ask answers are not logged.
- **Names are checked before anyone is asked.** Lower-cased, a trailing dot
  removed; refused: non-ASCII (SNI is ASCII by specification, so this keeps
  IDNA out of the boundary), IP literals, names without a dot, over 253
  characters or with a label over 63, wildcards, anything outside
  `allowed_suffixes` when set.
- **Answers are cached both ways**: allowed for about an hour, refused for
  `refusal_cache_secs` with backoff. Ask calls are rate-limited per client
  address and overall, with a cap on calls at once, so a flood of random
  names cannot become a flood of ask calls. Memory stays bounded.
- **No server name, an IP, or a refusal: the handshake ends with
  `unrecognized_name`.** No default certificate, which would show a
  stranger which domain is behind the server. Never an issuance.
- **Where the work happens.** The pre-handshake peek in `stream::Router`
  (where the server name and the PROXY header are read today) checks the
  name, asks, loads from disk or issues, and only then starts the
  handshake. The rustls certificate lookup during the handshake only reads
  a bounded in-memory cache: no disk, no network, nothing that waits.
- **Validation: TLS-ALPN-01 first**, since the trigger is a handshake on 443
  and that challenge is answered on 443 too (the resolver sees the offered
  ALPN and serves the challenge certificate for `acme-tls/1`); HTTP-01 as
  the fallback when port 80 is reachable. DNS-01 cannot work: customers'
  DNS is not ours. To check before building: what instant-acme 0.8 gives
  for TLS-ALPN-01, and whether `acme-tls/1` can join Pingora's ALPN list
  without disturbing other connections.
- **The wait.** One order per name at a time (concurrent first handshakes
  share it), at most `max_concurrent_issuance` orders at once with a short
  queue; past that, the handshake is refused rather than everyone stalled.
  The whole issuance is time-boxed to about 10 to 15 seconds; if it takes
  longer, this handshake fails but the order goes on, and the next visit
  gets the certificate.
- **The CA's limits.** Validation failures back off per name (1 minute, 10
  minutes, an hour, a day). Each customer domain is usually its own
  registered domain, so the limits that matter are Let's Encrypt's 300 new
  orders per account per 3 hours and its failed-validation limit per name;
  the admin shows the headroom on both and warns as it runs low. A second
  CA as fallback is optional. Pebble in the automated tests, Let's
  Encrypt's staging CA in manual ones.
- **Renewal asks again.** A name no longer allowed is not renewed and its
  certificate is removed. On-demand certificates live in their own
  subdirectory of `acme.dir`, capped at `max_certificates`, and are loaded
  into a bounded in-memory LRU. ACME Renewal Information: see below. No OCSP: Let's Encrypt ended it in
  2025.
- **Host must equal the server name** on on-demand sites, else 421
  Misdirected Request (as client-certificate sites already do): one
  customer's connection cannot be used for another customer's name.
- **Notifications.** If `notify` is set, a POST of `{event:
  issued|renewed|dropped|failed, on_demand: true, name, hosts, not_after,
  detail, time}` for on-demand names (configured certificates post
  `{event, hosts, cert_file, key_file, not_after, time}`). With
  `notify_secret_file` each is signed: `X-Koru-Signature: sha256=` and the
  HMAC-SHA256 of the body in hex; `time` in the body lets the receiver
  refuse an old one. In the background, three attempts with a short
  timeout, never holding up an issuance. Lets the backend show
  "certificate active" next to a custom domain.
- **Admin and logs.** A list of on-demand certificates: name, issued,
  expires, last ask answer, failure backoff. Events for issued, refused,
  failed and rate-limited.
- **Several instances on one store** (as Caddy does it), for configured
  and on-demand certificates alike. Three things make it work.
  A lock per certificate (`acme::lock_store`: `flock` on
  `<dir>/locks/<name>.lock`, gone with the process that holds it) is
  held from before the order until the files are written; whoever comes
  second finds the certificate file changed and loads it instead of
  ordering. The account is created under the same kind of lock.
  Challenge answers are written to the store while an order runs
  (`<dir>/challenges/http/<token>`, `<dir>/challenges/alpn/<name>` with
  the digest), because behind a load balancer the authority's check
  reaches any instance: one that has no answer in memory reads the
  file. Tokens and names are checked to be plain before they become
  file names. And each instance follows the store: an on-demand
  certificate is loaded from disk at first use, and the hourly pass
  replaces in memory what another instance renewed and forgets what it
  removed; configured certificates are reloaded when their files
  change. Not shared: the ask cache and the limits (`issue_per_hour`,
  ask calls), which count per instance, and failure backoff. The store
  must be on a filesystem whose `flock` works across machines (NFS
  mounted on Linux maps it to its own locks; some network filesystems
  ignore it). Tried with two instances on one machine, not over a
  network filesystem.
- **ACME Renewal Information** (RFC 9773, `acme::Ari`). The authority
  suggests a window for renewing each certificate; koru picks a moment
  in it at random (as the RFC asks) and renews then, or at a third of
  the lifetime left, whichever comes first. The answer is asked for
  again after the authority's `Retry-After` (between 10 minutes and a
  day); the moment picked stays unless the window moves. A renewal
  names the certificate it replaces, which Let's Encrypt exempts from
  its rate limits; if the authority refuses that, the order is placed
  again without it. An authority without ARI changes nothing. No
  account is created just to ask.
- **Tests**: ask down (no issuance, a clean handshake failure, other sites
  unaffected); 100 handshakes at once for one new name (one order); 1,000
  random names (ask within its limits, nothing issued, memory bounded); a
  name removed from ask (not renewed); Host different from the server name
  (421).

As built:

- **Concurrent first handshakes share one ask as well as one order.** Found
  by the end-to-end test: fifty handshakes for a new name from one client
  each went to ask, and the client's ask limit refused most of them.
- **Limits** (constants in `ondemand.rs`): 8 ask calls at once, 10 a
  minute per client address and 120 in all; 10,000 remembered answers; 512
  certificates in memory. An ask that fails (no answer, a connection error)
  counts as a refusal for 30 seconds only, so a short outage of the backend
  does not lock names out for `refusal_cache_secs`.
- **The TLS-ALPN-01 challenge** is answered by `stream::Router` itself:
  when a hello offers `acme-tls/1` (only a CA's validator does), it gets a
  TLS setup of its own with only that protocol and the challenge
  certificate, and is closed after the handshake. Pingora's acceptor and
  its ALPN list are untouched, so its client-certificate callback stays.
- **Events** go to the event log, and so to the admin's Events page, as
  `tls-issued`, `tls-renewed`, `tls-refused`, `tls-failed`,
  `tls-rate-limited` and `tls-dropped`. Ask answers are not logged.
- **The admin** lists on-demand certificates (name, expiry, last ask,
  last error, retry time) and the headroom on `issue_per_hour`, the CA's
  300 orders per 3 hours and its 5 failed validations per name per hour,
  with a warning near a limit; the site editor offers `tls = "on-demand"`.
- **Not built yet**: notifications; ACME Renewal Information (instant-acme
  0.8.5 has `renewal_info`; renewal uses the lifetime rule meanwhile); a
  per-name lock for several instances sharing storage; a second CA.

## Builds and containers

`koru-cli` has one Cargo feature, `admin`, on by default. Without it
(`--no-default-features`, the "lite" build) the binary has no admin API,
interface, SQLite or `koru admin` command, reports itself as lite in
`--version`, and refuses a configuration with an `[admin]` section in both
`check` and `run` rather than ignoring it.

The `Dockerfile` builds both as targets of one file: `full` (tagged
`koru:<version>`) and `lite` (`koru:<version>-lite`), on a distroless base,
as UID 65532, without a shell. Only the full target builds the interface.
`deploy/compose/` has an example for each; `scripts/docker-test.sh` builds
both images and runs both examples. Configuration is always mounted as a
folder: editors and the interface save by replacing the file, which a
single-file bind mount never shows.

## Proxy decisions (Pingora 0.9)

- **Pingora is pinned to a git revision**, not crates.io: `early_body_buffer`
  exists on main but not in the 0.9.1 release. Move to a release once it ships.
- **Body inspection before forwarding** uses the `early_body_buffer` feature
  (`early_request_body_buffer_limit` / `_timeout`, `get_buffered_body`). The
  limit is per HTTP/2 stream, so a concurrency cap and a finite timeout are
  mandatory.
- **TLS**: rustls with the `ring` crypto provider (what Pingora installs),
  per-SNI certificates through `TlsSettings::set_cert_resolver`, which is
  also the ACME hook. TLS 1.2 and 1.3.
  Risk: Pingora labels its rustls backend experimental. If it fails our
  milestone-1 checks (HTTP/2, upgrade/websocket, reload), fall back to
  BoringSSL; nothing outside `koru-proxy::tls` may depend on the backend.
- **Config**: `Server::new_with_opt_and_conf`, so Pingora's own YAML is unused.
- **Storage**: events as JSON lines (`event_log`) and, with `[admin]`, also in
  SQLite for the interface.

## Measuring

| Suite | What it tells us | How |
|---|---|---|
| BlazeHTTP (658 attack / 33,219 normal on disk) | Head-to-head with SafeLine; false positives on real browser traffic | External Docker image against the running proxy. Judged on status code only. SafeLine and Coraza re-run by us on the same corpus. |
| CRS regression (5,314 cases) | Per-category coverage, per-rule for converted rules | Parse the YAML in Rust, run in-process. |
| GoTestWAF (~220 payloads x encoders x placements) | Encoding and placement evasions, API formats | Docker against the proxy. |
| libinjection corpora (~86k SQLi, ~82k XSS, 447 benign) | SQLi/XSS port correctness | In-process unit data. |
| Real traffic | False positives on a real application | Detect mode in front of it. |
| cargo-fuzz | No panics, bounded time on arbitrary input | Targets per parser and decoder. |

Published SafeLine numbers (71.65% / 0.07%) were taken on an older, smaller
corpus (575 / 33,094) and are not directly comparable.

## Results

Measured 2026-11-23 against the live proxy in block mode.

| Suite | Attacks blocked | Benign blocked |
|---|---|---|
| BlazeHTTP (658 attack, 33,218 normal), official tool via `scripts/blazehttp.sh` | 650 of 658 (98.8%) | 7 of 33,218 (0.02%) |
| GoTestWAF (673 resolved attack tests, 141 benign), `scripts/gotestwaf.sh` | 656 of 673 (97.5%) | 0 of 141 |
| SafeLine Balance on BlazeHTTP, as published | 71.65% | 0.07% |
| SafeLine Strict on BlazeHTTP, as published | 76.17% | 0.22% |

Caveats. SafeLine's figures are from its README on an older corpus (575 /
33,094) and SafeLine has not been re-run by us. The BlazeHTTP number is not
a fair comparison with anything: its misses were read one by one, and the
last 25 or so were closed with product signatures (`detect/signatures.rs`)
written while looking at those very samples. Before the signatures the same
build blocked 628 of 658 (95.4%); that, or GoTestWAF, is the better guide to
what an unseen attack meets. GoTestWAF's bypasses were likewise read and
fixed in two rounds (52.8% untuned, 90% after the first round, 97.5% after
the second), so neither number is independent any more: GoTestWAF's first run, before any tuning on it, was 356 of 674
(52.8%) with 4 of 141 benign blocked, which is the honest measure of how the
BlazeHTTP-tuned engine generalised.

Other corpora, in-process: libinjection SQLi payloads 98.5%, libinjection
XSS payloads 94.2%, libinjection's benign list 10 of 423 flagged.

### CRS regression tests

`scripts/crs_corpus.py` turns the OWASP CRS regression tests into a
`koru bench` corpus (5,076 request samples, grouped by paranoia level). Of
the samples a CRS rule is expected to match, koru flags 839 of 2,313 at
paranoia level 1 and 350 of 1,158 at level 2; the first run, before any work
on it, was 447 and 293.

These are not detection rates. Each CRS test exercises one regular
expression, and most do it with a fragment that is not an attack: `SIN(`,
`msdb`, `java.lang.Integer`, `4294967296`, `Xunionselectfrom`. Blocking
those is what gives CRS its false positives, and koru deliberately does not.
The suite was used as a source of leads instead: every miss that was a
realistic attack shape was read and, where it showed a real gap, fixed. That
produced the protocol detector, restricted-file and system-file lists,
PowerShell and wrapper command forms, brace and glob command spellings,
prototype pollution, PHP indirect calls, request-line smuggling, remote file
inclusion URLs, and the SQL fragment fallback for truncated injections.
The "must not match" samples are not benign traffic either (most are attacks
aimed at a different rule), so they give no false-positive rate.

## Detectors

| Detector | Module | Approach |
|---|---|---|
| SQL injection | `sqlsem` | Lexer and grammar; a value is tried bare and inside each quote, and judged by what it adds to a query. Also harmful complete statements and SQL embedded in other syntax. |
| XSS | `htmlxss` | HTML5 tokenizer (libinjection port in `xss`), whole-tag judgement, attribute breakouts, script-only payloads. |
| Path traversal | `traversal` | Path normalisation, climb depth, sensitive targets, stream wrappers. |
| Command injection | `cmdi` | Shell word reading with quoting undone, command position after separators and substitutions. |
| Server-side code | `code` | PHP / ASP / JSP code and webshells, process-starting calls. |
| Expression / template | `expr` | JNDI lookups with obfuscation resolved, Java runtime expressions, template probes. |
| Deserialization | `deser` | Object streams, gadget classes, PHP objects, type-hint keys. |
| XXE | `xxe` | External entities, external DTDs, XInclude. |
| SSRF | `ssrf` | URL parsing with IPv4/IPv6 canonicalisation, metadata and internal targets. |
| Upload | `upload` | Executable names and their evasions, code inside files. |
| LDAP injection | `ldap` | Filter clause breakouts, whole filters, matching-rule OIDs. |
| NoSQL injection | `nosql` | MongoDB operators as JSON keys, in parameter names and inside values; server-side JavaScript probes. |
| Line-break injection | `crlf` | A line break followed by an HTTP header, status line, or SMTP / IMAP command. |
| Scanner | `scanner` | Attack tools named in request headers. |
| Protocol | `protocol` | Whole-request checks: null bytes and overlong UTF-8 in the target, requests for backups, dumps and key files, hidden server-side extensions, malformed or conflicting Content-Type. |
| Signatures | `signatures` | Named, widely exploited product vulnerabilities whose requests carry no technique to parse (F5, Cisco ASA, Joomla, Drupal, Confluence, Exchange, Spring and others), matched on path and data. |

Word lists taken from the OWASP CRS (Apache-2.0) live in
`crates/koru-engine/data/crs/` with their licence and provenance: command
names, restricted files, system files. They are used as plain lists inside
the detectors above; no CRS rule is executed.

`detect/sqli` is the faithful libinjection SQLi port, kept as a reference
and for differential tests; the engine does not use it.

## Known gaps

- Only the first `body_inspect_limit` bytes of a body are inspected. With
  `oversize_body = "pass"` a larger body is streamed: its start is held
  back, inspected and only then released, but a payload placed after the
  limit is not seen. Sites that do not take large uploads should use
  `"reject"`. A block decided on a streamed body answers with the block
  status but without the JSON body that carries the event id.
- Pingora answers a malformed request line (raw `"`, `<`, ...) with 400
  before any koru hook runs. Such requests never reach the upstream, but
  they are not logged as events and ignore `block_status`. Fixing this
  needs a hook in Pingora or a fork.
- No HTTP/3 (QUIC): Pingora implements HTTP/1 and HTTP/2 only. Decided
  (2026-11-23) to wait for Pingora rather than build QUIC into koru; until
  then, an edge proxy or CDN can terminate HTTP/3 in front of koru
  (`trusted_proxies` keeps the client address). Clients fall back to
  HTTP/2 since koru never advertises HTTP/3.
- No post-quantum key exchange (`X25519MLKEM768`): rustls offers it only
  with the aws-lc-rs provider, and koru uses the `ring` provider Pingora
  installs. Decided (2026-11-23) to follow Pingora's choice rather than
  install aws-lc-rs ourselves; revisit when Pingora changes its default or
  makes the provider a setting. Post-quantum certificates (ML-DSA) are not
  issued by public authorities yet in any case.
- Everything reloads on SIGHUP, listeners included, except `[admin]` and
  `threads`, which need a restart (or an upgrade).
- Reverse proxy: a retried request is never sent to the same upstream
  again, so a site with one upstream has no retries; a route's response
  headers (unlike the site's) are not put on answers koru writes itself;
  files that are not pre-compressed are compressed again on every
  request. Throughput and latency under load have not been measured.
- Several koru side by side share nothing but the certificate store:
  rate limits, bans, the challenge's suspects and requests-in-progress
  counts are each process's own.
- mTLS: certificates are checked per host, never per path (TLS cannot ask
  for one only under `/admin`); koru's authority does not renew
  certificates automatically (issue a new one).
- No OCSP: revocation is checked against CRL files only. Deferred
  (2026-11-23): koru's own authority revokes through its CRL immediately,
  and almost every external CA publishes CRLs; add OCSP only for an
  external CA that offers it without a CRL. OCSP stapling for server
  certificates is not planned (Let's Encrypt ended OCSP in 2025; browsers
  use their own revocation lists).
- Admin interface: there
  are no roles (every user may change everything), and no second factor
  except what an OIDC provider enforces. Live
  traffic counters reset on restart. Rules from a changed `[[site.rule.when]]`
  list are written back as `[[site.rule.when]]` sections; rewriting a whole
  rule loses comments inside it.
- ACME: HTTP-01 needs the host reachable on port 80 from the authority
  and cannot issue wildcards; DNS-01 can, and needs no inbound port. With
  DNS-01 set, every certificate is issued that way. Both have been tested
  against Pebble (`scripts/acme-test.sh`, `scripts/acme-dns-test.sh`), and
  the DNS providers against stand-ins for their APIs
  (`scripts/dns-providers-test.sh`), not against Let's Encrypt or any
  provider itself. The Gandi, GoDaddy and Vultr descriptions rest on
  details their documentation leaves open (quoting of values, the status
  for a name that is no zone); `koru dns-test` settles them on a real
  account.
- Rate limiting is per process, and its counters start again on reload.
  Bans do not.
- 8 BlazeHTTP attacks are missed: inert-looking HTML (`<a download>`,
  `<object><param>`, `background=` attributes), a Python expression
  injection, an encrypted body, and a doubly encoded bare query string.
- 7 normal requests are blocked: real HTML or JavaScript posted to code
  sharing and logging endpoints. A site with such endpoints needs
  `[[site.exclude]]` entries for them.
- Restricted-file rules block dotfiles and secrets in the path (`/.env`,
  `/.git/`, `/.npmrc`). A site that legitimately serves such paths, a source
  browser for example, needs an exclusion for the `traversal` detector.
- A complete, harmless SQL statement (`select a from b where c = 1`) is not
  flagged on its own, by design; CRS blocks it.

## Milestones

Done: 1 (proxy skeleton), 2 (extraction and decoding), 3 (SQLi and XSS),
the detectors of 4, the proxy features of 5 (ACME and the browser
challenge included), and the admin API and interface. CRS conversion,
once part of 4, was decided against (below).

## Robustness

The engine reads bytes chosen by an attacker, so "never panics, never
stalls" is tested two ways:

- `crates/koru-engine/tests/robustness.rs` runs with `cargo test` on the
  stable toolchain: tens of thousands of deterministic mutations of attack
  and benign seeds, through whole requests, the raw parser, each detector
  directly, and the decode tree, with a time budget per input.
  `KORU_FUZZ_ITERS` runs it for longer.
- `fuzz/` holds coverage-guided `cargo-fuzz` targets (`request`, `value`,
  `decode`) for nightly; see `fuzz/README.md`.

In the proxy, a panic inside the engine is caught per request and handled
according to the site's `on_error`.

## Roadmap

Asked for and not built yet, with how each would be done.

- **Plugins or scripting.** Not Rust dynamic libraries (no stable ABI:
  a plugin built with another compiler version can crash the proxy). In
  order of preference: (1) the hooks koru already has, made general: a
  site or route asks an HTTP service before a request is served
  (`forward_auth`), and could likewise be told after (an event webhook);
  (2) WebAssembly filters (wasmtime; the proxy-wasm ABI would let
  existing Envoy filters run): sandboxed, any language, a real
  dependency and a real attack surface, so only when a use needs it;
  (3) an embedded script language (Rhai, Lua) for small request rules.
  Each is opt-in per route; none may run before the firewall decides.
- **Response body inspection.** Not planned for now. Others do
  it to catch data leaving (card numbers, stack traces, SQL errors that
  confirm an injection) and to rewrite pages; it means buffering or
  scanning every response, at a real cost in latency and memory.

## Licence

AGPL-3.0-only (decided 2026-11-28; Apache-2.0 before the code was
published). Anyone may run, change and share koru, and whoever offers a
changed koru to others over a network must offer its source too, so
improvements made in hosted versions come back. Contributions are under
the same licence, with DCO sign-off and no CLA. Code ported from others
keeps its licence and notice (`NOTICE`): libinjection (BSD-3-Clause) in
the SQLi and XSS detectors, CRS word lists (Apache-2.0); anything ported
must be compatible with AGPL-3.0-only. Dependencies are all permissive;
the container images carry `LICENSE`, `NOTICE` and `TRADEMARK.md` in
`/usr/share/doc/koru/`. The name is covered separately by `TRADEMARK.md`
(based on the Model Trademark Guidelines): forks that change
more than packaging must rebrand.

## Decided against

- A detector-only mode speaking SafeLine's T1K protocol.
- Running the OWASP CRS rules (decided 2026-11-25). Coraza, which runs
  them, does markedly worse than SafeLine's semantic engine on the
  same tests; koru follows SafeLine's approach (decoding, then
  detectors that understand SQL, HTML and shells) and keeps CRS for
  what it is good at here: word lists and regression tests.

- Plain-text access log formats such as nginx's "combined" (decided
  2026-11-25): the access log stays JSON lines, which log collectors and
  SIEMs read as they are.

Deferred (2026-11-25): a sign-in portal in front of applications
(users sign in, with a password or OIDC, before reaching a site).
Until then: `forward_auth` to a service such as Authelia.
