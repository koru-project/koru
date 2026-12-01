# koru

A web application firewall and reverse proxy in one binary, written in Rust
on [Pingora](https://github.com/cloudflare/pingora).

koru stands where nginx or Caddy would in front of your applications:
it terminates TLS, routes by host and path, and forwards. On the way it
inspects every request with its own detection engine and blocks attacks,
or only logs them while you find out what your traffic looks like.

> **Status: pre-release (0.1.0).** Everything below is built and covered by
> tests, but koru has not yet run in front of real traffic or under load,
> and its ACME, DNS-provider and OIDC support has only been tested against
> stand-ins. Start in `detect` mode, on something you can roll back.

## What it does

**Firewall**

- Detects SQL injection, cross-site scripting, path traversal, command
  injection and more, after undoing the encodings attackers hide behind
  (URL, base64, JSON, HTML entities, nested).
- Every decision is explainable: which value, where in the request, how it
  was decoded, which detector, what score.
- Per site or per route: `off`, `detect` (log only) or `block`.
- Your own rules, exclusions for false positives, IP allow/deny lists,
  IP feeds fetched and refreshed by koru (Spamhaus DROP, Tor exit nodes,
  FireHOL, a file of your own),
  rate limits (per address, or per API key, cookie or parameter),
  temporary bans for clients that keep being refused,
  traps (paths only scanners ask for, decoy API endpoints, bait keys),
  a maze of generated pages for crawlers that follow every link, and allow/deny by
  country with a GeoIP database.
- Against floods: limits on connections, in all and per client, and
  slow connections cut off (TLS handshakes and request heads that do not
  finish). Not against attacks that fill the line itself: those are
  stopped in the network before your server, by your provider.
- A browser challenge (proof of work, or a plain script check) for
  everyone or only for suspicious clients, per site or per route: for a
  site under attack, or a sign-in page. No third-party CAPTCHA.
- TLS fingerprints (JA4) of every HTTPS client, in the logs, in rules,
  and for the challenge: a script is known by its TLS library, whatever
  browser it claims to be.

**Reverse proxy**

- HTTP/1.1, HTTP/2, WebSocket, streaming responses, gRPC.
- Automatic certificates (ACME): HTTP-01, or DNS-01 for wildcards and
  internal names, through Cloudflare, Route 53, Google Cloud DNS, Azure
  DNS, DigitalOcean, Hetzner, GoDaddy, OVH, Gandi, Linode or Vultr (any
  other provider through a command or endpoint of yours). Or your own
  certificate files.
- Certificates for other services too: a copy kept as `fullchain.pem`
  and `privkey.pem` in a directory, with the owner and mode a mail server
  or TURN relay needs, and a command or notification after each renewal.
- On-demand TLS: certificates fetched for your users' own domains on their
  first visit, when your backend says the name is theirs.
- Routes by path, method, header, query parameter or cookie (API
  versions, canaries), with their own upstreams, prefix stripping,
  rewrites, redirects and header changes.
- Several upstreams per site: shared in turn, by fewest requests in
  progress, at random, first-with-spares, by client address or by cookie
  (sticky sessions), with weights; failover when one refuses connections,
  retries on another when one answers 5xx or not at all, and health
  checks, per site or per route.
- A response cache in memory, for what upstreams mark cacheable, with
  every check still run on every request.
- Static files with optional directory listings, response compression
  (zstd, brotli, gzip), custom error pages; texts replaced in proxied
  answers as they stream through (as nginx's `sub_filter`).
- Access control: basic authentication, forward authentication (ask
  another service), client certificates (mTLS) with koru's own CA.
- TCP pass-through by server name on the HTTPS port, with the PROXY
  protocol: a TURN relay can share 443 with the web sites.
- TCP and UDP ports of their own forwarded to an upstream (TURN on 3478,
  mail ports), with IP lists, idle timeouts and the PROXY protocol for TCP.
- Behind a load balancer: the PROXY protocol from it (v1 and v2), or
  X-Forwarded-For from proxies you trust, gives the real client address.
- Bodies that stream through uninspected where you say so, and logs that
  leave out query strings and path ids where they carry secrets.
- Whole requests kept with the events about detected ones, where you ask
  (`capture = "detected"`): every header, with credentials masked, and
  the body; shown, and copied as HTTP, in the admin interface.
- Prometheus metrics, for the addresses you allow; events (and the
  access log) to syslog for a SIEM, over UDP, TCP or the local socket.
- Reload without dropping connections; listeners included: ports are
  opened and closed by a reload, with no restart.

**Admin interface** (optional; leave it out with the lite build)

- Overview, events with the evidence for each finding, a live request log,
  and the clients banned now, with a button to lift a ban.
- Edit sites in the browser; the configuration file stays the source of
  truth, comments included, with history and rollback.
- Sign in with a local password or through an OpenID Connect provider.
- English and Turkish, light and dark.

## Screenshots

The admin interface, with sample traffic.

**Events**: each attack with the evidence: which value, how it was decoded,
which detector. "Ignore here…" turns a false positive into a narrow exclusion.

![Events page: a list of blocked and detected requests with their countries, and the detail of one SQL injection](docs/images/events.png)

**Overview**: traffic, attacks, and where they come from.

![Overview page: request and attack counts, charts, and the most frequent detectors, client addresses, countries and paths](docs/images/overview.png)

**Requests**: a live log of everything koru handled, not only attacks.

![Requests page: recent requests with status, client, country, time taken and size](docs/images/requests.png)

**Sites**: what each one does, at a glance.

![Sites page: each site's host names, where it goes, its mode, HTTPS and counts of routes and rules, with an Edit button](docs/images/sites.png)

**Site editor**: the same settings as the configuration file, which stays
the source of truth. A site forwards, serves files or redirects; the rest
is on tabs.

![Site editor: tabs for General, Inspection, Access, HTTPS, Forwarding and Routes; the General tab with host names, mode and a choice of what the site does](docs/images/site.png)

## Quick start

### From a release

Each [release](https://github.com/koru-project/koru/releases) has Linux
binaries for x86_64 and aarch64 (glibc 2.28 or newer: Debian 10, Ubuntu
20.04, RHEL 8 and later), checked by `SHA256SUMS`. `koru-…` has the admin
interface; `koru-lite-…` is the proxy alone.

```sh
v=0.1.0
curl -LO https://github.com/koru-project/koru/releases/download/v$v/koru-$v-x86_64-linux.tar.gz
curl -LO https://github.com/koru-project/koru/releases/download/v$v/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf koru-$v-x86_64-linux.tar.gz && cd koru-$v-x86_64-linux
cp koru.example.toml koru.toml      # then edit it
./koru check -c koru.toml && ./koru run -c koru.toml
```

The archive has a systemd unit, `koru.service`, too. Container images for
linux/amd64 and linux/arm64 are `ghcr.io/koru-project/koru:<version>` and
`ghcr.io/koru-project/koru:<version>-lite` (`latest` and `lite` for the
newest release).

### From source

You need Rust 1.89 or newer, and Node with corepack for the admin
interface.

```sh
git clone https://github.com/koru-project/koru && cd koru

# The admin interface is built first and embedded in the binary.
# (Run pnpm inside ui/: corepack takes the pnpm version pinned there.)
(cd ui && corepack pnpm install && corepack pnpm build)
cargo build --release

cp koru.example.toml koru.toml      # then edit it
./target/release/koru check -c koru.toml
./target/release/koru run   -c koru.toml
```

For a proxy without the admin interface, skip the `pnpm` steps and build
with `cargo build --release -p koru-cli --no-default-features`.

A minimal configuration:

```toml
[server]
listen_http = ["0.0.0.0:8080"]

[[site]]
hosts = ["example.com"]
upstreams = ["http://127.0.0.1:3000"]
mode = "detect"        # log attacks, block nothing; "block" when you are ready
```

To change the configuration, edit the file and send `SIGHUP`
(`kill -HUP <pid>`). A file that does not load is refused and the running
configuration stays in force.

### With Docker Compose

`deploy/compose/` has two examples: `full/` (proxy and admin interface) and
`lite/` (proxy only). See [deploy/compose/README.md](deploy/compose/README.md).

```sh
cd deploy/compose/full
# edit koru/koru.toml: your upstreams, mode = "detect"
docker compose up -d       # pulls the image; --build builds it from source
docker compose run --rm koru admin user add admin -c /etc/koru/koru.toml
```

## Configuration

[`koru.example.toml`](koru.example.toml) documents every setting with an
example. A few common shapes:

**HTTPS with automatic certificates**

```toml
[server]
listen_http = ["0.0.0.0:80"]
listen_https = ["0.0.0.0:443"]

[server.acme]
dir = "/var/lib/koru/acme"

[[site]]
hosts = ["example.com"]
upstreams = ["http://127.0.0.1:3000"]
tls = "acme"
https_redirect = true
```

**One wildcard certificate for many internal sites** (DNS-01, no inbound port)

```toml
[server.acme]
dir = "/var/lib/koru/acme"
dns = "cloudflare"
dns_token_file = "/etc/koru/dns-token"

[[server.acme.certificate]]
hosts = ["*.home.example.com"]
```

Providers with several secrets (Route 53, Google Cloud DNS, Azure DNS,
OVH) take them from `dns_credentials_file`, a file of `NAME=value` lines.
Before a certificate depends on it, try the provider out:
`koru dns-test -c koru.toml home.example.com` publishes two challenge
records, waits until public DNS shows them and removes them.

**A certificate that a mail server or TURN relay also uses**

```toml
[server.acme]
dir = "/var/lib/koru/acme"
hook = ["/usr/local/bin/reload-services"]   # after each issue and renewal

[[server.acme.certificate]]
hosts = ["example.com", "turn.example.com", "mail.example.com"]
export = { dir = "/certs", owner = "65532:65532", mode = "0640" }
```

`/certs/fullchain.pem` and `/certs/privkey.pem` follow every renewal;
each is replaced in one step, the key first. Files already there (from
certbot, say) are left alone until koru has its first certificate. Giving
the files to another user needs koru to run as root or with `CAP_CHOWN`.

**Several upstreams**

```toml
[[site]]
hosts = ["example.com"]
upstreams = [{ url = "http://10.0.0.11:3000", weight = 3 }, "http://10.0.0.12:3000"]
balance = "least_connections"   # or round_robin (default), random, first, client_ip, cookie
health_check = { path = "/healthz" }

# Another upstream gets the request when one answers like this.
# Only GET and other repeatable requests, unless you say otherwise.
[site.retry]
on = [502, 503, 504, "timeout"]
```

`balance = "cookie"` keeps a browser on the upstream it started with
(sticky sessions).

**Clients that keep being refused are banned for a while**

```toml
[site.ban]
after = 20          # refusals (blocked, over the rate limit, wrong password, trap)
within_secs = 60
for_secs = 600      # then 403 for everything, without looking at the request
```

**Traps for scanners, decoy API endpoints and bait keys**

```toml
[site.trap]
common = true                          # /.env, /.git/, /wp-login.php …: answered 404
paths = ["/api/internal/*"]            # decoys: answered 401, as if something were there
bait = ["/api/v1/keys", "/.env.old"]   # answered with a fake API key
```

No page links to these paths and no client of yours calls them, so
whoever asks is a scanner. koru answers them itself (your application
never sees the request), writes an event, and counts the request towards
a ban. A request that brings a password or a token to a trap counts three
times, and so does any later request that shows a key taken from bait:
that key opens nothing, and its event names the one in which it was
handed out. `common` also takes groups (`["secrets", "php"]`), so a
WordPress site can leave `"wordpress"` out.

**A maze for crawlers that follow every link**

```toml
[site.maze]
show = "suspects"   # who gets the links: "suspects" (default) or "everyone"
depth = 4           # a client this deep in is logged and marked suspect
```

koru adds links nobody can see to the HTML pages of suspected clients:
declared AI crawlers, and clients that hit a trap, sent an attack or sent
too many requests. The links lead into pages koru writes itself (plain,
true, and nothing to do with your site), each linking further in. Your
application sees none of it. `robots.txt` forbids the maze and the links
say `nofollow`, so a crawler that keeps the rules stays out; one that goes
`depth` pages in has shown that it follows everything, and is logged and
challenged from then on (and counted towards a ban with `ban = true`).
Search engines are never shown the links. It is a way to tell crawlers
apart, not to stop them: the challenge and bans do that.

**An API on its own upstream, a webhook left uninspected, an old path redirected**

```toml
[[site]]
hosts = ["example.com"]
upstreams = ["http://127.0.0.1:3000"]
mode = "block"

[[site.route]]
path = "/api/*"
upstreams = ["http://127.0.0.1:4000"]
strip_prefix = "/api"

[[site.route]]
path = "/webhook/*"
mode = "off"

[[site.route]]
path = "/old/*"
redirect = "/new{path}"
redirect_status = 301
```

**An LLM API** (chat histories are full of code, HTML and attack text on
purpose; inspecting them only produces false positives)

```toml
[[site]]
hosts = ["llm.example.com"]
upstreams = ["http://10.0.0.15:8095"]
mode = "block"            # the admin pages stay inspected

[[site.route]]
path = "/v1/*"            # the OpenAI-compatible API
mode = "off"
```

**A static site, with a fallback for single-page applications**

```toml
[[site]]
hosts = ["app.example.com"]
root = "/var/www/app"
fallback = "/index.html"
compress = true
```

**A single-page application with a strict Content-Security-Policy**

`{nonce}` is a random value made for each response: the same in the
header and in the page, where `substitute` puts it in place of a
placeholder. That page is never cached or revalidated. Hashed assets are
exact files (a missing one is a 404, not the page), cached for good, and
sent from `app.js.br` or `app.js.gz` when those lie beside them.

```toml
[[site]]
hosts = ["app.example.com"]
root = "/var/www/app"
fallback = "/index.html"
compress = true
substitute = { "__CSP_NONCE__" = "{nonce}" }   # <meta name="csp-nonce" content="__CSP_NONCE__">

[site.response_headers]
Content-Security-Policy = "default-src 'self'; style-src 'self' 'nonce-{nonce}'"
Cache-Control = "no-cache"

[[site.route]]
path = "/assets/*"
root = "/var/www/app"       # no fallback here: exact files or 404
mode = "off"
precompressed = true
[site.route.response_headers]
Cache-Control = "public, max-age=31536000, immutable"
```

**Applications behind a sign-in service** (forward authentication)

```toml
[[site]]
hosts = ["sonarr.home.example.com"]
upstreams = ["http://10.0.0.20:8989"]

[site.forward_auth]
url = "http://account:8080/gate/check"
copy_headers = ["Remote-User", "Remote-Email", "Remote-Groups"]
```

**What a blocked visitor sees**

A browser gets a page that says the request was blocked, with the event ID
to send to you; you find the event by that ID on the admin's Events page or
in the event log. The page is in the browser's language when koru has it
(English and Turkish now; each language is one file in
`crates/koru-proxy/locales/blockpage/`). API clients get JSON with the same
ID. Add a contact line, or replace the page with your own:

![The block page: "This request was blocked", with the event ID, the time and a contact address](docs/images/blocked.png)

```toml
[server]
block_contact = "security@example.com"   # every site; a site can override it

[site.error_pages]
403 = "/etc/koru/pages/blocked.html"     # {event_id}, {status}, {host}, {time}
```

**The admin interface**

```toml
[admin]
listen = "0.0.0.0:9443"
db = "/var/lib/koru/admin.db"
tls = "self-signed"
```

```sh
koru admin user add admin -c koru.toml   # the first one; add the rest on the Account page
```

## Trying it safely

1. Run koru beside what you have now, on other ports, with every site in
   `mode = "detect"`.
2. Send it real traffic and read the events (the admin interface's Events
   page, or `event_log`). Use **Ignore here…** on false positives; it
   writes a narrow exclusion.
3. When the event list shows only real attacks, switch sites to
   `mode = "block"`, one at a time.

## Command line

| Command | What it does |
|---|---|
| `koru run -c koru.toml` | Run the proxy. `SIGHUP` reloads the file. |
| `koru run -c koru.toml --upgrade` | Take over from the running koru without dropping connections (see below). |
| `koru check -c koru.toml` | Validate a configuration and exit. |
| `koru dns-test -c koru.toml HOST` | Try out the DNS provider of `[server.acme]`: publish, see and remove challenge records for HOST. |
| `koru health -c koru.toml` | Ask the running koru whether it is serving (`server.health_path`); exit status 0 or 1. For container health checks. |
| `koru admin user add NAME -c koru.toml` | Create an admin user (also `list`, `passwd`, `remove`). |
| `koru hash-password` | Hash a password for `[site.basic_auth]`. |
| `koru ca init DIR --name …` | Create a CA for client certificates (also `issue`, `revoke`, `list`, `crl`). |
| `koru inspect FILE…` | Run the engine on raw HTTP request files and explain the verdict. |
| `koru bench`, `koru lines` | Measure detection on labelled corpora. |

### Upgrading without dropping connections

On a server, a new koru can take over from the running one: it receives
the listening sockets (HTTP, HTTPS, `[[tcp]]`, `[[udp]]`, the admin
interface), starts serving, and the old koru finishes the connections it
has and exits. No connection is refused in between. Set a socket for it:

```toml
[server]
upgrade_socket = "/run/koru/upgrade.sock"
upgrade_drain_secs = 300      # how long the old one may take to finish
```

Then replace the binary and either start the new one yourself
(`koru run -c koru.toml --upgrade`) or send the running one `SIGUSR2`,
which makes it start its own replacement: under systemd,
`systemctl kill -s USR2 --kill-whom=main koru`, with the unit in
[`deploy/systemd/koru.service`](deploy/systemd/koru.service). If the new
koru cannot start (a configuration that does not load, say), the running
one carries on untouched.

What does not move over: rate-limit counters, the in-memory request log
and UDP sessions start empty in the new process, and connections still
open after `upgrade_drain_secs` are closed. In containers, do not use
this: start the new container and stop the old one.

## How well it detects

Measured with the tools' own runners. Both suites were also used while
tuning the engine, so expect lower numbers on traffic it has not seen.

| Suite | Attacks caught | Normal requests blocked |
|---|---|---|
| BlazeHTTP (658 attacks, 33,218 normal) | 650 (98.8%) | 7 (0.02%) |
| GoTestWAF (673 attacks, 141 benign) | 656 (97.5%) | 0 |

## What it does not do (yet)

- HTTP/3, inspection of TCP and UDP traffic (it is forwarded as it is),
  a cache on disk (it is in memory), FastCGI.
- State shared between several koru: rate limits, bans and the browser
  challenge's suspects are each process's own.
- Roles in the admin interface: every admin can change everything.
- Inspection of response bodies, or of request bodies beyond
  `body_inspect_limit`.
- Published images or packages: you build it yourself.

[`docs/design.md`](docs/design.md) has the reasoning behind each part and
the full list of known gaps.

## Development

```sh
cargo test                       # unit tests
cargo clippy --all-targets
(cd ui && corepack pnpm test)    # interface tests

# End-to-end tests; each starts koru and throwaway upstreams.
# They need a release build, python3, curl and openssl.
scripts/smoke.sh                 # blocking, policy, rate limits by key, reload
scripts/feeds-test.sh            # IP feeds: formats, rules, kept copies
scripts/syslog-test.sh           # syslog over UDP, TCP and a Unix socket
scripts/ja4-test.sh              # JA4 fingerprints of real clients, rules, challenge
scripts/rewrite-test.sh          # texts replaced in proxied answers
scripts/cache-test.sh            # the response cache: what is kept, checks on hits
scripts/capture-test.sh          # whole requests on events: masks, bodies, privacy
scripts/trap-test.sh             # traps: decoy paths, credentials, bait keys
scripts/maze-test.sh             # the maze: hidden links, generated pages, robots.txt
scripts/balance-test.sh          # balancing, weights, sticky sessions, retries, health checks per route, bans
scripts/dns-providers-test.sh    # every DNS provider, against stand-ins
scripts/proxy-test.sh            # routes, failover, health checks, WebSocket
scripts/static-test.sh           # files, compression, error pages, basic auth
scripts/spa-test.sh              # single-page apps: CSP nonce, compressed copies
scripts/challenge-test.sh        # the browser challenge (needs node)
scripts/limits-test.sh           # connection limits, slow connections
scripts/gate-test.sh             # forward auth, self-signed upstreams, streaming
scripts/privacy-test.sh          # log privacy, uninspected uploads
scripts/stream-test.sh           # TCP pass-through by server name
scripts/proxyproto-test.sh       # the PROXY protocol from a load balancer
scripts/ports-test.sh            # TCP and UDP ports
scripts/listeners-test.sh        # ports added, removed and moved by a reload
scripts/upgrade-test.sh          # a new koru takes over, no request fails
scripts/grpc-test.sh             # gRPC, every shape of call (needs Docker)
scripts/geo-test.sh              # countries, request log
scripts/admin-test.sh            # admin API
scripts/docker-test.sh           # the container images (needs Docker)
scripts/oidc-test.sh             # OIDC sign-in
scripts/mtls-test.sh scripts/ca-test.sh          # client certificates
scripts/acme-test.sh scripts/acme-dns-test.sh    # certificates (need Docker, for Pebble)
scripts/ondemand-test.sh         # on-demand TLS (needs Docker, for Pebble)
```

Releases: set the version in `Cargo.toml` and in the images of
`deploy/compose/*/compose.yaml`, commit, and push a tag
`v<version>`. The release workflow builds the binaries
(`scripts/release-build.sh`), tests them and the images made from them
(`KORU_PREBUILT=1 scripts/docker-test.sh`), pushes the images to ghcr.io
and opens a draft release to read and publish.

The workspace:

| Crate | Role |
|---|---|
| `koru-engine` | The detection engine: a pure library, no I/O. |
| `koru-proxy` | The proxy, laid out by area: `config/`, `net/`, `certs/`, `web/`, `access/`, `upstreams/`, `observe/`, and built-in lists in `data/` (RON). |
| `koru-admin` | The admin API and embedded web interface. |
| `koru-ca` | The client-certificate authority. |
| `koru-cli` | The `koru` binary. |
| `ui/` | The admin interface (React, TypeScript). |

[`docs/design.md`](docs/design.md) says what each directory holds and
where a change goes: a site setting, a check on requests, a DNS provider,
a balancing policy, a detector.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to send a change, and
[SECURITY.md](SECURITY.md) how to report a vulnerability privately.

## Licence and brand

**AGPL-3.0-only**, Copyright (c) 2026 Alperen Albayrak. See
[LICENSE](LICENSE). If you run a modified koru for others over a network,
the licence asks you to offer them its source.

The **koru name and brand** are not granted by the AGPL. See
[TRADEMARK.md](TRADEMARK.md) for what is fine without asking (articles,
"works with koru", packaging, screenshots) and what needs permission
(selling services or merchandise under the name, distributing forks under
it).

Its SQL injection and cross-site scripting detectors are ports of libinjection
(BSD 3-Clause), some word lists come from the OWASP Core Rule Set
(Apache 2.0), and its TLS fingerprints follow FoxIO's JA4 (BSD 3-Clause);
[`NOTICE`](NOTICE) has their notices.
