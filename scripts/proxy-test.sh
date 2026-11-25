#!/usr/bin/env bash
# End-to-end test of the reverse-proxy features: routes by path, redirects,
# rewrites, header changes, timeouts, body size limit, failover, health
# checks, the access log and WebSocket.
#
# Needs: python3, curl, a release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $web $api $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0

cat > "$work/up.py" <<'PY'
import base64, hashlib, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
name, port, work = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def body(self):
        if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
            total = 0
            while True:
                size = int(self.rfile.readline().split(b';')[0], 16)
                total += len(self.rfile.read(size)); self.rfile.readline()
                if size == 0: return total
        n = int(self.headers.get('Content-Length') or 0)
        return len(self.rfile.read(n)) if n else 0
    def websocket(self):
        key = self.headers['Sec-WebSocket-Key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
        self.send_response(101); self.send_header('Upgrade', 'websocket'); self.send_header('Connection', 'Upgrade')
        self.send_header('Sec-WebSocket-Accept', base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()); self.end_headers()
        while True:
            head = self.rfile.read(2)
            if len(head) < 2 or head[0] & 0x0f == 8: break
            n = head[1] & 0x7f; mask = self.rfile.read(4)
            text = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))
            self.wfile.write(bytes([0x81, len(text) + 5]) + b'echo:' + text); self.wfile.flush()
        self.close_connection = True
    def _do(self):
        if self.headers.get('Upgrade', '').lower() == 'websocket': return self.websocket()
        got = self.body()
        status = 200
        if self.path.startswith('/slow'): time.sleep(3)
        if self.path.startswith('/healthz') and os.path.exists(f"{work}/sick-{name}"): status = 500
        text = f"name={name} path={self.path} env={self.headers.get('X-Env')} received={got}\n".encode()
        self.send_response(status); self.send_header('Content-Length', str(len(text))); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(text)
    do_GET = do_POST = do_PUT = do_HEAD = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY

cat > "$work/ws.py" <<'PY'
import os, socket, sys, time
host, gap = sys.argv[2], float(sys.argv[3])
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=8)
s.sendall(b'GET /ws HTTP/1.1\r\nHost: ' + host.encode() + b'\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
          b'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n')
head = b''
while b'\r\n\r\n' not in head: head += s.recv(4096)
print(head.split(b'\r\n')[0].decode(), 'accept-ok' if b's3pPLMBiTxaQ9kYGzzhZRbK+xOo=' in head else 'accept-missing')
for text in (b'hello', b'again'):
    mask = os.urandom(4)
    s.sendall(bytes([0x81, 0x80 | len(text)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(text)))
    try:
        s.sendall(b'') ; frame = s.recv(4096)
    except OSError:
        frame = b''
    print(frame[2:2 + frame[1]].decode() if len(frame) > 2 else 'closed')
    time.sleep(gap)
PY

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18185"]
event_log = "$work/events.jsonl"
access_log = "$work/access.jsonl"
health_path = "/healthz"

[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19201"]
mode = "block"
read_timeout_secs = 1
max_body_size = "1KB"

[site.request_headers]
X-Env = "prod"

[site.response_headers]
Server = ""
X-Frame-Options = "DENY"

[[site.route]]
path = "/api/*"
upstreams = ["http://127.0.0.1:19202"]
strip_prefix = "/api"

[[site.route]]
path = "/old/*"
redirect = "/new{path}"
redirect_status = 301

# A regular expression in place of a path.
[[site.route]]
path_regex = '^/media/[0-9]+/(thumb|preview)\\.(png|jpg)$'
upstreams = ["http://127.0.0.1:19202"]

# One segment in the middle: any file's socket, nothing else under /files.
[[site.route]]
path = "/files/*/collab/ws"
upstreams = ["http://127.0.0.1:19202"]

[[site.route]]
path = "/v1/*"
strip_prefix = "/v1"
rewrite = "/v2{path}"

[[site.route]]
path = "/login"
[site.route.rate_limit]
requests = 2
window_secs = 60

# Two routes drawing on one counter: 3 at once, then 1 a second.
[[site.route]]
path = "/signup"
[site.route.rate_limit]
requests = 1
window_secs = 1
burst = 3
zone = "auth"

[[site.route]]
path = "/reset"
[site.route.rate_limit]
requests = 1
window_secs = 1
burst = 3
zone = "auth"

[[site.route]]
path = "/webhook/*"
mode = "off"

[[site.route]]
path = "/beta/*"
mode = "detect"

[[site.route]]
path = "/static/*"
[site.route.request_headers]
X-Env = "static"
[site.route.response_headers]
Cache-Control = "public, max-age=86400"

[[site]]
hosts = ["www.app.test"]
redirect = "https://app.test{uri}"
redirect_status = 308

[[site]]
hosts = ["match.test"]
upstreams = ["http://127.0.0.1:19201"]
mode = "block"

[[site.route]]
path = "/v/*"
upstreams = ["http://127.0.0.1:19202"]
[[site.route.when]]
field = "header:x-api-version"
equals = "2"

[[site.route]]
methods = ["POST", "PUT"]
upstreams = ["http://127.0.0.1:19202"]

[[site.route]]
upstreams = ["http://127.0.0.1:19202"]
when = [{ field = "cookie:canary", equals = "yes" }, { field = "query:stable", exists = false }]

[[site]]
hosts = ["pool.test"]
upstreams = ["http://127.0.0.1:19209", "http://127.0.0.1:19201"]   # the first is not running

[[site]]
hosts = ["dead.test"]
upstreams = ["http://127.0.0.1:19209"]
[site.response_headers]
Strict-Transport-Security = "max-age=31536000"

# An upstream whose name does not resolve.
[[site]]
hosts = ["noname.test"]
upstreams = ["http://no-such-upstream.invalid:80"]

# A WebSocket whose upstream may be quiet for a second at most.
[[site]]
hosts = ["ws-short.test"]
upstreams = ["http://127.0.0.1:19201"]
read_timeout_secs = 1

[[site]]
hosts = ["checked.test"]
upstreams = ["http://127.0.0.1:19201", "http://127.0.0.1:19202"]

[site.health_check]
path = "/healthz"
interval_secs = 1
timeout_secs = 1

[[site]]
hosts = ["ws.test"]
upstreams = ["http://127.0.0.1:19201"]
mode = "block"
TOML

expect() {
    local name=$1 want=$2; shift 2
    local got
    got=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$@")
    if [ "$got" = "$want" ]; then echo "ok    $name ($got)"; else echo "FAIL  $name: wanted $want, got $got"; fail=1; fi
}
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
url=http://127.0.0.1:18185
get() { local host=$1; shift; curl -s --max-time 8 -H "Host: $host" "$@"; }

python3 -I "$work/up.py" web 19201 "$work" 2>/dev/null & web=$!
python3 -I "$work/up.py" api 19202 "$work" 2>/dev/null & api=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do get app.test "$url/" | grep -q name= && break; sleep 0.1; done

# Routes.
check  "site's own upstream"               "name=web path=/page?x=1" "$(get app.test "$url/page?x=1")"
check  "route: its own upstream, prefix stripped" "name=api path=/users?x=1" "$(get app.test "$url/api/users?x=1")"
check  "route: prefix alone becomes /"     "name=web path=/v2/ " "$(get app.test "$url/v1")"
check  "route: rewrite"                    "name=web path=/v2/items?p=2" "$(get app.test "$url/v1/items?p=2")"
check  "route: dot segments are resolved first" "name=web path=/api/../page" "$(get app.test --path-as-is "$url/api/../page")"
check  "route: reached through dot segments" "name=api" "$(get app.test --path-as-is "$url/x/../api/users" -o /dev/null -w '%{http_code}'; get app.test "$url/api/users")"
check  "route: * inside a path is one segment" "name=api path=/files/9f2c/collab/ws" "$(get app.test "$url/files/9f2c/collab/ws")"
check  "route: … not two"                  "name=web" "$(get app.test "$url/files/a/b/collab/ws")"
check  "route: … and nothing beside it"    "name=web" "$(get app.test "$url/files/9f2c/content")"
check  "route: a regular expression"       "name=api path=/media/42/thumb.png" "$(get app.test "$url/media/42/thumb.png")"
check  "route: … that does not match"      "name=web" "$(get app.test "$url/media/42/original.png")"
check  "route: … anchored"                 "name=web" "$(get app.test "$url/x/media/42/thumb.png")"
expect "route: encoded prefix cannot be stripped" 400 -H 'Host: app.test' "$url/%61pi/users"
check  "by header: the route's upstream"   "name=api path=/v/x" "$(get match.test -H 'X-Api-Version: 2' "$url/v/x")"
check  "… another value: the site's"       "name=web path=/v/x" "$(get match.test -H 'X-Api-Version: 1' "$url/v/x")"
check  "… none: the site's"                "name=web path=/v/x" "$(get match.test "$url/v/x")"
check  "by method: POST"                   "name=api" "$(get match.test -d a=1 "$url/form")"
check  "… GET: the site's"                 "name=web" "$(get match.test "$url/form")"
check  "by cookie, any path"               "name=api path=/anything" "$(get match.test -H 'Cookie: canary=yes' "$url/anything")"
check  "… unless the query says stable"    "name=web" "$(get match.test -H 'Cookie: canary=yes' "$url/anything?stable")"
expect "… and inspected all the same"      403 -H 'Host: match.test' -H 'Cookie: canary=yes' "$url/x?id=1%27%20or%20%271%27=%271"
expect "route: the WAF still inspects"     403 -H 'Host: app.test' "$url/api/users?id=1%27%20or%20%271%27=%271"

# Inspection per route: the site blocks, one route is off, one only detects.
sqli='id=1%27%20or%20%271%27=%271'
expect "route mode off: not inspected"     200 -H 'Host: app.test' "$url/webhook/in?$sqli"
expect "route mode off: bodies neither"    200 -H 'Host: app.test' -d 'c=<script>alert(1)</script>' "$url/webhook/in"
expect "route mode detect: forwarded"      200 -H 'Host: app.test' "$url/beta/x?$sqli"
check  "route mode detect: logged"         '"action":"detect"' "$(grep -m1 '"target":"/beta/x' "$work/events.jsonl")"
lacks  "route mode off: no event"          '/webhook/in' "$(cat "$work/events.jsonl")"
expect "other paths still block"           403 -H 'Host: app.test' "$url/page?$sqli"
expect "a route cannot be borrowed"        403 -H 'Host: app.test' --path-as-is "$url/webhook/../page?$sqli"

# Redirects.
expect "route redirect"                    301 -H 'Host: app.test' "$url/old/page"
check  "route redirect target"             "$url/new/old/page" "$(curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: app.test' "$url/old/page")"
expect "site redirect"                     308 -H 'Host: www.app.test' "$url/a?b=1"
check  "site redirect target"              "https://app.test/a?b=1" "$(curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: www.app.test' "$url/a?b=1")"

# Headers.
check  "request header set"                "env=prod" "$(get app.test "$url/")"
check  "request header replaces the client's" "env=prod" "$(get app.test -H 'X-Env: forged' "$url/")"
check  "route's request header wins"       "env=static" "$(get app.test "$url/static/app.js")"
headers=$(get app.test -D - -o /dev/null "$url/static/app.js" | tr -d '\r' | tr 'A-Z' 'a-z')
check  "response header set"               "x-frame-options: deny" "$headers"
check  "route's response header set"       "cache-control: public, max-age=86400" "$headers"
lacks  "response header removed"           "server:" "$headers"
lacks  "route's header only on the route"  "cache-control" "$(get app.test -D - -o /dev/null "$url/" | tr 'A-Z' 'a-z')"

# Limits.
head -c 2000 /dev/zero | tr '\0' 'a' > "$work/big"
check  "small body passes"                 "received=5" "$(get app.test -d 'a=bcd' "$url/")"
expect "body over max_body_size"           413 -H 'Host: app.test' --data-binary "@$work/big" "$url/"
expect "body over the limit, length not declared" 413 -H 'Host: app.test' -H 'Transfer-Encoding: chunked' --data-binary "@$work/big" "$url/"
expect "upstream slower than read_timeout" 504 -H 'Host: app.test' "$url/slow"
check  "the body limit is logged"          '"reason":"request body too large"' "$(grep -m1 'too large' "$work/events.jsonl")"

# Failover: one of the two upstreams refuses connections.
ok=0; for _ in 1 2 3 4 5 6; do get pool.test "$url/" | grep -q name=web && ok=$((ok+1)); done
check  "failover: every request is answered" "6" "$ok"
check  "failover: with a body"             "received=5" "$(get pool.test -d 'a=bcd' "$url/")"
check  "failover: logged once"             "1" "$(grep -c 'cannot connect to upstream http://127.0.0.1:19209' "$work/koru.log")"
expect "no upstream left"                  502 -H 'Host: dead.test' "$url/"
expect "an upstream name that won't resolve" 502 -H 'Host: noname.test' "$url/"

# Health checks.
names() { for _ in 1 2 3 4 5 6; do get checked.test "$url/"; done | sed 's/ .*//' | sort -u | tr '\n' ' '; }
check  "health: both upstreams in use"     "name=api name=web" "$(names)"
touch "$work/sick-api"; sleep 3.5
check  "health: the failing one is skipped" "name=web " "$(names)"
lacks  "health: only the healthy one"      "name=api" "$(names)"
check  "health: logged"                    "upstream http://127.0.0.1:19202 failed its health check (answered 500)" "$(cat "$work/koru.log")"
rm "$work/sick-api"; sleep 2.5
check  "health: back in use"               "name=api name=web" "$(names)"
check  "health: recovery logged"           "is healthy again" "$(cat "$work/koru.log")"

# WebSocket, through a site in block mode.
ws=$(python3 -I "$work/ws.py" 18185 ws.test 0.3 2>&1 | tr '\n' ' ')
check  "websocket: upgraded"               "HTTP/1.1 101 Switching Protocols accept-ok" "$ws"
check  "websocket: messages both ways"     "echo:hello echo:again" "$ws"

check  "websocket: quiet for a while, still open" "echo:hello echo:again" "$(python3 -I "$work/ws.py" 18185 ws.test 2.5 2>&1 | tr '\n' ' ')"
check  "websocket: read_timeout_secs ends a quiet one" "echo:hello closed" "$(python3 -I "$work/ws.py" 18185 ws-short.test 2.5 2>&1 | tr '\n' ' ')"

# A limit of its own on one route; the site has none.
for i in 1 2; do expect "route limit: request $i"      200 -H 'Host: app.test' -d 'u=a' "$url/login"; done
expect "route limit: request 3"            429 -H 'Host: app.test' -d 'u=a' "$url/login"
check  "route limit: says when to come back" "retry-after: " "$(get app.test -D - -o /dev/null -d 'u=a' "$url/login" | tr 'A-Z' 'a-z')"
expect "route limit: other paths are free" 200 -H 'Host: app.test' "$url/page"

# A burst, shared by two routes (one zone).
expect "burst: 1 of 3, on one route"       200 -H 'Host: app.test' "$url/signup"
expect "burst: 2 of 3, on the other"       200 -H 'Host: app.test' "$url/reset"
expect "burst: 3 of 3"                     200 -H 'Host: app.test' "$url/signup"
expect "burst: spent, on either route"     429 -H 'Host: app.test' "$url/reset"
expect "burst: … the other one too"        429 -H 'Host: app.test' "$url/signup"
sleep 1.2
expect "burst: a second earns one more"    200 -H 'Host: app.test' "$url/reset"
expect "burst: … and only one"             429 -H 'Host: app.test' "$url/signup"

# The site's response headers are on what koru answers itself, too.
check  "headers on a block"                "x-frame-options: deny" "$(get app.test -D - -o /dev/null "$url/page?id=1%27%20or%20%271%27=%271" | tr 'A-Z' 'a-z')"
check  "headers on a redirect"             "x-frame-options: deny" "$(get app.test -D - -o /dev/null "$url/old/page" | tr 'A-Z' 'a-z')"
check  "headers on a refusal (429)"        "x-frame-options: deny" "$(get app.test -D - -o /dev/null -d 'u=a' "$url/login" | tr 'A-Z' 'a-z')"
check  "headers on an upstream failure"    "strict-transport-security: max-age=31536000" "$(get dead.test -D - -o /dev/null "$url/" | tr 'A-Z' 'a-z')"
expect "… which is still a 502"            502 -H 'Host: dead.test' "$url/"

# The health path: any host, known or not.
check  "health"                            '"status":"ok"' "$(get app.test "$url/healthz")"
check  "health: unknown host"              '"sites":' "$(get nowhere.test "$url/healthz")"

# Access log.
sleep 0.3
lacks  "access log: health checks are left out" '/healthz' "$(cat "$work/access.jsonl")"
line=$(grep -m1 '"target":"/api/users?x=1"' "$work/access.jsonl")
check  "access log: request line"          '"method":"GET"' "$line"
check  "access log: status and upstream"   '"status":200' "$line"
check  "access log: upstream"              '"upstream":"127.0.0.1:19202"' "$line"
check  "access log: site"                  '"site":"app.test"' "$line"
check  "access log: redirects too"         '"status":301' "$(grep -m1 '"target":"/old/page"' "$work/access.jsonl")"
check  "access log: refusals too"          '"status":413' "$(grep -m1 '"status":413' "$work/access.jsonl")"
check  "access log: websocket"             '"status":101' "$(grep -m1 '"target":"/ws"' "$work/access.jsonl")"
# Rotation: move the file away; a reload starts a new one.
mv "$work/access.jsonl" "$work/access.1"
kill -HUP $waf; sleep 1
get app.test "$url/after-rotation" > /dev/null; sleep 0.3
check  "access log: reopened after rotation" '"target":"/after-rotation"' "$(cat "$work/access.jsonl" 2>/dev/null)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
