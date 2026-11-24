#!/usr/bin/env bash
# End-to-end test of static files, compression, custom error pages and
# basic authentication.
#
# Needs: python3, curl (with brotli and zstd for two of the checks), a
# release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

mkdir -p "$work/www/docs" "$work/www/.git" "$work/www/empty" "$work/assets" "$work/pages"
printf '<h1>home</h1>' > "$work/www/index.html"
printf '<h1>docs</h1>' > "$work/www/docs/index.html"
printf 'SECRET=1' > "$work/www/.env"
printf 'x' > "$work/www/.git/config"
printf 'outside the root' > "$work/secret.txt"
ln -s "$work/secret.txt" "$work/www/link.txt"
python3 -c 'print("console.log(\"koru\");\n" * 400, end="")' > "$work/www/app.js"
cp "$work/www/app.js" "$work/assets/app.js"
head -c 5000 /dev/urandom > "$work/www/photo.jpg"
printf '0123456789' > "$work/www/digits.txt"
mkdir -p "$work/www/downloads/old"
printf 'release notes' > "$work/www/downloads/notes.txt"
printf 'x' > "$work/www/downloads/.hidden"
printf '<p>Nothing here ({status}).</p>' > "$work/pages/404.html"
printf '<p>Blocked. Reference: {event_id}</p>' > "$work/pages/403.html"
printf '<p>The application is not answering.</p>' > "$work/pages/502.html"
hash=$(KORU_PASSWORD=correct-horse "$koru" hash-password)

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = (f"upstream path={self.path} user={self.headers.get('X-Remote-User')}\n" * (200 if self.path.startswith('/big') else 1)).encode()
        self.send_response(200); self.send_header('Content-Type', 'text/plain'); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18186"]
event_log = "$work/events.jsonl"
access_log = "$work/access.jsonl"

# A static site, with one path sent to an application.
[[site]]
hosts = ["static.test"]
root = "$work/www"
mode = "block"
compress = true

[site.response_headers]
X-Content-Type-Options = "nosniff"

[site.error_pages]
404 = "$work/pages/404.html"
403 = "$work/pages/403.html"

[[site.route]]
path = "/api/*"
upstreams = ["http://127.0.0.1:19211"]

# On a site that compresses, one path that does not.
[[site.route]]
path = "/raw/*"
upstreams = ["http://127.0.0.1:19211"]
strip_prefix = "/raw"
compress = false

# The same files without the WAF blocking, to see what the file server does
# by itself.
[[site]]
hosts = ["plain.test"]
root = "$work/www"

# On a site that does not compress, one path that does.
[[site.route]]
path = "/packed/*"
upstreams = ["http://127.0.0.1:19211"]
strip_prefix = "/packed"
compress = true

# The same files, with directory listings.
[[site]]
hosts = ["browse.test"]
root = "$work/www"
browse = true

# A single-page application.
[[site]]
hosts = ["spa.test"]
root = "$work/www"
fallback = "/index.html"

# An application, with one path served from disk and one behind a password.
[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19211"]
compress = true

[[site.route]]
path = "/assets/*"
root = "$work/assets"
strip_prefix = "/assets"
[site.route.response_headers]
Cache-Control = "public, max-age=86400"

[[site.route]]
path = "/admin/*"
[site.route.basic_auth]
realm = "Admins"
users = { alice = "$hash" }

# Everything behind a password; no compression; its own 502 page.
[[site]]
hosts = ["private.test"]
upstreams = ["http://127.0.0.1:19211"]

[site.basic_auth.users]
alice = "$hash"

[site.error_pages]
502 = "$work/pages/502.html"

[[site]]
hosts = ["down.test"]
upstreams = ["http://127.0.0.1:19219"]

[site.error_pages]
502 = "$work/pages/502.html"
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
url=http://127.0.0.1:18186
get() { local host=$1; shift; curl -s --max-time 8 -H "Host: $host" "$@"; }
head_of() { local host=$1; shift; curl -s --max-time 8 -H "Host: $host" -D - -o /dev/null "$@" | tr -d '\r' | tr 'A-Z' 'a-z'; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
python3 -I "$work/up.py" 19211 2>/dev/null & up=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do get static.test "$url/" | grep -q home && break; sleep 0.1; done

# Files.
check  "index of the root"                 "<h1>home</h1>" "$(get static.test "$url/")"
check  "index of a directory"              "<h1>docs</h1>" "$(get static.test "$url/docs/")"
expect "directory without its slash"       308 -H 'Host: static.test' "$url/docs?x=1"
check  "… is sent to the slash"            "$url/docs/?x=1" "$(curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: static.test' "$url/docs?x=1")"
h=$(head_of static.test "$url/app.js")
check  "content type"                      "content-type: text/javascript; charset=utf-8" "$h"
check  "validators"                        "etag: w/\"" "$h"
check  "last-modified"                     "last-modified: " "$h"
check  "site's response header"            "x-content-type-options: nosniff" "$h"
check  "html type"                         "content-type: text/html; charset=utf-8" "$(head_of static.test "$url/")"
check  "image type"                        "content-type: image/jpeg" "$(head_of static.test "$url/photo.jpg")"
expect "missing file"                      404 -H 'Host: static.test' "$url/missing.css"
expect "directory without an index"        404 -H 'Host: static.test' "$url/empty/"
expect "dotfile"                           404 -H 'Host: plain.test' "$url/.env"
expect "dot directory"                     404 -H 'Host: plain.test' "$url/.git/config"
expect "link out of the root"              404 -H 'Host: plain.test' "$url/link.txt"
expect "dot segments stay inside"          404 -H 'Host: plain.test' --path-as-is "$url/../secret.txt"
expect "encoded dot segments stay inside"  404 -H 'Host: plain.test' "$url/%2e%2e/secret.txt"
expect "dot segments inside the root"      200 -H 'Host: static.test' --path-as-is "$url/docs/../app.js"
expect "dotfile, WAF blocking"             403 -H 'Host: static.test' "$url/.env"
expect "POST to a file"                    405 -H 'Host: static.test' -d 'a=b' "$url/app.js"
check  "HEAD has the length, no body"      "content-length: 10" "$(curl -s --max-time 8 -I -H 'Host: static.test' "$url/digits.txt" | tr -d '\r' | tr 'A-Z' 'a-z')"
expect "the WAF still inspects"            403 -H 'Host: static.test' "$url/app.js?id=1%27%20or%20%271%27=%271"

# Conditional and range requests.
etag=$(curl -s -D - -o /dev/null -H 'Host: static.test' "$url/digits.txt" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: //p')
modified=$(curl -s -D - -o /dev/null -H 'Host: static.test' "$url/digits.txt" | tr -d '\r' | sed -n 's/^[Ll]ast-[Mm]odified: //p')
expect "If-None-Match: unchanged"          304 -H 'Host: static.test' -H "If-None-Match: $etag" "$url/digits.txt"
expect "If-None-Match: another version"    200 -H 'Host: static.test' -H 'If-None-Match: "other"' "$url/digits.txt"
expect "If-Modified-Since: unchanged"      304 -H 'Host: static.test' -H "If-Modified-Since: $modified" "$url/digits.txt"
check  "range: middle"                     "234" "$(get static.test -H 'Range: bytes=2-4' "$url/digits.txt")"
check  "range: tail"                       "789" "$(get static.test -H 'Range: bytes=-3' "$url/digits.txt")"
check  "range: status and header"          "content-range: bytes 2-4/10" "$(head_of static.test -H 'Range: bytes=2-4' "$url/digits.txt")"
expect "range: partial content"            206 -H 'Host: static.test' -H 'Range: bytes=2-4' "$url/digits.txt"
expect "range: past the end"               416 -H 'Host: static.test' -H 'Range: bytes=50-' "$url/digits.txt"
check  "range: for another version, whole" "0123456789" "$(get static.test -H 'Range: bytes=2-4' -H 'If-Range: "other"' "$url/digits.txt")"
check  "large file arrives whole"          "$(sha256sum < "$work/www/photo.jpg")" "$(get static.test "$url/photo.jpg" | sha256sum)"

# Mixed sites.
check  "static site: route to an application" "upstream path=/api/users" "$(get static.test "$url/api/users")"
check  "application: route to files"       "$(sha256sum < "$work/assets/app.js")" "$(get app.test "$url/assets/app.js" | sha256sum)"
check  "application: route's header"       "cache-control: public, max-age=86400" "$(head_of app.test "$url/assets/app.js")"
check  "application: the rest is forwarded" "upstream path=/page" "$(get app.test "$url/page")"
check  "single-page app: unknown path"     "<h1>home</h1>" "$(get spa.test "$url/users/7")"
expect "single-page app: status"           200 -H 'Host: spa.test' "$url/users/7"
check  "single-page app: real files"       "0123456789" "$(get spa.test "$url/digits.txt")"

# Compression.
size() { get "$1" -H "Accept-Encoding: $2" "$url$3" | wc -c; }
plain=$(wc -c < "$work/www/app.js")
check  "gzip: announced"                   "content-encoding: gzip" "$(head_of static.test -H 'Accept-Encoding: gzip' "$url/app.js")"
check  "gzip: varies"                      "vary: accept-encoding" "$(head_of static.test -H 'Accept-Encoding: gzip' "$url/app.js")"
[ "$(size static.test gzip /app.js)" -lt $((plain / 4)) ] && echo "ok    gzip: smaller" || { echo "FAIL  gzip: not smaller"; fail=1; }
check  "gzip: same content"                "$(sha256sum < "$work/www/app.js")" "$(get static.test -H 'Accept-Encoding: gzip' "$url/app.js" | gunzip | sha256sum)"
check  "brotli"                            "content-encoding: br" "$(head_of static.test -H 'Accept-Encoding: br' "$url/app.js")"
check  "zstd"                              "content-encoding: zstd" "$(head_of static.test -H 'Accept-Encoding: zstd' "$url/app.js")"
check  "a browser's list: the best it takes" "content-encoding: zstd" "$(head_of static.test -H 'Accept-Encoding: gzip, deflate, br, zstd' "$url/app.js")"
check  "older browser: brotli"             "content-encoding: br" "$(head_of static.test -H 'Accept-Encoding: gzip, deflate, br' "$url/app.js")"
check  "an encoding refused with q=0"      "content-encoding: gzip" "$(head_of static.test -H 'Accept-Encoding: gzip, br;q=0, zstd;q=0' "$url/app.js")"
if curl -V | grep -q zstd; then check "zstd: same content" "$(sha256sum < "$work/www/app.js")" "$(get static.test --compressed -H 'Accept-Encoding: zstd' "$url/app.js" | sha256sum)"; fi
if curl -V | grep -q brotli; then check "brotli: same content" "$(sha256sum < "$work/www/app.js")" "$(get static.test --compressed -H 'Accept-Encoding: br' "$url/app.js" | sha256sum)"; fi
lacks  "not asked for: not compressed"     "content-encoding" "$(head_of static.test "$url/app.js")"
lacks  "images are left alone"             "content-encoding" "$(head_of static.test -H 'Accept-Encoding: gzip' "$url/photo.jpg")"
lacks  "ranges are left alone"             "content-encoding" "$(head_of static.test -H 'Accept-Encoding: gzip' -H 'Range: bytes=0-99' "$url/app.js")"
check  "ranges keep their length"          "100" "$(get static.test -H 'Accept-Encoding: gzip' -H 'Range: bytes=0-99' "$url/app.js" | wc -c)"
check  "upstream responses too"            "content-encoding: gzip" "$(head_of app.test -H 'Accept-Encoding: gzip' "$url/big")"
check  "upstream: same content"            "upstream path=/big" "$(get app.test -H 'Accept-Encoding: gzip' "$url/big" | gunzip | head -1)"
lacks  "a route that turns it off"         "content-encoding" "$(head_of static.test -H 'Accept-Encoding: gzip' "$url/raw/big")"
check  "… the site's other paths keep it"  "content-encoding: gzip" "$(head_of static.test -H 'Accept-Encoding: gzip' "$url/app.js")"
check  "a route that turns it on"          "content-encoding: gzip" "$(head_of plain.test -H 'Accept-Encoding: gzip' "$url/packed/big")"
lacks  "… the site's other paths do not"   "content-encoding" "$(head_of plain.test -H 'Accept-Encoding: gzip' "$url/app.js")"
# Directory listings: only where asked for.
check  "browse: a directory is listed"     "notes.txt</a>" "$(get browse.test "$url/downloads/")"
check  "browse: … subdirectories first"    'href="old/"' "$(get browse.test "$url/downloads/")"
lacks  "browse: … dotfiles are not"        "hidden" "$(get browse.test "$url/downloads/")"
check  "browse: an index file still wins"  "home" "$(get browse.test "$url/")"
check  "browse: off elsewhere"             "404" "$(get plain.test -o /dev/null -w '%{http_code}' "$url/downloads/")"
lacks  "sites without compress"            "content-encoding" "$(head_of spa.test -H 'Accept-Encoding: gzip' "$url/app.js")"

# Error pages.
check  "404 page"                          "<p>Nothing here (404).</p>" "$(get static.test "$url/missing")"
check  "404 page type"                     "content-type: text/html; charset=utf-8" "$(head_of static.test "$url/missing")"
blocked=$(get static.test "$url/?id=1%27%20or%20%271%27=%271")
check  "block page"                        "<p>Blocked. Reference: " "$blocked"
id=$(printf '%s' "$blocked" | sed 's/.*Reference: \([0-9a-f]*\).*/\1/')
check  "block page carries the event id"   "\"event_id\":\"$id\"" "$(grep -m1 "$id" "$work/events.jsonl")"
check  "502 page"                          "<p>The application is not answering.</p>" "$(get down.test "$url/")"
expect "502 page keeps the status"         502 -H 'Host: down.test' "$url/"
check  "no page set: JSON"                 '{"code":"notFound","error":"not found"}' "$(get plain.test "$url/.env")"

# Basic authentication.
expect "no password: asked for one"        401 -H 'Host: private.test' "$url/"
check  "the challenge"                     'www-authenticate: basic realm="restricted", charset="utf-8"' "$(head_of private.test "$url/")"
expect "wrong password"                    401 -H 'Host: private.test' -u alice:wrong "$url/"
expect "unknown user"                      401 -H 'Host: private.test' -u mallory:correct-horse "$url/"
check  "right password"                    "upstream path=/x user=alice" "$(get private.test -u alice:correct-horse "$url/x")"
check  "forged user header is replaced"    "user=alice" "$(get private.test -u alice:correct-horse -H 'X-Remote-User: root' "$url/x")"
check  "wrong passwords are events"        '"reason":"wrong user name or password (user \"alice\")"' "$(grep -m1 'wrong user name' "$work/events.jsonl")"
lacks  "missing passwords are not"         'required' "$(cat "$work/events.jsonl")"
expect "route: password needed"            401 -H 'Host: app.test' "$url/admin/users"
check  "route: its realm"                  'realm="admins"' "$(head_of app.test "$url/admin/users")"
check  "route: right password"             "upstream path=/admin/users user=alice" "$(get app.test -u alice:correct-horse "$url/admin/users")"
expect "route: the rest is open"           200 -H 'Host: app.test' "$url/page"

# Access log.
sleep 0.3
check  "access log: files"                 '"status":200' "$(grep -m1 '"target":"/digits.txt"' "$work/access.jsonl")"
check  "access log: 401"                   '"status":401' "$(grep -m1 '"host":"private.test"' "$work/access.jsonl")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
