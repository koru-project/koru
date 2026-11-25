#!/usr/bin/env bash
# End-to-end test of `substitute` on proxied answers (as nginx's
# sub_filter): HTML sent in small pieces so that texts are split between
# them, once or every time, {nonce} matching the header's, JSON left
# alone, compression after rewriting, a large page, and an upstream that
# compresses anyway.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

cat > "$work/up.py" <<'PY'
import sys, gzip, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def send_chunks(self, body, ctype, piece=7, extra=()):
        self.send_response(200); self.send_header('Content-Type', ctype); self.send_header('Transfer-Encoding', 'chunked')
        self.send_header('ETag', '"v1"')
        for k, v in extra: self.send_header(k, v)
        self.end_headers()
        for i in range(0, len(body), piece):
            part = body[i:i + piece]
            self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n"); self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
    def do_GET(self):
        ae = self.headers.get('Accept-Encoding', '-')
        if self.path.startswith('/json'):
            body = b'{"url":"http://internal.example/a"}'
            self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body); return
        if self.path.startswith('/gz'):
            body = gzip.compress(b'<p>http://internal.example/gz</p>')
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Encoding', 'gzip'); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body); return
        if self.path.startswith('/big'):
            body = b''.join(b'<li>http://internal.example/item/%d</li>\n' % i for i in range(60000))
            return self.send_chunks(body, 'text/html; charset=utf-8', piece=4093)
        body = f'<html><meta name="nonce" content="__NONCE__"><a href="http://internal.example/x">one</a> <a href="http://internal.example/y">two</a> accept-encoding={ae}</html>'.encode()
        self.send_chunks(body, 'text/html; charset=utf-8')
    def do_HEAD(self):
        self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', '100'); self.end_headers()
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$work/up.py" 19961 2>/dev/null & pids="$pids $!"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18961"]

[[site]]
hosts = ["once.test"]
upstreams = ["http://127.0.0.1:19961"]
substitute = { "http://internal.example" = "https://example.com" }

[[site]]
hosts = ["all.test"]
upstreams = ["http://127.0.0.1:19961"]
substitute = { "http://internal.example" = "https://example.com", "__NONCE__" = "{nonce}" }
substitute_all = true
compress = true
[site.response_headers]
Content-Security-Policy = "script-src 'nonce-{nonce}'"

[[site.route]]
path = "/own/*"
substitute = { "http://internal.example" = "https://own.example.com" }
substitute_all = true

[[site]]
hosts = ["json.test"]
upstreams = ["http://127.0.0.1:19961"]
substitute = { "http://internal.example" = "https://example.com" }
substitute_types = ["application/json"]
TOML
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; *) echo "ok    $1";; esac
}
get() { local host=$1 path=$2; shift 2; curl -s --max-time 10 -H "Host: $host" "$@" "http://127.0.0.1:18961$path"; }

"$koru" check -c "$work/koru.toml" > "$work/check.log" 2>&1 || { echo "FAIL  the configuration: $(cat "$work/check.log")"; exit 1; }
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & pids="$pids $!"
for _ in $(seq 50); do get once.test / | grep -q html && break; sleep 0.1; done

page=$(get once.test /)
check "once: the first is replaced"               '<a href="https://example.com/x">one</a>' "$page"
check "… and only the first"                      '<a href="http://internal.example/y">two</a>' "$page"
check "the upstream is asked for a plain answer"  "accept-encoding=identity" "$page"
head=$(get once.test / -D - -o /dev/null | tr -d '\r')
lacks "no Content-Length that no longer fits"     "content-length" "$(printf '%s' "$head" | tr 'A-Z' 'a-z')"
check "the upstream's ETag is now weak"           'etag: W/"v1"' "$(printf '%s' "$head" | tr 'A-Z' 'a-z' | sed 's/etag: w/etag: W/')"

page=$(get all.test / -D "$work/h")
check "every time, with substitute_all"           '<a href="https://example.com/x">one</a> <a href="https://example.com/y">two</a>' "$page"
nonce=$(tr -d '\r' < "$work/h" | sed -n "s/.*'nonce-\([^']*\)'.*/\1/p")
check "{nonce}: the header's, in the page"        "content=\"$nonce\"" "$([ -n "$nonce" ] && echo "$page")"
check "compressed after it is rewritten"          "content-encoding: zstd" "$(get all.test / -H 'Accept-Encoding: zstd' -D - -o /dev/null | tr -d '\r' | tr 'A-Z' 'a-z')"
check "… and decompresses to the rewritten page"  "https://example.com/y" "$(get all.test / --compressed)"
check "a route's own texts"                       '<a href="https://own.example.com/x">' "$(get all.test /own/page)"
lacks "… instead of the site's"                   "https://example.com/" "$(get all.test /own/page)"
big=$(get all.test /big)
check "a large page: every one replaced"          "60000" "$(printf '%s' "$big" | grep -c 'https://example.com/item/')"
check "… none left"                               "0" "$(printf '%s' "$big" | grep -c 'internal.example')"
check "… nothing lost or added"                   "$(python3 -c "print(sum(len(b'<li>https://example.com/item/%d</li>\n' % i) for i in range(60000)))")" "$(printf '%s\n' "$big" | wc -c)"
check "JSON is left alone by default"             '"url":"http://internal.example/a"' "$(get once.test /json)"
check "… unless its type is named"                '"url":"https://example.com/a"' "$(get json.test /json)"
lacks "… and HTML then is not"                    "https://example.com" "$(get json.test /)"
check "compressed anyway: passed on as it is"     "http://internal.example/gz" "$(get once.test /gz --compressed)"
check "HEAD still answers"                        "200" "$(get once.test / -I -o /dev/null -w '%{http_code}')"

bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x"]\n%s\n' "$1" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
check "on a redirect"                             "substitute does not apply" "$(bad 'redirect = "https://a{uri}"
substitute = { "a" = "b" }')"
check "a type that is none"                       "substitute_types are media types" "$(bad 'upstreams = ["http://a"]
substitute = { "a" = "b" }
substitute_types = ["html"]')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
