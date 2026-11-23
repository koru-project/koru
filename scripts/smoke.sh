#!/usr/bin/env bash
# End-to-end smoke test of the proxy: blocking, access policy, rate limiting,
# exclusions and configuration reload, against a throwaway upstream.
#
# Needs: python3, curl, a release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _do(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n: self.rfile.read(n)
        self.send_response(200); self.send_header('Content-Length', '3'); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(b'ok\n')
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY

write_config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18081"]
trusted_proxies = ["127.0.0.1"]

[[site]]
hosts = ["block.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"
allowed_methods = ["GET", "POST"]
ip_deny = ["203.0.113.0/24"]
$1

[[site.exclude]]
path = "/paste/*"
detectors = ["xss"]

[[site]]
hosts = ["detect.test"]
upstreams = ["http://127.0.0.1:19002"]

[[site]]
hosts = ["limited.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"

[site.rate_limit]
requests = 3
window_secs = 60

[[site]]
hosts = ["private.test"]
upstreams = ["http://127.0.0.1:19002"]
ip_allow = ["192.0.2.0/24"]
TOML
}

# expect <name> <status> <curl args...>
expect() {
    local name=$1 want=$2; shift 2
    local got
    got=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@")
    if [ "$got" = "$want" ]; then echo "ok    $name ($got)"; else echo "FAIL  $name: wanted $want, got $got"; fail=1; fi
}
url=http://127.0.0.1:18081

write_config ""
python3 -I "$work/up.py" 19002 & up=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
sleep 2

expect "clean request passes"            200 -H 'Host: block.test' "$url/?q=hello"
expect "SQL injection is blocked"        403 -H 'Host: block.test' "$url/?id=1%27%20or%20%271%27=%271"
expect "XSS in a form body is blocked"   403 -H 'Host: block.test' -d 'c=<script>alert(1)</script>' "$url/comment"
expect "detect mode lets it through"     200 -H 'Host: detect.test' "$url/?id=1%27%20or%20%271%27=%271"
expect "unknown host"                    404 -H 'Host: nowhere.test' "$url/"
expect "method not allowed"              405 -H 'Host: block.test' -X DELETE "$url/x"
expect "denied address (via proxy)"      403 -H 'Host: block.test' -H 'X-Forwarded-For: 203.0.113.9' "$url/"
expect "other address (via proxy)"       200 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.9' "$url/"
expect "allow list refuses others"       403 -H 'Host: private.test' -H 'X-Forwarded-For: 198.51.100.9' "$url/"
expect "allow list admits its own"       200 -H 'Host: private.test' -H 'X-Forwarded-For: 192.0.2.44' "$url/"
expect "exclusion: XSS allowed on path"  200 -H 'Host: block.test' -d 'c=<script>alert(1)</script>' "$url/paste/new"
expect "exclusion: SQLi still blocked"   403 -H 'Host: block.test' "$url/paste/new?id=1%27%20or%20%271%27=%271"
expect "exclusion: no path tricks"       403 -H 'Host: block.test' -d 'c=<script>alert(1)</script>' --path-as-is "$url/paste/../comment"
for i in 1 2 3; do expect "rate limit: request $i"  200 -H 'Host: limited.test' -H 'X-Forwarded-For: 198.51.100.50' "$url/"; done
expect "rate limit: request 4"           429 -H 'Host: limited.test' -H 'X-Forwarded-For: 198.51.100.50' "$url/"
expect "rate limit: another client"      200 -H 'Host: limited.test' -H 'X-Forwarded-For: 198.51.100.51' "$url/"

# Reload: trust the client that was being blocked.
write_config 'ip_trust = ["198.51.100.9"]'
kill -HUP $waf; sleep 1
expect "reload: trusted client skips inspection" 200 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.9' "$url/?id=1%27%20or%20%271%27=%271"
expect "reload: others still blocked"            403 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.10' "$url/?id=1%27%20or%20%271%27=%271"
# A broken file must leave the running configuration alone.
echo 'not toml [' > "$work/koru.toml"
kill -HUP $waf; sleep 1
expect "bad reload keeps old config"     403 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.10' "$url/?id=1%27%20or%20%271%27=%271"
grep -q "keeping the current configuration" "$work/koru.log" || { echo "FAIL  bad reload was not logged"; fail=1; }

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
