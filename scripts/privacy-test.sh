#!/usr/bin/env bash
# End-to-end test of log privacy (addresses kept out of every log and of
# the admin database), and of routes whose bodies are not inspected:
# unbuffered, without a size cap, with their own timeouts.
#
# Needs: python3, curl, a release build with the admin interface.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

cat > "$work/up.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _do(self):
        n = int(self.headers.get('Content-Length') or 0); got = 0
        while got < n: got += len(self.rfile.read(min(65536, n - got)))
        if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
            while True:
                size = int(self.rfile.readline().split(b';')[0], 16)
                got += len(self.rfile.read(size)); self.rfile.readline()
                if size == 0: break
        if 'slow' in self.path: time.sleep(2.5)
        body = f"received={got}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_PATCH = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18180"]
event_log = "$work/events.jsonl"
access_log = "$work/access.jsonl"

[admin]
listen = "127.0.0.1:18170"
db = "$work/admin.db"

[[site]]
hosts = ["private.test"]
upstreams = ["http://127.0.0.1:19261"]
mode = "block"
read_timeout_secs = 1
max_body_size = "1KB"

# Calendar links carry a key in the query.
[[site.route]]
path = "/cal/*"
log_query = false

# Share links carry their id in the path.
[[site.route]]
path = "/share/*"
log_query = false
log_path = "prefix"

# The same, to an upstream that is down: for the error lines.
[[site.route]]
path = "/down/*"
upstreams = ["http://127.0.0.1:19269"]
log_query = false
log_path = "prefix"

# Uploads: ciphertext, large, slow. Not inspected, not held back.
[[site.route]]
path = "/upload/*"
inspect_body = false
max_body_size = 0
read_timeout_secs = 3600

[[site.route]]
path = "/patient/*"
read_timeout_secs = 5

# A whole site that keeps addresses to itself.
[[site]]
hosts = ["quiet.test"]
upstreams = ["http://127.0.0.1:19261"]
mode = "block"
log_query = false
log_path = "prefix"
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*"; fail=1;; *) echo "ok    $1";; esac
}
url=http://127.0.0.1:18180
api=http://127.0.0.1:18170/api/v1
get() { local host=$1; shift; curl -s --max-time 10 -H "Host: $host" "$@"; }
code() { local host=$1; shift; curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $host" "$@"; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null || fail=1
python3 -I "$work/up.py" 19261 2>/dev/null & up=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do get private.test "$url/" | grep -q received && break; sleep 0.1; done

sqli='x=1%27%20or%20%271%27=%271'
# Every "SECRET…" below must stay out of everything koru writes.
check "calendar link"                    "200" "$(code private.test "$url/cal/feed.ics?key=SECRETKEY1")"
check "… attacked in its query: blocked" "403" "$(code private.test "$url/cal/feed.ics?key=SECRETKEY2&$sqli")"
check "… attack in a parameter name"     "403" "$(code private.test "$url/cal/feed.ics?SECRETNAME9%27%20or%20%271%27=%271=1")"
check "share link"                       "200" "$(code private.test "$url/share/SECRETID3/report.pdf")"
check "… attacked in its path: blocked"  "403" "$(code private.test --path-as-is "$url/share/SECRETID4/../../../etc/passwd")"
check "… and spelled differently"        "403" "$(code private.test --path-as-is "$url/%73hare/SECRETID15/../../../etc/passwd")"
check "a referer with both"              "200" "$(code private.test -e "http://private.test/share/SECRETID5/x?key=SECRETKEY6" "$url/share/open")"
check "upstream down"                    "502" "$(code private.test "$url/down/SECRETID7?key=SECRETKEY8")"
check "attack in a body: blocked"        "403" "$(code private.test -d 'note=<script>alert(1)</script>' "$url/cal/add?key=SECRETKEY10")"
check "whole site: served"               "200" "$(code quiet.test "$url/SECRETID11/page?token=SECRETKEY12")"
check "whole site: attack blocked"       "403" "$(code quiet.test "$url/SECRETID13/page?token=SECRETKEY14&$sqli")"
check "a route without privacy"          "403" "$(code private.test "$url/open?visible=VISIBLE1&$sqli")"
sleep 1.8   # the event writer batches once a second

curl -s -c "$work/jar" -o /dev/null -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login"
curl -s -b "$work/jar" "$api/requests?limit=1000" > "$work/api-requests.json"
curl -s -b "$work/jar" "$api/events?limit=200" > "$work/api-events.json"
curl -s -b "$work/jar" "$api/events/stats" > "$work/api-stats.json"
for place in access.jsonl events.jsonl koru.log api-requests.json api-events.json api-stats.json admin.db admin.db-wal; do
    [ -e "$work/$place" ] || continue
    found=$( (strings -a "$work/$place" 2>/dev/null || cat "$work/$place") | grep -o 'SECRET[A-Z]*[0-9]*' | sort -u | tr '\n' ' ')
    if [ -z "$found" ]; then echo "ok    no secret in $place"; else echo "FAIL  secrets in $place: $found"; fail=1; fi
done
# (At least: a probe sent while koru starts is served too, once it is up.)
logged=$(wc -l < "$work/access.jsonl" | tr -d ' ')
[ "$logged" -ge 13 ] && echo "ok    requests were logged at all ($logged)" || { echo "FAIL  requests were logged at all: $logged"; fail=1; }

# What is written instead.
check "query: marked as left out"        '"target":"/cal/feed.ics?[redacted]"' "$(cat "$work/access.jsonl")"
check "path: the route stands in"        '"target":"/share/*"' "$(cat "$work/access.jsonl")"
check "referer: only the site"           '"referer":"http://private.test/"' "$(cat "$work/access.jsonl")"
check "whole site: every path"           '"target":"/*?[redacted]"' "$(cat "$work/access.jsonl")"
check "events: the same target"          '"target":"/cal/feed.ics?[redacted]"' "$(cat "$work/events.jsonl")"
check "events: evidence from the address is left out" '"evidence":"[redacted]"' "$(grep -m1 'feed.ics' "$work/events.jsonl")"
check "events: the detector is still named" '"source":"sqli"' "$(grep -m1 'feed.ics' "$work/events.jsonl")"
lacks "events: no parameter names"       '"location":"query:' "$(grep 'feed.ics\|quiet.test' "$work/events.jsonl")"
check "events: evidence from a body is kept" '<script>alert(1)</script>' "$(grep -m1 '/cal/add' "$work/events.jsonl")"
check "error lines: the route, not the address" "GET /down/*?[redacted], Host: private.test" "$(cat "$work/koru.log")"
check "other routes log in full"         '"target":"/open?visible=VISIBLE1&' "$(cat "$work/events.jsonl")"
check "… with their evidence"            "1' or '1'='1" "$(grep -m1 VISIBLE1 "$work/events.jsonl")"

# Bodies that are not inspected: any size, any content, their own timeout.
head -c 3000000 /dev/zero | tr '\0' 'a' > "$work/big"
check "site limit applies elsewhere"     "413" "$(code private.test --data-binary "@$work/big" "$url/other")"
check "upload: no size cap"              "received=3000000" "$(get private.test --data-binary "@$work/big" "$url/upload/blob")"
check "upload: without a declared length" "received=3000000" "$(get private.test -H 'Transfer-Encoding: chunked' --data-binary "@$work/big" "$url/upload/blob")"
check "upload: body not inspected"       "200" "$(code private.test -d 'c=<script>alert(1)</script>' "$url/upload/blob")"
check "upload: the address still is"     "403" "$(code private.test -d 'a=b' "$url/upload/blob?$sqli")"
check "same body elsewhere: blocked"     "403" "$(code private.test -d 'c=<script>alert(1)</script>' "$url/other")"
check "site timeout: slow upstream"      "504" "$(code private.test "$url/slow")"
check "route's own timeout: waits"       "200" "$(code private.test "$url/patient/slow")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -8 "$work/koru.log" | cut -c1-300; }
exit $fail
