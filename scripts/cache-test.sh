#!/usr/bin/env bash
# End-to-end test of the response cache: what is stored and what never
# is, that every check still runs on a hit, that routes sharing a URL
# never share an entry (also after a reload), encodings, nonces, ranges.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# An upstream that counts what it is asked and answers as the query says:
# ?cc=<Cache-Control>, ?cookie=1 (Set-Cookie), ?vary=<Vary>.
cat > "$work/up.py" <<'PY'
import sys, threading
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
name, port = sys.argv[1], int(sys.argv[2])
count, lock = {}, threading.Lock()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        with lock:
            count[self.path] = count.get(self.path, 0) + 1; n = count[self.path]
        body = (f"<html>{name} n={n} ae={self.headers.get('Accept-Encoding', '-')} nonce=__N__ "
                + "x" * 2000 + "</html>").encode()
        self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(body)))
        if 'cc' in q: self.send_header('Cache-Control', q['cc'][0])
        if 'cookie' in q: self.send_header('Set-Cookie', 'session=abc')
        if 'vary' in q: self.send_header('Vary', q['vary'][0])
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY
python3 -I "$work/up.py" stable 19971 & pids="$pids $!"
python3 -I "$work/up.py" canary 19972 & pids="$pids $!"
KORU_PASSWORD=right "$koru" hash-password > "$work/hash" 2>/dev/null
hash=$(tail -1 "$work/hash")

config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18971"]
metrics_path = "/metrics"
access_log = "$work/access.jsonl"
trusted_proxies = ["127.0.0.1"]

[server.cache]
size = "16MB"
max_object = "1MB"

[[site]]
hosts = ["cache.test"]
upstreams = ["http://127.0.0.1:19971"]
mode = "block"
cache = true
compress = true
substitute = { "__N__" = "{nonce}" }

$1

[[site.route]]
path = "/limited/*"
rate_limit = { requests = 2, window_secs = 60 }

[[site.route]]
path = "/staff/*"
[site.route.basic_auth]
users = { alice = '$hash' }
TOML
}
canary='[[site.route]]
upstreams = ["http://127.0.0.1:19972"]
when = [{ field = "cookie:canary", equals = "yes" }]'
stable='[[site.route]]
path = "/shared/*"
upstreams = ["http://127.0.0.1:19971"]'
config "$canary
$stable"

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
get() { local path=$1; shift; curl -s --max-time 10 -H 'Host: cache.test' "$@" "http://127.0.0.1:18971$path"; }
n() { get "$@" | sed -n 's/.* n=\([0-9]*\) .*/\1/p'; }
twice() { echo "$(n "$@") $(n "$@")"; }

"$koru" check -c "$work/koru.toml" > "$work/check.log" 2>&1 || { echo "FAIL  the configuration: $(cat "$work/check.log")"; exit 1; }
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!; pids="$pids $waf"
for _ in $(seq 50); do get /ready | grep -q html && break; sleep 0.1; done

# What is stored.
check "max-age: the second comes from the cache"  "1 1" "$(twice '/a?cc=max-age=60')"
sleep 0.3
check "… and says so in the access log"           '"cache":"hit"' "$(grep 'cc=max-age=60' "$work/access.jsonl" | tail -1)"
check "no Cache-Control: not kept"                "1 2" "$(twice '/b')"
check "private: not kept"                         "1 2" "$(twice '/c?cc=private,max-age=60')"
check "no-store: not kept"                        "1 2" "$(twice '/d?cc=no-store')"
check "Set-Cookie: not kept"                      "1 2" "$(twice '/e?cc=max-age=60&cookie=1')"
check "Vary on another header: not kept"          "1 2" "$(twice '/f?cc=max-age=60&vary=User-Agent')"
check "Vary on the encoding only: kept"           "1 1" "$(twice '/g?cc=max-age=60&vary=Accept-Encoding')"
check "a request with Authorization: not kept"    "1 2" "$(echo "$(n '/h?cc=max-age=60' -H 'Authorization: Bearer x') $(n '/h?cc=max-age=60' -H 'Authorization: Bearer x')")"
check "the upstream is asked for a plain answer"  "ae=identity" "$(get '/i?cc=max-age=60' -H 'Accept-Encoding: zstd' --compressed)"

# Encodings: stored plain, compressed for each client.
get '/j?cc=max-age=60' -H 'Accept-Encoding: zstd' -o /dev/null
check "a zstd client, then a gzip-only one: gzip" "content-encoding: gzip" "$(get '/j?cc=max-age=60' -H 'Accept-Encoding: gzip' -D - -o /dev/null | tr -d '\r' | tr 'A-Z' 'a-z')"
check "… which it can read"                       "stable n=1" "$(get '/j?cc=max-age=60' -H 'Accept-Encoding: gzip' --compressed)"
check "… and a client that takes none: plain"     "stable n=1" "$(get '/j?cc=max-age=60' -H 'Accept-Encoding: identity')"

# Every check still runs on a hit.
get '/k?cc=max-age=60' -o /dev/null
check "an attack on a cached URL is still blocked" "403" "$(get '/k?cc=max-age=60&id=1%27%20or%20%271%27=%271' -o /dev/null -w '%{http_code}')"
check "… and on the very URL that is stored"      "200 403" "$(get "/l?cc=max-age=60" -o /dev/null -w '%{http_code}') $(get "/l?cc=max-age=60" -H "X-Test: <script>alert(1)</script>" -o /dev/null -w '%{http_code}')"
check "rate limits apply to hits"                 "200 200 429" "$(for _ in 1 2 3; do get '/limited/x?cc=max-age=60' -H 'X-Forwarded-For: 198.51.100.5' -o /dev/null -w '%{http_code} '; done | sed 's/ $//')"
check "behind a password: refused without it"     "401" "$(get '/staff/x?cc=public,max-age=60' -o /dev/null -w '%{http_code}')"
check "… and never stored"                        "1 2" "$(echo "$(n '/staff/x?cc=public,max-age=60' -u alice:right) $(n '/staff/x?cc=public,max-age=60' -u alice:right)")"

# Routes that share a URL never share an entry.
check "stable, cached"                            "stable n=1" "$(get '/shared/p?cc=max-age=60'; get '/shared/p?cc=max-age=60' >/dev/null)"
check "the canary cookie: the canary's answer"    "canary n=1" "$(get '/shared/p?cc=max-age=60' -H 'Cookie: canary=yes')"
check "… cached on its own"                       "canary n=1" "$(get '/shared/p?cc=max-age=60' -H 'Cookie: canary=yes')"
check "… and stable is still stable"              "stable n=1" "$(get '/shared/p?cc=max-age=60')"
# A route put ahead of both moves them both down one place.
config "[[site.route]]
path = \"/elsewhere/*\"
upstreams = [\"http://127.0.0.1:19972\"]
$canary
$stable"
kill -HUP $waf; sleep 1
check "after a reload that moves the routes"      "canary n=1" "$(get '/shared/p?cc=max-age=60' -H 'Cookie: canary=yes')"
check "… each still gets its own"                 "stable n=1" "$(get '/shared/p?cc=max-age=60')"

# Per answer, even from the cache: the nonce, and ranges.
a=$(get '/m?cc=max-age=60' -D "$work/h1" | sed -n 's/.*nonce=\([^ ]*\) .*/\1/p'); b=$(get '/m?cc=max-age=60' -D "$work/h2" | sed -n 's/.*nonce=\([^ ]*\) .*/\1/p')
[ -n "$a" ] && [ "$a" != "$b" ] && [ "$a" != "__N__" ] && echo "ok    each hit has its own nonce ($a, $b)" || { echo "FAIL  nonces: '$a' '$b'"; fail=1; }
check "… from the cache all the same"             "1 1" "$(get '/m?cc=max-age=60' | sed -n 's/.* n=\([0-9]*\) .*/\1/p') 1"
check "metrics: hits and misses"                  'koru_cache_requests_total{result="hit"}' "$(curl -s -H 'Host: x' http://127.0.0.1:18971/metrics)"

bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n%s\n[[site]]\nhosts = ["x"]\n%s\n' "$1" "$2" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
check "cache without [server.cache]"              "needs a [server.cache] section" "$(bad '' 'upstreams = ["http://a"]
cache = true')"
check "cache on a site that serves files"         "give it to a site that forwards" "$(bad '[server.cache]
size = "16MB"' 'root = "/tmp"
cache = true')"
check "an object larger than a quarter"           "at most a quarter" "$(bad '[server.cache]
size = "4MB"
max_object = "2MB"' 'upstreams = ["http://a"]')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
