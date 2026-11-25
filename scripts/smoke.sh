#!/usr/bin/env bash
# End-to-end smoke test of the proxy: blocking, access policy, rate limiting,
# exclusions and configuration reload, against a throwaway upstream.
#
# Needs: python3, curl, openssl, a release build (cargo build --release).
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
        got = len(self.rfile.read(n)) if n else 0
        body = b'ok\n'
        if self.path.startswith('/len'):
            body = f"received={got}\n".encode()
        if self.path.startswith('/echo'):
            # Report the forwarding headers the proxy added.
            body = '|'.join(f"{k}={self.headers.get(k)}" for k in ('X-Forwarded-For', 'X-Real-IP', 'X-Forwarded-Proto', 'X-Forwarded-Host')).encode() + b'\n'
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY

write_config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18081"]
listen_https = ["127.0.0.1:18444"]
trusted_proxies = ["127.0.0.1"]
event_log = "$work/events.jsonl"
block_contact = "security@example.com"
health_path = "/healthz"
metrics_path = "/metrics"
metrics_allow = ["127.0.0.1"]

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

[[site.rule]]
name = "health check"
action = "allow"
path = "/health"

[[site.rule]]
name = "admin is internal"
action = "block"
status = 404
path = "/admin/*"
not_ip = ["192.0.2.0/24"]

[[site.rule]]
name = "no scripted logins"
action = "block"
path = "/login"
methods = ["POST"]
[[site.rule.when]]
field = "header:user-agent"
regex = "(?i)^python-requests"

[[site]]
hosts = ["detect.test"]
upstreams = ["http://localhost:19002"]   # a name: resolved once and cached
tls = { cert = "$work/detect.crt", key = "$work/detect.key" }

[[site]]
hosts = ["limited.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"

[site.rate_limit]
requests = 3
window_secs = 60

[[site]]
hosts = ["keyed.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"
rate_limit = [{ requests = 6, window_secs = 60 }, { requests = 2, window_secs = 60, key = "header:X-Api-Key" }]

[[site.route]]
path = "/feed"
rate_limit = { requests = 1, window_secs = 60, key = "query:token" }

[[site]]
hosts = ["stream.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"
body_inspect_limit = 2048

[[site]]
hosts = ["private.test"]
upstreams = ["http://127.0.0.1:19002"]
ip_allow = ["192.0.2.0/24"]

[[site]]
hosts = ["secure.test", "*.secure.test"]
upstreams = ["http://127.0.0.1:19002"]
mode = "block"
https_redirect = true
tls = { cert = "$work/secure.crt", key = "$work/secure.key" }
TOML
}

# expect <name> <status> <curl args...>
expect() {
    local name=$1 want=$2; shift 2
    local got
    got=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@")
    if [ "$got" = "$want" ]; then echo "ok    $name ($got)"; else echo "FAIL  $name: wanted $want, got $got"; fail=1; fi
}
# check <name> <wanted substring> <actual>
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
url=http://127.0.0.1:18081
tls="--cacert $work/ca.crt --resolve secure.test:18444:127.0.0.1 --resolve www.secure.test:18444:127.0.0.1 --resolve detect.test:18444:127.0.0.1"

# A throwaway CA and one certificate per site.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=koru smoke CA" \
    -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
for site in secure detect; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$site.test" \
        -keyout "$work/$site.key" -out "$work/$site.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s.test,DNS:*.%s.test\n' $site $site > "$work/$site.ext"
    openssl x509 -req -in "$work/$site.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
        -extfile "$work/$site.ext" -out "$work/$site.crt" 2>/dev/null
done

write_config ""
python3 -I "$work/up.py" 19002 2>/dev/null & up=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
sleep 2

expect "clean request passes"            200 -H 'Host: block.test' "$url/?q=hello"
expect "SQL injection is blocked"        403 -H 'Host: block.test' "$url/?id=1%27%20or%20%271%27=%271"
expect "XSS in a form body is blocked"   403 -H 'Host: block.test' -d 'c=<script>alert(1)</script>' "$url/comment"
# What a blocked client is told: a page for a browser, JSON for the rest;
# both with the event id that the event log has.
page=$(curl -s -H 'Host: block.test' -H 'Accept: text/html,*/*;q=0.8' -H 'Accept-Language: tr-TR,tr;q=0.9' "$url/?id=1%27%20or%20%271%27=%271")
pid=$(printf '%s' "$page" | sed -n 's/.*class="id">\([0-9a-f]*\)<.*/\1/p')
check  "block page: shows an event id"     "32" "${#pid}"
check  "block page: in the browser's language" "Bu istek engellendi" "$page"
check  "block page: the contact"             'mailto:security@example.com' "$page"
check  "block page: its id is the event's"   "\"event_id\":\"$pid\"" "$(grep -F "$pid" "$work/events.jsonl")"
check  "block page: JSON for an API client"  '"event_id":"' "$(curl -s -H 'Host: block.test' -H 'Accept: application/json' "$url/?id=1%27%20or%20%271%27=%271")"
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
k() { expect "$1" "$2" -H 'Host: keyed.test' -H "X-Forwarded-For: $3" ${4:+-H "X-Api-Key: $4"} "$url${5:-/}"; }
k "by key: first"                        200 198.51.100.60 secret-key-1
k "by key: second"                       200 198.51.100.60 secret-key-1
k "by key: third is refused"             429 198.51.100.60 secret-key-1
k "by key: another key, same address"    200 198.51.100.60 secret-key-2
k "by key: the key, from elsewhere"      429 198.51.100.61 secret-key-1
k "by key: none sent, counted by address" 200 198.51.100.62
k "… a second time"                      200 198.51.100.62
k "… and refused the third"              429 198.51.100.62
for i in 3 4 5 6 7 8; do k "both apply: key $i, one address" 200 198.51.100.63 "key-$i"; done
k "… the address limit refuses the 7th"  429 198.51.100.63 key-9
k "by query: token a"                    200 198.51.100.64 "" "/feed?token=a"
k "… token a again"                      429 198.51.100.64 "" "/feed?token=%61"
k "… token b"                            200 198.51.100.64 "" "/feed?token=b"
check  "by key: said in the event"        "rate limit exceeded (by header x-api-key)" "$(cat "$work/events.jsonl")"
check  "… without the key's value"        "0" "$(grep -c secret-key "$work/events.jsonl")"
check  "rate limit: a code clients can act on" '"code":"rateLimited"' "$(curl -s -H 'Host: limited.test' -H 'X-Forwarded-For: 198.51.100.50' "$url/")"
check  "block: its code"                  '"code":"blocked"' "$(curl -s -H 'Host: block.test' "$url/?id=1%27%20or%20%271%27=%271")"

# Prometheus metrics: for the addresses allowed, nobody else.
metrics=$(curl -s -H 'Host: anything' "$url/metrics")
check  "metrics: requests by site"        'koru_requests_total{site="block.test"}' "$metrics"
check  "metrics: blocks are counted"      'koru_blocked_total{site="block.test"} ' "$metrics"
check  "metrics: answers by class"        'koru_responses_total{site="block.test",class="4xx"}' "$metrics"
check  "metrics: a duration histogram"    'koru_request_duration_seconds_bucket{le="+Inf"}' "$metrics"
check  "metrics: upstreams"               'koru_upstream_up{site="block.test",upstream="http://127.0.0.1:19002"} 1' "$metrics"
[ "$(printf '%s\n' "$metrics" | grep -c 'koru_blocked_total{site="block.test"} 0')" = 0 ] && echo "ok    metrics: … and are not zero" || { echo "FAIL  metrics: no blocks counted"; fail=1; }
expect "metrics: not for other addresses" 404 --interface 127.0.0.2 -H 'Host: anything' "$url/metrics"
expect "metrics: X-Forwarded-For does not help" 404 --interface 127.0.0.2 -H 'Host: anything' -H 'X-Forwarded-For: 127.0.0.1' "$url/metrics"

# koru health: for a container's health check.
check  "koru health: serving"             "ok (http://127.0.0.1:18081/healthz)" "$("$root/target/release/koru" health -c "$work/koru.toml" 2>&1)"
sed 's/18081/18089/; s/18444/18449/' "$work/koru.toml" > "$work/elsewhere.toml"
check  "koru health: nothing there"       "unhealthy" "$("$root/target/release/koru" health -c "$work/elsewhere.toml" 2>&1; echo " exit=$?")"
check  "… exit status 1"                  "exit=1" "$("$root/target/release/koru" health -c "$work/elsewhere.toml" 2>&1; echo " exit=$?")"
sed '/^listen_http = /d' "$work/koru.toml" > "$work/https-only.toml"
check  "koru health: over HTTPS"          "ok (https://127.0.0.1:18444/healthz)" "$("$root/target/release/koru" health -c "$work/https-only.toml" 2>&1)"
expect "rate limit: another client"      200 -H 'Host: limited.test' -H 'X-Forwarded-For: 198.51.100.51' "$url/"

# User-defined rules.
sqli='id=1%27%20or%20%271%27=%271'
expect "rule: allow skips inspection"     200 -H 'Host: block.test' "$url/health?$sqli"
expect "rule: allow is exact"             403 -H 'Host: block.test' --path-as-is "$url/health/../x?$sqli"
expect "rule: block with its own status"  404 -H 'Host: block.test' "$url/admin/users"
expect "rule: block survives encoding"    404 -H 'Host: block.test' "$url/%41dmin/users"
expect "rule: block survives dot segments" 404 -H 'Host: block.test' --path-as-is "$url/x/../admin/users"
expect "rule: not_ip exempts"             200 -H 'Host: block.test' -H 'X-Forwarded-For: 192.0.2.7' "$url/admin/users"
expect "rule: header regex"               403 -H 'Host: block.test' -A 'python-requests/2.31' -d 'u=a' "$url/login"
expect "rule: other clients pass"         200 -H 'Host: block.test' -d 'u=a' "$url/login"
check  "rule: named in the event log"     '"reason":"rule: admin is internal"' "$(grep -m1 'admin is internal' "$work/events.jsonl")"

# Bodies larger than the inspection limit are streamed, but their first
# part is inspected before any of it is forwarded.
head -c 6000 /dev/zero | tr '\0' 'a' > "$work/pad"
{ printf 'c=<script>alert(1)</script>&pad='; cat "$work/pad"; } > "$work/early"
{ printf 'pad='; cat "$work/pad"; printf '&c=<script>alert(1)</script>'; } > "$work/late"
{ printf 'pad='; cat "$work/pad"; } > "$work/clean"
expect "large body: attack at the start" 403 -H 'Host: stream.test' --data-binary "@$work/early" "$url/len"
expect "large body: clean"               200 -H 'Host: stream.test' --data-binary "@$work/clean" "$url/len"
check  "large body: arrives complete"    "received=6004" "$(curl -s -H 'Host: stream.test' --data-binary "@$work/clean" "$url/len")"
# A body that arrives in many pieces before the limit is reached (the
# default limit is 1 MB; this one is 8 MB of random bytes).
head -c 8388688 /dev/urandom > "$work/blob"
check  "large body: many pieces, arrives complete" "received=8388688" "$(curl -s --max-time 30 -H 'Host: block.test' -X POST -H 'Content-Type: application/offset+octet-stream' --data-binary "@$work/blob" "$url/len")"
check  "large body: the same over HTTP/2"  "received=8388688" "$(curl -s --max-time 30 $tls -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$work/blob" https://secure.test:18444/len)"
{ printf 'c=<script>alert(1)</script>&pad='; head -c 3000000 /dev/zero | tr '\0' 'a'; } > "$work/early-big"
expect "large body: attack at the start, default limit" 403 -H 'Host: block.test' --data-binary "@$work/early-big" "$url/len"
expect "large body: attack past the limit is not seen" 200 -H 'Host: stream.test' --data-binary "@$work/late" "$url/len"

# TLS: the certificate follows the requested name; HTTP/2 is offered.
expect "https: clean request"            200 $tls "https://secure.test:18444/?q=hello"
expect "https: wildcard host"            200 $tls "https://www.secure.test:18444/"
expect "https: second site's own cert"   200 $tls "https://detect.test:18444/"
expect "https: attack is blocked"        403 $tls "https://secure.test:18444/?id=1%27%20or%20%271%27=%271"
check  "https: HTTP/2 negotiated"        "2" "$(curl -s -o /dev/null -w '%{http_version}' $tls https://secure.test:18444/)"
expect "http is redirected to https"     308 -H 'Host: secure.test' "$url/a?b=1"
check  "redirect target"                 "https://secure.test/a?b=1" "$(curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: secure.test' "$url/a?b=1")"
# Forwarding headers: a trusted proxy's chain is extended, the scheme is reported.
check  "forwarded: chain through proxy"  "X-Forwarded-For=198.51.100.9, 127.0.0.1|X-Real-IP=198.51.100.9|X-Forwarded-Proto=http|X-Forwarded-Host=detect.test" \
    "$(curl -s -H 'Host: detect.test' -H 'X-Forwarded-For: 198.51.100.9' "$url/echo")"
check  "forwarded: https scheme"         "X-Forwarded-Proto=https|X-Forwarded-Host=secure.test" "$(curl -s $tls https://secure.test:18444/echo)"

# Events are JSON lines in their own file.
check  "event log: a block was recorded" '"reason":"attack detected"' "$(grep -m1 '"location":"query:id"' "$work/events.jsonl")"
check  "event log: a refusal was recorded" '"client":"203.0.113.9"' "$(grep -m1 'client address is denied' "$work/events.jsonl")"
# Rotation: move the file away; the reload below starts a new one.
mv "$work/events.jsonl" "$work/events.1"

# Reload: trust the client that was being blocked.
write_config 'ip_trust = ["198.51.100.9"]'
kill -HUP $waf; sleep 1
expect "reload: trusted client skips inspection" 200 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.9' "$url/?id=1%27%20or%20%271%27=%271"
expect "reload: others still blocked"            403 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.10' "$url/?id=1%27%20or%20%271%27=%271"
check  "event log: reopened after rotation" '"client":"198.51.100.10"' "$(cat "$work/events.jsonl" 2>/dev/null)"
# A broken file must leave the running configuration alone.
echo 'not toml [' > "$work/koru.toml"
kill -HUP $waf; sleep 1
expect "bad reload keeps old config"     403 -H 'Host: block.test' -H 'X-Forwarded-For: 198.51.100.10' "$url/?id=1%27%20or%20%271%27=%271"
grep -q "keeping the current configuration" "$work/koru.log" || { echo "FAIL  bad reload was not logged"; fail=1; }

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
