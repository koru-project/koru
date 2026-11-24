#!/usr/bin/env bash
# End-to-end test of on-demand TLS against Pebble (Let's Encrypt's test
# authority) in Docker: certificates for names that are not in the
# configuration, fetched during the first handshake when the ask URL allows
# them.
#
# Pebble checks TLS-ALPN-01 on port 5001 and HTTP-01 on 5002, and resolves
# every name to 127.0.0.1 through its challenge test server.
#
# Needs: docker, python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cleanup() {
    kill $up $ask $waf 2>/dev/null
    docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
    rm -rf "$work"
}
up= ask= waf=
trap cleanup EXIT
fail=0
koru="$root/target/release/koru"

docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
docker run -d --rm --name koru-challtestsrv --network=host ghcr.io/letsencrypt/pebble-challtestsrv:latest \
    -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver ":8053" -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management ":8055" >/dev/null || exit 1
docker run -d --rm --name koru-pebble --network=host -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver 127.0.0.1:8053 >/dev/null || exit 1
for i in $(seq 1 10); do
    docker cp koru-pebble:/test/certs/pebble.minica.pem "$work/pebble-root.pem" 2>/dev/null && break
    sleep 1
done
for i in $(seq 1 30); do
    curl -s --cacert "$work/pebble-root.pem" https://localhost:14000/dir >/dev/null && break
    sleep 1
done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=static" \
    -addext "subjectAltName=DNS:static.test" -keyout "$work/static.key" -out "$work/static.crt" 2>/dev/null

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"app host={self.headers.get('Host')}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY

# The backend's ask endpoint: 200 for the names in the allow file; every
# call is logged.
cat > "$work/ask.py" <<'PY'
import sys
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
allow, log = sys.argv[2], sys.argv[3]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        name = parse_qs(urlparse(self.path).query).get('name', [''])[0]
        with open(log, 'a') as f: f.write(name + "\n")
        ok = name in open(allow).read().split()
        self.send_response(200 if ok else 404); self.send_header('Content-Length', '0'); self.end_headers()
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
printf 'shop.customer.test\nmany.customer.test\nhttp.customer.test\nlate.customer.test\n' > "$work/allow"
: > "$work/asked"

config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:5002"]
listen_https = ["127.0.0.1:5001"]
event_log = "$work/events.jsonl"

[server.acme]
dir = "$work/acme"
directory = "https://localhost:14000/dir"
root_cert = "$work/pebble-root.pem"

[server.acme.on_demand]
ask = "http://127.0.0.1:19602/tls-allowed"
challenges = [$1]

[admin]
listen = "127.0.0.1:19690"
db = "$work/admin.db"

[[site]]
hosts = ["static.test"]
upstreams = ["http://127.0.0.1:19601"]
tls = { cert = "$work/static.crt", key = "$work/static.key" }

[[site]]
hosts = ["*"]
upstreams = ["http://127.0.0.1:19601"]
tls = "on-demand"
TOML
}
config '"tls-alpn-01"'

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
# The certificate a name gets, or the TLS error.
handshake() { echo | timeout 20 openssl s_client -connect 127.0.0.1:5001 -servername "$1" 2>&1 | grep -E "^(issuer|subject)=|alert|errno|no peer certificate" | tr '\n' ' '; }
get() { curl -sk --max-time 20 --resolve "$1:5001:127.0.0.1" "https://$1:5001/" "${@:2}"; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null
python3 -I "$work/up.py" 19601 2>/dev/null & up=$!
python3 -I "$work/ask.py" 19602 "$work/allow" "$work/asked" 2>/dev/null & ask=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do get static.test | grep -q app && break; sleep 0.1; done

check "a configured site as before"         "subject=CN=static"           "$(handshake static.test)"
check "allowed name: issued by Pebble"      "issuer=CN=Pebble Intermediate" "$(handshake shop.customer.test)"
check "… through TLS-ALPN-01"               "1"                           "$(grep -c 'ordering a certificate for shop.customer.test' "$work/koru.log")"
check "… and served"                        "app host=shop.customer.test" "$(get shop.customer.test)"
check "the name was asked about"            "shop.customer.test"          "$(cat "$work/asked")"
check "not allowed: unrecognized_name"      "unrecognized name"           "$(handshake nope.customer.test)"
check "… and nothing ordered"               "0"                           "$(grep -c 'ordering a certificate for nope' "$work/koru.log")"
check "Host differs from the name: 421"     "421"                         "$(get shop.customer.test -o /dev/null -w '%{http_code}' -H 'Host: other.customer.test')"
check "event: issued"                       '"action":"tls-issued"'       "$(grep shop.customer.test "$work/events.jsonl")"
check "event: refused"                      '"action":"tls-refused"'      "$(grep nope.customer.test "$work/events.jsonl")"

# 50 handshakes at once for a new name: one order, all served.
for i in $(seq 50); do (handshake many.customer.test > "$work/many.$i") & done
served() { grep -l 'Pebble Intermediate' "$work"/many.* 2>/dev/null | wc -l | tr -d ' '; }
for _ in $(seq 100); do [ "$(served)" -ge 50 ] && break; sleep 0.3; done
check "50 at once: one order"               "1"                           "$(grep -c 'ordering a certificate for many.customer.test' "$work/koru.log")"
check "… every one served"                  "50"                          "$(served)"

# HTTP-01, after a reload that changes the challenge.
config '"http-01"'
kill -HUP $waf; sleep 1
check "HTTP-01: issued"                     "issuer=CN=Pebble Intermediate" "$(handshake http.customer.test)"

# Random names from one client: the backend is asked at most 10 times a minute.
before=$(wc -l < "$work/asked")
for i in $(seq 200); do echo | timeout 3 openssl s_client -connect 127.0.0.1:5001 -servername "r$i.random.test" >/dev/null 2>&1; done
asked=$(( $(wc -l < "$work/asked") - before ))
[ "$asked" -le 10 ] && echo "ok    200 random names: $asked ask calls (at most 10 a minute)" || { echo "FAIL  200 random names: $asked ask calls"; fail=1; }
check "… nothing issued"                    "0"                           "$(ls "$work/acme/on-demand" | grep -c random)"

# The ask service goes down: allowed-but-new names are refused, stored ones
# and configured sites still work.
kill $ask; ask=
check "ask down: a new name is refused"     "unrecognized name"           "$(handshake late.customer.test)"
check "… stored names still served"         "issuer=CN=Pebble Intermediate" "$(handshake shop.customer.test)"
check "… configured sites unaffected"       "subject=CN=static"           "$(handshake static.test)"

# A restart: certificates come from disk, without asking anyone.
kill $waf; wait $waf 2>/dev/null
"$koru" run -c "$work/koru.toml" > "$work/koru2.log" 2>&1 & waf=$!
for _ in $(seq 50); do get static.test | grep -q app && break; sleep 0.1; done
check "after a restart: from disk"          "issuer=CN=Pebble Intermediate" "$(handshake many.customer.test)"
check "… no new order"                      "0"                           "$(grep -c 'ordering' "$work/koru2.log")"
api=http://127.0.0.1:19690/api/v1
for _ in $(seq 50); do curl -s "$api/auth/state" > /dev/null && break; sleep 0.1; done
curl -s -c "$work/jar" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login" > /dev/null
od=$(curl -s -b "$work/jar" "$api/tls/on-demand")
check "admin: the certificates listed"      '"name":"many.customer.test"' "$od"
check "admin: the CA's limit shown"         '"orders_3h_limit":300'       "$od"
[ "$(stat -c %a "$work/acme/on-demand/shop.customer.test.key")" = 600 ] && echo "ok    keys readable by koru only" || { echo "FAIL  key mode"; fail=1; }

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -25 "$work/koru.log"; }
exit $fail
