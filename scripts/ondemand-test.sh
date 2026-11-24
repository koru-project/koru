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
    kill $up $ask $waf $second 2>/dev/null
    docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
    rm -rf "$work"
}
up= ask= waf= second=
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
    # What koru's `notify` posts: the signature and the body, one line each.
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
        with open(log + '.notified', 'a') as f: f.write(self.headers.get('X-Koru-Signature', '-') + ' ' + body + "\n")
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
printf 'shop.customer.test\nmany.customer.test\nhttp.customer.test\nlate.customer.test\nsecond.customer.test\nthird.customer.test\n' > "$work/allow"
printf 'a-secret-shared-with-the-backend' > "$work/notify-secret"
: > "$work/asked"

# config CHALLENGES [FILE HTTP-PORT HTTPS-PORT]: the first koru's file, or a
# second koru's that shares the certificate store and has no admin.
config() {
local file=${2:-$work/koru.toml} http=${3:-5002} https=${4:-5001}
cat > "$file" <<TOML
[server]
listen_http = ["127.0.0.1:$http"]
listen_https = ["127.0.0.1:$https"]
event_log = "$work/events.jsonl"

[server.acme]
dir = "$work/acme"
directory = "https://localhost:14000/dir"
root_cert = "$work/pebble-root.pem"
notify = "http://127.0.0.1:19602/tls-events"
notify_secret_file = "$work/notify-secret"

[server.acme.on_demand]
ask = "http://127.0.0.1:19602/tls-allowed"
challenges = [$1]

$([ "$file" = "$work/koru.toml" ] && printf '[admin]\nlisten = "127.0.0.1:19690"\ndb = "%s/admin.db"\n' "$work")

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

# What the backend is told, signed with the shared secret.
sleep 0.5
told=$(grep '"name":"shop.customer.test"' "$work/asked.notified" | head -1)
check "notify: the backend is told"         '"event":"issued"'            "$told"
check "… with when it expires"              '"not_after":1'               "$told"
check "… signed with the secret"            "valid" "$(python3 -I -c "
import hmac, hashlib, sys
sig, body = sys.argv[1].split(' ', 1)
print('valid' if hmac.compare_digest(sig, 'sha256=' + hmac.new(b'a-secret-shared-with-the-backend', body.encode(), hashlib.sha256).hexdigest()) else 'invalid: ' + sig)" "$told")"

# A second koru on other ports, sharing the certificate store. Pebble only
# ever checks on the first one's ports: an order placed by the second is
# validated at the first, which answers from the store.
handshake2() { echo | timeout 20 openssl s_client -connect 127.0.0.1:5011 -servername "$1" 2>&1 | grep -E "^(issuer|subject)=|alert|errno|no peer certificate" | tr '\n' ' '; }
config '"tls-alpn-01"' "$work/second.toml" 5012 5011
"$koru" run -c "$work/second.toml" > "$work/second.log" 2>&1 & second=$!
for _ in $(seq 50); do curl -sk --max-time 2 --resolve static.test:5011:127.0.0.1 https://static.test:5011/ | grep -q app && break; sleep 0.1; done
check "second koru: a name the first has"   "issuer=CN=Pebble Intermediate" "$(handshake2 shop.customer.test)"
check "… from the store, without an order"  "0"                           "$(grep -c 'ordering' "$work/second.log")"
check "second koru orders a new name"       "issuer=CN=Pebble Intermediate" "$(handshake2 second.customer.test)"
check "… the first answered the challenge"  "1 0"                         "$(grep -c 'ordering a certificate for second.customer.test' "$work/second.log") $(grep -c 'ordering a certificate for second.customer.test' "$work/koru.log")"
check "… and the first serves it too"       "issuer=CN=Pebble Intermediate" "$(handshake second.customer.test)"
check "… without an order of its own"       "0"                           "$(grep -c 'ordering a certificate for second.customer.test' "$work/koru.log")"
check "nothing left of the challenges"      "0"                           "$(find "$work/acme/challenges" -type f 2>/dev/null | wc -l | tr -d ' ')"

# HTTP-01, after a reload that changes the challenge.
config '"http-01"'
kill -HUP $waf; sleep 1
check "HTTP-01: issued"                     "issuer=CN=Pebble Intermediate" "$(handshake http.customer.test)"
config '"http-01"' "$work/second.toml" 5012 5011
kill -HUP $second; sleep 1
check "second koru, HTTP-01: issued"        "issuer=CN=Pebble Intermediate" "$(handshake2 third.customer.test)"
check "… ordered by the second only"        "1 0"                         "$(grep -c 'ordering a certificate for third.customer.test' "$work/second.log") $(grep -c 'ordering a certificate for third.customer.test' "$work/koru.log")"
kill $second 2>/dev/null; second=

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
# ACME Renewal Information: the authority's window for each stored certificate.
for _ in $(seq 50); do grep -q 'the authority suggests renewing' "$work/koru2.log" && break; sleep 0.1; done
check "ARI: the authority's renewal window is asked for" "the authority suggests renewing between 20" "$(grep 'shop.customer.test' "$work/koru2.log")"
api=http://127.0.0.1:19690/api/v1
for _ in $(seq 50); do curl -s "$api/auth/state" > /dev/null && break; sleep 0.1; done
curl -s -c "$work/jar" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login" > /dev/null
od=$(curl -s -b "$work/jar" "$api/tls/on-demand")
check "admin: the certificates listed"      '"name":"many.customer.test"' "$od"
check "admin: the CA's limit shown"         '"orders_3h_limit":300'       "$od"
[ "$(stat -c %a "$work/acme/on-demand/shop.customer.test.key")" = 600 ] && echo "ok    keys readable by koru only" || { echo "FAIL  key mode"; fail=1; }

[ $fail = 0 ] && echo "all passed" || { for f in koru second koru2; do echo "--- $f log"; grep -v pingora_core "$work/$f.log" | tail -14 | cut -c1-260; done; }
exit $fail
