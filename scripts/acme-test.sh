#!/usr/bin/env bash
# End-to-end test of automatic certificates against Pebble, Let's Encrypt's
# test authority, running locally in Docker.
#
# koru starts with no certificate for `acme.test`, orders one over ACME
# (answering the HTTP-01 challenge itself), and must then serve HTTPS with it.
#
# Needs: docker, python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cleanup() {
    kill $up $waf $notice 2>/dev/null
    docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
    rm -rf "$work"
}
trap cleanup EXIT
fail=0

# Pebble checks challenges on port 5002 and resolves names through the
# challenge test server, which answers 127.0.0.1 for everything.
docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
docker run -d --rm --name koru-challtestsrv --network=host ghcr.io/letsencrypt/pebble-challtestsrv:latest \
    -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver ":8053" -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management ":8055" >/dev/null || exit 1
docker run -d --rm --name koru-pebble --network=host -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver 127.0.0.1:8053 >/dev/null || exit 1
# The root that signs Pebble's own HTTPS endpoint.
for i in 1 2 3 4 5 6 7 8 9 10; do
    docker cp koru-pebble:/test/certs/pebble.minica.pem "$work/pebble-root.pem" 2>/dev/null && break
    sleep 1
done
for i in $(seq 1 30); do
    curl -s --cacert "$work/pebble-root.pem" https://localhost:14000/dir >/dev/null && break
    sleep 1
done

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length', '3'); self.end_headers(); self.wfile.write(b'ok\n')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:5002"]
listen_https = ["127.0.0.1:18445"]
event_log = "$work/events.jsonl"

[server.acme]
dir = "$work/acme"
email = "ops@acme.test"
directory = "https://localhost:14000/dir"
root_cert = "$work/pebble-root.pem"
# For other services that use these certificates.
file_mode = "0640"
hook = ["$work/hook.sh", "arg one"]
notify = "http://127.0.0.1:19005/certificates"

[admin]
listen = "127.0.0.1:18492"
db = "$work/admin.db"
tls = "acme"
hosts = ["admin.acme.test"]

[[site]]
hosts = ["acme.test", "www.acme.test"]
upstreams = ["http://127.0.0.1:19004"]
mode = "block"
tls = "acme"
https_redirect = true
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}

# What a renewal hook is given, and a listener for the notice.
cat > "$work/hook.sh" <<SH
#!/bin/sh
echo "\$KORU_CERT_EVENT hosts=\$KORU_CERT_HOSTS cert=\$KORU_CERT_FILE key=\$KORU_KEY_FILE arg=\$1" >> "$work/hook.log"
SH
chmod +x "$work/hook.sh"
cat > "$work/notice.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()
        with open(sys.argv[2], 'a') as f: f.write(f"{self.path} {body}\n")
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$work/notice.py" 19005 "$work/notice.log" 2>/dev/null & notice=$!
python3 -I "$work/up.py" 19004 2>/dev/null & up=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!

# Wait for the certificate to be stored.
for i in $(seq 1 60); do
    [ -s "$work/acme/certs/acme.test.crt" ] && [ -s "$work/acme/certs/admin.acme.test.crt" ] && break
    sleep 1
done
sleep 1
resolve="--resolve acme.test:18445:127.0.0.1 --resolve www.acme.test:18445:127.0.0.1"

check "certificate was issued"        "BEGIN CERTIFICATE" "$(head -1 "$work/acme/certs/acme.test.crt" 2>/dev/null)"
check "key has the mode asked for"    "640" "$(stat -c %a "$work/acme/certs/acme.test.key" 2>/dev/null)"
check "the account key stays private" "600" "$(stat -c %a "$work"/acme/account-*.json 2>/dev/null)"
check "hook: ran, told what is new"   "issued hosts=acme.test,www.acme.test cert=$work/acme/certs/acme.test.crt key=$work/acme/certs/acme.test.key arg=arg one" "$(cat "$work/hook.log" 2>/dev/null)"
check "notice: posted"                '/certificates {"cert_file":' "$(cat "$work/notice.log" 2>/dev/null)"
check "notice: says which"            '"event":"issued","hosts":["acme.test","www.acme.test"]' "$(cat "$work/notice.log" 2>/dev/null)"
check "event: issued, in the event log" '"action":"tls-issued"' "$(grep '"host":"acme.test, www.acme.test"' "$work/events.jsonl" 2>/dev/null)"
check "event: for configured certificates" '"site":"acme"' "$(grep tls-issued "$work/events.jsonl" 2>/dev/null)"
check "event: says until when"         "certificate issued, valid until 20" "$(grep tls-issued "$work/events.jsonl" 2>/dev/null)"
check "event: in the admin interface's store" "tls-issued acme.test, www.acme.test" "$(python3 -I -c 'import sqlite3,sys; print("\n".join(" ".join(r) for r in sqlite3.connect(sys.argv[1]).execute("select action, host from events")))' "$work/admin.db" 2>&1)"
check "account was saved"             "account-" "$(ls "$work/acme" 2>/dev/null | tr '\n' ' ')"
names=$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -ext subjectAltName 2>/dev/null | tr -d '\n')
check "covers the first name"         "DNS:acme.test" "$names"
check "covers the second name"        "DNS:www.acme.test" "$names"
served=$(echo | openssl s_client -connect 127.0.0.1:18445 -servername acme.test 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | tr -d '\n')
check "served on the HTTPS listener"  "DNS:acme.test" "$served"
check "https request works"           "200" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve https://acme.test:18445/)"
check "inspection still applies"      "403" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve "https://www.acme.test:18445/?id=1%27%20or%20%271%27=%271")"
admin=$(echo | openssl s_client -connect 127.0.0.1:18492 2>/dev/null | openssl x509 -noout -issuer -ext subjectAltName 2>/dev/null | tr -d '\n')
check "admin interface: own certificate" "DNS:admin.acme.test" "$admin"
check "admin interface: from the authority" "Pebble" "$admin"
check "admin interface: answers"      "200" "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:18492/api/v1/auth/state)"
# A token that is not koru's goes to the application, not to HTTPS: it may
# be another service's ACME client being checked.
check "others' challenges reach the application" "200" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: acme.test' http://127.0.0.1:5002/.well-known/acme-challenge/nope)"
check "everything else is still redirected" "308" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: acme.test' http://127.0.0.1:5002/.well-known/other)"

# A restart must reuse the stored certificate, not order another.
serial=$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -serial)
kill $waf; wait $waf 2>/dev/null
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru2.log" 2>&1 & waf=$!
sleep 3
check "restart keeps the certificate" "$serial" "$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -serial)"
check "restart serves it at once"     "200" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve https://acme.test:18445/)"
check "restart ordered nothing"       "0" "$(grep -c 'requesting a certificate' "$work/koru2.log")"

# Renewal: put a certificate near the end of its life in its place (issued 30
# days ago, 2 days left). On the next start koru must notice and replace it
# with a fresh one from the authority.
kill $waf; wait $waf 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=acme.test" \
    -not_before "$(date -u -d '30 days ago' +%Y%m%d%H%M%SZ)" -not_after "$(date -u -d '2 days' +%Y%m%d%H%M%SZ)" \
    -addext "subjectAltName=DNS:acme.test,DNS:www.acme.test" -keyout "$work/acme/certs/acme.test.key" -out "$work/acme/certs/acme.test.crt" 2>/dev/null
old=$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -serial)
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru3.log" 2>&1 & waf=$!
for i in $(seq 1 60); do
    [ "$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -serial 2>/dev/null)" != "$old" ] && break
    sleep 1
done
sleep 1
check "expiring certificate is renewed" "1" "$(grep -c 'requesting a certificate' "$work/koru3.log")"
check "renewed one is from the authority" "Pebble" "$(openssl x509 -in "$work/acme/certs/acme.test.crt" -noout -issuer)"
check "event: renewed"                  '"action":"tls-renewed"' "$(grep 'acme.test, www.acme.test' "$work/events.jsonl")"
check "hook: told it was a renewal"   "renewed hosts=acme.test,www.acme.test" "$(tail -1 "$work/hook.log")"
after=$(echo | openssl s_client -connect 127.0.0.1:18445 -servername acme.test 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null)
check "renewed one is served without a restart" "Pebble" "$after"

[ $fail = 0 ] && echo "all passed" || { grep -h "requesting a certificate" "$work"/koru*.log | cut -c1-200; echo "--- koru log"; grep -i "acme\|error" "$work/koru.log" | tail -15 | cut -c1-300; echo "--- pebble"; docker logs koru-pebble 2>&1 | tail -8 | cut -c1-300; }
exit $fail
