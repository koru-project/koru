#!/usr/bin/env bash
# End-to-end test of client certificates (mutual TLS) on sites and on the
# admin listener, with a throwaway CA made by openssl: a valid client, a
# revoked one, one from another site's authority, and one from an authority
# no site trusts.
#
# Needs: python3, curl, openssl, a release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"
cd "$work"

# ---------------------------------------------------------------- certificates
ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
ca_ext=$'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign'
client_ext=$'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth'
for ca in staff other stranger; do
    openssl req -x509 $ec -days 2 -subj "/CN=$ca CA" -keyout $ca-ca.key -out $ca-ca.crt -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
done
client() { # client <name> <ca> <serial>
    openssl req $ec -subj "/CN=$1/O=Example" -keyout $1.key -out $1.csr 2>/dev/null
    openssl x509 -req -in $1.csr -CA $2-ca.crt -CAkey $2-ca.key -set_serial $3 -days 2 -extfile <(echo "$client_ext") -out $1.crt 2>/dev/null
}
client alice staff 1
client bob staff 2
client mallory other 3
client eve stranger 4
# The server certificate for the sites, from the same throwaway CA.
openssl req $ec -subj "/CN=staff.test" -keyout site.key -out site.csr 2>/dev/null
openssl x509 -req -in site.csr -CA staff-ca.crt -CAkey staff-ca.key -set_serial 9 -days 2 \
    -extfile <(printf 'subjectAltName=DNS:staff.test,DNS:open.test,DNS:partner.test\n') -out site.crt 2>/dev/null
# A revocation list naming bob.
touch index.txt; echo 01 > crlnumber
cat > ca.cnf <<EOF
[ca]
default_ca = d
[d]
database = index.txt
crlnumber = crlnumber
certificate = staff-ca.crt
private_key = staff-ca.key
default_md = sha256
default_crl_days = 7
EOF
openssl ca -config ca.cnf -revoke bob.crt -batch 2>/dev/null
openssl ca -config ca.cnf -gencrl -out staff.crl -batch 2>/dev/null
[ -s staff.crl ] || { echo "FAIL  could not make a CRL"; exit 1; }

# ---------------------------------------------------------------- koru
cat > up.py <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"subject={self.headers.get('X-Client-Cert-Subject')}|fp={self.headers.get('X-Client-Cert-Fingerprint')}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
write_config() { # write_config <client_ca line for open.test>
cat > koru.toml <<TOML
[server]
listen_http = ["127.0.0.1:18182"]
listen_https = ["127.0.0.1:18446"]
event_log = "$work/events.jsonl"

[admin]
listen = "127.0.0.1:18493"
db = "$work/admin.db"
tls = "self-signed"
client_ca = "$work/staff-ca.crt"
client_crl = ["$work/staff.crl"]

[[site]]
hosts = ["staff.test"]
upstreams = ["http://127.0.0.1:19105"]
mode = "block"
tls = { cert = "$work/site.crt", key = "$work/site.key" }
client_ca = "$work/staff-ca.crt"
client_crl = ["$work/staff.crl"]

[[site]]
hosts = ["partner.test"]
upstreams = ["http://127.0.0.1:19105"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }
client_ca = "$work/other-ca.crt"

[[site]]
hosts = ["open.test"]
upstreams = ["http://127.0.0.1:19105"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }
$1
TOML
}
write_config ""
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c koru.toml > /dev/null || fail=1
python3 -I up.py 19105 2>/dev/null & up=$!
"$koru" run -c koru.toml > koru.log 2>&1 & waf=$!
for _ in $(seq 50); do curl -s -o /dev/null --cacert staff-ca.crt --resolve open.test:18446:127.0.0.1 https://open.test:18446/ && break; sleep 0.1; done

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
# get <host> [cert name] [curl args...]: status and body, or the curl error
get() {
    local host=$1 who=${2:-}; shift 2 2>/dev/null || shift 1
    local id=(); [ -n "$who" ] && id=(--cert "$who.crt" --key "$who.key")
    curl -s --max-time 5 --cacert staff-ca.crt --resolve "$host:18446:127.0.0.1" "${id[@]}" -w ' %{http_code}' "$@" "https://$host:18446/" 2>&1 || echo " curl-exit-$?"
}

check "open site: no certificate needed"      " 200" "$(get open.test)"
check "locked site: no certificate"           "client certificate required" "$(get staff.test)"
check "locked site: valid certificate"        "subject=CN=alice, O=Example" "$(get staff.test alice)"
check "locked site: fingerprint forwarded"    "fp=$(openssl x509 -in alice.crt -outform der | sha256sum | cut -c1-64)" "$(get staff.test alice)"
check "revoked: refused in the handshake"    "curl-exit" "$(get staff.test bob)"
check "partner site: its own authority"       "subject=CN=mallory, O=Example" "$(get partner.test mallory)"
check "one site's CA does not open another"   "client certificate not accepted" "$(get staff.test mallory)"
check "and the other way round"               "client certificate not accepted" "$(get partner.test alice)"
# A connection opened for open.test, reused for staff.test (as HTTP/2
# browsers do): 421, so the browser retries on a connection of its own.
check "reused connection: told to reconnect"  " 421" "$(curl -s -o /dev/null --max-time 5 --cacert staff-ca.crt --connect-to staff.test:18446:open.test:18446 --resolve open.test:18446:127.0.0.1 -H 'Host: staff.test' -w ' %{http_code}' https://open.test:18446/)"
check "unknown CA: refused in the handshake"  "curl-exit" "$(get open.test eve)"
check "forged identity header is dropped"     "subject=None" "$(get open.test '' -H 'X-Client-Cert-Subject: CN=boss')"
check "plain HTTP to a locked site"           "client certificate required" "$(curl -s -H 'Host: staff.test' http://127.0.0.1:18182/)"
check "attack by a certified client blocked"  " 403" "$(curl -s -o /dev/null --cacert staff-ca.crt --resolve staff.test:18446:127.0.0.1 --cert alice.crt --key alice.key -w ' %{http_code}' "https://staff.test:18446/?id=1%27%20or%20%271%27=%271")"
check "event names the certificate"           '"subject":"CN=alice, O=Example"' "$(grep 'attack detected' events.jsonl)"

admin() { curl -sk --max-time 5 "$@" https://127.0.0.1:18493/api/v1/auth/state 2>&1 || echo "curl-exit-$?"; }
check "admin: no certificate, no connection"  "curl-exit" "$(admin)"
check "admin: valid certificate"              '"setup_needed":false' "$(admin --cert alice.crt --key alice.key)"
check "admin: revoked certificate"            "curl-exit" "$(admin --cert bob.crt --key bob.key)"
check "admin: other authority"                "curl-exit" "$(admin --cert mallory.crt --key mallory.key)"
curl -sk -c jar --cert alice.crt --key alice.key -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"correct-horse-battery"}' https://127.0.0.1:18493/api/v1/auth/login > /dev/null
check "admin: sign-in audit names the device" "client certificate CN=alice, O=Example" \
    "$(curl -sk -b jar --cert alice.crt --key alice.key https://127.0.0.1:18493/api/v1/audit)"

# Every site locked: the handshake itself now needs a certificate.
write_config "client_ca = \"$work/staff-ca.crt\""
kill -HUP $waf; sleep 1
check "reload: all locked, no certificate"    "curl-exit" "$(get open.test)"
check "reload: all locked, valid certificate" " 200" "$(get open.test alice)"
# And open again.
write_config ""
kill -HUP $waf; sleep 1
check "reload: open again"                    " 200" "$(get open.test)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 koru.log; }
exit $fail
