#!/usr/bin/env bash
# End-to-end test of koru's own client certificate authority: create it,
# issue .p12 files (command line and admin API), connect with them, revoke
# them, and check the revocation takes effect.
#
# Needs: python3, curl, openssl (3.x), a release build with the admin
# interface (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"
cd "$work"

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}

# ---------------------------------------------------------------- command line
check "init"                         "client_ca = " "$("$koru" ca init staff --name 'Example staff' 2>&1)"
check "init refuses to overwrite"    "already holds" "$("$koru" ca init staff --name again 2>&1)"
check "key is private"               "600" "$(stat -c %a staff/ca.key)"
check "issue (modern)"               "serial" "$(KORU_P12_PASSWORD=correct-horse "$koru" ca issue staff alice --email alice@example.com -o alice.p12 2>&1)"
check "issue (legacy, generated pw)" "password" "$("$koru" ca issue staff bob --legacy --generate -o bob.p12 2>&1 | tee bob.out)"
bobpw=$(sed -n 's/^  password    //p' bob.out)
check "p12 is private"               "600" "$(stat -c %a alice.p12)"
openssl pkcs12 -in alice.p12 -passin pass:correct-horse -nokeys -clcerts -out alice.crt 2>/dev/null
openssl pkcs12 -in alice.p12 -passin pass:correct-horse -nocerts -nodes -out alice.key 2>/dev/null
openssl pkcs12 -in bob.p12 -passin "pass:$bobpw" -nokeys -clcerts -out bob.crt 2>/dev/null
openssl pkcs12 -in bob.p12 -passin "pass:$bobpw" -nocerts -nodes -out bob.key 2>/dev/null
check "openssl reads the modern p12" "CN=alice" "$(openssl x509 -in alice.crt -noout -subject 2>&1)"
check "openssl reads the legacy p12" "CN=bob" "$(openssl x509 -in bob.crt -noout -subject 2>&1)"
check "client certificate purpose"   "TLS Web Client Authentication" "$(openssl x509 -in alice.crt -noout -ext extendedKeyUsage 2>&1)"
check "e-mail in the certificate"    "email:alice@example.com" "$(openssl x509 -in alice.crt -noout -ext subjectAltName 2>&1)"
check "chains to the authority"      "OK" "$(openssl verify -CAfile staff/ca.crt alice.crt 2>&1)"
check "wrong password refused"       "error" "$(openssl pkcs12 -in alice.p12 -passin pass:nope -nokeys 2>&1 | tr 'A-Z' 'a-z')"
check "list"                         "valid" "$("$koru" ca list staff)"

# ---------------------------------------------------------------- koru
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=app.test" \
    -addext "subjectAltName=DNS:app.test" -keyout site.key -out site.crt 2>/dev/null
cat > up.py <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"subject={self.headers.get('X-Client-Cert-Subject')}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > koru.toml <<TOML
[server]
listen_http = ["127.0.0.1:18183"]
listen_https = ["127.0.0.1:18447"]

[admin]
listen = "127.0.0.1:18494"
db = "$work/admin/admin.db"

[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19106"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }
client_ca = "$work/staff/ca.crt"
client_crl = ["$work/staff/crl.pem"]
TOML
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c koru.toml > /dev/null || fail=1
python3 -I up.py 19106 2>/dev/null & up=$!
"$koru" run -c koru.toml > koru.log 2>&1 & waf=$!
get() { curl -s --max-time 5 --cacert site.crt --resolve app.test:18447:127.0.0.1 --cert "$1.crt" --key "$1.key" https://app.test:18447/ 2>&1 || echo "curl-exit-$?"; }
for _ in $(seq 50); do get alice | grep -q subject && break; sleep 0.1; done

check "alice gets in"                "subject=CN=alice, O=Example staff" "$(get alice)"
check "bob gets in"                  "subject=CN=bob" "$(get bob)"
serial=$("$koru" ca list staff | awk '$NF=="bob" {print $2}')
check "revoke (command line)"        "revoked bob" "$("$koru" ca revoke staff "$serial" 2>&1)"
kill -HUP $waf; sleep 1
check "bob is refused after reload"  "curl-exit" "$(get bob)"
check "alice still gets in"          "subject=CN=alice" "$(get alice)"

# ---------------------------------------------------------------- admin API
api=http://127.0.0.1:18494/api/v1
post() { curl -s -b jar -c jar -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' "$api$1" -d "$2"; }
post /auth/login '{"username":"admin","password":"correct-horse-battery"}' > /dev/null
check "api: lists the authority"     '"used_by":["app.test"]' "$(curl -s -b jar "$api/ca")"
check "api: CRL in use"              '"missing_crl":[]' "$(curl -s -b jar "$api/ca")"
dir=$(curl -s -b jar "$api/ca" | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["dir"])')
check "api: unknown directory"       "does not manage" "$(post /ca/issue '{"dir":"/etc","name":"x"}')"
post /ca/issue "{\"dir\":\"$dir\",\"name\":\"carol\",\"days\":30}" > carol.json
python3 - <<'PY'
import json, base64
r = json.load(open("carol.json"))
open("carol.p12", "wb").write(base64.b64decode(r["p12"]))
open("carol.pw", "w").write(r["password"])
PY
openssl pkcs12 -in carol.p12 -passin "file:carol.pw" -nokeys -clcerts -out carol.crt 2>/dev/null
openssl pkcs12 -in carol.p12 -passin "file:carol.pw" -nocerts -nodes -out carol.key 2>/dev/null
check "api: issued .p12 works"       "subject=CN=carol" "$(get carol)"
carol=$(python3 -c 'import json; print(json.load(open("carol.json"))["record"]["serial"])')
check "api: revoke applies at once"  '"ok":true' "$(post /ca/revoke "{\"dir\":\"$dir\",\"serial\":\"$carol\"}")"
check "api: carol refused, no SIGHUP" "curl-exit" "$(get carol)"
check "api: audit trail"             '"action":"certificate revoked"' "$(curl -s -b jar "$api/audit")"
check "api: new authority"           '"name":"Partners"' "$(post /ca '{"name":"Partners"}')"
[ -f admin/ca/partners/ca.crt ] && echo "ok    api: created next to the database" || { echo "FAIL  api: authority directory"; fail=1; }
partners=$(cd admin/ca/partners && pwd -P)
check "api: delete needs the name typed" 'type the authority' "$(post /ca/delete "{\"dir\":\"$partners\",\"confirm\":\"partners\"}")"
check "api: an authority in use stays" 'still used by app.test' "$(post /ca/delete "{\"dir\":\"$dir\",\"confirm\":\"Example staff\"}")"
post /ca/delete "{\"dir\":\"$partners\",\"confirm\":\"Partners\"}" > /dev/null
[ ! -e admin/ca/partners ] && echo "ok    api: authority deleted" || { echo "FAIL  api: authority still there"; fail=1; }
check "api: gone from the list"       'gone' "$(curl -s -b jar "$api/ca" | grep -q '"name":"Partners"' || echo gone)"
check "api: deletion audited"         '"action":"authority deleted"' "$(curl -s -b jar "$api/audit")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 koru.log; }
exit $fail
