#!/usr/bin/env bash
# End-to-end test of wildcard certificates over the DNS-01 challenge,
# against Pebble (Let's Encrypt's test authority) in Docker, with a
# stand-in for the Cloudflare API that publishes the TXT records in
# Pebble's test DNS server.
#
# koru has no HTTP listener here at all: nothing is proved over HTTP.
#
# Needs: docker, python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cleanup() {
    kill $up $api $waf 2>/dev/null
    docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
    rm -rf "$work"
}
trap cleanup EXIT
fail=0

docker rm -f koru-pebble koru-challtestsrv >/dev/null 2>&1
docker run -d --rm --name koru-challtestsrv --network=host ghcr.io/letsencrypt/pebble-challtestsrv:latest \
    -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver ":8053" -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management ":8055" >/dev/null || exit 1
docker run -d --rm --name koru-pebble --network=host -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver 127.0.0.1:8053 >/dev/null || exit 1
for i in 1 2 3 4 5 6 7 8 9 10; do
    docker cp koru-pebble:/test/certs/pebble.minica.pem "$work/pebble-root.pem" 2>/dev/null && break
    sleep 1
done
for i in $(seq 1 30); do
    curl -s --cacert "$work/pebble-root.pem" https://localhost:14000/dir >/dev/null && break
    sleep 1
done

# A stand-in for the Cloudflare API: zones, and TXT records that it puts
# into (and takes out of) the test DNS server. It only knows the zone
# `wild.test`, and refuses a wrong token.
cat > "$work/cloudflare.py" <<'PY'
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log, records = sys.argv[2], {}
def dns(action, body):
    req = urllib.request.Request(f"http://127.0.0.1:8055/{action}", data=json.dumps(body).encode(), method='POST')
    urllib.request.urlopen(req, timeout=5).read()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, status, success, result=None, errors=()):
        body = json.dumps({"success": success, "errors": [{"message": e} for e in errors], "result": result}).encode()
        self.send_response(status); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def handle_call(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        with open(log, 'a') as f: f.write(f"{self.command} {self.path} {json.dumps(body) if body else ''}\n")
        if self.headers.get('Authorization') != 'Bearer test-token':
            return self.reply(403, False, errors=["Invalid access token"])
        path = self.path[len('/client/v4'):]
        if self.command == 'GET' and path.startswith('/zones?name='):
            return self.reply(200, True, [{"id": "zone1", "name": "wild.test"}] if path.endswith('=wild.test') else [])
        if self.command == 'POST' and path == '/zones/zone1/dns_records':
            rid = f"rec{len(records) + 1}"
            records[rid] = body
            dns('set-txt', {"host": body["name"] + ".", "value": body["content"]})
            return self.reply(200, True, {"id": rid})
        if self.command == 'DELETE' and path.startswith('/zones/zone1/dns_records/'):
            rec = records.pop(path.rsplit('/', 1)[1], None)
            if rec: dns('clear-txt', {"host": rec["name"] + "."})
            return self.reply(200, True, {"id": path.rsplit('/', 1)[1]})
        self.reply(404, False, errors=["no such route"])
    do_GET = do_POST = do_DELETE = handle_call
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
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
printf 'test-token\n' > "$work/token"
config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_https = ["127.0.0.1:18446"]
event_log = "$work/events.jsonl"

[server.acme]
dir = "$work/acme"
directory = "https://localhost:14000/dir"
root_cert = "$work/pebble-root.pem"
dns = "cloudflare"
cloudflare_api = "http://127.0.0.1:19241/client/v4"
cloudflare_token_file = "$work/token"
dns_resolvers = ["127.0.0.1:8053"]

# One certificate for every name under wild.test.
[[server.acme.certificate]]
hosts = ["*.wild.test", "wild.test"]
# The same certificate as files for a mail server or a TURN relay.
export = { dir = "$work/export", mode = "0640" }

[[site]]
hosts = ["sonarr.wild.test"]
upstreams = ["http://127.0.0.1:19005"]
mode = "block"

[[site]]
hosts = ["radarr.wild.test"]
upstreams = ["http://127.0.0.1:19005"]
$1
TOML
}
config ""

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
crt="$work/acme/certs/_.wild.test.crt"
# What another ACME client left there serves until koru has its own.
mkdir -p "$work/export"; echo "certbot chain" > "$work/export/fullchain.pem"; echo "certbot key" > "$work/export/privkey.pem"
python3 -I "$work/up.py" 19005 2>/dev/null & up=$!
python3 -I "$work/cloudflare.py" 19241 "$work/api.log" 2>/dev/null & api=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
sleep 1
before_issue=$(cat "$work/export/fullchain.pem")
for i in $(seq 1 90); do [ -s "$crt" ] && break; sleep 1; done
sleep 1
resolve="--resolve sonarr.wild.test:18446:127.0.0.1 --resolve radarr.wild.test:18446:127.0.0.1"

check "wildcard certificate was issued"  "BEGIN CERTIFICATE" "$(head -1 "$crt" 2>/dev/null)"
names=$(openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | tr -d '\n')
check "covers the wildcard"              "DNS:*.wild.test" "$names"
check "covers the bare domain"           "DNS:wild.test" "$names"
check "from the authority"               "Pebble" "$(openssl x509 -in "$crt" -noout -issuer 2>/dev/null)"
check "key is private"                   "600" "$(stat -c %a "$work/acme/certs/_.wild.test.key" 2>/dev/null)"
check "the zone was found by its name"   "GET /client/v4/zones?name=wild.test" "$(cat "$work/api.log")"
check "TXT records were published"       '"name": "_acme-challenge.wild.test", "ttl": 60, "type": "TXT"' "$(cat "$work/api.log")"
check "one per authorization"            "2" "$(grep -c '^POST' "$work/api.log")"
check "and removed afterwards"           "2" "$(grep -c '^DELETE' "$work/api.log")"
for host in sonarr radarr; do
    served=$(echo | openssl s_client -connect 127.0.0.1:18446 -servername $host.wild.test 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | tr -d '\n')
    check "$host: served with the wildcard" "DNS:*.wild.test" "$served"
    check "$host: request works"          "app host=$host.wild.test" "$(curl -s --cacert "$work/acme/certs/_.wild.test.crt" -k $resolve https://$host.wild.test:18446/)"
done
check "inspection still applies"         "403" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve "https://sonarr.wild.test:18446/?id=1%27%20or%20%271%27=%271")"

# The certificate as files for other services.
check "export: the old files stayed until then" "certbot chain" "$before_issue"
check "export: the chain, as the store has it"  "same" "$(cmp -s "$crt" "$work/export/fullchain.pem" && echo same)"
check "export: and its key"                     "same" "$(cmp -s "$work/acme/certs/_.wild.test.key" "$work/export/privkey.pem" && echo same)"
check "export: with the mode asked for"         "640 640" "$(stat -c %a "$work/export/privkey.pem" "$work/export/fullchain.pem" | tr '\n' ' ')"
check "export: nothing else in the directory"   "fullchain.pem privkey.pem" "$(ls -A "$work/export" | tr '\n' ' ')"
check "export: said in the log"                 "copied to $work/export" "$(cat "$work/koru.log")"
check "event: issued, and where it was copied"  "copied to $work/export" "$(grep '"action":"tls-issued"' "$work/events.jsonl" 2>/dev/null)"

# A restart reuses the stored certificate.
rm "$work/export/privkey.pem"
calls=$(wc -l < "$work/api.log")
kill $waf; wait $waf 2>/dev/null
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru2.log" 2>&1 & waf=$!
sleep 3
check "restart orders nothing"           "$calls" "$(wc -l < "$work/api.log")"
check "restart serves it at once"        "200" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve https://radarr.wild.test:18446/)"
check "export: a missing copy is put back" "same" "$(cmp -s "$work/acme/certs/_.wild.test.key" "$work/export/privkey.pem" && echo same)"

# A wrong token: reported with the provider's own words, and the site
# keeps the certificate it has.
kill $waf; wait $waf 2>/dev/null
printf 'wrong-token\n' > "$work/token"
# And a copy that cannot be written.
rm "$work/export/privkey.pem"; chmod 555 "$work/export"
config '
[[site]]
hosts = ["*.other.test"]
upstreams = ["http://127.0.0.1:19005"]
tls = "acme"'
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru3.log" 2>&1 & waf=$!
for i in $(seq 1 20); do grep -q 'Invalid access token' "$work/koru3.log" && break; sleep 1; done
check "a refused token is reported"      "Cloudflare API: status 403: Invalid access token" "$(grep -m1 'Invalid access token' "$work/koru3.log")"
check "existing certificate still served" "200" "$(curl -sk -o /dev/null -w '%{http_code}' $resolve https://sonarr.wild.test:18446/)"
check "event: the failed order"          "Invalid access token" "$(grep '"action":"tls-failed"' "$work/events.jsonl")"
check "event: … with the names"          '"host":"*.other.test"' "$(grep 'Invalid access token' "$work/events.jsonl")"
check "event: the copy that failed"      "not copied to $work/export" "$(grep '"action":"tls-failed"' "$work/events.jsonl")"
check "event: … only once"               "1" "$(grep -c 'not copied to' "$work/events.jsonl")"
chmod 755 "$work/export"

# The two generic providers, each for a wildcard of its own, with nothing
# of Cloudflare's. A command of yours (as lego's exec provider calls it):
kill $waf; wait $waf 2>/dev/null
cat > "$work/hook.sh" <<SH
#!/bin/sh
# \$1 present|cleanup, \$2 the record's full name, \$3 its value.
echo "\$1 \$2" >> "$work/hook.log"
case "\$1" in
  present) curl -s -X POST -d "{\\"host\\":\\"\$2\\",\\"value\\":\\"\$3\\"}" http://127.0.0.1:8055/set-txt >/dev/null ;;
  cleanup) curl -s -X POST -d "{\\"host\\":\\"\$2\\"}" http://127.0.0.1:8055/clear-txt >/dev/null ;;
esac
SH
chmod +x "$work/hook.sh"
other() {
cat > "$work/other.toml" <<TOML
[server]
listen_https = ["127.0.0.1:18446"]

[server.acme]
dir = "$work/acme-$1"
directory = "https://localhost:14000/dir"
root_cert = "$work/pebble-root.pem"
dns_resolvers = ["127.0.0.1:8053"]
$2

[[server.acme.certificate]]
hosts = ["*.$1.test"]

[[site]]
hosts = ["app.$1.test"]
upstreams = ["http://127.0.0.1:19005"]
TOML
"$root/target/release/koru" run -c "$work/other.toml" > "$work/koru-$1.log" 2>&1 & waf=$!
for i in $(seq 1 90); do [ -s "$work/acme-$1/certs/_.$1.test.crt" ] && break; sleep 1; done
sleep 1
}
other exec "dns = \"exec\"
dns_exec = [\"$work/hook.sh\"]"
check "exec: a wildcard certificate"     "DNS:*.exec.test" "$(openssl x509 -in "$work/acme-exec/certs/_.exec.test.crt" -noout -ext subjectAltName 2>/dev/null | tr -d '\n')"
check "exec: told to publish the record" "present _acme-challenge.exec.test." "$(cat "$work/hook.log" 2>/dev/null)"
check "exec: … and to remove it"         "cleanup _acme-challenge.exec.test." "$(cat "$work/hook.log" 2>/dev/null)"
check "exec: served"                     "app host=app.exec.test" "$(curl -sk --resolve app.exec.test:18446:127.0.0.1 https://app.exec.test:18446/)"

# An endpoint of yours (as lego's httpreq provider calls it), with basic auth.
kill $waf; wait $waf 2>/dev/null
cat > "$work/httpreq.py" <<'PY'
import base64, json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log = sys.argv[2]
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)))
        ok = self.headers.get('Authorization') == 'Basic ' + base64.b64encode(b'koru:s3cret').decode()
        with open(log, 'a') as f: f.write(f"{self.path} {body['fqdn']} auth={ok}\n")
        if ok:
            action, payload = ('set-txt', {"host": body["fqdn"], "value": body["value"]}) if self.path == '/present' else ('clear-txt', {"host": body["fqdn"]})
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:8055/{action}", data=json.dumps(payload).encode(), method='POST'), timeout=5).read()
        self.send_response(200 if ok else 401); self.send_header('Content-Length', '0'); self.end_headers()
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
python3 -I "$work/httpreq.py" 19242 "$work/httpreq.log" 2>/dev/null & hr=$!
printf 'koru:s3cret\n' > "$work/httpreq-auth"
other httpreq "dns = \"httpreq\"
dns_httpreq = \"http://127.0.0.1:19242\"
dns_httpreq_auth_file = \"$work/httpreq-auth\""
check "httpreq: a wildcard certificate"  "DNS:*.httpreq.test" "$(openssl x509 -in "$work/acme-httpreq/certs/_.httpreq.test.crt" -noout -ext subjectAltName 2>/dev/null | tr -d '\n')"
check "httpreq: asked to publish, with its password" "/present _acme-challenge.httpreq.test. auth=True" "$(cat "$work/httpreq.log" 2>/dev/null)"
check "httpreq: … and to remove"         "/cleanup _acme-challenge.httpreq.test. auth=True" "$(cat "$work/httpreq.log" 2>/dev/null)"
kill $hr 2>/dev/null

[ $fail = 0 ] && echo "all passed" || { echo "--- api"; tail -8 "$work/api.log"; echo "--- koru log"; grep -i "acme\|error" "$work"/koru*.log | tail -12 | cut -c1-320; echo "--- pebble"; docker logs koru-pebble 2>&1 | tail -6 | cut -c1-300; }
exit $fail
