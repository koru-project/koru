#!/usr/bin/env bash
# End-to-end test of `capture`: events about requests the engine found
# something in carry the whole request (headers with credentials masked,
# the body as inspected) to the event log and the admin interface, and
# not to syslog; other events and other sites carry none.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# The upstream: says how many body bytes reached it.
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self, text):
        b = text.encode(); self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.answer('ok\n')
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); self.rfile.read(n); self.answer(f'got {n}\n')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/recv.py" <<'PY'
import sys, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    with open(sys.argv[2], 'a') as f: f.write(s.recv(65535).decode() + "\n")
PY
python3 -I "$work/up.py" 19942 2>/dev/null & pids="$pids $!"
python3 -I "$work/recv.py" 19943 "$work/syslog.log" & pids="$pids $!"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18941"]
event_log = "$work/events.jsonl"

[server.syslog]
address = "udp://127.0.0.1:19943"

[admin]
listen = "127.0.0.1:18949"
db = "$work/admin.db"
max_captured = 3

[[site]]
hosts = ["kept.test"]
upstreams = ["http://127.0.0.1:19942"]
mode = "block"
capture = "detected"
body_inspect_limit = 2048

[[site]]
hosts = ["plain.test"]
upstreams = ["http://127.0.0.1:19942"]
mode = "block"

[[site]]
hosts = ["table.test"]
upstreams = ["http://127.0.0.1:19942"]
mode = "detect"

[site.capture]
body = 16
mask = ["X-Api-Key"]

[[site]]
hosts = ["private.test"]
upstreams = ["http://127.0.0.1:19942"]
mode = "block"
capture = "detected"
log_query = false
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 600)"; fail=1;; esac
}
refute() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2* in: $(printf '%s' "$3" | head -c 600)"; fail=1;; *) echo "ok    $1";; esac
}
# The event in the log about the request that answered with this event id.
event() { for _ in $(seq 30); do grep -h "\"event_id\":\"$1\"" "$work/events.jsonl" 2>/dev/null && return; sleep 0.1; done; }
# Send a request; print the event id koru answered with.
send() { curl -s --max-time 5 "$@" | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("event_id",""))
except Exception: print("")'; }
py() { python3 -c "import sys,json; e=json.loads(sys.stdin.read()); $1"; }

# Refused configurations.
for bad in 'capture = "always"' $'[site.capture]\nmask = ["bad header"]' $'[site.capture]\nbody = "lots"'; do
    printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x.test"]\nupstreams = ["http://127.0.0.1:2"]\n%s\n' "$bad" > "$work/bad.toml"
    check "refused: ${bad//$'\n'/ }" "capture" "$("$koru" check -c "$work/bad.toml" 2>&1)"
done

KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null || fail=1
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & pids="$pids $!"
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:18941/" && break; sleep 0.1; done
url=http://127.0.0.1:18941

# A GET with the attack in the query, credentials in headers, one cookie
# carrying an attack.
id=$(send -H 'Host: kept.test' -H 'Authorization: Bearer s3cret-token' -H 'User-Agent: capture-test/1' -H "Cookie: sid=abc123; pref=1' or '1'='1" -H 'Accept: application/json' "$url/search?q=1%27%20or%20%271%27=%271&page=2")
e=$(event "$id")
check  "get: event has the request"        '"request":{' "$e"
check  "get: method, target, version"      "GET /search?q=1%27%20or%20%271%27=%271&page=2 HTTP/1.1" "$(py 'r=e["request"]; print(r["method"], r["target"], r["version"])' <<< "$e")"
check  "get: every header"                 "accept,authorization,cookie,host,user-agent" "$(py 'print(",".join(sorted(h[0] for h in e["request"]["headers"])))' <<< "$e")"
check  "get: authorization masked"         '["authorization", "[masked]"]' "$(py 'print(json.dumps([h for h in e["request"]["headers"] if h[0]=="authorization"][0]))' <<< "$e")"
refute "get: the token is nowhere"         "s3cret-token" "$e"
check  "get: cookie masked, found one kept" "sid=[masked]; pref=1' or '1'='1" "$(py 'print([h for h in e["request"]["headers"] if h[0]=="cookie"][0][1])' <<< "$e")"
refute "get: the session id is nowhere"    "abc123" "$e"
check  "get: no body"                      "0 None" "$(py 'r=e["request"]; print(r["body_length"], r.get("body"))' <<< "$e")"

# A POST with the attack in a form field.
id=$(send -H 'Host: kept.test' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw "user=admin&comment=<script>alert(document.cookie)</script>" "$url/post")
e=$(event "$id")
check  "post: body kept as sent"           "text False 58|user=admin&comment=<script>alert(document.cookie)</script>" "$(py 'r=e["request"]; print(r["body_encoding"], r["body_truncated"], r["body_length"], end="|"); print(r["body"])' <<< "$e")"

# A body larger than what is inspected: what was held is kept, and its length.
python3 -c "import sys; sys.stdout.write('a=<script>alert(1)</script>&pad=' + 'x' * 10000)" > "$work/big"
# Refused once part of the body is in, without koru's own answer: found by its path.
curl -s -o /dev/null -H 'Host: kept.test' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$work/big" "$url/big"
e=$(for _ in $(seq 30); do grep -h '"target":"/big"' "$work/events.jsonl" && break; sleep 0.1; done | tail -1)
check  "streamed: the inspected part kept" "2048 True 10032" "$(py 'r=e["request"]; print(len(r["body"]), r["body_truncated"], r["body_length"])' <<< "$e")"

# Bytes that are not text.
printf 'x=<script>alert(1)</script>\xff\xfe\x00' > "$work/bin"
id=$(send -H 'Host: kept.test' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$work/bin" "$url/bin")
e=$(event "$id")
check  "binary: kept as base64"            "base64 True" "$(py 'import base64; r=e["request"]; print(r["body_encoding"], base64.b64decode(r["body"]).endswith(bytes([0xff, 0xfe, 0])))' <<< "$e")"

# A site without capture: findings only.
id=$(send -H 'Host: plain.test' "$url/?q=1%27%20or%20%271%27=%271")
e=$(event "$id")
check  "no capture: an event"              '"action":"block"' "$e"
refute "no capture: no request"            '"request"' "$e"

# A table: a short body, its own masks. In detect mode the request goes
# on whole.
check  "detect: the upstream gets it all"  "got 58" "$(curl -s -H 'Host: table.test' -H 'X-Api-Key: key-123' -H 'Authorization: Basic YTpi' --data-raw "user=admin&comment=<script>alert(document.cookie)</script>" "$url/post")"
e=$(for _ in $(seq 30); do grep -h '"site":"table.test"' "$work/events.jsonl" && break; sleep 0.1; done | tail -1)
check  "table: 16 bytes of the body"       "user=admin&comme True" "$(py 'r=e["request"]; print(r["body"], r["body_truncated"])' <<< "$e")"
check  "table: its mask applies"           "[masked] Basic YTpi" "$(py 'h=dict(e["request"]["headers"]); print(h["x-api-key"], h["authorization"])' <<< "$e")"

# A site that keeps queries out of its logs keeps them out of the request too.
id=$(send -H 'Host: private.test' -H 'Referer: https://private.test/account?token=abc' "$url/find?q=1%27%20or%20%271%27=%271&email=someone@example.com")
e=$(event "$id")
check  "private: query left out"           "/find?[redacted]" "$(py 'print(e["request"]["target"])' <<< "$e")"
check  "private: referer cut"              "https://private.test/account" "$(py 'print(dict(e["request"]["headers"])["referer"])' <<< "$e")"
refute "private: the address is nowhere"   "someone@example.com" "$e"
refute "private: the referer query too"    "token=abc" "$e"

# A request with nothing found: no event at all.
before=$(wc -l < "$work/events.jsonl")
curl -s -o /dev/null -H 'Host: kept.test' "$url/hello"
sleep 0.3
check  "clean request: no event"           "$before" "$(wc -l < "$work/events.jsonl")"

# Syslog: the event goes without the request, marked.
sleep 0.5
s=$(grep -h "$id" "$work/syslog.log")
check  "syslog: the event is sent"         "$id" "$s"
check  "syslog: marked as captured"        '"request_captured":true' "$s"
refute "syslog: without the request"       '"request":{' "$s"

# The admin interface: flagged in the list, given with the event.
api=http://127.0.0.1:18949/api/v1
jar="$work/jar"
curl -s -c "$jar" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login" > /dev/null
for _ in $(seq 30); do curl -s -b "$jar" "$api/events?site=private.test" | grep -q "$id" && break; sleep 0.2; done
l=$(curl -s -b "$jar" "$api/events?site=private.test")
check  "admin: listed as captured"         '"captured":true' "$l"
refute "admin: the list has no requests"   '"request":{' "$l"
check  "admin: the event has the request"  '"target":"/find?[redacted]"' "$(curl -s -b "$jar" "$api/events/$id")"
l=$(curl -s -b "$jar" "$api/events?site=plain.test")
check  "admin: others not captured"        '"captured":false' "$l"
check  "admin: only the newest 3 kept"     "3 of 6" "$(curl -s -b "$jar" "$api/events?limit=200" | python3 -c 'import sys,json; ev=[e for e in json.load(sys.stdin)["events"] if e["site"]!="plain.test"]; print(sum(e["captured"] for e in ev), "of", len(ev))')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
