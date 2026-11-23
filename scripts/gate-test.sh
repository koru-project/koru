#!/usr/bin/env bash
# End-to-end test of forward authentication, HTTPS upstreams with a
# self-signed certificate, and streamed responses.
#
# Needs: python3, curl, openssl, a release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $auth $app $tls $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# The authentication service: a session cookie gets through, anyone else
# is sent to sign in. It notes what it was asked.
cat > "$work/auth.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log = sys.argv[2]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, status, body, headers=()):
        self.send_response(status)
        for k, v in headers: self.send_header(k, v)
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        h = self.headers
        if not self.path.startswith('/gate/check'):
            return self.reply(200, f"account path={self.path} remote-user={h.get('Remote-User')}\n".encode())
        with open(log, 'a') as f:
            f.write(f"check method={h.get('X-Forwarded-Method')} proto={h.get('X-Forwarded-Proto')} host={h.get('X-Forwarded-Host')} uri={h.get('X-Forwarded-Uri')} for={h.get('X-Forwarded-For')} remote-user={h.get('Remote-User')} length={h.get('Content-Length')}\n")
        if 'session=ok' in (h.get('Cookie') or ''):
            return self.reply(200, b'', [('Remote-User', 'alice'), ('Remote-Groups', 'admins'), ('Remote-Groups', 'media'), ('X-Internal', 'not copied')])
        back = f"{h.get('X-Forwarded-Proto')}://{h.get('X-Forwarded-Host')}{h.get('X-Forwarded-Uri')}"
        self.reply(302, b'sign in first\n', [('Location', f"https://account.test/login?rd={back}"), ('Set-Cookie', 'gate=seen; Path=/')])
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
# The application: says who the proxy told it the user is. /events streams.
cat > "$work/app.py" <<'PY'
import ssl, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _do(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n: self.rfile.read(n)
        if self.path.startswith('/events'):
            self.send_response(200); self.send_header('Content-Type', 'text/event-stream'); self.send_header('Transfer-Encoding', 'chunked'); self.end_headers()
            for i in range(1, 6):
                data = f"data: token {i}\n\n".encode()
                self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n"); self.wfile.flush(); time.sleep(0.4)
            self.wfile.write(b"0\r\n\r\n"); return
        body = f"app path={self.path} user={self.headers.get('Remote-User')} groups={self.headers.get_all('Remote-Groups')} internal={self.headers.get('X-Internal')} host={self.headers.get('Host')}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = _do
    def log_message(self, *a): pass
server = ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
if len(sys.argv) > 2:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[2], sys.argv[3])
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=omada" -keyout "$work/self.key" -out "$work/self.crt" 2>/dev/null

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18188"]
trusted_proxies = ["127.0.0.1"]
event_log = "$work/events.jsonl"

[[site]]
hosts = ["gated.test"]
upstreams = ["http://127.0.0.1:19232"]
mode = "block"

[site.forward_auth]
url = "http://127.0.0.1:19231/gate/check"
copy_headers = ["Remote-User", "Remote-Groups", "Remote-Email"]

# The sign-in callback goes to the service itself, ungated.
[[site.route]]
path = "/.kutup-gate/*"
upstreams = ["http://127.0.0.1:19231"]
forward_auth = false

[[site]]
hosts = ["nogate.test"]
upstreams = ["http://127.0.0.1:19232"]

[[site]]
hosts = ["authdown.test"]
upstreams = ["http://127.0.0.1:19232"]
[site.forward_auth]
url = "http://127.0.0.1:19239/gate/check"
timeout_secs = 1

[[site]]
hosts = ["omada.test"]
upstreams = ["https://127.0.0.1:19233"]
upstream_tls_verify = false
[site.request_headers]
Host = "omada.internal"

[[site]]
hosts = ["strict.test"]
upstreams = ["https://127.0.0.1:19233"]

[[site]]
hosts = ["stream.test"]
upstreams = ["http://127.0.0.1:19232"]
mode = "block"

[[site]]
hosts = ["squeezed.test"]
upstreams = ["http://127.0.0.1:19232"]
mode = "block"
compress = true
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
url=http://127.0.0.1:18188
get() { local host=$1; shift; curl -s --max-time 8 -H "Host: $host" "$@"; }
code() { local host=$1; shift; curl -s -o /dev/null -w '%{http_code}' --max-time 8 -H "Host: $host" "$@"; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
python3 -I "$work/auth.py" 19231 "$work/auth.log" 2>/dev/null & auth=$!
python3 -I "$work/app.py" 19232 2>/dev/null & app=$!
python3 -I "$work/app.py" 19233 "$work/self.crt" "$work/self.key" 2>/dev/null & tls=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do get nogate.test "$url/" | grep -q app && break; sleep 0.1; done

# Forward authentication.
check  "no session: the service's answer"  "302" "$(code gated.test "$url/series?page=2")"
head=$(get gated.test -D - "$url/series?page=2" | tr -d '\r')
check  "… its redirect, with the way back" "ocation: https://account.test/login?rd=http://gated.test/series?page=2" "$head"
check  "… its cookie"                      "Set-Cookie: gate=seen; Path=/" "$head"
check  "… its body"                        "sign in first" "$head"
check  "session: served"                   "app path=/series?page=2 user=alice" "$(get gated.test -b 'session=ok' "$url/series?page=2")"
check  "copied headers, every value"       "groups=['admins', 'media']" "$(get gated.test -b 'session=ok' "$url/")"
check  "other headers are not copied"      "internal=None" "$(get gated.test -b 'session=ok' "$url/")"
check  "forged identity is replaced"       "user=alice" "$(get gated.test -b 'session=ok' -H 'Remote-User: root' "$url/")"
check  "forged identity, no session"       "302" "$(code gated.test -H 'Remote-User: root' "$url/")"
lacks  "the service is not shown forgeries" "remote-user=root" "$(cat "$work/auth.log")"
get gated.test -b 'session=ok' -H 'X-Forwarded-For: 198.51.100.7' -d 'a=bcd' "$url/api/add" > /dev/null
check  "the service sees the request"      "check method=POST proto=http host=gated.test uri=/api/add for=198.51.100.7 remote-user=None length=None" "$(tail -1 "$work/auth.log")"
check  "POST with a body, through the gate" "app path=/api/add user=alice" "$(get gated.test -b 'session=ok' -d 'a=bcd' "$url/api/add")"
asked=$(wc -l < "$work/auth.log")
check  "attacks are blocked"               "403" "$(code gated.test -b 'session=ok' "$url/?id=1%27%20or%20%271%27=%271")"
check  "… before the service is asked"     "$asked" "$(wc -l < "$work/auth.log")"
check  "ungated route reaches the service" "account path=/.kutup-gate/callback?code=1" "$(get gated.test "$url/.kutup-gate/callback?code=1")"
check  "… without a check"                 "$asked" "$(wc -l < "$work/auth.log")"
check  "… and cannot be handed an identity" "remote-user=None" "$(get gated.test -H 'Remote-User: root' "$url/.kutup-gate/callback")"
check  "sites without a gate pass headers on" "user=bob" "$(get nogate.test -H 'Remote-User: bob' "$url/")"
check  "service down: refused"             "502" "$(code authdown.test "$url/")"
check  "… and said so"                     "authentication service unavailable" "$(get authdown.test "$url/")"
check  "… and logged"                      "authdown.test: the authentication service could not be asked" "$(cat "$work/koru.log")"
ok=0; for _ in $(seq 20); do [ "$(code gated.test -b 'session=ok' "$url/")" = 200 ] && ok=$((ok+1)); done
check  "twenty requests in a row"          "20" "$ok"

# HTTPS upstream with a self-signed certificate.
check  "self-signed upstream, not verified" "app path=/login" "$(get omada.test "$url/login")"
check  "… with the Host it expects"        "host=omada.internal" "$(get omada.test "$url/login")"
check  "verified by default: refused"      "502" "$(code strict.test "$url/login")"

# Streaming: the first token must arrive long before the last (2 s).
first() { get "$1" -N --max-time 0.9 "${@:2}" "$url/events" 2>/dev/null; }
check  "stream: first token at once"       "data: token 1" "$(first stream.test)"
lacks  "stream: … and not the last"        "token 5" "$(first stream.test)"
check  "stream: all of it"                 "data: token 5" "$(get stream.test -N "$url/events")"
check  "compressing site: still streams"   "data: token 1" "$(first squeezed.test --compressed)"
lacks  "compressing site: … not the last"  "token 5" "$(first squeezed.test --compressed)"
check  "compressing site: all of it"       "data: token 5" "$(get squeezed.test --compressed "$url/events")"
lacks  "compressing site: streams stay as they are" "ontent-encoding" "$(get squeezed.test --compressed -D - -o /dev/null "$url/events")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
