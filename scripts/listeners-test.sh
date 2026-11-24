#!/usr/bin/env bash
# End-to-end test of listeners that follow the configuration: a reload
# (SIGHUP) adds, removes and moves HTTP, HTTPS, [[tcp]] and [[udp]] ports
# without a restart. A request in flight on a removed listener finishes; a
# port in use refuses the whole reload and nothing changes.
#
# Needs: python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $echo $uecho $holder $waf 2>/dev/null; rm -rf "$work"' EXIT
up= echo= uecho= holder= waf=
fail=0
koru="$root/target/release/koru"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=site" \
    -addext "subjectAltName=DNS:web.test" -keyout "$work/site.key" -out "$work/site.crt" 2>/dev/null

cat > "$work/up.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if 'slow' in self.path: time.sleep(2.5)
        body = f"app path={self.path}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/echo.py" <<'PY'
import socket, sys, threading
kind, port = sys.argv[1], int(sys.argv[2])
if kind == 'udp':
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
    while True:
        d, a = s.recvfrom(65535); s.sendto(b'echo:' + d, a)
def serve(c):
    while True:
        d = c.recv(4096)
        if not d: break
        c.sendall(b'echo:' + d)
    c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(16)
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
cat > "$work/c.py" <<'PY'
import socket, sys
kind, port = sys.argv[1], int(sys.argv[2])
try:
    if kind == 'udp':
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b'hi', ('127.0.0.1', port)); print(s.recv(100).decode())
    else:
        s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall(b'hi'); print(s.recv(100).decode() or 'closed')
except socket.timeout: print('timeout')
except OSError: print('refused')
PY

# The configuration, from its parts: $1 the [server] listeners, $2 the rest.
config() {
cat > "$work/koru.toml" <<TOML
[server]
$1

[[site]]
hosts = ["web.test"]
upstreams = ["http://127.0.0.1:19801"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }
$2
TOML
}
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
http() { curl -s --max-time 6 -o /dev/null -w '%{http_code}' -H 'Host: web.test' "http://127.0.0.1:$1/${2:-}"; }
https() { curl -s --max-time 6 -o /dev/null -w '%{http_code}' --cacert "$work/site.crt" --resolve "web.test:$1:127.0.0.1" "https://web.test:$1/"; }
reload() { kill -HUP $waf; sleep 0.8; }

python3 -I "$work/up.py" 19801 2>/dev/null & up=$!
python3 -I "$work/echo.py" tcp 19802 2>/dev/null & echo=$!
python3 -I "$work/echo.py" udp 19803 2>/dev/null & uecho=$!
config 'listen_http = ["127.0.0.1:18801"]' ''
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do [ "$(http 18801)" = 200 ] && break; sleep 0.1; done
check "as started: HTTP"                    "200" "$(http 18801)"
check "… nothing on the ports to come"      "000" "$(http 18802)"

# Added by a reload: a second HTTP port, an HTTPS port, a TCP and a UDP port.
config 'listen_http = ["127.0.0.1:18801", "127.0.0.1:18802"]
listen_https = ["127.0.0.1:18843"]' '
[[tcp]]
listen = "127.0.0.1:18811"
upstream = "127.0.0.1:19802"

[[udp]]
listen = "127.0.0.1:18821"
upstream = "127.0.0.1:19803"'
reload
check "added: a second HTTP port"           "200" "$(http 18802)"
check "added: HTTPS, with its certificate"  "200" "$(https 18843)"
check "added: a TCP port"                   "echo:hi" "$(python3 -I "$work/c.py" tcp 18811)"
check "added: a UDP port"                   "echo:hi" "$(python3 -I "$work/c.py" udp 18821)"
check "the first one is untouched"          "200" "$(http 18801)"
check "no restart was asked for"            "0" "$(grep -c 'restart' "$work/koru.log")"

# Removed by a reload, with a request in flight on the one that goes.
http 18801 slow > "$work/inflight" & inflight=$!
sleep 0.5
config 'listen_http = ["127.0.0.1:18802"]
listen_https = ["127.0.0.1:18843"]' ''
reload
check "removed: the HTTP port is closed"    "000" "$(http 18801)"
check "removed: the TCP port"               "refused" "$(python3 -I "$work/c.py" tcp 18811)"
check "removed: the UDP port"               "timeout" "$(python3 -I "$work/c.py" udp 18821)"
wait $inflight
check "the request in flight finished"      "200" "$(cat "$work/inflight")"
check "what stays, stays"                   "200 200" "$(http 18802) $(https 18843)"

# Moved: one address for another.
config 'listen_http = ["127.0.0.1:18803"]
listen_https = ["127.0.0.1:18843"]' ''
reload
check "moved: the new address answers"      "200" "$(http 18803)"
check "moved: the old one is closed"        "000" "$(http 18802)"

# A port in use: the reload is refused whole.
python3 -I -c "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',18805)); s.listen(1); time.sleep(8)" & holder=$!
sleep 0.3
config 'listen_http = ["127.0.0.1:18804", "127.0.0.1:18805"]
listen_https = ["127.0.0.1:18843"]' ''
reload
check "busy port: the reload is refused"    "keeping the current configuration: cannot listen on tcp 127.0.0.1:18805" "$(cat "$work/koru.log")"
check "… the free port of that reload is not opened" "000" "$(http 18804)"
check "… and what was there still answers"  "200 200" "$(http 18803) $(https 18843)"
kill $holder 2>/dev/null; holder=
sleep 0.3
reload
check "the same reload, once the port is free" "200 200" "$(http 18804) $(http 18805)"
check "… and the old address goes then"     "000" "$(http 18803)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15; }
exit $fail
