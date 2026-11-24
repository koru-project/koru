#!/usr/bin/env bash
# End-to-end test of what keeps a flood of connections from tying koru up:
# limits on connections (in all, and from one client), and the time a
# client gets for the TLS handshake and for the head of a request.
#
# Needs: python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
up= waf=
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
        if 'slow' in self.path:
            # An answer that takes longer than a request head may.
            self.send_response(200); self.send_header('Content-Length', '8'); self.end_headers()
            for _ in range(4):
                self.wfile.write(b'ab'); self.wfile.flush(); time.sleep(1)
            return
        body = f"app path={self.path}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
# Connections, as a client that means harm would open them.
cat > "$work/c.py" <<'PY'
import socket, ssl, sys, time
what, port = sys.argv[1], int(sys.argv[2])
def conn():
    return socket.create_connection(('127.0.0.1', port), timeout=15)
def closed_after(s, limit=12):
    """Seconds until the other side closes; None if it does not within `limit`."""
    s.settimeout(limit); start = time.time()
    try:
        while True:
            if not s.recv(4096): return round(time.time() - start, 1)
    except socket.timeout: return None
    except OSError: return round(time.time() - start, 1)
def request(s, path='/'):
    s.sendall(f'GET {path} HTTP/1.1\r\nHost: web.test\r\n\r\n'.encode())
    s.settimeout(5); data = b''
    try:
        while b'\r\n\r\n' not in data or b'app path' not in data:
            more = s.recv(4096)
            if not more: break
            data += more
    except (socket.timeout, OSError): pass
    return data.split(b' ')[1].decode() if data.startswith(b'HTTP/') else 'closed'
if what == 'hold':
    # Open N, ask on each; say which were served.
    held = [conn() for _ in range(int(sys.argv[3]))]
    print(' '.join(request(s) for s in held))
    # One leaves; a new one takes its place.
    held[0].close(); time.sleep(0.3)
    print(request(conn()))
elif what == 'dribble':
    # A request head that never ends: a header line every half second.
    s = conn(); start = time.time()
    if len(sys.argv) > 3: request(s); time.sleep(0.2); start = time.time()
    s.sendall(b'GET / HTTP/1.1\r\nHost: web.test\r\n')
    try:
        while time.time() - start < 8:
            s.sendall(b'X-Slow: 1\r\n'); time.sleep(0.5)
            s.settimeout(0.01)
            try:
                if s.recv(1) == b'': break
            except socket.timeout: pass
        print('closed after', round(time.time() - start))
    except OSError: print('closed after', round(time.time() - start))
elif what == 'silent':
    # Connects and says nothing.
    print(closed_after(conn()))
elif what == 'half-hello':
    # The start of a TLS hello, and no more.
    s = conn(); s.sendall(b'\x16\x03\x01\x02\x00\x01\x00'); print(closed_after(s))
elif what == 'h2-silent':
    # A TLS handshake that agrees on HTTP/2, and then nothing.
    ctx = ssl.create_default_context(cafile=sys.argv[3]); ctx.set_alpn_protocols(['h2'])
    s = ctx.wrap_socket(conn(), server_hostname='web.test')
    print(s.selected_alpn_protocol(), closed_after(s))
elif what == 'kept':
    # A request, a pause longer than a head may take, another request.
    s = conn(); first = request(s); time.sleep(3); print(first, request(s, '/again'))
elif what == 'pieces':
    # A head in pieces, but in time.
    s = conn()
    for part in [b'GET /pieces HTTP/1.1\r\n', b'Host: web.test\r\n', b'\r\n']:
        s.sendall(part); time.sleep(0.5)
    s.settimeout(5); print(s.recv(4096).split(b' ')[1].decode())
PY

config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18991"]
listen_https = ["127.0.0.1:18993"]
metrics_path = "/metrics"
header_timeout_secs = 2
handshake_timeout_secs = 2
$1

[[site]]
hosts = ["web.test"]
upstreams = ["http://127.0.0.1:19991"]
mode = "off"
tls = { cert = "$work/site.crt", key = "$work/site.key" }
TOML
}
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
c() { python3 -I "$work/c.py" "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
http() { curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H 'Host: web.test' "http://127.0.0.1:18991/${1:-}"; }
https() { curl -s --max-time 10 -o /dev/null -w '%{http_code}' --cacert "$work/site.crt" --resolve web.test:18993:127.0.0.1 "$@" https://web.test:18993/; }

python3 -I "$work/up.py" 19991 2>/dev/null & up=$!
config ''
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do [ "$(http)" = 200 ] && break; sleep 0.1; done

# --- slow connections
check "as usual: HTTP, HTTPS, HTTP/2"       "200 200 200" "$(http) $(https --http1.1) $(https --http2)"
check "a head that never ends: closed"      "closed after 2" "$(c dribble 18991)"
# After a request, the next one's head has that time on top of the minute
# an idle connection is kept: not cut at two seconds.
check "… a later one has the idle time too" "closed after 8" "$(c dribble 18991 later)"
check "… also over TLS: says nothing"       "2." "$(c silent 18993)"
check "a TLS hello begun and left"          "2." "$(c half-hello 18993)"
check "HTTP/2 agreed on, then silence"      "h2 2." "$(c h2-silent 18993 "$work/site.crt")"
check "a head in pieces, in time: served"   "200" "$(c pieces 18991)"
check "a connection kept open is not cut"   "200 200" "$(c kept 18991)"
check "an answer may take its time"         "200 abababab" "$(curl -s --max-time 10 -w '%{http_code} ' -o "$work/slow" -H 'Host: web.test' http://127.0.0.1:18991/slow)$(cat "$work/slow")"
metrics=$(curl -s http://127.0.0.1:18991/metrics | grep '^koru_connections')
check "counted: slow heads"                 'koru_connections_slow_total{phase="head"} 2' "$metrics"
check "counted: slow handshakes"            'koru_connections_slow_total{phase="handshake"} 2' "$metrics"
check "nothing refused without limits"      'koru_connections_refused_total{limit="client"} 0' "$metrics"

# --- limits, put in force by a reload
config 'max_connections_per_client = 3'
kill -HUP $waf; sleep 0.8
check "per client: three served, no fourth" "200 200 200 closed 200" "$(c hold 18991 4)"
check "… the same on the HTTPS port"        "None" "$(c silent 18993 | sed 's/^2\..*/None/')"
check "… said in the log, once"             "1" "$(grep -c 'max_connections_per_client' "$work/koru.log")"
check "… and counted"                       'koru_connections_refused_total{limit="client"} 1' "$(curl -s http://127.0.0.1:18991/metrics | grep refused)"

config 'max_connections = 5'
kill -HUP $waf; sleep 0.8
check "in all: five served, no sixth"       "200 200 200 200 200 closed 200" "$(c hold 18991 6)"
check "… and counted"                       'koru_connections_refused_total{limit="total"} 1' "$(curl -s http://127.0.0.1:18991/metrics | grep refused)"
check "open connections are a gauge"        "koru_connections 1" "$(curl -s http://127.0.0.1:18991/metrics | grep '^koru_connections ')"

config 'max_connections = 2
max_connections_per_client = 5'
check "a limit for one above the limit for all: refused" "more than server.max_connections" "$("$koru" check -c "$work/koru.toml" 2>&1)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -12 | cut -c1-240; }
exit $fail
