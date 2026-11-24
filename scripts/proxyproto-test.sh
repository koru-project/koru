#!/usr/bin/env bash
# End-to-end test of the PROXY protocol from a load balancer in front of
# koru: from an address in server.proxy_protocol_from, a connection must
# start with a v1 or v2 header, and the client it names is the client for
# everything after (the upstream's X-Real-IP, IP lists, the access log, a
# pass-through's own PROXY header). From anyone else a header is not read.
#
# 127.0.0.1 plays the balancer; 127.0.0.2 is another client.
#
# Needs: python3, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $relay $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

cert() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$1" -addext "subjectAltName=DNS:$2" -keyout "$work/$1.key" -out "$work/$1.crt" 2>/dev/null; }
cert site web.test
cert relay turn.test

# The application: says who koru told it the client is.
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"real-ip={self.headers.get('X-Real-IP')}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY

# A pass-through upstream: notes the PROXY v1 line koru sends it.
cat > "$work/relay.py" <<'PY'
import socket, sys, threading
port, log = int(sys.argv[1]), sys.argv[2]
def serve(conn):
    line = b''
    while not line.endswith(b'\r\n'):
        b = conn.recv(1)
        if not b: break
        line += b
    with open(log, 'a') as f: f.write(line.decode(errors='replace').strip() + "\n")
    conn.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(16)
while True:
    conn, _ = s.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
PY

# The client side: optionally a PROXY header, then HTTP or HTTPS, from a
# chosen source address. Prints what came back, or "closed".
cat > "$work/client.py" <<'PY'
import socket, ssl, struct, sys
src, port, header, scheme, host, path, count = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], int(sys.argv[7])
cafile = sys.argv[8] if len(sys.argv) > 8 else None
def v2(client_ip, client_port, local=False):
    sig = b'\r\n\r\n\x00\r\nQUIT\n'
    if local:
        return sig + bytes([0x20, 0x00]) + struct.pack('!H', 0)
    body = socket.inet_aton(client_ip) + socket.inet_aton('127.0.0.1') + struct.pack('!HH', client_port, port)
    return sig + bytes([0x21, 0x11]) + struct.pack('!H', len(body)) + body
s = socket.create_connection(('127.0.0.1', port), timeout=5, source_address=(src, 0))
if header == 'v1':
    s.sendall(f'PROXY TCP4 198.51.100.4 127.0.0.1 40000 {port}\r\n'.encode())
elif header == 'v2':
    s.sendall(v2('192.0.2.9', 40001))
elif header == 'v2-denied':
    s.sendall(v2('203.0.113.66', 40002))
elif header == 'v2-local':
    s.sendall(v2('0.0.0.0', 0, local=True))
if scheme == 'https':
    ctx = ssl.create_default_context(cafile=cafile)
    s = ctx.wrap_socket(s, server_hostname=host)
out = b''
try:
    for _ in range(count):
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())
        resp = b''
        while b'\r\n\r\n' not in resp:
            more = s.recv(4096)
            if not more: raise ConnectionError
            resp += more
        head, _, body = resp.partition(b'\r\n\r\n')
        length = int([l.split(b':')[1] for l in head.split(b'\r\n') if l.lower().startswith(b'content-length')][0])
        while len(body) < length:
            body += s.recv(4096)
        out += head.split(b'\r\n')[0] + b' ' + body
    print(out.decode(errors='replace').replace('\n', ' ').strip())
except (ConnectionError, OSError, IndexError):
    print((out.decode(errors='replace') + ' closed').strip())
PY

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18480"]
listen_https = ["127.0.0.1:18484"]
access_log = "$work/access.jsonl"
proxy_protocol_from = ["127.0.0.1"]

[[site]]
hosts = ["web.test"]
upstreams = ["http://127.0.0.1:19481"]
ip_deny = ["203.0.113.66"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }

[[stream]]
hosts = ["turn.test"]
upstream = "127.0.0.1:19482"
proxy_protocol = "v1"
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
python3 -I "$work/up.py" 19481 2>/dev/null & up=$!
python3 -I "$work/relay.py" 19482 "$work/relay.log" 2>/dev/null & relay=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
c() { python3 -I "$work/client.py" "$@" "$work/site.crt"; }
for _ in $(seq 50); do c 127.0.0.2 18480 none http web.test / 1 | grep -q 'real-ip' && break; sleep 0.1; done

check "http, v1: the balancer's client"     "real-ip=198.51.100.4"  "$(c 127.0.0.1 18480 v1 http web.test / 1)"
check "http, v2"                            "real-ip=192.0.2.9"     "$(c 127.0.0.1 18480 v2 http web.test / 1)"
check "http: header read once, kept alive"  "real-ip=192.0.2.9 HTTP/1.1 200 OK real-ip=192.0.2.9" "$(c 127.0.0.1 18480 v2 http web.test / 2)"
check "https, v2"                           "real-ip=192.0.2.9"     "$(c 127.0.0.1 18484 v2 https web.test / 1)"
check "https, v1, kept alive"               "real-ip=198.51.100.4 HTTP/1.1 200 OK real-ip=198.51.100.4" "$(c 127.0.0.1 18484 v1 https web.test / 2)"
check "the client's address is denied"      "403"                   "$(c 127.0.0.1 18484 v2-denied https web.test / 1)"
check "a health check (LOCAL): the balancer" "real-ip=127.0.0.1"    "$(c 127.0.0.1 18480 v2-local http web.test / 1)"
check "the balancer without a header: closed" "closed"              "$(c 127.0.0.1 18480 none http web.test / 1)"
check "anyone else: their own address"      "real-ip=127.0.0.2"     "$(c 127.0.0.2 18480 none http web.test / 1)"
check "… and their header is not believed"  "400"                   "$(c 127.0.0.2 18480 v1 http web.test / 1)"
check "access log: the real client"         '"client":"192.0.2.9"'  "$(cat "$work/access.jsonl")"

# A pass-through behind the balancer: koru's own PROXY line names the client.
python3 -I - "$work/client.py" <<'PY' > /dev/null 2>&1
import socket, ssl, struct
s = socket.create_connection(('127.0.0.1', 18484), timeout=3)
body = socket.inet_aton('192.0.2.77') + socket.inet_aton('127.0.0.1') + struct.pack('!HH', 40077, 18484)
s.sendall(b'\r\n\r\n\x00\r\nQUIT\n' + bytes([0x21, 0x11]) + struct.pack('!H', len(body)) + body)
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try: ctx.wrap_socket(s, server_hostname='turn.test')
except Exception: pass
PY
sleep 0.3
check "pass-through: the client goes on"    "PROXY TCP4 192.0.2.77 127.0.0.1 40077 18484" "$(cat "$work/relay.log" 2>/dev/null)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
