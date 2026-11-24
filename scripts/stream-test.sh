#!/usr/bin/env bash
# End-to-end test of TCP pass-through by server name: on the HTTPS port,
# connections for a [[stream]] name reach their upstream undecrypted (the
# upstream's own certificate is what the client sees), with a PROXY
# protocol header naming the client; everything else is koru's HTTPS.
#
# Needs: python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $v1 $v2 $bare $plain $up $waf 2>/dev/null; rm -rf "$work"' EXIT
plain=
fail=0
koru="$root/target/release/koru"

cert() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$1" -addext "subjectAltName=DNS:$2" -keyout "$work/$1.key" -out "$work/$1.crt" 2>/dev/null; }
cert koru-site web.test
cert turn-backend turn.test
cert koru-turns turns.test

# A TLS server of its own behind koru (standing in for a TURN relay): it
# reads the PROXY protocol header it was told to expect, notes it, does
# its own TLS handshake and echoes what it is sent.
cat > "$work/relay.py" <<'PY'
import socket, ssl, sys, threading
port, mode, cert, key, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
def read(conn, n):
    data = b''
    while len(data) < n:
        more = conn.recv(n - len(data))
        if not more: break
        data += more
    return data
def serve(conn):
    try:
        if mode == 'v1':
            line = b''
            while not line.endswith(b'\r\n'): line += conn.recv(1)
            note = line.decode().strip()
        elif mode == 'v2':
            head = read(conn, 16); body = read(conn, int.from_bytes(head[14:16], 'big'))
            ok = head[:12] == b'\r\n\r\n\0\r\nQUIT\n' and head[12] == 0x21 and head[13] == 0x11
            # TLVs after the 12 address bytes: AUTHORITY (0x02) is the server name.
            tlvs, at, authority = body[12:], 0, None
            while at + 3 <= len(tlvs):
                kind, n = tlvs[at], int.from_bytes(tlvs[at + 1:at + 3], 'big')
                if kind == 2: authority = tlvs[at + 3:at + 3 + n].decode()
                at += 3 + n
            note = f"v2 ok={ok} client={'.'.join(map(str, body[0:4]))} port={int.from_bytes(body[8:10], 'big')} to-port={int.from_bytes(body[10:12], 'big')} authority={authority}"
        else:
            note = 'no header'
        with open(log, 'a') as f: f.write(note + "\n")
        tls = ctx.wrap_socket(conn, server_side=True)
        first = True
        while True:
            data = tls.recv(65536)
            if not data: break
            tls.sendall((b'relay:' if first else b'') + data); first = False
    except Exception as e:
        with open(log, 'a') as f: f.write(f"error {e}\n")
    finally:
        conn.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(16)
while True:
    conn, _ = s.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
PY
# A plain-TCP upstream behind a stream koru ends the TLS of (a TURN server
# that speaks no TLS itself): notes the PROXY v2 header, then echoes.
cat > "$work/plain.py" <<'PY'
import socket, sys, threading
port, log = int(sys.argv[1]), sys.argv[2]
def read(c, n):
    d = b''
    while len(d) < n:
        m = c.recv(n - len(d))
        if not m: break
        d += m
    return d
def serve(c):
    try:
        head = read(c, 16); body = read(c, int.from_bytes(head[14:16], 'big'))
        tlvs, at, authority = body[12:], 0, None
        while at + 3 <= len(tlvs):
            kind, n = tlvs[at], int.from_bytes(tlvs[at + 1:at + 3], 'big')
            if kind == 2: authority = tlvs[at + 3:at + 3 + n].decode()
            at += 3 + n
        with open(log, 'a') as f: f.write(f"sig={head[:12] == bytes([13,10,13,10,0,13,10,81,85,73,84,10])} client={'.'.join(map(str, body[0:4]))} authority={authority}\n")
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(b'plain:' + d)
    finally:
        c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(16)
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length', '9'); self.end_headers(); self.wfile.write(b'web site\n')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18160"]
listen_https = ["127.0.0.1:18161"]
access_log = "$work/access.jsonl"

[[site]]
hosts = ["web.test"]
upstreams = ["http://127.0.0.1:19271"]
mode = "block"
tls = { cert = "$work/koru-site.crt", key = "$work/koru-site.key" }

[[stream]]
hosts = ["turn.test"]
upstream = "127.0.0.1:19272"
proxy_protocol = "v1"

[[stream]]
hosts = ["*.sfu.test"]
upstream = "127.0.0.1:19273"
proxy_protocol = "v2"

# koru ends this one's TLS and forwards plain TCP.
[[stream]]
hosts = ["turns.test"]
upstream = "127.0.0.1:19275"
tls = { cert = "$work/koru-turns.crt", key = "$work/koru-turns.key" }
proxy_protocol = "v2"
idle_timeout_secs = 1

[[stream]]
hosts = ["down.test"]
upstream = "127.0.0.1:19279"
connect_timeout_secs = 1
$1
TOML
}
config ""

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
# Who answers the TLS handshake for a name.
subject() { echo | timeout 5 openssl s_client -connect 127.0.0.1:18161 ${1:+-servername "$1"} 2>/dev/null | openssl x509 -noout -subject 2>/dev/null; }
# Send a line through TLS for a name and print what comes back.
say() { (printf '%s\n' "$2"; sleep 0.6) | timeout 2 openssl s_client -quiet -connect 127.0.0.1:18161 -servername "$1" 2>/dev/null | head -c 200; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
python3 -I "$work/up.py" 19271 2>/dev/null & up=$!
python3 -I "$work/relay.py" 19272 v1 "$work/turn-backend.crt" "$work/turn-backend.key" "$work/v1.log" 2>/dev/null & v1=$!
python3 -I "$work/relay.py" 19273 v2 "$work/turn-backend.crt" "$work/turn-backend.key" "$work/v2.log" 2>/dev/null & v2=$!
python3 -I "$work/relay.py" 19274 none "$work/turn-backend.crt" "$work/turn-backend.key" "$work/bare.log" 2>/dev/null & bare=$!
python3 -I "$work/plain.py" 19275 "$work/plain.log" 2>/dev/null & plain=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
web="--cacert $work/koru-site.crt --resolve web.test:18161:127.0.0.1"
for _ in $(seq 50); do curl -s $web https://web.test:18161/ 2>/dev/null | grep -q web && break; sleep 0.1; done

# Passed through: the relay's own certificate, its own TLS, bytes both ways.
check "stream: the upstream's certificate" "CN=turn-backend" "$(subject turn.test)"
check "stream: bytes both ways"          "relay:hello turn" "$(say turn.test 'hello turn')"
check "stream: PROXY v1 names the client" "PROXY TCP4 127.0.0.1 127.0.0.1 " "$(tail -1 "$work/v1.log")"
check "stream: … and the port it came to" " 18161" "$(tail -1 "$work/v1.log")"
check "wildcard name"                    "relay:hello sfu" "$(say a.sfu.test 'hello sfu')"
check "stream: PROXY v2"                 "v2 ok=True client=127.0.0.1" "$(tail -1 "$work/v2.log")"
check "… with the server name (AUTHORITY)" "authority=a.sfu.test"     "$(tail -1 "$work/v2.log")"
check "stream: … with the port"          "to-port=18161" "$(tail -1 "$work/v2.log")"
head -c 300000 /dev/urandom | base64 -w0 > "$work/blob"
check "stream: a large transfer arrives whole" "$( (printf 'relay:'; cat "$work/blob") | sha256sum)" "$( (cat "$work/blob"; sleep 2) | timeout 6 openssl s_client -quiet -connect 127.0.0.1:18161 -servername turn.test 2>/dev/null | head -c 400006 | sha256sum)"

# TLS ended by koru: its certificate for the name, plain TCP to the upstream.
check "terminated: koru's certificate for it" "CN=koru-turns" "$(subject turns.test)"
check "terminated: plain TCP both ways"   "plain:hello turns" "$(say turns.test 'hello turns')"
check "terminated: PROXY v2 names the client" "sig=True client=127.0.0.1" "$(tail -1 "$work/plain.log")"
check "… and the server name"             "authority=turns.test" "$(tail -1 "$work/plain.log")"
# A client that offers an ALPN protocol of its own (TURN does) is not refused.
check "terminated: any ALPN is accepted"  "plain:alpn" "$( (printf 'alpn\n'; sleep 0.6) | timeout 2 openssl s_client -quiet -alpn stun.turn -connect 127.0.0.1:18161 -servername turns.test 2>/dev/null | head -c 50)"
check "terminated: closed when idle"      "plain:early" "$( (printf 'early\n'; sleep 2.5; printf 'late\n'; sleep 0.5) | timeout 5 openssl s_client -quiet -connect 127.0.0.1:18161 -servername turns.test 2>/dev/null | head -c 100)"
lacks "… the late bytes are not answered"  "late" "$( (printf 'early\n'; sleep 2.5; printf 'late\n'; sleep 0.5) | timeout 5 openssl s_client -quiet -connect 127.0.0.1:18161 -servername turns.test 2>/dev/null | head -c 100)"

# Everything else is koru's own HTTPS, as before.
check "site: koru's certificate"         "CN=koru-site" "$(subject web.test)"
check "site: request"                    "web site" "$(curl -s $web https://web.test:18161/)"
check "site: HTTP/2"                     "2" "$(curl -s -o /dev/null -w '%{http_version}' $web https://web.test:18161/)"
check "site: keep-alive over HTTP/1.1"   "web site web site" "$(curl -s --http1.1 $web https://web.test:18161/ https://web.test:18161/ | tr '\n' ' ')"
check "site: still inspected"            "403" "$(curl -s -o /dev/null -w '%{http_code}' $web "https://web.test:18161/?id=1%27%20or%20%271%27=%271")"
check "no server name: koru answers"     "CN=koru-site" "$(subject '')"
check "a name nobody has: koru answers"  "CN=koru-site" "$(subject other.test)"
check "the wildcard's own parent is not it" "CN=koru-site" "$(subject sfu.test)"
check "plain HTTP port is untouched"     "404" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: turn.test' http://127.0.0.1:18160/)"
check "not TLS at all on the HTTPS port: closed" "" "$(printf 'GET / HTTP/1.1\r\nHost: turn.test\r\n\r\n' | timeout 3 nc -q1 127.0.0.1 18161 2>/dev/null | head -c 50 | tr -d '\0')"

# An upstream that is down: the connection ends, and the log says why.
check "upstream down: no certificate"    "" "$(subject down.test)"
check "upstream down: logged"            "stream down.test: upstream 127.0.0.1:19279: cannot connect" "$(cat "$work/koru.log")"
sleep 0.3
line=$(grep -m1 '"stream":"turn.test"' "$work/access.jsonl")
check "access log: a line per connection" '"upstream":"127.0.0.1:19272"' "$line"
check "access log: the client"           '"client":"127.0.0.1"' "$line"
lacks "access log: bytes were carried"   '"bytes_to_client":0' "$line"

# A reload changes where names go, without a restart.
config '
[[stream]]
hosts = ["new.test"]
upstream = "127.0.0.1:19274"'
kill -HUP $waf; sleep 1
check "reload: a new name"               "relay:hello new" "$(say new.test 'hello new')"
check "reload: no header unless asked for" "no header" "$(tail -1 "$work/bare.log")"
check "reload: the site still works"     "web site" "$(curl -s $web https://web.test:18161/)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -8 "$work/koru.log" | cut -c1-300; echo "--- relay"; tail -3 "$work"/v1.log "$work"/v2.log 2>/dev/null; }
exit $fail
