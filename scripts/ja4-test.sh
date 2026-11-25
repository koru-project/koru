#!/usr/bin/env bash
# End-to-end test of JA4 TLS fingerprints. The hellos of two real clients
# (curl with OpenSSL, and Python's ssl module) are captured and their JA4
# worked out here, by a Python reading of FoxIO's specification; koru
# must report the same, in the event and access logs. Then a rule blocks
# one fingerprint, and the browser challenge treats one as suspect.
#
# Needs: python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=ja4.test" \
    -addext "subjectAltName=DNS:ja4.test,DNS:gate.test" -keyout "$work/k.pem" -out "$work/c.pem" 2>/dev/null

# Takes the first TLS record of each connection, writes it as hex, hangs up.
cat > "$work/capture.py" <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen()
n = 0
while True:
    c, _ = s.accept(); buf = b''
    while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], 'big'):
        d = c.recv(65536)
        if not d: break
        buf += d
    n += 1
    open(f"{sys.argv[2]}.{n}", 'w').write(buf.hex()); c.close()
PY
# JA4 from a hello record, written from the specification.
cat > "$work/ja4.py" <<'PY'
import hashlib, sys
r = bytes.fromhex(open(sys.argv[1]).read())
grease = lambda v: (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)
u16 = lambda b, i: int.from_bytes(b[i:i+2], 'big')
h = r[5:]; assert h[0] == 1
body = h[4:4 + int.from_bytes(h[1:4], 'big')]
legacy = u16(body, 0); i = 2 + 32
i += 1 + body[i]
n = u16(body, i); ciphers = [u16(body, i + 2 + k) for k in range(0, n, 2)]; i += 2 + n
i += 1 + body[i]
end = i + 2 + u16(body, i); i += 2
exts, sigs, alpn, sv = [], [], None, None
while i < end:
    t, l = u16(body, i), u16(body, i + 2); d = body[i + 4:i + 4 + l]; i += 4 + l
    exts.append(t)
    if t == 0x10 and l > 2: alpn = d[3:3 + d[2]]
    if t == 0x0d: sigs = [u16(d, 2 + k) for k in range(0, u16(d, 0), 2)]
    if t == 0x2b:
        vs = [u16(d, 1 + k) for k in range(0, d[0], 2) if not grease(u16(d, 1 + k))]
        sv = max(vs) if vs else None
ciphers = [c for c in ciphers if not grease(c)]; exts = [e for e in exts if not grease(e)]
ver = {0x304: '13', 0x303: '12', 0x302: '11', 0x301: '10'}.get(sv or legacy, '00')
if not alpn: a2 = '00'
elif chr(alpn[0]).isalnum() and chr(alpn[-1]).isalnum() and alpn[0] < 128 and alpn[-1] < 128: a2 = chr(alpn[0]) + chr(alpn[-1])
else: x = alpn.hex(); a2 = x[0] + x[-1]
a = f"t{ver}{'d' if 0 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{a2}"
hx = lambda vs: ','.join(f'{v:04x}' for v in vs)
b = hashlib.sha256(hx(sorted(ciphers)).encode()).hexdigest()[:12] if ciphers else '0' * 12
se = sorted(e for e in exts if e not in (0, 0x10)); sg = [s for s in sigs if not grease(s)]
c = hashlib.sha256((hx(se) + ('_' + hx(sg) if sg else '')).encode()).hexdigest()[:12] if se else '0' * 12
print(f"{a}_{b}_{c}")
PY
# A client other than curl: Python's ssl module, with SNI and ALPN h2.
cat > "$work/pyclient.py" <<'PY'
import socket, ssl, sys
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(['http/1.1'])
try:
    s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port)), server_hostname=host)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b''
    while True:
        d = s.recv(65536)
        if not d: break
        data += d
    print(data.split(b' ', 2)[1].decode())
except Exception as e:
    print('error', e)
PY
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
python3 -I "$work/capture.py" 19943 "$work/hello" & pids="$pids $!"
python3 -I "$work/up.py" 19944 2>/dev/null & pids="$pids $!"
sleep 0.5
curl -sk --max-time 3 --resolve ja4.test:19943:127.0.0.1 https://ja4.test:19943/ > /dev/null 2>&1
python3 -I "$work/pyclient.py" ja4.test 19943 / > /dev/null 2>&1
want_curl=$(python3 -I "$work/ja4.py" "$work/hello.1")
want_py=$(python3 -I "$work/ja4.py" "$work/hello.2")

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
check "curl's hello is captured and read"         "t13d" "$want_curl"
check "… as large as OpenSSL 3.5 makes it"        "yes" "$([ "$(wc -c < "$work/hello.1")" -gt 1000 ] && echo yes || echo "no: $(wc -c < "$work/hello.1") hex digits")"
[ "$want_curl" != "$want_py" ] && echo "ok    two clients, two fingerprints ($want_curl, $want_py)" || { echo "FAIL  curl and Python gave the same JA4"; fail=1; }

config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18944"]
listen_https = ["127.0.0.1:18943"]
event_log = "$work/events.jsonl"
access_log = "$work/access.jsonl"

[[site]]
hosts = ["ja4.test"]
upstreams = ["http://127.0.0.1:19944"]
tls = { cert = "$work/c.pem", key = "$work/k.pem" }
$1

[[site]]
hosts = ["gate.test"]
upstreams = ["http://127.0.0.1:19944"]
tls = { cert = "$work/c.pem", key = "$work/k.pem" }
challenge = { mode = "suspicious", suspect_ja4 = ["${want_curl%%_*}_*"] }
TOML
}
config ''
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!; pids="$pids $waf"
c() { curl -sk --max-time 5 -o /dev/null -w '%{http_code}' --resolve "$1:18943:127.0.0.1" "https://$1:18943$2"; }
for _ in $(seq 50); do [ "$(c ja4.test /)" = 200 ] && break; sleep 0.1; done
c ja4.test /hello > /dev/null; python3 -I "$work/pyclient.py" ja4.test 18943 /from-python > /dev/null
curl -s -o /dev/null -H 'Host: ja4.test' http://127.0.0.1:18944/plain
sleep 0.3
check "curl: the JA4 worked out here"             "\"ja4\":\"$want_curl\"" "$(grep '"/hello"' "$work/access.jsonl")"
check "Python: its own"                           "\"ja4\":\"$want_py\"" "$(grep '"/from-python"' "$work/access.jsonl")"
check "plain HTTP: none"                          '"ja4":null' "$(grep '"/plain"' "$work/access.jsonl")"
check "every request on a connection carries it" "2" "$(curl -sk -o /dev/null -o /dev/null --resolve ja4.test:18943:127.0.0.1 https://ja4.test:18943/again https://ja4.test:18943/again >/dev/null; sleep 0.2; grep '"/again"' "$work/access.jsonl" | grep -c "$want_curl")"

# A rule that blocks curl's fingerprint on /api, and a reload to put it in.
config "[[site.rule]]
name = \"no curl on the api\"
action = \"block\"
path = \"/api/*\"
when = [{ field = \"ja4\", equals = \"$want_curl\" }]"
kill -HUP $waf; sleep 1
check "rule: curl's fingerprint is blocked"       "403" "$(c ja4.test /api/x)"
check "… with the fingerprint in the event"       "\"ja4\":\"$want_curl\"" "$(grep 'no curl on the api' "$work/events.jsonl")"
check "… Python's is not"                         "200" "$(python3 -I "$work/pyclient.py" ja4.test 18943 /api/x)"
check "… nor curl elsewhere"                      "200" "$(c ja4.test /other)"

# The challenge: curl's family of fingerprints is suspect from the first request.
check "challenge: curl is suspect at once"        "403" "$(c gate.test /)"
check "… and asked to solve it"                   "required" "$(curl -sk -D - -o /dev/null --resolve gate.test:18943:127.0.0.1 https://gate.test:18943/ | tr -d '\r' | grep -i '^x-koru-challenge')"
check "… Python is not"                           "200" "$(python3 -I "$work/pyclient.py" gate.test 18943 /)"

# What the configuration refuses.
bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x"]\nupstreams = ["http://a"]\n%s\n' "$1" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
check "a fingerprint that is none"                "suspect_ja4" "$(bad 'challenge = { mode = "suspicious", suspect_ja4 = ["Chrome"] }')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
