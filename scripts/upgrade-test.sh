#!/usr/bin/env bash
# End-to-end test of upgrading koru without dropping connections: a second
# koru, started with `koru run --upgrade`, takes over the listening sockets
# of the running one, which finishes its connections and exits.
#
# While requests are sent without a pause, and with a slow request and a
# long TCP connection open on the old koru: no request fails, the slow
# request and the TCP connection finish on the old one, the admin
# interface moves over, and the new koru can be taken over from in turn.
#
# Needs: python3, curl, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $echo $uecho $load $a $b $c 2>/dev/null; pkill -f "run -c $work/koru.toml" 2>/dev/null; rm -rf "$work"' EXIT
up= echo= uecho= load= a= b= c=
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
        if 'slow' in self.path: time.sleep(4)
        body = f"app path={self.path}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/echo.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
if len(sys.argv) > 2:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('127.0.0.1', port))
    while True:
        d, a = u.recvfrom(65535); u.sendto(b'echo:' + d, a)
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
# A TCP connection that says something, waits, and says something again.
cat > "$work/long.py" <<'PY'
import socket, sys, time
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=10)
s.sendall(b'before'); first = s.recv(100).decode()
time.sleep(float(sys.argv[2]))
s.sendall(b'after'); print(first, s.recv(100).decode())
PY
# Requests one after another, without a pause, until told to stop.
cat > "$work/load.sh" <<SH
#!/bin/sh
while [ ! -e "$work/stop" ]; do
  code=\$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' -H 'Host: web.test' http://127.0.0.1:18901/) || true
  echo "\$code" >> "$work/load.log"
done
SH
chmod +x "$work/load.sh"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18901"]
listen_https = ["127.0.0.1:18943"]
upgrade_socket = "$work/run/upgrade.sock"
upgrade_drain_secs = 20

[[site]]
hosts = ["web.test"]
upstreams = ["http://127.0.0.1:19901"]
tls = { cert = "$work/site.crt", key = "$work/site.key" }

[[tcp]]
listen = "127.0.0.1:18911"
upstream = "127.0.0.1:19902"

[[udp]]
listen = "127.0.0.1:18921"
upstream = "127.0.0.1:19903"

[admin]
listen = "127.0.0.1:18990"
db = "$work/admin.db"
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
http() { curl -s --max-time 8 -o /dev/null -w '%{http_code}' -H 'Host: web.test' "http://127.0.0.1:18901/${1:-}"; }
https() { curl -s --max-time 8 -o /dev/null -w '%{http_code}' --cacert "$work/site.crt" --resolve web.test:18943:127.0.0.1 https://web.test:18943/; }
udp() { python3 -I -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'hi', ('127.0.0.1', 18921))
try: print(s.recv(100).decode())
except socket.timeout: print('timeout')"; }
admin() { curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18990/api/v1/auth/state; }
alive() { kill -0 "$1" 2>/dev/null && echo running || echo gone; }

KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null
python3 -I "$work/up.py" 19901 2>/dev/null & up=$!
python3 -I "$work/echo.py" 19902 2>/dev/null & echo=$!
python3 -I "$work/echo.py" 19903 udp 2>/dev/null & uecho=$!

check "nothing to take over from: says so" "no running koru to take over from" "$("$koru" run -c "$work/koru.toml" --upgrade 2>&1)"

"$koru" run -c "$work/koru.toml" > "$work/a.log" 2>&1 & a=$!
for _ in $(seq 50); do [ "$(http)" = 200 ] && break; sleep 0.1; done
check "the first koru serves"               "200 200 200 echo:hi" "$(http) $(https) $(admin) $(udp)"
check "the upgrade socket is private"       "600" "$(stat -c %a "$work/run/upgrade.sock")"

# Traffic that must not notice: requests without a pause, a slow request
# and a long TCP connection, both open on the first koru.
"$work/load.sh" & load=$!
http slow > "$work/slow.out" & slow=$!
python3 -I "$work/long.py" 18911 3 > "$work/long.out" 2>&1 & long=$!
sleep 1

"$koru" run -c "$work/koru.toml" --upgrade > "$work/b.log" 2>&1 & b=$!
for _ in $(seq 100); do grep -q 'finishing its connections' "$work/b.log" && break; sleep 0.1; done
# HTTP, HTTPS, the [[tcp]] port and the admin's; and the [[udp]] port.
check "the second koru took over"           "took over 4 TCP and 1 UDP sockets" "$(cat "$work/b.log")"
check "the first one stopped accepting"     "the new koru has taken over" "$(cat "$work/a.log")"
check "… and is still running, draining"    "running" "$(alive $a)"
check "the second koru serves"              "200 200 echo:hi" "$(http) $(https) $(udp)"
check "the admin interface moved over"      "200" "$(admin)"

wait $slow $long
check "the slow request finished"           "200" "$(cat "$work/slow.out")"
check "the long TCP connection finished"    "echo:before echo:after" "$(cat "$work/long.out")"
for _ in $(seq 100); do [ "$(alive $a)" = gone ] && break; sleep 0.2; done
check "the first koru exited when done"     "gone" "$(alive $a)"
check "… by itself, not by the timeout"     "0" "$(grep -c 'still open after' "$work/a.log")"
# The old koru must not take the new one's upgrade socket with it.
check "the second koru's upgrade socket stays" "yes" "$([ -S "$work/run/upgrade.sock" ] && echo yes || echo no)"

# Once more: the second koru is taken over from in its turn.
"$koru" run -c "$work/koru.toml" --upgrade > "$work/c.log" 2>&1 & c=$!
for _ in $(seq 100); do grep -q 'finishing its connections' "$work/c.log" && break; sleep 0.1; done
check "a third koru takes over from the second" "took over 4 TCP and 1 UDP" "$(cat "$work/c.log")"
for _ in $(seq 100); do [ "$(alive $b)" = gone ] && break; sleep 0.2; done
check "the second one exited"               "gone" "$(alive $b)"
check "the third one serves"                "200 200 200 echo:hi" "$(http) $(https) $(admin) $(udp)"

# On SIGUSR2 a koru starts its own replacement (for service managers).
kill -USR2 $c
for _ in $(seq 100); do [ "$(alive $c)" = gone ] && break; sleep 0.2; done
check "SIGUSR2: it started its replacement" "started a new koru" "$(cat "$work/c.log")"
check "SIGUSR2: … and made way for it"      "gone" "$(alive $c)"
check "SIGUSR2: the replacement serves"     "200 200 200 echo:hi" "$(http) $(https) $(admin) $(udp)"

touch "$work/stop"; wait $load 2>/dev/null
total=$(wc -l < "$work/load.log" | tr -d ' ')
failed=$(grep -vc '^200$' "$work/load.log")
[ "$total" -gt 50 ] && [ "$failed" = 0 ] && echo "ok    $total requests through three upgrades, none failed" || { echo "FAIL  $failed of $total requests failed: $(grep -v '^200$' "$work/load.log" | sort | uniq -c | tr '\n' ' ')"; fail=1; }

# A new koru that cannot start changes nothing for the running one.
sed 's|upstreams = \["http://127.0.0.1:19901"\]|upstreams = ["ftp://nope"]|' "$work/koru.toml" > "$work/bad.toml"
check "a bad configuration: the new one does not start" "must start with http" "$("$koru" run -c "$work/bad.toml" --upgrade 2>&1)"
check "… and the running one carries on"    "200" "$(http)"

[ $fail = 0 ] && echo "all passed" || { for f in a b c; do echo "--- $f"; grep -v pingora_core "$work/$f.log" | tail -8 | cut -c1-240; done; }
exit $fail
