#!/usr/bin/env bash
# End-to-end test of syslog output: events and the access log to a UDP
# receiver, then (after a reload) to a TCP one with octet-counted frames,
# then to a Unix socket; a receiver that is gone never holds up requests.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# Receivers: each message on a line of its file. The TCP one checks every
# frame's length against what follows.
cat > "$work/recv.py" <<'PY'
import sys, socket, os
kind, where, out = sys.argv[1], sys.argv[2], sys.argv[3]
def write(text):
    with open(out, 'a') as f: f.write(text + "\n")
if kind == 'udp':
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', int(where)))
    while True: write(s.recv(65535).decode())
elif kind == 'unix':
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(where)
    while True: write(s.recv(65535).decode())
else:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', int(where))); s.listen()
    while True:
        c, _ = s.accept(); buf = b''
        while True:
            data = c.recv(65536)
            if not data: break
            buf += data
            while b' ' in buf:
                n, rest = buf.split(b' ', 1)
                if not n.isdigit(): write('BAD FRAME ' + buf[:40].decode(errors='replace')); buf = b''; break
                if len(rest) < int(n): break
                write('frame-ok ' + rest[:int(n)].decode()); buf = rest[int(n):]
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
python3 -I "$work/up.py" 19932 2>/dev/null & pids="$pids $!"
python3 -I "$work/recv.py" udp 19933 "$work/udp.log" & pids="$pids $!"
python3 -I "$work/recv.py" tcp 19934 "$work/tcp.log" & tcp=$!; pids="$pids $tcp"
python3 -I "$work/recv.py" unix "$work/log.sock" "$work/unix.log" & pids="$pids $!"
sleep 0.5

config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18931"]
metrics_path = "/metrics"
event_log = "$work/events.jsonl"

[server.syslog]
$1

[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19932"]
mode = "block"
TOML
}
check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 400)"; fail=1;; esac
}
attack() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.test' "http://127.0.0.1:18931/?id=1%27%20or%20%271%27=%271"; }
plain() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.test' "http://127.0.0.1:18931/hello"; }
waitfor() { for _ in $(seq 50); do grep -q "$2" "$1" 2>/dev/null && return; sleep 0.1; done; }

config 'address = "udp://127.0.0.1:19933"
facility = "local0"
send = ["events", "access"]'
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!; pids="$pids $waf"
for _ in $(seq 50); do [ "$(plain)" = 200 ] && break; sleep 0.1; done
attack > /dev/null; waitfor "$work/udp.log" '"action":"block"'
event=$(grep '"action":"block"' "$work/udp.log" | head -1)
check "udp: an event, RFC 5424, local0 warning"   "<132>1 20" "$event"
check "… with the host, app and its kind"         " koru $waf event - {" "$event"
check "… the same JSON as the event log"          "$(grep -o '"event_id":"[0-9a-f]*"' "$work/events.jsonl" | head -1)" "$event"
check "udp: the access log too, informational"    "<134>1 " "$(grep ' access - ' "$work/udp.log" | head -1)"
check "… a request let through"                   '"target":"/hello"' "$(grep ' access - ' "$work/udp.log")"

# A reload moves it to TCP, with octet-counted frames.
config 'address = "tcp://127.0.0.1:19934"
facility = "auth"'
kill -HUP $waf; sleep 1
attack > /dev/null; plain > /dev/null; waitfor "$work/tcp.log" 'action'
check "tcp: frames whose length is right"         "frame-ok <36>1 " "$(cat "$work/tcp.log")"
check "… events only, unless asked"               "0" "$(grep -c ' access - ' "$work/tcp.log")"
check "… never a broken frame"                    "0" "$(grep -c 'BAD FRAME' "$work/tcp.log")"
check "udp gets no more"                          "1" "$(grep -c '"action":"block"' "$work/udp.log")"

# The receiver goes away: requests carry on, lines are dropped and counted.
kill $tcp; wait $tcp 2>/dev/null
start=$(date +%s%N)
for _ in $(seq 20); do attack > /dev/null; done
took=$(( ($(date +%s%N) - start) / 1000000 ))
[ "$took" -lt 5000 ] && echo "ok    a receiver that is gone holds nothing up (20 requests in ${took} ms)" || { echo "FAIL  20 requests took ${took} ms"; fail=1; }
sleep 1
check "… and what was not sent is counted"        "koru_syslog_dropped_total" "$(curl -s -H 'Host: x' http://127.0.0.1:18931/metrics | grep '^koru_syslog_dropped_total [1-9]')"
check "… said once in the log"                    "syslog: " "$(grep -c 'syslog: ' "$work/koru.log" | grep -v '^0$' | sed 's/^/syslog: /')"

# The local socket: the short form journald and rsyslog read.
config "address = \"unix:$work/log.sock\""
kill -HUP $waf; sleep 1
attack > /dev/null; waitfor "$work/unix.log" 'action'
check "unix: <PRI>koru[pid]: and the JSON"        "<132>koru[$waf]: {" "$(cat "$work/unix.log")"

# What the configuration refuses.
bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[server.syslog]\n%s\n[[site]]\nhosts = ["x"]\nupstreams = ["http://a"]\n' "$1" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
check "an address without a scheme"               "must be udp://host:port" "$(bad 'address = "10.0.0.5:514"')"
check "an unknown facility"                       "facility" "$(bad 'address = "udp://a:514"
facility = "mail9"')"
check "framing over UDP"                          "framing is for tcp" "$(bad 'address = "udp://a:514"
framing = "newline"')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
