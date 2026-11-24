#!/usr/bin/env bash
# End-to-end test of [[tcp]] and [[udp]]: ports of their own forwarded
# whole to an upstream. 127.0.0.1 is the usual client, 127.0.0.2 a denied
# one, 127.0.0.3 a load balancer that sends the PROXY protocol.
#
# Needs: python3, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $echo $pp $uecho $uecho2 $upp $waf 2>/dev/null; rm -rf "$work"' EXIT
echo= pp= uecho= uecho2= upp= waf=
fail=0
koru="$root/target/release/koru"

# TCP upstreams: an echo, and one that notes a PROXY v1 line then echoes.
cat > "$work/tcp.py" <<'PY'
import socket, sys, threading
port, mode, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def serve(c):
    try:
        if mode == 'proxy':
            line = b''
            while not line.endswith(b'\r\n'):
                b = c.recv(1)
                if not b: return
                line += b
            with open(log, 'a') as f: f.write(line.decode().strip() + "\n")
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(b'echo:' + d)
    finally:
        c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(64)
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
# A UDP upstream: answers each datagram with its tag and the sender's port.
cat > "$work/udp.py" <<'PY'
import socket, sys
port, tag = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
while True:
    d, a = s.recvfrom(65535)
    s.sendto(f"{tag}:{d.decode()}".encode(), a)
PY
# A UDP upstream that reads a PROXY v2 header when one is there.
cat > "$work/udp-pp.py" <<'PY'
import socket, struct, sys
port = int(sys.argv[1])
SIG = b'\r\n\r\n\x00\r\nQUIT\n'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
while True:
    d, a = s.recvfrom(65535)
    if d.startswith(SIG):
        fam, n = d[13], struct.unpack('!H', d[14:16])[0]
        body, payload = d[16:16 + n], d[16 + n:]
        ip = socket.inet_ntoa(body[0:4]); sport = struct.unpack('!H', body[8:10])[0]; dport = struct.unpack('!H', body[10:12])[0]
        s.sendto(f"pp[{fam:#04x} {ip}:{sport}>{dport}]{payload.decode()}".encode(), a)
    else:
        s.sendto(b"plain:" + d, a)
PY
# Clients.
cat > "$work/c.py" <<'PY'
import socket, struct, sys, time
kind, src, port, msg = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    if kind == 'tcp' or kind == 'tcp-proxy' or kind == 'tcp-idle':
        s = socket.create_connection(('127.0.0.1', port), timeout=3, source_address=(src, 0))
        if kind == 'tcp-proxy':
            s.sendall(f'PROXY TCP4 198.51.100.9 127.0.0.1 41000 {port}\r\n'.encode())
        if kind == 'tcp-idle':
            time.sleep(2.5)
            s.sendall(msg.encode())
            print(s.recv(4096).decode() or 'closed')
        else:
            s.sendall(msg.encode()); print(s.recv(4096).decode() or 'closed')
    else:
        # udp: N datagrams from one socket, replies printed. udp-bal:<ip>:
        # as a load balancer, the first datagram (or, with udp-bal-all,
        # each) carries a PROXY v2 header naming <ip>:5555.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(1.5)
        out = []
        named = kind.split(':')[1] if ':' in kind else None
        for i, m in enumerate(msg.split(',')):
            d = m.encode()
            if named and (i == 0 or kind.startswith('udp-bal-all')):
                body = socket.inet_aton(named) + socket.inet_aton('127.0.0.1') + struct.pack('!HH', 5555, port)
                d = b'\r\n\r\n\x00\r\nQUIT\n' + bytes([0x21, 0x12]) + struct.pack('!H', len(body)) + body + d
            s.sendto(d, ('127.0.0.1', port))
            try: out.append(s.recv(65535).decode())
            except socket.timeout: out.append('timeout')
        print(' '.join(out))
except (ConnectionError, OSError) as e:
    print('closed')
PY

config() {
cat > "$work/koru.toml" <<TOML
[server]
proxy_protocol_from = ["127.0.0.3"]
access_log = "$work/access.jsonl"

[[tcp]]
name = "echo"
listen = "127.0.0.1:18701"
upstream = "127.0.0.1:19701"
ip_deny = ["127.0.0.2"]

[[tcp]]
name = "relay"
listen = "127.0.0.1:18702"
upstream = "127.0.0.1:19702"
proxy_protocol = "v1"
idle_timeout_secs = 1

[[udp]]
name = "turn-udp"
listen = "127.0.0.1:18711"
upstream = "127.0.0.1:$1"
ip_deny = ["127.0.0.2"]
idle_timeout_secs = 1
max_sessions = 2

[[udp]]
name = "pp-every"
listen = "127.0.0.1:18712"
upstream = "127.0.0.1:19713"
proxy_protocol = "v2"

[[udp]]
name = "pp-first"
listen = "127.0.0.1:18713"
upstream = "127.0.0.1:19713"
proxy_protocol = "v2"
proxy_protocol_framing = "first-datagram"
TOML
}
config 19711

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
c() { python3 -I "$work/c.py" "$@"; }

"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
python3 -I "$work/tcp.py" 19701 echo - 2>/dev/null & echo=$!
python3 -I "$work/tcp.py" 19702 proxy "$work/pp.log" 2>/dev/null & pp=$!
python3 -I "$work/udp.py" 19711 one 2>/dev/null & uecho=$!
python3 -I "$work/udp.py" 19712 two 2>/dev/null & uecho2=$!
python3 -I "$work/udp-pp.py" 19713 2>/dev/null & upp=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do c tcp 127.0.0.1 18701 hi | grep -q echo && break; sleep 0.1; done

# TCP
check "tcp: forwarded both ways"            "echo:hello"                  "$(c tcp 127.0.0.1 18701 hello)"
check "tcp: a denied client is closed"      "closed"                      "$(c tcp 127.0.0.2 18701 hello)"
check "tcp: PROXY v1 to the upstream"       "echo:x"                      "$(c tcp 127.0.0.1 18702 x)"
check "… naming the client"                 "PROXY TCP4 127.0.0.1 127.0.0.1 " "$(tail -1 "$work/pp.log")"
check "tcp: from the balancer, the client it names" "echo:y"              "$(c tcp-proxy 127.0.0.3 18702 y)"
check "… goes on to the upstream"           "PROXY TCP4 198.51.100.9 127.0.0.1 41000 18702" "$(tail -1 "$work/pp.log")"
check "tcp: closed after the idle timeout"  "closed"                      "$(c tcp-idle 127.0.0.1 18702 late)"
check "tcp: an access-log line"             '"tcp":"echo"'                "$(cat "$work/access.jsonl")"
check "… with the bytes"                    '"bytes_from_client":5,"bytes_to_client":10' "$(grep '"tcp":"echo"' "$work/access.jsonl")"
check "… and the refusal"                   '"error":"client address not allowed"' "$(cat "$work/access.jsonl")"

# UDP
check "udp: forwarded both ways"            "one:a one:b"                 "$(c udp 127.0.0.1 18711 a,b)"
check "udp: a denied client gets nothing"   "timeout"                     "$(c udp 127.0.0.2 18711 a)"
# Two sessions open at once (each client holds its own for a second), a third is dropped.
c udp 127.0.0.1 18711 s1,s1 > "$work/u1" & u1=$!
c udp 127.0.0.1 18711 s2,s2 > "$work/u2" & u2=$!
sleep 0.3
check "udp: max_sessions refuses a third"   "timeout"                     "$(c udp 127.0.0.1 18711 s3)"
wait $u1 $u2
check "… the two had their own replies"     "one:s1 one:s1 | one:s2 one:s2" "$(cat "$work/u1") | $(cat "$work/u2")"
sleep 2
check "udp: idle sessions end, logged"      '"udp":"turn-udp"'            "$(cat "$work/access.jsonl")"
check "… with the bytes"                    '"bytes_from_client":2'       "$(grep '"udp":"turn-udp"' "$work/access.jsonl" | head -1)"

# The PROXY protocol on UDP: the v2 header with the DGRAM transport (0x12).
check "udp: PROXY v2 on every datagram"     "pp[0x12 127.0.0.1:" "$(c udp 127.0.0.1 18712 a,b)"
check "… both of them"                      "]a pp[0x12"                  "$(c udp 127.0.0.1 18712 a,b)"
check "… with the port it came to"          ">18712]"                     "$(c udp 127.0.0.1 18712 a)"
check "udp: PROXY v2 on the first only"     "]a plain:b"                  "$(c udp 127.0.0.1 18713 a,b)"

# From a load balancer: its header names the client.
check "udp via a balancer: the client it names" "pp[0x12 198.51.100.20:5555>18712]x" "$(c udp-bal:198.51.100.20 127.0.0.3 18712 x)"
check "… on later datagrams without a header too" "]x pp[0x12 198.51.100.20:5555>18712]y" "$(c udp-bal:198.51.100.20 127.0.0.3 18712 x,y)"
check "… a first datagram without one: dropped" "timeout"                   "$(c udp 127.0.0.3 18712 x)"
check "… the named client's IP rules apply" "timeout"                       "$(c udp-bal:127.0.0.2 127.0.0.3 18711 x)"

# A reload moves the UDP upstream: new sessions go to the new one.
config 19712
kill -HUP $waf; sleep 1
check "udp: the upstream follows a reload"  "two:z"                       "$(c udp 127.0.0.1 18711 z)"

# A port in use stops start-up.
python3 -I -c "import socket,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',18721)); time.sleep(5)" & holder=$!
sleep 0.3
sed 's/18711/18721/; s/18712/18722/; s/18713/18723/; s/18701/18731/; s/18702/18732/' "$work/koru.toml" > "$work/busy.toml"
check "udp: a port in use stops start-up"   "cannot listen on udp 127.0.0.1:18721" "$(timeout 5 "$koru" run -c "$work/busy.toml" 2>&1)"
kill $holder 2>/dev/null

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
