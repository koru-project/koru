#!/usr/bin/env bash
# End-to-end test of `[site.trap]`: paths nothing real answers are
# answered by koru (the upstream never sees them), the client is
# remembered, a request that brings credentials weighs more, and a key
# given as bait is recognised when it comes back.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# The upstream: says what it was asked for, and keeps a list.
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        open(sys.argv[2], 'a').write(self.path + "\n")
        b = ('upstream ' + self.path).encode(); self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    do_POST = do_GET
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
: > "$work/seen"
python3 -I "$work/up.py" 19952 "$work/seen" 2>/dev/null & pids="$pids $!"
head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n" > "$work/secret"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18951"]
event_log = "$work/events.jsonl"
trusted_proxies = ["127.0.0.1"]
challenge_secret_file = "$work/secret"

[[site]]
hosts = ["trap.test"]
upstreams = ["http://127.0.0.1:19952"]
mode = "block"
ip_trust = ["203.0.113.99"]

[site.trap]
common = true
paths = ["/api/internal/*"]
bait = ["/api/v1/keys", "/.env.old"]

[site.ban]
after = 4
for_secs = 60
count = ["trap"]

[[site.route]]
path = "/wp-admin/*"

[[site]]
hosts = ["plain.test"]
upstreams = ["http://127.0.0.1:19952"]
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 600)"; fail=1;; esac
}
refute() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2* in: $(printf '%s' "$3" | head -c 600)"; fail=1;; *) echo "ok    $1";; esac
}
# A request as the client $1; prints the status and the body.
req() { local ip=$1; shift; curl -s --max-time 5 -w ' [%{http_code}]' -H 'Host: trap.test' -H "X-Forwarded-For: $ip" "$@"; }
events() { sleep 0.3; cat "$work/events.jsonl" 2>/dev/null; }

# Refused configurations.
bad() {
    printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x.test"]\nupstreams = ["http://127.0.0.1:2"]\n%s\n' "$2" > "$work/bad.toml"
    check "refused: $1" "$3" "$("$koru" check -c "$work/bad.toml" 2>&1)"
}
bad "nothing to trap"      '[site.trap]'                                   "nothing to trap"
bad "the whole site"       $'[site.trap]\npaths = ["/*"]'                   "whole site"
bad "an unknown group"     $'[site.trap]\ncommon = ["nonsense"]'            "no group"
bad "a path of a route's"  $'[site.trap]\npaths = ["/app/admin"]\n[[site.route]]\npath = "/app/*"' "served by the route /app/*"
check "accepted: the test's own" "ok" "$("$koru" check -c "$work/koru.toml" 2>&1 | tr 'A-Z' 'a-z')"

"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & pids="$pids $!"
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:18951/" && break; sleep 0.1; done
url=http://127.0.0.1:18951
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:19952/ready" && break; sleep 0.1; done
: > "$work/seen"

# Ordinary paths go to the upstream.
check  "a real path is forwarded"          "upstream /shop [200]" "$(req 198.51.100.1 "$url/shop")"

# The built-in list: 404, nothing of koru's in the answer.
r=$(req 198.51.100.1 -i "$url/.env")
check  "common: answered 404"              "[404]" "$r"
check  "common: a plain answer"            "Not Found" "$r"
refute "common: no event id"               "event_id" "$r"
refute "common: nothing says koru"         "koru" "$r"
check  "common: below a directory"         "[404]" "$(req 198.51.100.1 "$url/.git/config")"
check  "common: written another way"       "[404]" "$(req 198.51.100.1 "$url/x/..%2f.env")"
check  "common: the site's own route is no trap" "upstream /wp-admin/index.php [200]" "$(req 198.51.100.1 "$url/wp-admin/index.php")"
refute "the upstream saw no trap"          ".env" "$(cat "$work/seen")"
e=$(events)
check  "an event is written"               '"reason":"trap"' "$e"
check  "the event names the path"          '"target":"/.env"' "$e"

# The site's own paths: 401, as if there were something.
r=$(req 198.51.100.2 -i "$url/api/internal/export")
check  "paths: answered 401"               "[401]" "$r"
check  "paths: asks for a token"           "WWW-Authenticate: Bearer" "$(printf '%s' "$r" | tr -d '\r' | sed 's/www-authenticate/WWW-Authenticate/I')"
check  "paths: a plain body"               '{"error":"unauthorized"}' "$r"

# Four requests to traps ban; a ban answers everything.
for _ in 1 2 3; do req 198.51.100.3 -o /dev/null "$url/phpinfo.php" > /dev/null; done
check  "three traps: not yet banned"       "upstream /shop [200]" "$(req 198.51.100.3 "$url/shop")"
req 198.51.100.3 -o /dev/null "$url/phpinfo.php" > /dev/null
check  "the fourth bans"                   "[403]" "$(req 198.51.100.3 "$url/shop")"
check  "the ban is an event"               '"action":"ban"' "$(events)"

# Credentials brought to a trap weigh three: two requests are six.
req 198.51.100.4 -o /dev/null -H 'Authorization: Bearer guess' "$url/api/internal/users" > /dev/null
check  "one with credentials: not banned"  "upstream /shop [200]" "$(req 198.51.100.4 "$url/shop")"
req 198.51.100.4 -o /dev/null -d 'user=admin&password=admin' "$url/wp-login.php" > /dev/null
check  "two with credentials ban"          "[403]" "$(req 198.51.100.4 "$url/shop")"
check  "said in the event"                 '"reason":"trap, with credentials"' "$(events)"
refute "the password is not in the log"    "password=admin" "$(events)"

# Bait: a key that opens nothing, and is known when it comes back.
r=$(req 198.51.100.5 "$url/api/v1/keys")
check  "bait: answered 200 as JSON"        '{"api_key":"ak_' "$r"
key=$(printf '%s' "$r" | python3 -c 'import sys,json; print(json.loads(sys.stdin.read().split(" [")[0])["api_key"])')
check  "bait: as a settings file"          "API_KEY=ak_" "$(req 198.51.100.5 "$url/.env.old")"
given=$(events | grep '"target":"/api/v1/keys"' | python3 -c 'import sys,json; print(json.loads(sys.stdin.readline())["event_id"][:20])')
check  "bait: the key carries its event"   "ak_$given" "$key"
# From another address, later, on a real path.
r=$(req 198.51.100.6 -H "Authorization: Bearer $key" "$url/api/orders")
check  "bait key: refused"                 "[401]" "$r"
refute "bait key: the upstream saw nothing" "/api/orders" "$(cat "$work/seen")"
check  "bait key: the event says where from" "bait key used (given out in event $given" "$(events)"
check  "bait key: in the query too"        "[401]" "$(req 198.51.100.7 "$url/api/orders?key=$key")"
check  "a forged key is just a request"    "upstream /api/orders [200]" "$(req 198.51.100.8 -H "Authorization: Bearer ak_00000000000000000000000000000000" "$url/api/orders")"

# The key outlives a restart, signed with the server's secret.
kill $(echo $pids | awk '{print $NF}'); sleep 0.5
"$koru" run -c "$work/koru.toml" >> "$work/koru.log" 2>&1 & pids="$pids $!"
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:18951/" && break; sleep 0.1; done
check  "bait key: known after a restart"   "[401]" "$(req 198.51.100.9 -H "X-Api-Key: $key" "$url/shop")"

# A trusted address walks through: its scanner is the site's own.
check  "trusted: forwarded"                "upstream /.env [200]" "$(req 203.0.113.99 "$url/.env")"
# A site without traps.
check  "no trap: forwarded"                "upstream /.env [200]" "$(curl -s -w ' [%{http_code}]' -H 'Host: plain.test' "$url/.env")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
