#!/usr/bin/env bash
# End-to-end test of IP feeds: lists fetched from a stand-in in each of
# the usual formats (plain, Spamhaus drop.txt, Spamhaus JSON lines), and
# one read from a file; used by ip_deny and by a rule; private addresses
# never matched; kept on disk for the next start; a broken answer keeps
# the list before it.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"
mkdir -p "$work/feeds" "$work/lists"

# The lists, served as files from a directory; /html is an error page.
printf '; Spamhaus DROP List\n198.51.100.0/24 ; SBL1\n10.0.0.0/8 ; a bogon\n; EOF\n' > "$work/lists/drop.txt"
printf '203.0.113.7\n203.0.113.9\n' > "$work/lists/tor"
printf '{"cidr":"2001:db8:5::/48","sblid":"SBL2"}\n{"type":"metadata","records":1}\n' > "$work/lists/drop_v6.json"
printf '<html><body>Service unavailable</body></html>\n' > "$work/lists/html"
printf '192.0.2.50\n' > "$work/mine.txt"
cat > "$work/serve.py" <<'PY'
import sys, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
root, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        with open(log, 'a') as f: f.write(self.path + "\n")
        if self.path == '/moved':
            self.send_response(302); self.send_header('Location', '/tor'); self.send_header('Content-Length', '0'); self.end_headers(); return
        path = os.path.join(root, self.path.lstrip('/'))
        if not os.path.isfile(path):
            self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers(); return
        body = open(path, 'rb').read()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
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
python3 -I "$work/serve.py" "$work/lists" 19921 "$work/fetches.log" 2>/dev/null & lists=$!; pids="$pids $lists"
python3 -I "$work/up.py" 19922 2>/dev/null & pids="$pids $!"
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:19921/tor && break; sleep 0.1; done
: > "$work/fetches.log"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18921"]
trusted_proxies = ["127.0.0.1"]
metrics_path = "/metrics"
event_log = "$work/events.jsonl"
ip_feed_dir = "$work/feeds"

[[server.ip_feed]]
name = "drop"
url = "http://127.0.0.1:19921/drop.txt"

[[server.ip_feed]]
name = "drop6"
url = "http://127.0.0.1:19921/drop_v6.json"

[[server.ip_feed]]
name = "tor"
url = "http://127.0.0.1:19921/moved"     # redirected to /tor

[[server.ip_feed]]
name = "broken"
url = "http://127.0.0.1:19921/html"

[[server.ip_feed]]
name = "mine"
file = "$work/mine.txt"

[[site]]
hosts = ["feeds.test"]
upstreams = ["http://127.0.0.1:19922"]
ip_deny = ["feed:drop", "feed:drop6", "feed:mine", "feed:broken", "192.0.2.99"]

[[site]]
hosts = ["rule.test"]
upstreams = ["http://127.0.0.1:19922"]

[[site.rule]]
name = "no tor on admin"
action = "block"
path = "/admin/*"
ip = ["feed:tor"]
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
from() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $1" -H "X-Forwarded-For: $2" "http://127.0.0.1:18921${3:-/}"; }

"$koru" check -c "$work/koru.toml" > "$work/check.log" 2>&1 || { echo "FAIL  the configuration: $(cat "$work/check.log")"; exit 1; }
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!; pids="$pids $waf"
for _ in $(seq 100); do [ "$(from feeds.test 198.51.100.9)" = 403 ] && break; sleep 0.1; done

check "a Spamhaus drop.txt block is refused"      "403" "$(from feeds.test 198.51.100.9)"
check "… and said why, with the feed's name"      "client address is on the drop feed" "$(cat "$work/events.jsonl")"
check "Spamhaus JSON lines (IPv6)"                "403" "$(from feeds.test 2001:db8:5::1)"
check "an address no feed has"                    "200" "$(from feeds.test 198.51.101.1)"
check "a private address the list has: let in"    "200" "$(from feeds.test 10.1.2.3)"
check "a list read from a file"                   "403" "$(from feeds.test 192.0.2.50)"
check "addresses written in the list still count" "403" "$(from feeds.test 192.0.2.99)"
check "… said as before"                          "client address is denied" "$(cat "$work/events.jsonl")"
check "a rule: Tor (after a redirect) on /admin"  "403" "$(from rule.test 203.0.113.7 /admin/x)"
check "… the rule's path only"                    "200" "$(from rule.test 203.0.113.7 /)"
check "… and an address not on it"                "200" "$(from rule.test 203.0.113.8 /admin/x)"
metrics=$(curl -s -H 'Host: x' http://127.0.0.1:18921/metrics)
check "metrics: ranges per feed"                  'koru_ip_feed_ranges{feed="drop"} 2' "$metrics"
check "metrics: … the file's too"                 'koru_ip_feed_ranges{feed="mine"} 1' "$metrics"
check "metrics: how old each list is"             'koru_ip_feed_age_seconds{feed="drop"}' "$metrics"
check "an error page is not a list"               "ip feed broken: http://127.0.0.1:19921/html: no addresses in the answer" "$(cat "$work/koru.log")"
check "… and the feed holds nothing"              'koru_ip_feed_ranges{feed="broken"} 0' "$metrics"
check "fetched lists are kept on disk"            "drop.txt drop6.txt tor.txt" "$(ls "$work/feeds" | LC_ALL=C sort | tr "\n" " ")"

# The file changes: read again within seconds.
printf '192.0.2.51\n' > "$work/mine.txt"
for _ in $(seq 150); do [ "$(from feeds.test 192.0.2.51)" = 403 ] && break; sleep 0.1; done
check "a changed file is read again"              "403 200" "$(from feeds.test 192.0.2.51) $(from feeds.test 192.0.2.50)"

# A reload keeps what was fetched, and fetches nothing new.
before=$(wc -l < "$work/fetches.log")
kill -HUP $waf; sleep 1
check "a reload keeps the lists"                  "403" "$(from feeds.test 198.51.100.9)"
check "… without fetching them again"             "$before" "$(wc -l < "$work/fetches.log")"

# The next start, with the lists' server gone: the kept copies serve at once.
kill $waf; wait $waf 2>/dev/null; kill $lists
"$koru" run -c "$work/koru.toml" > "$work/koru2.log" 2>&1 & waf=$!; pids="$pids $waf"
for _ in $(seq 50); do [ "$(from feeds.test 198.51.101.1)" = 200 ] && break; sleep 0.1; done
check "after a restart, from the kept copy"       "403 403" "$(from feeds.test 198.51.100.9) $(from rule.test 203.0.113.7 /admin/x)"
sleep 6
check "a fetch that fails keeps the list"         "403" "$(from feeds.test 198.51.100.9)"

# What the configuration refuses.
bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n%s\n[[site]]\nhosts = ["x"]\nupstreams = ["http://a"]\n%s\n' "$1" "$2" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
feed='[[server.ip_feed]]
name = "tor"
url = "https://check.torproject.org/torbulkexitlist"'
check "a feed nobody declared"                    'no [[server.ip_feed]] is named "nope"' "$(bad "$feed" 'ip_deny = ["feed:nope"]')"
check "a feed in an allow list"                   "feeds are for ip_deny and for rules" "$(bad "$feed" 'ip_allow = ["feed:tor"]')"
check "a feed in an allow rule"                   "an allow rule does not take feeds" "$(bad "$feed" '[[site.rule]]
name = "x"
action = "allow"
ip = ["feed:tor"]')"
check "a feed in not_ip"                          "not_ip: feeds are not taken here" "$(bad "$feed" '[[site.rule]]
name = "x"
action = "block"
not_ip = ["feed:tor"]')"
check "fetched too often"                         "at least 600" "$(bad '[[server.ip_feed]]
name = "tor"
url = "https://example.com/x"
refresh_secs = 60' '')"
check "a feed declared twice"                     "declared twice" "$(bad "$feed
$feed" '')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
