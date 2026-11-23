#!/usr/bin/env bash
# End-to-end test of GeoIP (the client's country on events and requests)
# and of the admin interface's request log.
#
# Needs: python3, curl, a release build with the admin interface.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}

# Documentation ranges: 203.0.113.0/24 = TR, 198.51.100.0/24 = DE, 192.0.2.0/24 = US.
python3 -I "$root/scripts/make-test-mmdb.py" "$work/country.mmdb"
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(404 if self.path.startswith('/missing') else 200); self.send_header('Content-Length', '3'); self.end_headers(); self.wfile.write(b'ok\n')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18187"]
trusted_proxies = ["127.0.0.1"]
event_log = "$work/events.jsonl"
access_log = "$work/access.jsonl"
$1

[admin]
listen = "127.0.0.1:18197"
db = "$work/admin.db"

[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19221"]
mode = "block"
TOML
}
config 'geoip_db = "/nonexistent/country.mmdb"'
check "missing database is a configuration error" "server.geoip_db: cannot read" "$("$koru" check -c "$work/koru.toml" 2>&1)"
config "geoip_db = \"$work/country.mmdb\""
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null || fail=1
python3 -I "$work/up.py" 19221 2>/dev/null & up=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
url=http://127.0.0.1:18187
api=http://127.0.0.1:18197/api/v1
from() { local ip=$1; shift; curl -s -o /dev/null --max-time 5 -H 'Host: app.test' -H "X-Forwarded-For: $ip" "$@"; }
for _ in $(seq 50); do curl -s -o /dev/null "$api/auth/state" && break; sleep 0.1; done

sqli='id=1%27%20or%20%271%27=%271'
from 203.0.113.9 "$url/?$sqli"
from 203.0.113.10 "$url/login?$sqli"
from 198.51.100.7 "$url/?$sqli"
from 198.51.100.7 "$url/missing"
from 192.0.2.1 -A 'koru-geo-test' "$url/page"
from 10.1.2.3 "$url/private"
from 2001:db8::5 "$url/v6"
sleep 1.6   # the event writer batches once a second

check "event log: country"               '"country":"TR"' "$(grep -m1 '"client":"203.0.113.9"' "$work/events.jsonl")"
check "access log: country"              '"country":"US"' "$(grep -m1 '"target":"/page"' "$work/access.jsonl")"
check "access log: IPv6"                 '"country":"NL"' "$(grep -m1 '"target":"/v6"' "$work/access.jsonl")"
check "access log: unknown address"      '"country":null' "$(grep -m1 '"target":"/private"' "$work/access.jsonl")"

get() { curl -s -b "$work/jar" "$api$1"; }
curl -s -c "$work/jar" -o /dev/null -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login"
check "status: geoip on"                 '"geoip":true' "$(get /status)"
check "events: carry the country"        '"country":"TR"' "$(get '/events?client=203.0.113.9')"
count() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(len(d.get("events", d.get("requests", []))))'; }
check "events: filter by country"        "2" "$(get '/events?country=tr' | count)"
check "events: another country"          "1" "$(get '/events?country=DE' | count)"
check "stats: top countries"             '"countries":[{"key":"TR","count":2},{"key":"DE","count":1}]' "$(get '/events/stats')"

check "requests: all of them"            "7" "$(get '/requests' | count)"
check "requests: newest first"           '"target":"/v6"' "$(get '/requests?limit=1')"
check "requests: by country"             "2" "$(get '/requests?country=de' | count)"
check "requests: by status class"        "4" "$(get '/requests?status=4xx' | count)"
check "requests: by exact status"        "1" "$(get '/requests?status=404' | count)"
check "requests: by user agent"          '"target":"/page"' "$(get '/requests?q=KORU-GEO')"
check "requests: by path"                "1" "$(get '/requests?q=/login' | count)"
check "requests: by site"                "7" "$(get '/requests?site=app.test' | count)"
check "requests: no such site"           "0" "$(get '/requests?site=other.test' | count)"
seq=$(get '/requests?limit=1' | python3 -c 'import sys,json; print(json.load(sys.stdin)["requests"][0]["seq"])')
from 192.0.2.1 "$url/later"
check "requests: only newer ones"        "1" "$(get "/requests?after=$seq" | count)"
check "requests: record has the fields"  '"upstream":"127.0.0.1:19221"' "$(get '/requests?q=/later')"
check "requests: need a session"         "401" "$(curl -s -o /dev/null -w '%{http_code}' "$api/requests")"

# Blocking by country: a deny list, an allow list, and a rule.
cat >> "$work/koru.toml" <<TOML
country_deny = ["de"]

[[site.rule]]
name = "admin only from home"
action = "block"
status = 404
path = "/admin/*"
not_country = ["TR"]

[[site]]
hosts = ["home.test"]
upstreams = ["http://127.0.0.1:19221"]
country_allow = ["TR"]
ip_trust = ["10.1.2.3"]
TOML
kill -HUP $waf; sleep 1
code() { local host=$1 ip=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $host" -H "X-Forwarded-For: $ip" "$@"; }
check "deny list: refused"               "403" "$(code app.test 198.51.100.7 "$url/")"
check "deny list: others pass"           "200" "$(code app.test 203.0.113.9 "$url/")"
check "deny list: unknown address passes" "200" "$(code app.test 10.9.9.9 "$url/")"
check "rule: other countries"            "404" "$(code app.test 192.0.2.1 "$url/admin/users")"
check "rule: unknown address"            "404" "$(code app.test 10.9.9.9 "$url/admin/users")"
check "rule: the listed country"         "200" "$(code app.test 203.0.113.9 "$url/admin/users")"
check "allow list: its country"          "200" "$(code home.test 203.0.113.9 "$url/")"
check "allow list: another country"      "403" "$(code home.test 192.0.2.1 "$url/")"
check "allow list: unknown address"      "403" "$(code home.test 10.9.9.9 "$url/")"
check "allow list: trusted address"      "200" "$(code home.test 10.1.2.3 "$url/")"
check "refusals are events"              '"reason":"client country is denied"' "$(grep -m1 'country is denied' "$work/events.jsonl")"
check "… with the country"               '"country":"DE"' "$(grep -m1 'country is denied' "$work/events.jsonl")"
check "allow-list refusals too"          '"reason":"client country is not on the allow list"' "$(grep -m1 'not on the allow list' "$work/events.jsonl")"

# Country lists without a database are a configuration error, and a
# reload that would lose the database keeps the running configuration.
sed -i '/^geoip_db/d' "$work/koru.toml"
check "lists need the database"          "need server.geoip_db" "$("$koru" check -c "$work/koru.toml" 2>&1)"
kill -HUP $waf; sleep 1
check "bad reload keeps blocking"        "403" "$(code app.test 198.51.100.7 "$url/")"

# Without a database nothing changes: no country anywhere.
config ""
kill -HUP $waf; sleep 1
from 203.0.113.9 "$url/after?$sqli"; sleep 1.6
check "no database: events without country" '"country":null' "$(grep -m1 '"target":"/after' "$work/events.jsonl")"
check "no database: status says so"      '"geoip":false' "$(get /status)"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
