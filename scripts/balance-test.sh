#!/usr/bin/env bash
# End-to-end test of what a site with several upstreams needs: the
# balancing policies, the cookie that keeps a browser on its upstream,
# sending a failed request to another upstream, weights, health checks
# per route, and temporary bans.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# An upstream that says who it is. One started as `bad` fails what is
# under /flaky (503), /hang (no answer for 4s) and /drop (hangs up).
# /down fails on all of them, /<name>-down on that one only.
cat > "$work/up.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
name, port, bad = sys.argv[1], int(sys.argv[2]), len(sys.argv) > 3
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def serve(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        if 'wait' in self.path: time.sleep(2)
        if bad and '/hang' in self.path: time.sleep(4)
        if bad and '/drop' in self.path:
            self.connection.close(); return
        status = 503 if (bad and '/flaky' in self.path) or '/down' in self.path or f'/{name}-down' in self.path else 200
        out = f"{name} {self.command} body={body.decode()}\n".encode()
        self.send_response(status); self.send_header('Content-Length', str(len(out))); self.end_headers(); self.wfile.write(out)
    do_GET = do_POST = do_PUT = serve
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY
start_up() { python3 -I "$work/up.py" "$@" 2>/dev/null & pids="$pids $!"; eval "pid_$1=$!"; }
start_up a 19981 bad
start_up b 19982
start_up c 19983

KORU_PASSWORD=right "$koru" hash-password > "$work/hash" 2>/dev/null
hash=$(tail -1 "$work/hash")
three='upstreams = ["http://127.0.0.1:19981", "http://127.0.0.1:19982", "http://127.0.0.1:19983"]'
site() { case "$2" in *'mode = '*) m=;; *) m='mode = "off"';; esac; printf '\n[[site]]\nhosts = ["%s"]\n%s\n%s\n' "$1" "$m" "$2"; }
{
cat <<TOML
[server]
listen_http = ["127.0.0.1:18981"]
metrics_path = "/metrics"
trusted_proxies = ["127.0.0.2"]
TOML
site turns.test   "$three"
site least.test   "$three
balance = \"least_connections\""
site first.test   "$three
balance = \"first\""
site random.test  "$three
balance = \"random\""
site ip.test      "$three
balance = \"client_ip\""
site cookie.test  "$three
balance = \"cookie\"
[[site.route]]
path = \"/shop/*\"
upstreams = [\"http://127.0.0.1:19982\", \"http://127.0.0.1:19983\"]
balance = { policy = \"cookie\", cookie = \"shop\" }"
site retry.test   "$three
read_timeout_secs = 1
retry = { on = [503, \"timeout\"] }
[[site.route]]
path = \"/once/*\"
retry = { on = [503], attempts = 1 }
[[site.route]]
path = \"/any/*\"
retry = { on = [\"5xx\"], non_idempotent = true }"
site weight.test  "upstreams = [{ url = \"http://127.0.0.1:19981\", weight = 4 }, \"http://127.0.0.1:19982\", \"http://127.0.0.1:19983\"]"
site rweight.test "upstreams = [{ url = \"http://127.0.0.1:19981\", weight = 4 }, \"http://127.0.0.1:19982\", \"http://127.0.0.1:19983\"]
balance = \"random\""
site health.test  "upstreams = [\"http://127.0.0.1:19981\", \"http://127.0.0.1:19982\"]
health_check = { path = \"/a-down\", interval_secs = 1, unhealthy_after = 1 }
[[site.route]]
path = \"/api/*\"
upstreams = [\"http://127.0.0.1:19982\", \"http://127.0.0.1:19983\"]
health_check = { path = \"/c-down\", interval_secs = 1, unhealthy_after = 1 }
[[site.route]]
path = \"/ws/*\"
upstreams = [\"http://127.0.0.1:19981\", \"http://127.0.0.1:19983\"]
health_check = false
[[site.route]]
path = \"/inherit/*\"
upstreams = [\"http://127.0.0.1:19981\", \"http://127.0.0.1:19983\"]"
site plain.test   "$three
read_timeout_secs = 1"
site ban.test     "upstreams = [\"http://127.0.0.1:19982\"]
mode = \"block\"
ban = { after = 3, within_secs = 30, for_secs = 4 }
rate_limit = { requests = 4, window_secs = 2, burst = 4 }   # a bucket: no window edge to fall across
[[site.route]]
path = \"/staff/*\"
[site.route.basic_auth]
users = { alice = '$hash' }"
site other.test   "upstreams = [\"http://127.0.0.1:19982\"]
mode = \"block\"
ban = { after = 2, count = [\"auth\"] }"
} > "$work/koru.toml"

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
# get <host> <path> [curl options]: the answering upstream's name, or the status when it is not 200.
get() {
    local host=$1 path=$2; shift 2
    local out; out=$(curl -s --max-time 10 -w '\n%{http_code}' -H "Host: $host" "$@" "http://127.0.0.1:18981$path")
    local status=${out##*$'\n'}
    if [ "$status" = 200 ]; then printf '%s' "${out%%$'\n'*}" | cut -d' ' -f1 | tr -d '\n'; else printf '%s' "$status"; fi
}
many() { local n=$1; shift; for _ in $(seq "$n"); do get "$@"; printf ' '; done | sed 's/ $//'; }
tally() { tr ' ' '\n' | sort | uniq -c | awk '{printf "%s%s=%s", (NR>1?" ":""), $2, $1}'; }
as() { printf -- '--interface 127.0.0.2 -H X-Forwarded-For:%s' "$1"; }

"$koru" check -c "$work/koru.toml" > "$work/check.log" 2>&1 || { echo "FAIL  the configuration: $(cat "$work/check.log")"; exit 1; }
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!; pids="$pids $waf"
for _ in $(seq 50); do [ -n "$(get turns.test / 2>/dev/null | grep -E '^[abc]$')" ] && break; sleep 0.1; done

# --- policies
check "each in turn, when nothing is said"        "a=3 b=3 c=3" "$(many 9 turns.test / | tally)"
check "first: the others are spares"              "a=6" "$(many 6 first.test / | tally)"
check "random: one of them, every time"           "" "$(many 12 random.test / | tr -d 'abc ')"
[ -z "$(many 12 random.test / | tr -d 'abc ')" ] || { echo "FAIL  random answered something else"; fail=1; }
# Two requests that take two seconds occupy two upstreams; the third gets the rest.
get least.test /wait > "$work/w1" & get least.test /wait > "$work/w2" & sleep 0.5
quick=$(many 6 least.test /)
wait %% 2>/dev/null; sleep 2.2
busy="$(cat "$work/w1") $(cat "$work/w2")"
idle=$(printf 'a b c' | tr ' ' '\n' | grep -v -x -e "$(cat "$work/w1")" -e "$(cat "$work/w2")")
check "least connections: the idle one"           "$idle=6" "$(printf '%s' "$quick" | tally)"
check "… and all of them once all are idle"       "3" "$(many 9 least.test / | tr ' ' '\n' | sort -u | wc -l)"
home=$(get ip.test /)
check "client address: always the same upstream"  "$home=8" "$(many 8 ip.test / | tally)"
spread=$(for i in $(seq 1 30); do get ip.test / $(as "198.51.100.$i"); printf ' '; done | tr ' ' '\n' | grep . | sort -u | wc -l)
check "… other clients land elsewhere"            "3" "$spread"
check "… and each of them stays too"              "1" "$(many 6 ip.test / $(as 198.51.100.77) | tr ' ' '\n' | sort -u | wc -l)"

# --- weights
check "weights: four turns to one"                "a=8 b=2 c=2" "$(many 12 weight.test / | tally)"
check "… spread out, not four in a row"           "a a b a c a" "$(many 6 weight.test /)"
ra=$(many 60 rweight.test / | tr ' ' '\n' | grep -c -x a)
[ "$ra" -ge 28 ] && [ "$ra" -le 52 ] && echo "ok    … at random too ($ra of 60, 40 expected)" || { echo "FAIL  weighted random gave a $ra of 60 times"; fail=1; }

# --- health checks, per route
sleep 2.5   # every check has run at least twice
check "the site's check: a is down for the site"  "b=6" "$(many 6 health.test / | tally)"
check "a route's own check: c is down there"      "b=6" "$(many 6 health.test /api/x | tally)"
check "a route without checks: both serve"        "a=3 c=3" "$(many 6 health.test /ws/x | tally)"
check "a route that says nothing: the site's"     "c=6" "$(many 6 health.test /inherit/x | tally)"
check "… said in the log"                         "upstream http://127.0.0.1:19983 failed its health check (answered 503)" "$(cat "$work/koru.log")"

# --- the cookie
curl -s -D "$work/h1" -o "$work/b1" -H 'Host: cookie.test' http://127.0.0.1:18981/
first=$(cut -d' ' -f1 "$work/b1")
cookie=$(grep -i '^set-cookie: koru_upstream=' "$work/h1" | tr -d '\r' | sed 's/^[^:]*: //; s/;.*//')
check "a browser is told its upstream"            "koru_upstream=" "$cookie"
check "… as a session cookie scripts cannot read" "Path=/; HttpOnly; SameSite=Lax" "$(grep -i '^set-cookie' "$work/h1")"
check "… that does not show the address"          "0" "$(printf '%s' "$cookie" | grep -c -e 127 -e 1998)"
check "with the cookie: that upstream, each time" "$first=8" "$(many 8 cookie.test / -H "Cookie: other=1; $cookie" | tally)"
check "… and no cookie is set again"              "0" "$(curl -s -D - -o /dev/null -H 'Host: cookie.test' -H "Cookie: $cookie" http://127.0.0.1:18981/ | grep -ci '^set-cookie')"
check "without it: each in turn"                  "3" "$(many 6 cookie.test / | tr ' ' '\n' | sort -u | wc -l)"
check "a cookie of someone's making: as if none"  "200" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: cookie.test' -H 'Cookie: koru_upstream=0000000000000000' http://127.0.0.1:18981/)"
check "… and it is put right"                     "1" "$(curl -s -D - -o /dev/null -H 'Host: cookie.test' -H 'Cookie: koru_upstream=0000000000000000' http://127.0.0.1:18981/ | grep -ci '^set-cookie: koru_upstream=')"
check "a route's upstreams: its own cookie"       "shop=" "$(curl -s -D - -o /dev/null -H 'Host: cookie.test' http://127.0.0.1:18981/shop/x | grep -i '^set-cookie')"
# The browser's upstream goes away: it is moved, and told so.
pin=$(curl -s -D "$work/h2" -o "$work/b2" -H 'Host: cookie.test' http://127.0.0.1:18981/shop/x; cut -d' ' -f1 "$work/b2")
shop=$(grep -i '^set-cookie: shop=' "$work/h2" | tr -d '\r' | sed 's/^[^:]*: //; s/;.*//')
eval "kill \$pid_$pin"; sleep 0.3
other=$([ "$pin" = b ] && echo c || echo b)
moved=$(curl -s -D "$work/h3" -H 'Host: cookie.test' -H "Cookie: $shop" http://127.0.0.1:18981/shop/x | cut -d' ' -f1)
check "its upstream is gone: the other serves"    "$other" "$moved"
check "… and the cookie now names that one"       "1" "$(grep -ci '^set-cookie: shop=' "$work/h3")"
[ "$pin" = b ] && start_up b 19982 || start_up c 19983
sleep 11   # the upstream that refused is left alone for ten seconds

# --- retries
check "without retry: the 503 reaches the client" "503=2" "$(many 6 plain.test /flaky | tally)"
check "with it: another upstream answers"         "0" "$(many 9 retry.test /flaky | tr ' ' '\n' | grep -c -v -x -e b -e c)"
check "… said in the log"                         "answered 503; sending the request to another" "$(cat "$work/koru.log")"
check "a POST is not sent twice"                  "503=2" "$(many 6 retry.test /flaky -X POST -d x=1 | tally)"
check "… unless the site says it may be"          "0" "$(many 6 retry.test /any/flaky -X POST -d x=1 | tr ' ' '\n' | grep -c -v -x -e b -e c)"
check "… and its body arrives whole"              "POST body=x=1" "$(for _ in 1 2 3; do curl -s -H 'Host: retry.test' -d x=1 http://127.0.0.1:18981/any/flaky; done)"
check "every upstream fails: the last one's 503"  "503=6" "$(many 6 retry.test /down | tally)"
check "… one more try at most, where so limited"  "503=6" "$(many 6 retry.test /once/down | tally)"
check "no answer in time, without retry: 504"     "504=2" "$(many 6 plain.test /hang | tally)"
check "… with it: another upstream answers"       "0" "$(many 6 retry.test /hang | tr ' ' '\n' | grep -c -v -x -e b -e c)"
check "the upstream hangs up: another answers"    "0" "$(many 6 retry.test /drop | tr ' ' '\n' | grep -c -v -x -e b -e c)"
check "a status not named is not retried"         "404" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: unknown.test' http://127.0.0.1:18981/)"

# --- bans
ban() { curl -s --max-time 5 -o "$work/ban.body" -w '%{http_code}' -H 'Host: ban.test' "$@"; }
check "under the limit: served"                   "200 200 200 200" "$(for _ in 1 2 3 4; do ban http://127.0.0.1:18981/; printf ' '; done)"
check "over it: refused, three times"             "429 429 429" "$(for _ in 1 2 3; do ban http://127.0.0.1:18981/; printf ' '; done)"
check "then banned"                               "403" "$(ban -D "$work/ban.h" http://127.0.0.1:18981/)"
check "… told so, and for how long"               "banned" "$(cat "$work/ban.body")"
check "… in a header too"                         "retry-after:" "$(tr 'A-Z' 'a-z' < "$work/ban.h")"
sleep 2.2
check "… though the rate limit's window is over"  "403" "$(ban http://127.0.0.1:18981/)"
check "another client is not"                     "200" "$(ban $(as 198.51.100.9) http://127.0.0.1:18981/)"
check "nor is this one on another site"           "200" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: turns.test' http://127.0.0.1:18981/)"
check "counted"                                   'koru_banned_clients{site="ban.test"} 1' "$(curl -s http://127.0.0.1:18981/metrics | grep banned)"
check "one event for the ban, not one a request"  "1" "$(grep -c 'banned for 4s' "$work/koru.log")"
sleep 2.5
check "the ban ends"                              "200" "$(ban http://127.0.0.1:18981/)"
attack() { ban $(as "$1") "http://127.0.0.1:18981/?q=%27%20OR%201%3D1%20UNION%20SELECT%20password%20FROM%20users--"; }
check "attacks count: blocked three times"        "403 403 403" "$(attack 198.51.100.20; printf ' '; attack 198.51.100.20; printf ' '; attack 198.51.100.20)"
check "… then an innocent request is refused too" "403 banned" "$(ban $(as 198.51.100.20) http://127.0.0.1:18981/) $(grep -o banned "$work/ban.body" | head -1)"
wrong() { ban $(as "$1") -u alice:wrong http://127.0.0.1:18981/staff/x; }
check "wrong passwords count"                     "401 401 401 403" "$(wrong 198.51.100.30; printf ' '; wrong 198.51.100.30; printf ' '; wrong 198.51.100.30; printf ' '; ban $(as 198.51.100.30) -u alice:right http://127.0.0.1:18981/staff/x)"
check "the right one is no offence"               "200 200 200 200" "$(for _ in 1 2 3 4; do ban $(as 198.51.100.31) -u alice:right http://127.0.0.1:18981/staff/x; printf ' '; sleep 0.6; done)"
other() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: other.test' $(as 198.51.100.40) "http://127.0.0.1:18981/?q=%27%20OR%201%3D1%20UNION%20SELECT%20password%20FROM%20users--"; }
check "only what the site counts"                 "403 403 403 200" "$(other; printf ' '; other; printf ' '; other; printf ' '; curl -s -o /dev/null -w '%{http_code}' -H 'Host: other.test' $(as 198.51.100.40) http://127.0.0.1:18981/)"

# --- what the configuration refuses
bad() { printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x"]\n%s\n' "$1" > "$work/bad.toml"; "$koru" check -c "$work/bad.toml" 2>&1; }
check "an unknown policy"                         "unknown policy" "$(bad 'upstreams = ["http://a"]
balance = "fastest"')"
check "balance without upstreams"                 "the site has none" "$(bad 'root = "/tmp"
balance = "random"')"
check "a route's balance without its upstreams"   "set balance on the site" "$(bad 'upstreams = ["http://a"]
[[site.route]]
path = "/x"
balance = "random"')"
check "retry on a status that is no failure"      "not a server error" "$(bad 'upstreams = ["http://a"]
retry = { on = [404] }')"
check "a ban without a count"                     "after" "$(bad 'upstreams = ["http://a"]
ban = { for_secs = 5 }')"
check "a weight out of range"                     "weight must be 1 to 100" "$(bad 'upstreams = [{ url = "http://a", weight = 0 }]')"
check "an upstream listed twice"                  "give it a weight instead" "$(bad 'upstreams = ["http://a", "http://a"]')"
check "a route's check without its upstreams"     "for its own" "$(bad 'upstreams = ["http://a"]
[[site.route]]
path = "/x"
health_check = { path = "/ping" }')"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
