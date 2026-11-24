#!/usr/bin/env bash
# End-to-end test of the browser challenge: a client without a pass gets a
# page whose script solves a puzzle (run here by node, with the script koru
# serves), the answer earns a signed cookie, and the cookie lets requests
# through. Per site and per route, "always" and "suspicious"; proof of work
# and the plain script check.
#
# Needs: python3, curl, node, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
up= waf=
fail=0
koru="$root/target/release/koru"
port=18981

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"app path={self.path}\n".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
# What a browser does with the page: run koru's script against the page's
# form, and report where the form would be sent.
cat > "$work/browser.js" <<'JS'
const fs = require('fs');
const [page, script] = [fs.readFileSync(process.argv[2], 'utf8'), fs.readFileSync(process.argv[3], 'utf8')];
const fields = {};
for (const m of page.matchAll(/<input type="hidden" name="([a-z]+)" value="([^"]*)">/g)) {
  fields[m[1]] = { value: m[2].replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'") };
}
const action = page.match(/<form id="koru-challenge" method="get" action="([^"]+)"/)[1];
const started = Date.now();
const form = { elements: fields, submit() {
  const q = Object.entries(fields).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v.value)).join('&');
  console.log(action + '?' + q);
  console.error('solved in ' + (Date.now() - started) + ' ms, nonce ' + fields.nonce.value);
} };
global.document = { getElementById: (id) => (id === 'koru-challenge' ? form : null) };
eval(script);
JS

openssl rand -hex 32 > "$work/secret"
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:$port"]
challenge_secret_file = "$work/secret"
metrics_path = "/metrics"

# Everyone is challenged, except on the API.
[[site]]
hosts = ["always.test"]
upstreams = ["http://127.0.0.1:19981"]
mode = "block"
[site.challenge]
mode = "always"
difficulty = 12
[site.response_headers]
Content-Security-Policy = "default-src 'self'; style-src 'self' 'nonce-{nonce}'"
[[site.route]]
path = "/api/*"
challenge = "off"

# Only those who gave cause: here, more than 5 requests a minute.
[[site]]
hosts = ["suspicious.test"]
upstreams = ["http://127.0.0.1:19981"]
mode = "detect"
[site.challenge]
mode = "suspicious"
kind = "js"
suspect_rate = 5

# Only those the engine found something on; the site only watches (detect).
[[site]]
hosts = ["watch.test"]
upstreams = ["http://127.0.0.1:19981"]
mode = "detect"
[site.challenge]
mode = "suspicious"
difficulty = 8
suspect_rate = 0

# Off, but for one area.
[[site]]
hosts = ["area.test"]
upstreams = ["http://127.0.0.1:19981"]
[[site.route]]
path = "/login"
challenge = "always"

[[site]]
hosts = ["plain.test"]
upstreams = ["http://127.0.0.1:19981"]
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 300)"; fail=1;; esac
}
absent() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
# get HOST PATH [curl options]: as a browser asking for a page.
get() { local host=$1 path=$2; shift 2; curl -s --max-time 8 -D "$work/h" -o "$work/b" -H "Host: $host" -H 'Accept: text/html,*/*' "$@" "http://127.0.0.1:$port$path"; tr -d '\r' < "$work/h" > "$work/h2"; mv "$work/h2" "$work/h"; }
status() { head -1 "$work/h" | cut -d' ' -f2; }
hdr() { grep -i "^$1:" "$work/h" | head -1 | cut -d' ' -f2-; }
# solve HOST: run the page in $work/b through the script; the pass is in $work/jar-HOST.
solve() {
    cp "$work/b" "$work/page"
    curl -s -o "$work/challenge.js" -H "Host: $1" "http://127.0.0.1:$port/.koru/challenge.js"
    answer=$(node "$work/browser.js" "$work/page" "$work/challenge.js" 2> "$work/solve.log")
    curl -s --max-time 8 -D "$work/h" -o "$work/b" -c "$work/jar-$1" -H "Host: $1" "http://127.0.0.1:$port$answer"; tr -d '\r' < "$work/h" > "$work/h2"; mv "$work/h2" "$work/h"
}

python3 -I "$work/up.py" 19981 2>/dev/null & up=$!
"$koru" check -c "$work/koru.toml" > /dev/null || { echo "FAIL  configuration"; "$koru" check -c "$work/koru.toml"; exit 1; }
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: plain.test' "http://127.0.0.1:$port/")" = 200 ] && break; sleep 0.1; done

# --- always
get plain.test /
check "a site without it: as before"        "200 app path=/" "$(status) $(cat "$work/b")"
get always.test "/shop?item=7&x=%22"
check "no pass: the challenge page"         "403 required" "$(status) $(hdr x-koru-challenge)"
check "… not the application"               "0" "$(grep -c 'app path' "$work/b")"
check "… never cached"                      "no-store" "$(hdr cache-control)"
check "… its script is a file of the site"  '<script src="/.koru/challenge.js"></script>' "$(cat "$work/b")"
check "… its styles carry the policy's nonce" "<style nonce=\"$(hdr content-security-policy | sed -n "s/.*'nonce-\([0-9a-f]*\)'.*/\1/p")\">" "$(cat "$work/b")"
check "… in Turkish for who asks"           "Tarayıcınız denetleniyor" "$(curl -s -H 'Host: always.test' -H 'Accept: text/html' -H 'Accept-Language: tr' "http://127.0.0.1:$port/")"
solve always.test
check "the script's answer: sent on"        "303 /shop?item=7&x=%22" "$(status) $(hdr location)"
check "… with a pass"                       "koru_pass=" "$(hdr set-cookie)"
check "… for the browser only"              "HttpOnly; SameSite=Lax" "$(hdr set-cookie)"
check "… which took work"                   "solved in" "$(cat "$work/solve.log")"
get always.test "/shop?item=7" -b "$work/jar-always.test"
check "with the pass: the application"      "200 app path=/shop?item=7" "$(status) $(cat "$work/b")"
get always.test /other -b "$work/jar-always.test" -X POST -H 'Accept: application/json'
check "… for every kind of request"         "200 app path=/other" "$(status) $(cat "$work/b")"

# Without a pass, what is not a page load is refused, not shown a page.
check "a script's request without a pass"   '403 {"code":"challengeRequired","error":"browser check required"}' "$(curl -s -w '%{http_code} ' -o "$work/b" -H 'Host: always.test' -H 'Accept: application/json' "http://127.0.0.1:$port/data")$(cat "$work/b")"
curl -s -o "$work/b" -D "$work/h" -X POST -H 'Host: always.test' -H 'Accept: text/html' "http://127.0.0.1:$port/form"; tr -d '\r' < "$work/h" > "$work/h2"; mv "$work/h2" "$work/h"
check "a form post without a pass"          "403" "$(status)"
get always.test /api/items -H 'Accept: application/json'
check "a route with it off: untouched"      "200 app path=/api/items" "$(status) $(cat "$work/b")"

# What must not earn a pass.
pass=$(awk '$6 == "koru_pass" { print $7 }' "$work/jar-always.test")
get always.test / -H "Cookie: koru_pass=9999999999.12.${pass##*.}"
check "a pass with a later expiry"          "403" "$(status)"
get area.test /login -H "Cookie: koru_pass=$pass"
check "a pass is for its own site"          "403" "$(status)"
get always.test /
salt=$(sed -n 's/.*name="salt" value="\([^"]*\)".*/\1/p' "$work/b"); sig=$(sed -n 's/.*name="sig" value="\([^"]*\)".*/\1/p' "$work/b"); exp=$(sed -n 's/.*name="expires" value="\([^"]*\)".*/\1/p' "$work/b")
get always.test "/.koru/challenge?salt=$salt&expires=$exp&difficulty=12&sig=$sig&nonce=abc&to=/"
check "an answer that is not one"           "403" "$(status)"
absent "… earns no pass"                    "set-cookie" "$(tr 'A-Z' 'a-z' < "$work/h")"
get always.test "/.koru/challenge?salt=$salt&expires=$exp&difficulty=0&sig=$sig&nonce=0&to=/"
check "a puzzle made easier"                "403" "$(status)"
check "… is an event"                       "browser check failed" "$(cat "$work/koru.log")"
get always.test /
solve always.test
get always.test "$(echo "$answer" | sed 's|to=[^&]*|to=%2F%2Fevil.example%2F|')"
check "the way on never leaves the site"    "303 /" "$(status) $(hdr location)"
absent "… whatever the answer says"         "evil" "$(hdr location)"

# --- suspicious
for i in 1 2 3 4 5; do get suspicious.test "/page$i"; done
check "a quiet client is never asked"       "200 app path=/page5" "$(status) $(cat "$work/b")"
get suspicious.test /page6
check "too many requests: challenged"       "403 required" "$(status) $(hdr x-koru-challenge)"
check "the plain check asks for no work"    'name="difficulty" value="0"' "$(cat "$work/b")"
solve suspicious.test
get suspicious.test /page7 -b "$work/jar-suspicious.test"
check "… and passes once the script ran"    "200 app path=/page7" "$(status) $(cat "$work/b")"

for i in $(seq 12); do get watch.test "/page$i"; done
check "no rate set: never asked for it"     "200" "$(status)"
get watch.test "/search?q=%27%20OR%201%3D1%20UNION%20SELECT%20password%20FROM%20users--"
check "an attack, on a site that only watches" "200" "$(status)"
get watch.test /next
check "… makes its sender suspect"          "403 required" "$(status) $(hdr x-koru-challenge)"
check "… and suspects get more work"        'name="difficulty" value="12"' "$(cat "$work/b")"
solve watch.test
get watch.test /next -b "$work/jar-watch.test"
check "… which, done, lets them on"         "200 app path=/next" "$(status) $(cat "$work/b")"

# --- one area of a site
get area.test /
check "a site with it off"                  "200" "$(status)"
get area.test /login
check "… but for one route"                 "403 required" "$(status) $(hdr x-koru-challenge)"
solve area.test
get area.test /login -b "$work/jar-area.test"
check "… passed like any other"             "200 app path=/login" "$(status) $(cat "$work/b")"

metrics=$(curl -s "http://127.0.0.1:$port/metrics")
check "metrics: challenges asked for"       'koru_challenges_total{site="always.test"}' "$(echo "$metrics" | grep challenges_total)"
check "metrics: challenges passed"          'koru_challenges_passed_total{site="always.test"} 3' "$(echo "$metrics" | grep challenges_passed)"

# The same in a real browser, when one is installed (CHROME, or Playwright's):
# it must run the script under the site's Content-Security-Policy, send the
# answer and arrive at the application.
chrome=${CHROME:-$(ls -d "$HOME"/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell 2>/dev/null | tail -1)}
if [ -x "${chrome:-}" ]; then
    dom=$(timeout 60 "$chrome" --headless --no-sandbox --disable-gpu --host-resolver-rules="MAP always.test 127.0.0.1" --virtual-time-budget=20000 --dump-dom "http://always.test:$port/in-a-browser?x=1" 2>/dev/null)
    check "a real browser passes by itself"     "app path=/in-a-browser?x=1" "$dom"
else
    echo "skip  a real browser passes by itself (no browser found; set CHROME)"
fi

# A restart keeps passes, with a secret in the configuration.
kill $waf; wait $waf 2>/dev/null
"$koru" run -c "$work/koru.toml" > "$work/koru2.log" 2>&1 & waf=$!
for _ in $(seq 50); do [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: plain.test' "http://127.0.0.1:$port/")" = 200 ] && break; sleep 0.1; done
get always.test /after -b "$work/jar-always.test"
check "after a restart the pass still holds" "200 app path=/after" "$(status) $(cat "$work/b")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15 | cut -c1-240; }
exit $fail
