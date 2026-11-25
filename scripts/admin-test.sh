#!/usr/bin/env bash
# End-to-end test of the admin API: users, sign-in, request guards, status,
# events, configuration edits (comments kept, stale versions refused, bad
# configurations rolled back) and history.
#
# Needs: python3, curl, openssl, a release build (cargo build --release).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

cat > "$work/koru.toml" <<TOML
# Admin test configuration.
[server]
listen_http = ["127.0.0.1:18181"]

[admin]
listen = "127.0.0.1:18190"
db = "$work/admin.db"

# The application.
[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19102"]   # the backend
mode = "block"                           # off | detect | block
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"; }
expect() {
    local name=$1 want=$2; shift 2
    local got; got=$(status "$@")
    if [ "$got" = "$want" ]; then echo "ok    $name ($got)"; else echo "FAIL  $name: wanted $want, got $got"; fail=1; fi
}
json() { python3 -c "import sys,json; print(json.load(sys.stdin)$1)"; }

api=http://127.0.0.1:18190/api/v1
jar="$work/jar"
post() { curl -s -b "$jar" -c "$jar" -X "$1" -H 'X-Koru: 1' -H 'Content-Type: application/json' "$api$2" ${3:+-d "$3"}; }

KORU_PASSWORD=short "$koru" admin user add admin -c "$work/koru.toml" > /dev/null 2>&1 && { echo "FAIL  short password accepted"; fail=1; }
KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null || fail=1
check "cli: user listed" "admin" "$("$koru" admin user list -c "$work/koru.toml")"
[ "$(stat -c %a "$work/admin.db")" = 600 ] && echo "ok    database readable by owner only" || { echo "FAIL  database mode $(stat -c %a "$work/admin.db")"; fail=1; }

python3 -I -m http.server 19102 --bind 127.0.0.1 > /dev/null 2>&1 & up=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do status "$api/auth/state" > /dev/null && break; sleep 0.1; done

expect "attack blocked"                  403 -H 'Host: app.test' "http://127.0.0.1:18181/?id=1%27%20or%20%271%27=%271"
expect "no session: 401"                 401 "$api/status"
expect "mutation without X-Koru: 403"    403 -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login"
expect "cross-origin mutation: 403"      403 -X POST -H 'X-Koru: 1' -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{}' "$api/auth/login"
check  "wrong password refused"          "wrong user name or password" "$(post POST /auth/login '{"username":"admin","password":"wrong password!!"}')"
check  "sign in"                         '"name":"admin"' "$(post POST /auth/login '{"username":"admin","password":"correct-horse-battery"}')"
check  "session cookie is HttpOnly and SameSite" "HttpOnly; SameSite=Strict" "$(curl -s -D - -o /dev/null -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login")"
sleep 1.5   # the event writer batches once a second
check  "status: site counted"            '"blocked":1' "$(curl -s -b "$jar" "$api/status")"
check  "events: stored with findings"    '"source":"sqli"' "$(curl -s -b "$jar" "$api/events?site=app.test")"
check  "stats: detector counted"         '"key":"sqli","count":1' "$(curl -s -b "$jar" "$api/events/stats")"
check  "openapi: served"                 '"/api/v1/config/sites/{index}"' "$(curl -s -b "$jar" "$api/openapi.json")"
check  "security headers"                "frame-ancestors 'none'" "$(curl -s -D - -o /dev/null http://127.0.0.1:18190/)"

version=$(curl -s -b "$jar" "$api/config" | json '["version"]')
site='{"hosts":["app.test"],"upstreams":["http://127.0.0.1:19102"],"mode":"detect","exclude":[{"path":"/api/*","detectors":["xss"]}]}'
check  "site edit applied"               '"changed":true' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":$site}")"
check  "comment on edited line kept"     'mode = "detect"                           # off | detect | block' "$(cat "$work/koru.toml")"
check  "other comments kept"             '# The application.' "$(cat "$work/koru.toml")"
expect "now detect only: forwarded"      200 -H 'Host: app.test' "http://127.0.0.1:18181/?id=1%27%20or%20%271%27=%271"
check  "stale version refused"           'has changed since it was loaded' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":$site}")"
version=$(curl -s -b "$jar" "$api/config" | json '["version"]')
check  "invalid site refused"            'must start with http://' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":{\"hosts\":[\"app.test\"],\"upstreams\":[\"ftp://x\"]}}")"
routed='{"hosts":["app.test"],"upstreams":["http://127.0.0.1:19102"],"mode":"detect","exclude":[{"path":"/api/*","detectors":["xss"]}],"response_headers":{"X-Frame-Options":"DENY"},"route":[{"path":"/old/*","redirect":"/new{path}","redirect_status":301}]}'
check  "route and header added"          '"changed":true' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":$routed}")"
check  "route written as a section"      '[[site.route]]' "$(cat "$work/koru.toml")"
expect "route in force"                  301 -H 'Host: app.test' "http://127.0.0.1:18181/old/page"
check  "header in force"                 'x-frame-options: DENY' "$(curl -s -D - -o /dev/null -H 'Host: app.test' "http://127.0.0.1:18181/" | tr 'XFO' 'xfo')"
check  "status: upstream health"         '"upstream_health":[{"upstream":"http://127.0.0.1:19102","state":"up","weight":1}]' "$(curl -s -b "$jar" "$api/status")"
# The browser challenge, switched on and off as the sites list does it.
version=$(curl -s -b "$jar" "$api/config" | json '["version"]')
check  "challenge: switched on"          '"changed":true' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":${routed%\}},\"challenge\":\"always\"}}")"
check  "challenge: written to the file"  'challenge = "always"' "$(cat "$work/koru.toml")"
check  "challenge: in force"             'x-koru-challenge: required' "$(curl -s -D - -o /dev/null -H 'Host: app.test' -H 'Accept: text/html' "http://127.0.0.1:18181/" | tr 'A-Z' 'a-z')"
version=$(curl -s -b "$jar" "$api/config" | json '["version"]')
check  "challenge: a bad one refused"    'between 1 and 24' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":${routed%\}},\"challenge\":{\"mode\":\"always\",\"difficulty\":40}}}")"
check  "challenge: switched off"         '"changed":true' "$(post PUT /config/sites/0 "{\"version\":\"$version\",\"site\":$routed}")"
expect "challenge: gone"                 200 -H 'Host: app.test' -H 'Accept: text/html' "http://127.0.0.1:18181/"
version=$(curl -s -b "$jar" "$api/config" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
check  "stream checked like the file"    'needs server.listen_https' "$(post POST /config/streams "{\"version\":\"$version\",\"entry\":{\"hosts\":[\"turn.test\"],\"upstream\":\"127.0.0.1:3478\"}}")"
check  "… and not written"               '0' "$(grep -c turn.test "$work/koru.toml")"
version=$(curl -s -b "$jar" "$api/config" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
added=$(post POST /config/tcp "{\"version\":\"$version\",\"entry\":{\"name\":\"smtp\",\"listen\":\"127.0.0.1:18125\",\"upstream\":\"127.0.0.1:2525\"}}")
check  "tcp port added"                  '"changed":true' "$added"
check  "… with nothing to warn about"    '"warnings":[]' "$added"
check  "… written as [[tcp]]"            'listen = "127.0.0.1:18125"' "$(cat "$work/koru.toml")"
check  "… and open at once, no restart"  'open' "$(python3 -I -c "import socket; socket.create_connection(('127.0.0.1', 18125), timeout=2); print('open')" 2>&1)"
version=$(curl -s -b "$jar" "$api/config" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
check  "tcp port removed"                '"changed":true' "$(post DELETE "/config/tcp/0?version=$version")"
check  "… gone from the file"            '0' "$(grep -c 18125 "$work/koru.toml")"
check  "… and closed at once"            'refused' "$(python3 -I -c "import socket; socket.create_connection(('127.0.0.1', 18125), timeout=2); print('open')" 2>&1 | tr 'A-Z' 'a-z')"
check  "an unknown list"                 'no such list' "$(post POST /config/ftp '{"version":"x","entry":{}}')"
version=$(curl -s -b "$jar" "$api/config" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
check  "server settings saved"           '"changed":true' "$(post PUT /config/server "{\"version\":\"$version\",\"server\":{\"block_contact\":\"ops@example.com\",\"health_path\":\"/healthz\"}}")"
check  "… written to [server]"           'block_contact = "ops@example.com"' "$(cat "$work/koru.toml")"
check  "… and applied"                   '"status":"ok"' "$(curl -s -H 'Host: app.test' http://127.0.0.1:18181/healthz)"
version=$(curl -s -b "$jar" "$api/config" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
check  "listeners stay in the file"      'edit the file' "$(post PUT /config/server "{\"version\":\"$version\",\"server\":{\"listen_http\":[\"0.0.0.0:80\"]}}")"
check  "password hash for basic auth"    '"hash":"$argon2id$' "$(post POST /config/hash-password '{"password":"correct-horse"}')"
check  "empty password refused"          'must be 1 to 1024' "$(post POST /config/hash-password '{"password":""}')"
version=$(curl -s -b "$jar" "$api/config" | json '["version"]')
before=$(cat "$work/koru.toml")
body=$(python3 -c 'import json,sys; t=open(sys.argv[1]).read().replace("[server]\n","[server]\nevent_log = \"/nonexistent/e.jsonl\"\n"); print(json.dumps({"version":sys.argv[2],"text":t}))' "$work/koru.toml" "$version")
check  "unloadable file rolled back"     'the file was put back' "$(post PUT /config "$body")"
[ "$(cat "$work/koru.toml")" = "$before" ] && echo "ok    file restored byte for byte" || { echo "FAIL  file not restored"; fail=1; }
check  "history kept"                    '"note":"edit site app.test"' "$(curl -s -b "$jar" "$api/config/history")"
check  "audit trail"                     '"action":"config"' "$(curl -s -b "$jar" "$api/audit")"

echo '# edited by hand' >> "$work/koru.toml"
check  "hand edit shows as pending"      '"pending_changes":true' "$(curl -s -b "$jar" "$api/status")"
check  "apply the file"                  '"ok":true' "$(post POST /config/reload)"
check  "nothing pending after"           '"pending_changes":false' "$(curl -s -b "$jar" "$api/status")"

# Other admins: added, their password set, removed.
check  "user added"                      '' "$(post POST /users '{"name":"bob","password":"bobs long password"}')"
check  "user listed"                     '"name":"bob"' "$(post GET /users)"
check  "short password refused"          'at least 12' "$(post POST /users '{"name":"carol","password":"short"}')"
check  "a name taken is refused"         'already exists' "$(post POST /users '{"name":"bob","password":"another long one"}')"
check  "bob signs in"                    '"name":"bob"' "$(curl -s -c "$work/bob" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"bob","password":"bobs long password"}' "$api/auth/login")"
check  "bob's password set"              '' "$(post PUT /users/bob/password '{"password":"bobs new long password"}')"
expect "… which ends his session"        401 -b "$work/bob" "$api/status"
check  "own password needs the current"  'with your current one' "$(post PUT /users/admin/password '{"password":"whatever long enough"}')"
check  "cannot remove yourself"          'cannot remove yourself' "$(post DELETE /users/admin)"
curl -s -c "$work/bob" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"bob","password":"bobs new long password"}' "$api/auth/login" > /dev/null
check  "user removed"                    '' "$(post DELETE /users/bob)"
expect "… and signed out"                401 -b "$work/bob" "$api/status"
check  "user changes audited"            '"action":"user removed"' "$(post GET /audit)"

check  "password change"                 '' "$(post POST /auth/password '{"current":"correct-horse-battery","new":"another long password"}')"
check  "old password no longer works"    "wrong user name or password" "$(post POST /auth/login '{"username":"admin","password":"correct-horse-battery"}')"
post POST /auth/logout > /dev/null
expect "signed out: 401"                 401 -b "$jar" "$api/status"
for _ in $(seq 10); do post POST /auth/login '{"username":"admin","password":"wrong password!!"}' > /dev/null; done
check  "repeated failures throttled"     "too many failed sign-ins" "$(post POST /auth/login '{"username":"admin","password":"another long password"}')"

# The admin listener over its own HTTPS, with a self-signed certificate.
kill $waf; wait $waf 2>/dev/null
cat > "$work/tls.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18181"]
[admin]
listen = "127.0.0.1:18191"
db = "$work/admin.db"
tls = "self-signed"
hosts = ["admin.test"]
[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19102"]
mode = "block"
ban = { after = 2, for_secs = 300 }
TOML
"$koru" run -c "$work/tls.toml" > "$work/koru-tls.log" 2>&1 & waf=$!
tapi=https://127.0.0.1:18191/api/v1
for _ in $(seq 50); do status -k "$tapi/auth/state" > /dev/null && break; sleep 0.1; done
expect "https: served"                   200 -k "$tapi/auth/state"
check  "https: HTTP/2 negotiated"        "2" "$(curl -sk -o /dev/null -w '%{http_version}' "$tapi/auth/state")"
check  "https: plain HTTP refused"       "000" "$(status "http://127.0.0.1:18191/api/v1/auth/state")"
check  "https: certificate names"        "admin.test" "$(openssl s_client -connect 127.0.0.1:18191 </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null)"
check  "https: cookie marked Secure"     "SameSite=Strict; Max-Age=604800; Secure" "$(curl -sk -D - -o /dev/null -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"another long password"}' "$tapi/auth/login")"
check  "https: fingerprint logged"       "certificate SHA-256 fingerprint" "$(cat "$work/koru-tls.log")"
[ "$(stat -c %a "$work/admin-tls.key")" = 600 ] && echo "ok    https: key readable by owner only" || { echo "FAIL  key mode"; fail=1; }

# Bans: listed, and lifted, from the admin interface.
tjar="$work/tjar"
tpost() { curl -sk -b "$tjar" -c "$tjar" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' "$tapi$1" -d "$2"; }
site() { status -H "Host: app.test" "http://127.0.0.1:18181/${1:-}"; }
tpost /auth/login '{"username":"admin","password":"another long password"}' > /dev/null
check  "bans: none to begin with"        "[]" "$(curl -sk -b "$tjar" "$tapi/bans")"
attack="?q=%27%20OR%201%3D1%20UNION%20SELECT%20password%20FROM%20users--"
check  "bans: two attacks, then banned"  "403 403 403" "$(site "$attack") $(site "$attack") $(site)"
check  "bans: listed, with the time left" '"site":"app.test","client":"127.0.0.1","seconds_left":' "$(curl -sk -b "$tjar" "$tapi/bans")"
check  "bans: signed out, not shown"     "401" "$(status -k "$tapi/bans")"
check  "bans: not an address"            "not an IP address" "$(tpost /bans/lift '{"site":"app.test","client":"someone"}')"
check  "bans: lifted"                    '"lifted":true' "$(tpost /bans/lift '{"site":"app.test","client":"127.0.0.1"}')"
check  "bans: served again"              "200" "$(site)"
check  "bans: lifting twice says so"     '"lifted":false' "$(tpost /bans/lift '{"site":"app.test","client":"127.0.0.1"}')"
check  "cache: a site's part emptied"   '"purged":true' "$(tpost /cache/purge '{"site":"app.test"}')"
check  "cache: no such site"              "no such site" "$(tpost /cache/purge '{"site":"nope.test"}')"
check  "bans: the lifting is on record"  "lift ban" "$(curl -sk -b "$tjar" "$tapi/audit")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
