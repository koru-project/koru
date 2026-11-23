#!/usr/bin/env bash
# End-to-end test of signing in to the admin interface through an OpenID
# Connect identity provider, against a small stand-in provider that signs
# its tokens with a real RSA key and checks what a provider must check
# (client secret, redirect address, PKCE).
#
# Needs: python3, curl, openssl, a release build with the admin interface.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $idp $up $waf 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

openssl genrsa -out "$work/idp.key" 2048 2>/dev/null
openssl genrsa -out "$work/other.key" 2048 2>/dev/null
printf 's3cret-of-koru\n' > "$work/secret"
echo "alice" > "$work/who"; echo "normal" > "$work/how"

cat > "$work/idp.py" <<'PY'
import base64, hashlib, json, subprocess, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, work = int(sys.argv[1]), sys.argv[2]
issuer = f"http://127.0.0.1:{port}"
users = {"alice": [], "bob": ["staff", "admins"], "carol": ["staff"]}
codes = {}
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
read = lambda name: open(f"{work}/{name}").read().strip()
def modulus(key):
    out = subprocess.run(['openssl', 'rsa', '-in', key, '-noout', '-modulus'], capture_output=True, text=True).stdout
    return b64(bytes.fromhex(out.strip().split('=')[1]))
def sign(claims, key):
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "k1"}).encode()) + '.' + b64(json.dumps(claims).encode())
    sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key], input=head.encode(), capture_output=True).stdout
    return head + '.' + b64(sig)
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, status, body, headers=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in headers: self.send_header(k, v)
        self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        url = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == '/.well-known/openid-configuration':
            return self.reply(200, {"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
                                    "userinfo_endpoint": issuer + "/userinfo", "token_endpoint_auth_methods_supported": ["client_secret_basic"]})
        if url.path == '/jwks':
            return self.reply(200, {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": modulus(f"{work}/idp.key"), "e": "AQAB"}]})
        if url.path == '/authorize':
            with open(f"{work}/authorize.log", 'a') as f: f.write(json.dumps(q) + "\n")
            if q.get('client_id') != 'koru' or q.get('response_type') != 'code' or q.get('code_challenge_method') != 'S256' or 'openid' not in q.get('scope', '').split():
                return self.reply(400, {"error": "invalid_request"})
            code = b64(hashlib.sha256(f"{time.time()}{q['state']}".encode()).digest())[:24]
            codes[code] = {"user": read('who'), "nonce": q['nonce'], "challenge": q['code_challenge'], "redirect_uri": q['redirect_uri']}
            return self.reply(302, b'', [('Location', f"{q['redirect_uri']}?code={code}&state={q['state']}")])
        if url.path == '/userinfo':
            user = self.headers.get('Authorization', '').removeprefix('Bearer access-')
            return self.reply(200, {"sub": "id-" + user, "preferred_username": user, "groups": users.get(user, [])}) if user in users else self.reply(401, {"error": "invalid_token"})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()))
        with open(f"{work}/token.log", 'a') as f: f.write(json.dumps({k: v for k, v in form.items() if k != 'code_verifier'}) + "\n")
        if self.headers.get('Authorization') != 'Basic ' + base64.b64encode(b'koru:s3cret-of-koru').decode():
            return self.reply(401, {"error": "invalid_client", "error_description": "wrong client secret"})
        grant = codes.pop(form.get('code'), None)
        if not grant or form.get('grant_type') != 'authorization_code' or form.get('redirect_uri') != grant['redirect_uri']:
            return self.reply(400, {"error": "invalid_grant", "error_description": "unknown code"})
        if b64(hashlib.sha256(form.get('code_verifier', '').encode()).digest()) != grant['challenge']:
            return self.reply(400, {"error": "invalid_grant", "error_description": "PKCE check failed"})
        how, user, now = read('how'), grant['user'], int(time.time())
        claims = {"iss": issuer, "aud": "koru", "sub": "id-" + user, "iat": now, "exp": now + 300, "nonce": grant['nonce'], "preferred_username": user, "groups": users[user]}
        if how == 'wrongaud': claims["aud"] = "another-app"
        if how == 'wrongiss': claims["iss"] = "http://127.0.0.1:1"
        if how == 'wrongnonce': claims["nonce"] = "not-the-one"
        if how == 'expired': claims["exp"] = now - 3600
        if how == 'userinfo': del claims["preferred_username"], claims["groups"]
        token = sign(claims, f"{work}/other.key" if how == 'badsig' else f"{work}/idp.key")
        if how == 'unsigned': token = b64(b'{"alg":"none"}') + '.' + token.split('.')[1] + '.'
        self.reply(200, {"access_token": "access-" + user, "token_type": "Bearer", "id_token": token})
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length', '3'); self.end_headers(); self.wfile.write(b'ok\n')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18189"]

[admin]
listen = "127.0.0.1:18199"
db = "$work/admin.db"

[admin.oidc]
issuer = "http://127.0.0.1:19251"
client_id = "koru"
client_secret_file = "$work/secret"
redirect_url = "http://127.0.0.1:18199/api/v1/auth/oidc/callback"
allowed_users = ["alice"]
allowed_groups = ["admins"]
name = "Example ID"

[[site]]
hosts = ["app.test"]
upstreams = ["http://127.0.0.1:19252"]
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
lacks() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
api=http://127.0.0.1:18199/api/v1
location() { tr -d '\r' | sed -n 's/^[Ll]ocation: //p'; }
# One whole sign-in with its own browser (cookie jar): where the callback
# sends the browser in the end.
sign_in() {
    local jar=$1 to back
    rm -f "$jar"
    to=$(curl -s -D - -o /dev/null -c "$jar" "$api/auth/oidc/login" | location)
    back=$(curl -s -D - -o /dev/null "$to" | location)
    curl -s -D - -o /dev/null -b "$jar" -c "$jar" "$back" | location
}
who() { curl -s -b "$1" "$api/auth/state"; }

KORU_PASSWORD=correct-horse-battery "$koru" admin user add admin -c "$work/koru.toml" > /dev/null || fail=1
python3 -I "$work/up.py" 19252 2>/dev/null & up=$!
"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do curl -s -o /dev/null "$api/auth/state" && break; sleep 0.1; done

# The provider is not up yet.
check "provider down: said so"           "/?oidc_error=unavailable" "$(curl -s -D - -o /dev/null "$api/auth/oidc/login" | location)"
python3 -I "$work/idp.py" 19251 "$work" 2>/dev/null & idp=$!
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:19251/jwks && break; sleep 0.1; done

check "the interface offers it"          '"oidc":"Example ID"' "$(curl -s "$api/auth/state")"
to=$(curl -s -D - -o /dev/null "$api/auth/oidc/login" | location)
check "sent to the provider"             "http://127.0.0.1:19251/authorize?response_type=code&client_id=koru" "$to"
check "with our callback address"        "redirect_uri=http%3A%2F%2F127.0.0.1%3A18199%2Fapi%2Fv1%2Fauth%2Foidc%2Fcallback" "$to"
check "with PKCE"                        "code_challenge_method=S256" "$to"
check "state cookie only for the callback" "Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax" "$(curl -s -D - -o /dev/null "$api/auth/oidc/login")"

# Allowed by name, allowed by group, not allowed.
check "alice (allowed user): signed in"  "/" "$(sign_in "$work/alice")"
check "alice: has a session"             '"name":"alice"' "$(who "$work/alice")"
check "alice: the session works"         '"version"' "$(curl -s -b "$work/alice" "$api/status")"
check "the client secret was not put in the form" '"grant_type": "authorization_code"' "$(tail -1 "$work/token.log")"
lacks "… really not"                     's3cret' "$(cat "$work/token.log")"
echo bob > "$work/who"
check "bob (allowed group): signed in"   '"name":"bob"' "$(sign_in "$work/bob" > /dev/null; who "$work/bob")"
echo carol > "$work/who"
check "carol (neither): refused"         "/?oidc_error=denied" "$(sign_in "$work/carol")"
check "carol: no session"                '"user":null' "$(who "$work/carol")"
audit=$(curl -s -b "$work/alice" "$api/audit")
check "audit: sign-ins"                  '"detail":"OIDC (http://127.0.0.1:19251), groups: staff, admins"' "$audit"
check "audit: refusals"                  '"user":"carol","client":"127.0.0.1","action":"login failed","detail":"OIDC: not on the allowed lists"' "$audit"
check "provider users have no password"  "wrong user name or password" "$(curl -s -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"alice","password":"!"}' "$api/auth/login")"
check "local passwords still work"       '"name":"admin"' "$(curl -s -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login")"

# Tokens that must not be accepted.
echo alice > "$work/who"
for how in badsig unsigned wrongaud wrongiss wrongnonce expired; do
    echo $how > "$work/how"
    check "token ($how): refused"        "/?oidc_error=failed" "$(sign_in "$work/bad")"
    check "token ($how): no session"     '"user":null' "$(who "$work/bad")"
done
check "the log says why"                 "nonce mismatch" "$(cat "$work/koru.log")"
check "… for signatures too"             "InvalidSignature" "$(cat "$work/koru.log")"
echo userinfo > "$work/how"; echo bob > "$work/who"
check "claims from the user-info endpoint" '"name":"bob"' "$(sign_in "$work/info" > /dev/null; who "$work/info")"
echo normal > "$work/how"; echo alice > "$work/who"

# The callback must belong to the browser that started the sign-in, and
# works once.
to=$(curl -s -D - -o /dev/null -c "$work/victim" "$api/auth/oidc/login" | location)
back=$(curl -s -D - -o /dev/null "$to" | location)
check "another browser's callback: refused" "/?oidc_error=failed" "$(curl -s -D - -o /dev/null "$back" | location)"
check "… and logged"                     "not started in this browser" "$(cat "$work/koru.log")"
check "the right browser: signed in"     "/" "$(curl -s -D - -o /dev/null -b "$work/victim" -c "$work/victim" "$back" | location | head -1)"
check "the same callback again: refused" "/?oidc_error=failed" "$(curl -s -D - -o /dev/null -b "$work/victim" "$back" | location)"
check "a made-up state: refused"         "/?oidc_error=failed" "$(curl -s -D - -o /dev/null -b "koru_oidc=$(printf 'a%.0s' $(seq 64))" "$api/auth/oidc/callback?code=x&state=$(printf 'a%.0s' $(seq 64))" | location)"
check "the provider's own error"         "/?oidc_error=failed" "$(curl -s -D - -o /dev/null "$api/auth/oidc/callback?error=access_denied" | location)"

# A wrong client secret is the provider's to refuse.
printf 'wrong\n' > "$work/secret"
check "wrong client secret: refused"     "/?oidc_error=failed" "$(sign_in "$work/bad")"
check "… with the provider's reason"     "wrong client secret" "$(cat "$work/koru.log")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -i 'oidc\|error' "$work/koru.log" | tail -12 | cut -c1-300; }
exit $fail
