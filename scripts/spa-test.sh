#!/usr/bin/env bash
# End-to-end test of serving a single-page app's files as its own web server
# would: a nonce made for each response, in the Content-Security-Policy
# header and in the page (`{nonce}`, `substitute`); exact files or 404 beside
# the fallback to /index.html; compressed copies (`precompressed`); a root
# and a policy per host.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $waf 2>/dev/null; rm -rf "$work"' EXIT
waf=
fail=0
koru="$root/target/release/koru"
port=18971

mkdir -p "$work/drive/assets" "$work/drive/crypto-wasm" "$work/mail/assets"
page() { printf '<!doctype html><html><head><meta name="csp-nonce" content="__APP_NONCE__"><title>%s</title></head><body>%s __APP_NONCE__ %s</body></html>\n' "$1" "$1" "$(head -c 3000 /dev/zero | tr '\0' 'x')"; }
page drive > "$work/drive/index.html"
page mail > "$work/mail/index.html"
# A stale compressed copy of the page: must never be served.
printf 'STALE' > "$work/drive/index.html.br"
printf 'console.log("app")\n' > "$work/drive/assets/app-1a2b.js"
printf 'BROTLI-COPY' > "$work/drive/assets/app-1a2b.js.br"
printf 'GZIP-COPY' > "$work/drive/assets/app-1a2b.js.gz"
python3 -I -c "print('body{color:red}' * 400)" > "$work/drive/assets/plain.css"
printf '\0asm\1\0\0\0' > "$work/drive/crypto-wasm/mod.wasm"
printf 'self.addEventListener("fetch",()=>{})\n' > "$work/drive/kutup-sw.js"
printf '{"name":"drive"}' > "$work/drive/app.webmanifest"
printf 'export default 1\n' > "$work/drive/assets/mod.mjs"
printf 'font' > "$work/drive/assets/a.woff2"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:$port"]

[[site]]
hosts = ["drive.test"]
root = "$work/drive"
fallback = "/index.html"
mode = "block"
compress = true
substitute = { "__APP_NONCE__" = "{nonce}" }

[site.response_headers]
Content-Security-Policy = "default-src 'self'; style-src 'self' 'nonce-{nonce}'; frame-ancestors 'none'"
Cache-Control = "no-cache"

# Exact files or 404: no fallback here.
[[site.route]]
path = "/assets/*"
root = "$work/drive"
mode = "off"
precompressed = true
[site.route.response_headers]
Cache-Control = "public, max-age=31536000, immutable"

[[site.route]]
path = "/*-wasm/*"
root = "$work/drive"
mode = "off"

[[site.route]]
path = "/kutup-sw.js"
root = "$work/drive"
mode = "off"

[[site]]
hosts = ["mail.test"]
root = "$work/mail"
fallback = "/index.html"
substitute = { "__APP_NONCE__" = "{nonce}" }
[site.response_headers]
Content-Security-Policy-Report-Only = "style-src 'nonce-{nonce}'; frame-ancestors https://drive.test"
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
absent() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2*, got: $3"; fail=1;; *) echo "ok    $1";; esac
}
# get HOST PATH [curl options]: headers in $work/h, body in $work/b.
get() { local host=$1 path=$2; shift 2; curl -s --max-time 6 -D "$work/h" -o "$work/b" -H "Host: $host" "$@" "http://127.0.0.1:$port$path" ; tr -d '\r' < "$work/h" > "$work/h2"; mv "$work/h2" "$work/h"; }
hdr() { grep -i "^$1:" "$work/h" | head -1 | cut -d' ' -f2-; }
status() { head -1 "$work/h" | cut -d' ' -f2; }
header_nonce() { hdr "${1:-content-security-policy}" | sed -n "s/.*'nonce-\([0-9a-f]*\)'.*/\1/p"; }
page_nonce() { sed -n 's/.*name="csp-nonce" content="\([^"]*\)".*/\1/p' "${1:-$work/b}"; }

"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
for _ in $(seq 50); do curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$port/" && break; sleep 0.1; done

# --- the nonce
get drive.test /
n1=$(header_nonce); p1=$(page_nonce)
check "the page: 200"                         "200" "$(status)"
check "a nonce of 128 bits, as hex"           "32" "${#n1}"
check "the same in the header and the page"   "$n1" "$p1"
check "only the first occurrence is replaced" "drive __APP_NONCE__" "$(cat "$work/b")"
check "the rest of the policy is as written"  "default-src 'self'; style-src 'self' 'nonce-$n1'; frame-ancestors 'none'" "$(hdr content-security-policy)"
get drive.test /
n2=$(header_nonce)
[ -n "$n2" ] && [ "$n1" != "$n2" ] && echo "ok    another response, another nonce" || { echo "FAIL  another response, another nonce: $n1 $n2"; fail=1; }
check "… again the same in header and page"   "$n2" "$(page_nonce)"
# 200 nonces, none twice.
for _ in $(seq 200); do curl -s -o /dev/null -D - -H 'Host: drive.test' "http://127.0.0.1:$port/" | sed -n "s/.*'nonce-\([0-9a-f]*\)'.*/\1/p"; done | sort -u | wc -l > "$work/count"
check "200 responses, 200 nonces"             "200" "$(tr -d ' ' < "$work/count")"

# --- never from a cache
get drive.test /
absent "the page has no ETag"                 "etag" "$(tr 'A-Z' 'a-z' < "$work/h")"
absent "… and no Last-Modified"               "last-modified" "$(tr 'A-Z' 'a-z' < "$work/h")"
absent "… and takes no ranges"                "accept-ranges" "$(tr 'A-Z' 'a-z' < "$work/h")"
check "Cache-Control: no-cache"               "no-cache" "$(hdr cache-control)"
get drive.test / -H 'If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT' -H 'If-None-Match: *'
check "a revalidation gets the page anew"     "200" "$(status)"
get drive.test / -H 'Range: bytes=0-9'
check "a range gets the whole page"           "200 $(header_nonce)" "$(status) $(page_nonce)"
get drive.test / -H 'Accept-Encoding: br'
absent "the stale compressed copy is not served" "STALE" "$(cat "$work/b")"
get drive.test / -H 'Accept-Encoding: gzip'
check "compressed on the way out"             "gzip" "$(hdr content-encoding)"
check "… the nonce in it is the header's"     "$(header_nonce)" "$(python3 -I -c "import gzip,sys; sys.stdout.write(gzip.decompress(open(sys.argv[1],'rb').read()).decode())" "$work/b" | page_nonce /dev/stdin)"
get drive.test / -I
check "HEAD: the header carries a nonce"      "32" "$(header_nonce | tr -d '\n' | wc -c | tr -d ' ')"

# --- the fallback, and exact files beside it
get drive.test /folders/42/settings
check "an app path gets the page"             "200 <title>drive" "$(status) $(grep -o '<title>[a-z]*' "$work/b")"
check "… with its nonce"                      "$(header_nonce)" "$(page_nonce)"
get drive.test /assets/app-1a2b.js
check "an asset: 200, cached for good"        "200 public, max-age=31536000, immutable" "$(status) $(hdr cache-control)"
check "… with validators"                     "W/" "$(hdr etag)"
check "… as it is on disk"                    'console.log("app")' "$(cat "$work/b")"
get drive.test /assets/gone-9f.js
check "a missing asset is 404, not the page"  "404" "$(status)"
absent "… and not cached for good"            "immutable" "$(hdr cache-control)"
get drive.test /crypto-wasm/gone.wasm
check "a missing WASM file is 404"            "404" "$(status)"
get drive.test /crypto-wasm/mod.wasm
check "WASM: its type, and no-cache"          "application/wasm no-cache" "$(hdr content-type) $(hdr cache-control)" 2>/dev/null
get drive.test /kutup-sw.js
check "the service worker: exact, no-cache"   "200 text/javascript; charset=utf-8 no-cache" "$(status) $(hdr content-type) $(hdr cache-control)"
get drive.test /app.webmanifest
check "types: webmanifest"                    "application/manifest+json" "$(hdr content-type)"
get drive.test /assets/mod.mjs
check "types: mjs"                            "text/javascript" "$(hdr content-type)"
get drive.test /assets/a.woff2
check "types: woff2"                          "font/woff2" "$(hdr content-type)"

# --- compressed copies
get drive.test /assets/app-1a2b.js -H 'Accept-Encoding: gzip, deflate, br, zstd'
check "precompressed: br for who accepts it"  "br BROTLI-COPY" "$(hdr content-encoding) $(cat "$work/b")"
check "… as JavaScript, varying"              "text/javascript; charset=utf-8 Accept-Encoding" "$(hdr content-type) $(hdr vary)"
check "… with its own length"                 "11" "$(hdr content-length)"
etag_br=$(hdr etag)
get drive.test /assets/app-1a2b.js -H 'Accept-Encoding: gzip'
check "precompressed: gzip otherwise"         "gzip GZIP-COPY" "$(hdr content-encoding) $(cat "$work/b")"
get drive.test /assets/app-1a2b.js
check "no Accept-Encoding: the file itself"   'console.log("app")' "$(cat "$work/b")"
absent "… without Content-Encoding"           "content-encoding" "$(tr 'A-Z' 'a-z' < "$work/h")"
check "… still varying"                       "Accept-Encoding" "$(hdr vary)"
get drive.test /assets/app-1a2b.js -H 'Accept-Encoding: br' -H "If-None-Match: $etag_br"
check "the copy revalidates: 304"             "304" "$(status)"
get drive.test /assets/app-1a2b.js -H 'Accept-Encoding: br' -H 'Range: bytes=0-6'
check "a range is of the file itself"         "206 console" "$(status) $(cat "$work/b")"
get drive.test /assets/plain.css -H 'Accept-Encoding: gzip'
check "no copy: compressed on the way out"    "gzip" "$(hdr content-encoding)"
check "… to the same content"                 "body{color:red}body" "$(python3 -I -c "import gzip,sys; sys.stdout.write(gzip.decompress(open(sys.argv[1],'rb').read()).decode()[:19])" "$work/b")"

# --- hosts, policies, inspection
get mail.test /
check "another host: its own files"           "<title>mail" "$(grep -o '<title>[a-z]*' "$work/b")"
check "… its own policy"                      "frame-ancestors https://drive.test" "$(hdr content-security-policy-report-only)"
check "… its own nonce, in header and page"   "$(header_nonce content-security-policy-report-only)" "$(page_nonce)"
absent "… and not the other's header"         "content-security-policy:" "$(tr 'A-Z' 'a-z' < "$work/h")"
get other.test /
check "a host not listed: 404"                "404" "$(status)"
absent "… and no files"                       "csp-nonce" "$(cat "$work/b")"
get drive.test "/assets/app-1a2b.js?q=%3Cscript%3Ealert(1)%3C/script%3E"
check "static routes are not inspected"       "200" "$(status)"
get drive.test "/?q=%3Cscript%3Ealert(1)%3C/script%3E" -H 'Accept: text/html'
check "elsewhere an attack is blocked"        "403" "$(status)"
bn=$(header_nonce)
check "koru's own page carries the nonce"     "<style nonce=\"$bn\">" "$(cat "$work/b")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; grep -v pingora_core "$work/koru.log" | tail -15; }
exit $fail
