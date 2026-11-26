#!/usr/bin/env bash
# End-to-end test of `[site.maze]`: links people do not see are put into
# the pages of suspected clients, lead into pages koru writes itself, and
# a client that follows them deep enough is marked; robots.txt forbids the
# maze; search engines and ordinary visitors never see it.
#
# Needs: python3, curl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"

# The upstream of $1: a page, some JSON, and a robots.txt where $3 is "robots".
cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self, status, kind, text):
        b = text.encode(); self.send_response(status); self.send_header('Content-Type', kind); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        open(sys.argv[2], 'a').write(self.path + "\n")
        if self.path == '/robots.txt':
            if sys.argv[3] == 'robots': self.answer(200, 'text/plain', 'User-agent: *\nDisallow: /private/\n')
            else: self.answer(404, 'text/html', '<html><body>no such page</body></html>')
        elif self.path.startswith('/api'): self.answer(200, 'application/json', '{"html":"</body>"}')
        elif self.path == '/missing': self.answer(404, 'text/html', '<html><body>gone</body></html>')
        else: self.answer(200, 'text/html; charset=utf-8', '<html><body><h1>Shop</h1></body></html>')
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
: > "$work/seen"
python3 -I "$work/up.py" 19962 "$work/seen" robots 2>/dev/null & pids="$pids $!"
python3 -I "$work/up.py" 19963 "$work/seen" none 2>/dev/null & pids="$pids $!"

cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18961"]
event_log = "$work/events.jsonl"
trusted_proxies = ["127.0.0.1"]

[[site]]
hosts = ["maze.test"]
upstreams = ["http://127.0.0.1:19962"]
mode = "block"
compress = true

[site.maze]
ban = true

[site.trap]
paths = ["/api/internal/*"]

[site.ban]
after = 3
for_secs = 60
count = ["trap"]

[[site]]
hosts = ["all.test"]
upstreams = ["http://127.0.0.1:19963"]

[site.maze]
show = "everyone"
depth = 2

[[site]]
hosts = ["quiet.test"]
upstreams = ["http://127.0.0.1:19962"]

[site.maze]
robots = false

[[site]]
hosts = ["plain.test"]
upstreams = ["http://127.0.0.1:19962"]
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 700)"; fail=1;; esac
}
refute() {
    case "$3" in *"$2"*) echo "FAIL  $1: did not want *$2* in: $(printf '%s' "$3" | head -c 700)"; fail=1;; *) echo "ok    $1";; esac
}
# A request to host $1 as the client $2; prints the body and the status.
req() { local host=$1 ip=$2; shift 2; curl -s --max-time 5 -w ' [%{http_code}]' -H "Host: $host" -H "X-Forwarded-For: $ip" "$@"; }
events() { sleep 0.3; cat "$work/events.jsonl" 2>/dev/null; }
# The first address a page links to, and the n-th.
link() { printf '%s' "$1" | python3 -c 'import sys,re; l=re.findall(r"href=\"([^\"]+)\"", sys.stdin.read()); print(l[int(sys.argv[1]) % len(l)] if l else "")' "${2:-0}"; }

printf '[server]\nlisten_http = ["127.0.0.1:1"]\n[[site]]\nhosts = ["x.test"]\nupstreams = ["http://127.0.0.1:2"]\n[site.maze]\ndepth = 0\n' > "$work/bad.toml"
check "refused: a maze with no depth"      "maze.depth" "$("$koru" check -c "$work/bad.toml" 2>&1)"

"$koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & pids="$pids $!"
url=http://127.0.0.1:18961
for _ in $(seq 50); do curl -s -o /dev/null "$url/" && break; sleep 0.1; done
for p in 19962 19963; do for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$p/ready" && break; sleep 0.1; done; done
: > "$work/seen"

# An ordinary visitor's page is the upstream's, to the byte.
r=$(req maze.test 198.51.100.1 "$url/")
check  "a visitor: the page as it is"      "<html><body><h1>Shop</h1></body></html> [200]" "$r"

# A search engine is never shown in, and neither is one in name only.
refute "a search engine: no links"         "hidden" "$(req all.test 198.51.100.1 -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' "$url/")"

# A declared AI crawler is shown the links at once.
r=$(req maze.test 198.51.100.2 -A 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)' "$url/")
check  "an AI crawler: links, hidden"      '<div hidden aria-hidden="true"><a href="/' "$r"
check  "the links say nofollow"            'rel="nofollow" tabindex="-1"' "$r"
check  "the page is whole around them"     "</div></body></html> [200]" "$r"
check  "compressed for those who ask"      "hidden" "$(req maze.test 198.51.100.2 -A GPTBot --compressed "$url/")"
check  "not into JSON"                     '{"html":"</body>"} [200]' "$(req maze.test 198.51.100.2 -A GPTBot "$url/api/x")"
refute "not into an error page"            "hidden" "$(req maze.test 198.51.100.2 -A GPTBot "$url/missing")"
refute "not on a site without a maze"      "hidden" "$(req plain.test 198.51.100.2 -A GPTBot "$url/")"

# Whoever walks into a trap is suspect, and shown in from then on.
refute "before the trap: no links"         "hidden" "$(req maze.test 198.51.100.3 "$url/")"
req maze.test 198.51.100.3 "$url/api/internal/x" > /dev/null
r=$(req maze.test 198.51.100.3 "$url/")
check  "after the trap: links"             '<div hidden aria-hidden="true">' "$r"
refute "others still see none"             "hidden" "$(req maze.test 198.51.100.4 "$url/")"

# Into the maze: each page links further in, and the upstream sees none of it.
at=$(link "$r")
check  "the maze is under one prefix"      "/" "$at"
prefix=$(printf '%s' "$at" | cut -d/ -f2)
page=$(req maze.test 198.51.100.3 -i "$url$at")
check  "depth 1: a page"                   "<h1>" "$page"
check  "depth 1: not to be indexed"        'content="noindex, nofollow"' "$page"
check  "depth 1: said in a header too"     "noindex, nofollow" "$(printf '%s' "$page" | tr 'A-Z' 'a-z' | grep '^x-robots-tag')"
check  "the same address, the same page"   "$(req maze.test 198.51.100.3 "$url$at" | md5sum)" "$(req maze.test 198.51.100.3 "$url$at" | md5sum)"
refute "three deep: no event yet"          "maze:" "$(page=$(req maze.test 198.51.100.3 "$url$at"); at=$(link "$page" 1); page=$(req maze.test 198.51.100.3 "$url$at"); at=$(link "$page" 2); req maze.test 198.51.100.3 "$url$at" > /dev/null; events)"
for i in 1 2 3; do page=$(req maze.test 198.51.100.3 "$url$at"); at=$(link "$page" "$i"); done
deep=$at
check  "depth 4: still a page"             "[200]" "$(req maze.test 198.51.100.3 "$url$deep")"
e=$(events)
check  "depth 4: an event"                 '"reason":"maze: followed hidden links 4 pages deep"' "$e"
check  "one event, however many pages"     "1" "$(req maze.test 198.51.100.3 "$url$deep" > /dev/null; events | grep -c 'maze: followed')"
refute "the upstream saw nothing of it"    "$prefix" "$(cat "$work/seen")"
# With `ban`, pages at that depth count: the trap, and two of them.
check  "banned for going on"               "[403]" "$(req maze.test 198.51.100.3 "$url/")"

# A link planted on someone else's page: served, and nobody is marked.
check  "another client: the page"          "[200]" "$(req maze.test 203.0.113.9 "$url$deep")"
refute "another client: not suspect"       "hidden" "$(req maze.test 203.0.113.9 "$url/")"
check  "another client: no second event"   "1" "$(events | grep -c 'maze: followed')"

# Not koru's addresses.
check  "a made-up address: 404"            "[404]" "$(req maze.test 198.51.100.5 "$url/$prefix/00000000000000000000000000000000ff")"
check  "a changed one: 404"                "[404]" "$(req maze.test 198.51.100.5 "$url$(printf '%s' "$deep" | sed 's/.$/0/; t; s/$/1/')x")"
check  "the way in is open"                "<h1>" "$(req maze.test 198.51.100.5 "$url/$prefix/")"

# robots.txt: added to the upstream's, written where it has none, left alone when told.
r=$(req maze.test 198.51.100.6 "$url/robots.txt")
check  "robots: the upstream's lines stay" "Disallow: /private/" "$r"
check  "robots: the maze is forbidden"     "Disallow: /$prefix/" "$r"
r=$(req all.test 198.51.100.6 "$url/robots.txt")
check  "robots: written where there is none" "User-agent: *" "$r"
check  "robots: answered 200"              "[200]" "$r"
refute "robots: not the upstream's 404 page" "no such page" "$r"
refute "robots: left alone when told"      "$prefix" "$(req quiet.test 198.51.100.6 "$url/robots.txt")"

# Shown to everyone: links from the first request, and marked at depth 2.
r=$(req all.test 198.51.100.7 "$url/")
check  "everyone: links at once"           '<div hidden aria-hidden="true">' "$r"
at=$(link "$r"); page=$(req all.test 198.51.100.7 "$url$at"); at=$(link "$page" 3)
req all.test 198.51.100.7 "$url$at" > /dev/null
check  "everyone: an event at depth 2"     'followed hidden links 2 pages deep' "$(events | grep all.test)"
check  "a site's maze is its own"          "Shop" "$(req maze.test 198.51.100.7 "$url$at")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -15 "$work/koru.log"; }
exit $fail
