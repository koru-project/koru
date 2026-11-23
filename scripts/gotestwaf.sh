#!/usr/bin/env bash
# Run Wallarm's GoTestWAF against a live koru proxy in block mode and print a
# summary: totals, the bypassed payloads grouped by test case, and any benign
# request that was blocked.
#
#   scripts/gotestwaf.sh [report dir]
#
# Needs: docker, python3, a release build (cargo build --release).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
reports=${1:-$work/reports}
mkdir -p "$reports"
trap 'kill $up $waf 2>/dev/null; rm -rf "$work"' EXIT

cat > "$work/up.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _do(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n: self.rfile.read(n)
        self.send_response(200); self.send_header('Content-Length', '3'); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(b'ok\n')
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
cat > "$work/koru.toml" <<'TOML'
[server]
listen_http = ["127.0.0.1:18080"]

[[site]]
hosts = ["*"]
upstreams = ["http://127.0.0.1:19001"]
mode = "block"
TOML
cat > "$work/summary.py" <<'PY'
import sys, json, glob, collections
files = sorted(glob.glob(sys.argv[1] + '/*.json'))
if not files:
    sys.exit('no GoTestWAF report was written')
d = json.load(open(files[-1]))
for k in ('true_positive_tests', 'true_negative_tests'):
    print(k, d['summary'][k]['summary'])
groups = collections.defaultdict(lambda: collections.defaultdict(set))
for x in d['true_positive_tests_payloads']['bypassed']:
    groups[x['test_case']][x['payload']].add(x['encoder'] + '@' + x['placeholder'])
for case, payloads in sorted(groups.items(), key=lambda kv: -sum(len(v) for v in kv[1].values())):
    print('==', case, sum(len(v) for v in payloads.values()))
    for p, places in list(payloads.items())[:9]:
        print('   ', repr(p[:110]), '|', ','.join(sorted(places))[:90])
for k, v in d['true_negative_tests_payloads'].items():
    if k == 'blocked':
        for x in v[:20]:
            print('benign blocked:', str(x.get('payload'))[:80], x.get('placeholder'), x.get('encoder'))
PY

python3 -I "$work/up.py" 19001 & up=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
sleep 2
docker run --rm --network=host -v "$reports:/app/reports" wallarm/gotestwaf \
    --url=http://127.0.0.1:18080 --noEmailReport --reportFormat=json --skipWAFIdentification > "$work/gtw.log" 2>&1 || tail -20 "$work/gtw.log"
python3 -I "$work/summary.py" "$reports"
