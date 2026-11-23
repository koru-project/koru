#!/usr/bin/env bash
# Run Chaitin's BlazeHTTP against a live koru proxy in block mode.
#
# BlazeHTTP learns "the block status" from one probe request whose URL holds
# raw `"` and `<`. Pingora rejects that request line with 400 before koru sees
# it, so the site is configured to block with 400 as well; with the default
# 403 the tool would count koru's blocks as passes.
#
# Needs: docker, python3, a release build (cargo build --release).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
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
block_status = 400
TOML

python3 -I "$work/up.py" 19001 & up=$!
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
sleep 2
docker run --rm --net=host chaitin/blazehttp:latest /app/blazehttp -t http://127.0.0.1:18080 -c 20 2>&1 | tr '\r' '\n' | tail -5
