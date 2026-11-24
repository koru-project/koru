#!/usr/bin/env bash
# End-to-end test of gRPC through koru: a gRPC test server (grpcbin) behind
# an `h2c://` upstream, called with grpcurl over koru's HTTPS listener.
# Every shape of call, an error status, and an attack in a header.
#
# Needs: docker (for grpcbin and grpcurl), openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cleanup() { kill $waf 2>/dev/null; docker rm -f koru-grpcbin >/dev/null 2>&1; rm -rf "$work"; }
waf=
trap cleanup EXIT
fail=0

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=grpc" \
    -addext "subjectAltName=DNS:grpc.test" -keyout "$work/site.key" -out "$work/site.crt" 2>/dev/null
cat > "$work/koru.toml" <<TOML
[server]
listen_https = ["127.0.0.1:18943"]
access_log = "$work/access.jsonl"

[[site]]
hosts = ["grpc.test"]
upstreams = ["h2c://127.0.0.1:19900"]    # HTTP/2 without TLS, as gRPC servers speak it
mode = "block"
tls = { cert = "$work/site.crt", key = "$work/site.key" }
TOML

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
docker rm -f koru-grpcbin >/dev/null 2>&1
docker run -d --rm --name koru-grpcbin -p 127.0.0.1:19900:9000 moul/grpcbin >/dev/null || exit 1
"$root/target/release/koru" run -c "$work/koru.toml" > "$work/koru.log" 2>&1 & waf=$!
g() { docker run --rm -i --network host fullstorydev/grpcurl -insecure -authority grpc.test "$@" 127.0.0.1:18943 "${method:-list}" 2>&1 | tr -d '\n '; }
for _ in $(seq 30); do g | grep -q GRPCBin && break; sleep 0.5; done
ten=$(for i in 1 2 3 4 5 6 7 8 9 10; do printf '{"f_string":"m%s"}\n' "$i"; done)

check "reflection (a two-way stream)"    "grpcbin.GRPCBin" "$(g)"
method=grpcbin.GRPCBin/DummyUnary
check "unary"                            '{"fString":"hello"}' "$(g -d '{"f_string":"hello"}')"
method=grpcbin.GRPCBin/DummyServerStream
check "server stream: every message"     "10" "$(g -d '{"f_string":"s"}' | grep -o fString | wc -l | tr -d ' ')"
method=grpcbin.GRPCBin/DummyClientStream
check "client stream"                    '{"fString":"m10"}' "$(echo "$ten" | g -d @)"
method=grpcbin.GRPCBin/DummyBidirectionalStreamStream
check "two-way stream"                   "10" "$(echo "$ten" | g -d @ | grep -o fString | wc -l | tr -d ' ')"
method=grpcbin.GRPCBin/SpecificError
check "an error status (trailers)"       "Code:NotFoundMessage:nope" "$(g -d '{"code":5,"reason":"nope"}')"
method=grpcbin.GRPCBin/DummyUnary
check "headers are still inspected"      "403" "$(g -H "x-q: 1' OR '1'='1" -d '{}')"
check "the access log has the calls"     '"target":"/grpcbin.GRPCBin/DummyUnary"' "$(cat "$work/access.jsonl")"
check "nothing logged as an error"       "0" "$(grep -c ' ERROR ' "$work/koru.log")"

[ $fail = 0 ] && echo "all passed" || { echo "--- koru log"; tail -8 "$work/koru.log" | cut -c1-300; }
exit $fail
