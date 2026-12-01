#!/usr/bin/env bash
# Builds both container images and runs the compose examples in
# deploy/compose against them (from a copy, so the examples stay clean).
# With KORU_PREBUILT=1 the images are made from the release binaries in
# dist/ (scripts/release-build.sh) with deploy/release.Dockerfile, as the
# release workflow does, instead of from source.
#
# Needs: docker with compose and buildx, curl, python3.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
fail=0
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
# The names the compose examples use, so that they run these builds.
image=ghcr.io/koru-project/koru
cleanup() {
    for p in lite full; do
        [ -d "$work/$p" ] && (cd "$work/$p" && docker compose -p "koru-test-$p" down -v --remove-orphans >/dev/null 2>&1)
    done
    rm -rf "$work"
}
trap cleanup EXIT

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $3"; fail=1;; esac
}
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"; }

from=()
[ "${KORU_PREBUILT:-}" = 1 ] && from=(-f "$root/deploy/release.Dockerfile")
docker build -q "${from[@]}" --target lite -t "$image:$version-lite" "$root" > /dev/null || { echo "FAIL  lite image did not build"; exit 1; }
docker build -q "${from[@]}" --target full -t "$image:$version" "$root" > /dev/null || { echo "FAIL  full image did not build"; exit 1; }
echo "images: lite $(docker image inspect -f '{{.Size}}' "$image:$version-lite" | awk '{printf "%.1f MB", $1/1e6}'), full $(docker image inspect -f '{{.Size}}' "$image:$version" | awk '{printf "%.1f MB", $1/1e6}')"

check "lite: says it is lite"           "lite" "$(docker run --rm "$image:$version-lite" --version)"
check "lite: refuses [admin]"           "lite build without the admin interface" \
    "$(docker run --rm -v "$root/deploy/compose/full/koru:/etc/koru:ro" "$image:$version-lite" check -c /etc/koru/koru.toml 2>&1)"
check "full: has the admin command"     "user" "$(docker run --rm "$image:$version" admin --help 2>&1)"
check "runs unprivileged"               "65532:65532" "$(docker image inspect -f '{{.Config.User}}' "$image:$version")"

cp -r "$root/deploy/compose/lite" "$root/deploy/compose/full" "$work/"
export KORU_UID KORU_GID
KORU_UID=$(id -u) KORU_GID=$(id -g)

# ---- lite
cd "$work/lite"
KORU_HTTP_PORT=18380 docker compose -p koru-test-lite up -d --no-build --quiet-pull > /dev/null 2>&1 || { echo "FAIL  lite compose up"; docker compose -p koru-test-lite logs; exit 1; }
for _ in $(seq 50); do [ "$(status http://127.0.0.1:18380/)" = 200 ] && break; sleep 0.2; done
check "lite: forwards to the app"       "200" "$(status http://127.0.0.1:18380/)"
check "lite: blocks an attack"          "403" "$(status "http://127.0.0.1:18380/?id=1%27%20or%20%271%27=%271")"
sed -i 's/mode = "block"/mode = "detect"/' koru/koru.toml
docker compose -p koru-test-lite kill -s HUP koru > /dev/null 2>&1; sleep 1
check "lite: SIGHUP applies the file"   "200" "$(status "http://127.0.0.1:18380/?id=1%27%20or%20%271%27=%271")"

# ---- full
cd "$work/full"
KORU_HTTP_PORT=18381 KORU_ADMIN_PORT=18943 docker compose -p koru-test-full up -d --no-build --quiet-pull > /dev/null 2>&1 || { echo "FAIL  full compose up"; docker compose -p koru-test-full logs; exit 1; }
api=https://127.0.0.1:18943/api/v1
for _ in $(seq 50); do [ "$(status -k "$api/auth/state")" = 200 ] && break; sleep 0.2; done
check "full: admin over HTTPS"          '"setup_needed":true' "$(curl -sk "$api/auth/state")"
check "full: fingerprint in the log"    "fingerprint" "$(docker compose -p koru-test-full logs koru 2>&1)"
KORU_PASSWORD=correct-horse-battery docker compose -p koru-test-full run --rm -e KORU_PASSWORD koru admin user add admin -c /etc/koru/koru.toml > /dev/null 2>&1
jar="$work/jar"
check "full: sign in"                   '"name":"admin"' "$(curl -sk -c "$jar" -X POST -H 'X-Koru: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"correct-horse-battery"}' "$api/auth/login")"
status "http://127.0.0.1:18381/?id=1%27%20or%20%271%27=%271" > /dev/null; sleep 1.5
check "full: event recorded"            '"source":"sqli"' "$(curl -sk -b "$jar" "$api/events")"
v=$(curl -sk -b "$jar" "$api/config" | python3 -c 'import sys,json; print(json.load(sys.stdin)["version"])')
check "full: edit saved from the API"   '"changed":true' "$(curl -sk -b "$jar" -X PUT -H 'X-Koru: 1' -H 'Content-Type: application/json' \
    -d "{\"version\":\"$v\",\"site\":{\"hosts\":[\"*\"],\"upstreams\":[\"http://app:80\"],\"mode\":\"block\"}}" "$api/config/sites/0")"
check "full: file on the host changed"  'mode = "block"               # off | detect | block' "$(cat koru/koru.toml)"
check "full: and is in force"           "403" "$(status "http://127.0.0.1:18381/?id=1%27%20or%20%271%27=%271")"
check "full: state owned by the user"   "$(id -u)" "$(stat -c %u data/admin.db)"

[ $fail = 0 ] && echo "all passed"
exit $fail
