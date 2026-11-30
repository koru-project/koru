#!/usr/bin/env bash
# Builds the release binaries and archives into dist/:
#
#   dist/<arch>/<variant>/koru           the binaries the images are made from
#   dist/release/koru-<version>-<arch>-linux.tar.gz        full (admin interface)
#   dist/release/koru-lite-<version>-<arch>-linux.tar.gz   lite (proxy only)
#   dist/release/SHA256SUMS
#
# for arch amd64 (x86_64) and arm64 (aarch64). They are linked against
# glibc 2.28 with cargo-zigbuild, so they run on any Linux with glibc 2.28
# or newer (Debian 10, Ubuntu 20.04, RHEL 8 and later). The admin
# interface must be built first: (cd ui && corepack pnpm build).
#
# Needs: rustup with both targets, zig and cargo-zigbuild
#   rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
#   pip install ziglang cargo-zigbuild
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
[ -n "$version" ] || { echo "no version in Cargo.toml" >&2; exit 1; }
[ -f ui/dist/index.html ] || { echo "ui/dist is missing: build the admin interface first" >&2; exit 1; }

tdir=${CARGO_TARGET_DIR:-target}
rm -rf dist
mkdir -p dist/release

for arch in amd64 arm64; do
  case $arch in
    amd64) target=x86_64-unknown-linux-gnu; name=x86_64 ;;
    arm64) target=aarch64-unknown-linux-gnu; name=aarch64 ;;
  esac
  for variant in full lite; do
    flags=()
    [ $variant = lite ] && flags=(--no-default-features)
    echo "== $arch $variant"
    cargo zigbuild --release --locked -p koru-cli "${flags[@]}" --target "$target.2.28"
    mkdir -p "dist/$arch/$variant"
    cp "$tdir/$target/release/koru" "dist/$arch/$variant/koru"

    base=koru-$version-$name-linux
    [ $variant = lite ] && base=koru-lite-$version-$name-linux
    stage=dist/stage/$base
    mkdir -p "$stage"
    cp "dist/$arch/$variant/koru" koru.example.toml README.md LICENSE NOTICE TRADEMARK.md "$stage/"
    cp deploy/systemd/koru.service "$stage/"
    tar -C dist/stage --owner=0 --group=0 -czf "dist/release/$base.tar.gz" "$base"
  done
done
rm -rf dist/stage

(cd dist/release && sha256sum -- *.tar.gz > SHA256SUMS)
cat dist/release/SHA256SUMS
