#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$PLATFORM" in
  macos-arm64)
    target=macos-arm64-core
    digest=006050e44d5a1a729a3da52ae12bd4560f5e88c4573c25bb13040137d58b088e
    ;;
  linux-x64)
    target=linux-x64
    digest=e14d868ac432f4f6ad74ab97cee197c2bb3ca20fbca2fe8409323cc31e270bec
    ;;
  linux-arm64)
    target=linux-arm64-cloud
    digest=38e0f7b5dd0f8082669fb24554feb8126c6d2d0b2c710ee6ce81057417db9c0c
    ;;
  *)
    echo "Unsupported PLATFORM: $PLATFORM" >&2
    exit 1
    ;;
esac

compiler="klang-v0.8.3-$target"
curl -fsSL --retry 3 \
  "https://github.com/kense-labs/klang/releases/download/v0.8.3/$compiler.tar.gz" \
  -o "$work/k.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  echo "$digest  $work/k.tar.gz" | sha256sum -c -
else
  echo "$digest  $work/k.tar.gz" | shasum -a 256 -c -
fi
tar xzf "$work/k.tar.gz" -C "$work"

# Build merged K_STDLIB with sibling kboot packages + vendored Pure-K libraries
cp -R "$work/$compiler/stdlib" "$work/stdlib"
KBOOT_DIR="${KBOOT_DIR:-../kboot}"
if [ ! -d "$KBOOT_DIR/packages" ]; then
  echo "FATAL: KBOOT_DIR=$KBOOT_DIR/packages not found" >&2
  exit 1
fi
for pkg in "$KBOOT_DIR"/packages/*; do
  if [ -d "$pkg" ]; then
    cp -R "$pkg"/* "$work/stdlib/"
  fi
done
cp -R vendor/cordis/* "$work/stdlib/"
cp -R vendor/k-crypto-tls/* "$work/stdlib/"

export K_STDLIB="$work/stdlib"
export K="$work/$compiler/k"

mkdir -p build dist
"$K" --version
"$K" build main.k -O2 -o build/kfs

# Preflight doctor + all 24 Pure-K unit/integration tests + live S3/TLS 1.3/Chaos E2E
./build/kfs doctor
"$K" test
RUNS=1 KFS_BIN="$PWD/build/kfs" bash tests/run_live_s3_e2e.sh

TAG="${RELEASE_TAG:-v2.6.0}"
bundle="kfs-${TAG}-${PLATFORM}"
mkdir -p "$work/$bundle"
cp build/kfs README.md README.zh-CN.md ARCHITECTURE.md LICENSE "$work/$bundle/"
for notice in LICENSE LICENSE-APACHE NOTICE; do
  if [ -f "$work/$compiler/$notice" ]; then
    cp "$work/$compiler/$notice" "$work/$bundle/K-$notice"
  fi
done
tar czf "dist/$bundle.tar.gz" -C "$work" "$bundle"
ls -lh "dist/$bundle.tar.gz"
