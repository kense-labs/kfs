#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$PLATFORM" in
  macos-arm64)
    target=macos-arm64-core
    digest=47abdbf65219fc5cdc23292f3de55f39d75601bce702fbfa889bf7d168e5b6e1
    ;;
  linux-x64)
    target=linux-x64
    digest=2240ab8656f4f47071ea20b92b47c6f55124d18a22d8dbaaafc5f7d1d8dc97ab
    ;;
  linux-arm64)
    target=linux-arm64-cloud
    digest=91d36bef5b5ec45f979dfa13d8ec55d57d0d9c30b185dd346a6ee3216598e683
    ;;
  *)
    echo "Unsupported PLATFORM: $PLATFORM" >&2
    exit 1
    ;;
esac

compiler="klang-v0.4.1-$target"
curl -fsSL --retry 3 \
  "https://github.com/kense-labs/klang/releases/download/v0.4.1/$compiler.tar.gz" \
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

# Preflight doctor + all 19 Pure-K unit/integration tests + live S3/TLS 1.3/Chaos E2E
./build/kfs doctor
"$K" test
RUNS=1 KFS_BIN="$PWD/build/kfs" bash tests/run_live_s3_e2e.sh

TAG="${RELEASE_TAG:-v2.5.0}"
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
