#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KFS_BIN="${KFS_BIN:-$ROOT/build/kfs}"
S3DIR="${S3DIR:-/tmp/kfs-s3tests}"
RUSTFS_S3_DIR="${RUSTFS_S3_DIR:-/Volumes/GXF-Q-8T/kense/rustfs/scripts/s3-tests}"
LIST_FILE="${LIST_FILE:-$RUSTFS_S3_DIR/implemented_tests.txt}"
S3_PORT="${S3_PORT:-29500}"
XDIST="${XDIST:-4}"
TEST_FILTER="${TEST_FILTER:-}"
DAY_SECS="${DAY_SECS:-86400}"
TICK_MS="${TICK_MS:-5000}"
JUNIT_OUT="${JUNIT_OUT:-$S3DIR/junit.xml}"
LOG_OUT="${LOG_OUT:-$S3DIR/pytest.log}"

if [ ! -x "$KFS_BIN" ]; then
    echo "FATAL: $KFS_BIN not found (run make build first)" >&2
    exit 1
fi
if [ ! -x "$S3DIR/venv/bin/pytest" ]; then
    echo "FATAL: $S3DIR/venv/bin/pytest not found" >&2
    exit 1
fi

TMPDATA="$(mktemp -d /tmp/kfs-s3tests-data-XXXXXX)"
SRV_PID=""
cleanup() {
    if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDATA"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMPDATA/d0" "$TMPDATA/d1" "$TMPDATA/d2" "$TMPDATA/d3"
DRIVES="$TMPDATA/d0,$TMPDATA/d1,$TMPDATA/d2,$TMPDATA/d3"

# Provision alt user (matching RustFS s3-tests run.sh)
"$KFS_BIN" admin user-create \
    --data-dir "$TMPDATA" \
    --access-key rustfsalt \
    --secret-key rustfsalt \
    --role readwrite >/dev/null

# Start KFS server
KFS_ILM_DAY_SECS="$DAY_SECS" \
"$KFS_BIN" server \
    --data-dir "$TMPDATA" \
    --drives "$DRIVES" \
    --parity 2 \
    --host 127.0.0.1 \
    --port "$S3_PORT" \
    --access-key rustfsadmin \
    --secret-key rustfsadmin \
    --enc-key "0123456789abcdef0123456789abcdef" \
    --enc-key-id "k1" \
    --kms-key "rustfs-s3tests-default-key" \
    --day-secs "$DAY_SECS" \
    --tick-ms "$TICK_MS" >"$TMPDATA/kfs.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:${S3_PORT}/minio/health/ready" >/dev/null 2>&1; then
        break
    fi
    sleep 0.05
done
curl -sf "http://127.0.0.1:${S3_PORT}/minio/health/ready" >/dev/null || { cat "$TMPDATA/kfs.log"; exit 1; }

CONF="$TMPDATA/s3tests.conf"
cat > "$CONF" <<EOF
[DEFAULT]
host = 127.0.0.1
port = ${S3_PORT}
is_secure = False
ssl_verify = False

[fixtures]
bucket prefix = kfs-{random}-
iam name prefix = s3-tests-
iam path prefix = /s3-tests/

[s3 main]
display_name = RustFS Tester
user_id = rustfsadmin
email = tester@rustfs.local
api_name = default
access_key = rustfsadmin
secret_key = rustfsadmin
kms_keyid = rustfs-s3tests-default-key
kms_keyid2 = rustfs-s3tests-secondary-key
kms_default_keyid = rustfs-s3tests-default-key

[s3 alt]
display_name = RustFS Alt Tester
email = alt@rustfs.local
user_id = rustfsalt
access_key = rustfsalt
secret_key = rustfsalt

[s3 tenant]
display_name = RustFS Tenant Tester
user_id = rustfsadmin
access_key = rustfsadmin
secret_key = rustfsadmin
email = tenant@rustfs.local
tenant =

[iam]
email = s3@rustfs.local
user_id = rustfsiam
access_key = rustfsadmin
secret_key = rustfsadmin
display_name = RustFS IAM User

[iam root]
access_key = rustfsadmin
secret_key = rustfsadmin
user_id = RGW11111111111111111
email = account1@rustfs.local

[iam alt root]
access_key = rustfsadmin
secret_key = rustfsadmin
user_id = RGW22222222222222222
email = account2@rustfs.local
EOF

NODES=()
while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    line="$(echo "$line" | xargs)"
    [[ -z "$line" ]] && continue
    NODES+=("s3tests/functional/test_s3.py::${line}")
done < "$LIST_FILE"

PYTEST_ARGS=(-v --tb=short --timeout="${PYTEST_TIMEOUT:-120}" --junitxml="$JUNIT_OUT")
if [ "$XDIST" != "0" ]; then
    PYTEST_ARGS+=(-n "$XDIST" --dist=loadgroup)
fi
if [ -n "$TEST_FILTER" ]; then
    PYTEST_ARGS+=(-k "$TEST_FILTER")
fi

cd "$S3DIR/repo"
set +e
S3TEST_CONF="$CONF" "$S3DIR/venv/bin/pytest" "${PYTEST_ARGS[@]}" "${NODES[@]}" 2>&1 | tee "$LOG_OUT"
RC=${PIPESTATUS[0]}
set -e
exit "$RC"
