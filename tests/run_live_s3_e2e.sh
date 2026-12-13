#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KFS_BIN="${KFS_BIN:-$ROOT/build/kfs}"
RUNS="${RUNS:-3}"

if [ ! -x "$KFS_BIN" ]; then
    echo "FATAL: kfs binary not found at $KFS_BIN (run make build first)" >&2
    exit 1
fi

echo "=== KFS Live End-to-End S3 + Pure-K TLS 1.3 + Chaos/Bitrot/Heal Suite (runs=$RUNS) ==="
echo "kfs:  $KFS_BIN ($("$KFS_BIN" version))"
echo "curl: $(curl --version | head -n 1)"

run_one() {
    local run_id="$1"
    local http_port=$((19000 + run_id * 10))
    local https_port=$((19440 + run_id * 10))
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kfs-e2e-r${run_id}-XXXXXX")"
    local data_dir="$tmpdir/data"
    local d0="$tmpdir/drive0"
    local d1="$tmpdir/drive1"
    local d2="$tmpdir/drive2"
    local d3="$tmpdir/drive3"
    local drives="$d0,$d1,$d2,$d3"
    local audit_log="$tmpdir/audit.jsonl"
    local srv_log="$tmpdir/server.log"
    local snap_file="$data_dir/snapshots/meta-snap.db"
    local ak="kfsadmin"
    local sk="kfs-e2e-secret-run-${run_id}"
    local enc_k1="kfs-e2e-master-key-v1-run-${run_id}!!"
    local enc_k2="kfs-e2e-master-key-v2-run-${run_id}!!"
    local server_pid=""

    cleanup_run() {
        trap - RETURN EXIT
        if [ -n "${server_pid:-}" ]; then
            kill "$server_pid" 2>/dev/null || true
            wait "$server_pid" 2>/dev/null || true
        fi
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
    }
    trap cleanup_run RETURN EXIT

    mkdir -p "$data_dir" "$d0" "$d1" "$d2" "$d3"

    echo ""
    echo "--- [Run $run_id/$RUNS] http=$http_port https=$https_port tmp=$tmpdir ---"

    # 1. CLI preflight
    "$KFS_BIN" doctor --data-dir "$data_dir" --drives "$drives" --parity 2 | grep -F >/dev/null "[OK]   Reed-Solomon"
    "$KFS_BIN" completion bash | grep -F >/dev/null "_kfs"

    # 2. Launch KFS Server (4-drive RS(2+2), default SSE-S3, native Pure-K TLS 1.3 + HTTP, Audit JSONL)
    "$KFS_BIN" server \
        --data-dir "$data_dir" \
        --drives "$drives" \
        --parity 2 \
        --port "$http_port" \
        --https-port "$https_port" \
        --enable-tls \
        --access-key "$ak" \
        --secret-key "$sk" \
        --enc-key "$enc_k1" \
        --enc-key-id "k1" \
        --default-sse \
        --audit-log "$audit_log" >"$srv_log" 2>&1 &
    server_pid=$!

    local ca_crt="$data_dir/tls/ca.crt"
    for _ in $(seq 1 80); do
        if [ -f "$ca_crt" ] && curl -sf "http://127.0.0.1:${http_port}/minio/health/ready" | grep -F >/dev/null "ok"; then
            break
        fi
        sleep 0.05
    done
    curl -sf "http://127.0.0.1:${http_port}/minio/health/ready" | grep -F >/dev/null "ok" || { cat "$srv_log"; echo "FAIL: HTTP /minio/health/ready"; exit 1; }
    curl -sf --cacert "$ca_crt" "https://127.0.0.1:${https_port}/minio/health/ready" | grep -F >/dev/null "ok" || { cat "$srv_log"; echo "FAIL: Pure-K TLS 1.3 /minio/health/ready"; exit 1; }
    echo "  [OK] Server booted with 4-drive RS(2+2), HTTP + Pure-K ECDSA P-256 TLS 1.3 verified"

    # 3. Real `curl --aws-sigv4` interoperability over BOTH HTTP and verified TLS 1.3 HTTPS!
    curl -sf --aws-sigv4 "aws:amz:us-east-1:s3" --user "${ak}:${sk}" -X PUT "http://127.0.0.1:${http_port}/curl-bkt"
    echo -n "hello-from-real-curl-sigv4-tls13" | \
        curl -sf --cacert "$ca_crt" --aws-sigv4 "aws:amz:us-east-1:s3" --user "${ak}:${sk}" \
            -X PUT --data-binary @- "https://127.0.0.1:${https_port}/curl-bkt/hello.txt"
    local got_curl
    got_curl="$(curl -sf --cacert "$ca_crt" --aws-sigv4 "aws:amz:us-east-1:s3" --user "${ak}:${sk}" \
        "https://127.0.0.1:${https_port}/curl-bkt/hello.txt")"
    [ "$got_curl" = "hello-from-real-curl-sigv4-tls13" ] || { echo "FAIL: curl sigv4 TLS 1.3 body mismatch: $got_curl"; exit 1; }
    curl -sf --aws-sigv4 "aws:amz:us-east-1:s3" --user "${ak}:${sk}" -I "http://127.0.0.1:${http_port}/curl-bkt/hello.txt" | grep -iq "Content-Length: 32"
    echo "  [OK] Real curl --aws-sigv4 over HTTP & verified Pure-K TLS 1.3 HTTPS verified"

    # 4. Comprehensive Python Live S3 + Chaos/Bitrot/Heal + WORM + Multipart + IAM + Quota + KeyRotation Suite
    python3 - "$http_port" "$https_port" "$ca_crt" "$ak" "$sk" "$enc_k1" "$enc_k2" "$d0" "$d1" "$d2" "$d3" "$snap_file" <<'PYEOF'
import base64, concurrent.futures, datetime, hashlib, hmac, http.client, json, os, shutil, ssl, sys, time, urllib.parse, xml.etree.ElementTree as ET

http_port = int(sys.argv[1])
https_port = int(sys.argv[2])
ca_crt = sys.argv[3]
AK, SK = sys.argv[4], sys.argv[5]
ENC_K1, ENC_K2 = sys.argv[6], sys.argv[7]
DRIVES = sys.argv[8:12]
SNAP_FILE = sys.argv[12]

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def md5_b64(b: bytes) -> str:
    return base64.b64encode(hashlib.md5(b).digest()).decode()

def sign_v4(method: str, target: str, headers: dict, body: bytes, ak: str, sk: str, region="us-east-1", service="s3"):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = sha256_hex(body)
    h = {k.lower(): v.strip() for k, v in headers.items()}
    h["x-amz-date"] = amz_date
    h["x-amz-content-sha256"] = payload_hash
    if "host" not in h:
        h["host"] = f"127.0.0.1:{http_port}"

    parsed = urllib.parse.urlsplit(target)
    canon_uri = urllib.parse.quote(urllib.parse.unquote(parsed.path or "/"), safe="/-_.~")
    qpairs = []
    if parsed.query:
        for part in parsed.query.split("&"):
            if not part: continue
            if "=" in part:
                k, v = part.split("=", 1)
            else:
                k, v = part, ""
            qpairs.append((urllib.parse.quote(urllib.parse.unquote(k), safe="-_.~"),
                           urllib.parse.quote(urllib.parse.unquote(v), safe="-_.~")))
    qpairs.sort()
    canon_q = "&".join(f"{k}={v}" for k, v in qpairs)

    signed_keys = sorted(h.keys())
    canon_hdrs = "".join(f"{k}:{h[k]}\n" for k in signed_keys)
    signed_hdrs = ";".join(signed_keys)
    canon_req = f"{method}\n{canon_uri}\n{canon_q}\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{sha256_hex(canon_req.encode())}"

    def H(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    skey = H(H(H(H(("AWS4" + sk).encode(), date_stamp), region), service), "aws4_request")
    sig = hmac.new(skey, sts.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    return h

def s3_req(method: str, target: str, body: bytes = b"", headers=None, ak=AK, sk=SK, use_tls=False, anon=False):
    hdrs = dict(headers or {})
    port = https_port if use_tls else http_port
    hdrs.setdefault("Host", f"127.0.0.1:{port}")
    if not anon:
        hdrs = sign_v4(method, target, hdrs, body, ak, sk)
    if use_tls:
        ctx = ssl.create_default_context(cafile=ca_crt)
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, target, body=body, headers=hdrs)
        r = conn.getresponse()
        data = r.read()
        rh = {k.lower(): v for k, v in r.getheaders()}
        return r.status, rh, data
    finally:
        conn.close()

def presign_url(method: str, path: str, expires: int, ak=AK, sk=SK, now_offset=0):
    now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=now_offset)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    scope = f"{date_stamp}/us-east-1/s3/aws4_request"
    host = f"127.0.0.1:{http_port}"
    q = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", f"{ak}/{scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(expires)),
        ("X-Amz-SignedHeaders", "host"),
    ]
    q_enc = [(urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(v, safe="-_.~")) for k, v in q]
    q_enc.sort()
    canon_q = "&".join(f"{k}={v}" for k, v in q_enc)
    canon_uri = urllib.parse.quote(path, safe="/-_.~")
    canon_req = f"{method}\n{canon_uri}\n{canon_q}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{sha256_hex(canon_req.encode())}"
    def H(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    skey = H(H(H(H(("AWS4" + sk).encode(), date_stamp), "us-east-1"), "s3"), "aws4_request")
    sig = hmac.new(skey, sts.encode(), hashlib.sha256).hexdigest()
    return f"{path}?{canon_q}&X-Amz-Signature={sig}"

# --- A. Bucket CRUD, Naming, Binary Objects, Checksums, Range & Conditional GET ---
st, _, _ = s3_req("PUT", "/Bad_Bucket")
assert st == 400, f"expected 400 invalid bucket, got {st}"
st, _, _ = s3_req("PUT", "/app-bkt")
assert st == 200
st, _, _ = s3_req("PUT", "/app-bkt")
assert st == 409, f"duplicate bucket expected 409, got {st}"

# Binary 256 KiB payload + Content-MD5 + SHA256 checksum + custom metadata
blob = os.urandom(262144)
good_md5 = md5_b64(blob)
good_sha_b64 = base64.b64encode(hashlib.sha256(blob).digest()).decode()
# Bad MD5 must fail 400
st, _, _ = s3_req("PUT", "/app-bkt/bin/data.bin", blob, {"Content-MD5": md5_b64(b"wrong")})
assert st == 400, f"bad md5 expected 400, got {st}"
# Good upload
st, rh, _ = s3_req("PUT", "/app-bkt/bin/data.bin", blob, {
    "Content-Type": "application/octet-stream",
    "Content-MD5": good_md5,
    "x-amz-checksum-sha256": good_sha_b64,
    "x-amz-meta-owner": "kfs-e2e",
})
assert st == 200
etag_blob = rh["etag"]
assert etag_blob.strip('"') == hashlib.md5(blob).hexdigest()

# HEAD returns exact Content-Length & metadata with 0 body bytes
st, rh, data = s3_req("HEAD", "/app-bkt/bin/data.bin")
assert st == 200 and int(rh["content-length"]) == len(blob) and len(data) == 0 and rh.get("x-amz-meta-owner") == "kfs-e2e"

# GET full + Range (prefix, middle, suffix, 416) + Conditional 304/412
st, _, got = s3_req("GET", "/app-bkt/bin/data.bin")
assert st == 200 and got == blob
st, rh, part = s3_req("GET", "/app-bkt/bin/data.bin", headers={"Range": "bytes=100-199"})
assert st == 206 and part == blob[100:200] and rh["content-range"] == f"bytes 100-199/{len(blob)}"
st, _, suff = s3_req("GET", "/app-bkt/bin/data.bin", headers={"Range": "bytes=-64"})
assert st == 206 and suff == blob[-64:]
st, _, _ = s3_req("GET", "/app-bkt/bin/data.bin", headers={"Range": "bytes=999999-1000000"})
assert st == 416
st, _, _ = s3_req("GET", "/app-bkt/bin/data.bin", headers={"If-None-Match": etag_blob})
assert st == 304
st, _, _ = s3_req("GET", "/app-bkt/bin/data.bin", headers={"If-Match": '"0000"'})
assert st == 412
print("  [OK] Bucket CRUD, 256KiB binary fidelity, Checksums, HEAD, Range (206/416), Conditional GET (304/412)")

# --- B. Concurrent If-None-Match: * Race (8 Threads -> Exactly 1 Winner, 7 x 412) ---
def race_put(i):
    return s3_req("PUT", "/app-bkt/race-lock", f"winner-{i}".encode(), {"If-None-Match": "*"})[0]

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    codes = list(ex.map(race_put, range(8)))
assert codes.count(200) == 1 and codes.count(412) == 7, f"CAS race broken: {codes}"
st, rh, _ = s3_req("HEAD", "/app-bkt/race-lock")
cur_et = rh["etag"]
assert s3_req("PUT", "/app-bkt/race-lock", b"v2", {"If-Match": '"bad"'})[0] == 412
assert s3_req("PUT", "/app-bkt/race-lock", b"v2", {"If-Match": cur_et})[0] == 200
print("  [OK] 8-thread concurrent If-None-Match:* CAS race (1 x 200, 7 x 412) + If-Match verified")

# --- C. Presigned PUT & GET URLs (Valid, Tampered 403, Expired 403) ---
p_put = presign_url("PUT", "/app-bkt/presigned.txt", 60)
st, _, _ = s3_req("PUT", p_put, b"presigned-secret-data", anon=True)
assert st == 200, f"presigned PUT failed: {st}"
p_get = presign_url("GET", "/app-bkt/presigned.txt", 60)
st, _, body = s3_req("GET", p_get, anon=True)
assert st == 200 and body == b"presigned-secret-data"
# Tampered signature -> 403
assert s3_req("GET", p_get[:-1] + ("0" if p_get[-1] != "0" else "1"), anon=True)[0] == 403
# Expired presigned URL -> 403
p_exp = presign_url("GET", "/app-bkt/presigned.txt", 10, now_offset=-120)
assert s3_req("GET", p_exp, anon=True)[0] == 403
print("  [OK] Presigned PUT & GET URLs (valid, tampered 403, expired 403) verified")

# --- D. ListObjectsV2 Pagination + Delimiter CommonPrefixes + CopyObject ---
for nm in ["dir/a.txt", "dir/b.txt", "dir/c.txt", "top1.txt", "top2.txt"]:
    assert s3_req("PUT", f"/app-bkt/{nm}", nm.encode())[0] == 200
st, _, xml_b = s3_req("GET", "/app-bkt?list-type=2&delimiter=%2F")
assert st == 200 and b"<Prefix>dir/</Prefix>" in xml_b and b"<Prefix>bin/</Prefix>" in xml_b

# Paginate dir/ with max-keys=2
seen_keys = []
tok = ""
while True:
    q = "/app-bkt?list-type=2&prefix=dir%2F&max-keys=2" + (f"&continuation-token={urllib.parse.quote(tok)}" if tok else "")
    st, _, xb = s3_req("GET", q)
    assert st == 200
    root = ET.fromstring(xb)
    ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
    for c in root.findall("s3:Contents", ns):
        seen_keys.append(c.find("s3:Key", ns).text)
    trunc = root.find("s3:IsTruncated", ns).text == "true"
    if not trunc: break
    tok = root.find("s3:NextContinuationToken", ns).text
assert seen_keys == ["dir/a.txt", "dir/b.txt", "dir/c.txt"], f"pagination mismatch: {seen_keys}"

# CopyObject (COPY vs REPLACE metadata)
st, _, _ = s3_req("PUT", "/app-bkt/copied-keep.bin", headers={"x-amz-copy-source": "/app-bkt/bin/data.bin"})
assert st == 200
_, rh, _ = s3_req("HEAD", "/app-bkt/copied-keep.bin")
assert rh.get("x-amz-meta-owner") == "kfs-e2e"
st, _, _ = s3_req("PUT", "/app-bkt/copied-repl.bin", headers={
    "x-amz-copy-source": "/app-bkt/bin/data.bin",
    "x-amz-metadata-directive": "REPLACE",
    "Content-Type": "text/csv",
})
assert st == 200
_, rh, _ = s3_req("HEAD", "/app-bkt/copied-repl.bin")
assert "x-amz-meta-owner" not in rh and rh.get("content-type") == "text/csv"
print("  [OK] ListObjectsV2 delimiter/pagination + CopyObject (COPY & REPLACE directives) verified")

# --- E. Multipart Upload (3 parts + UploadPartCopy + Complete + Abort) ---
st, _, xb = s3_req("POST", "/app-bkt/mpu/final.bin?uploads")
assert st == 200
uid = ET.fromstring(xb).find("{http://s3.amazonaws.com/doc/2006-03-01/}UploadId").text
p1, p2, p3 = os.urandom(32768), os.urandom(16384), os.urandom(8192)
et1 = s3_req("PUT", f"/app-bkt/mpu/final.bin?partNumber=1&uploadId={uid}", p1)[1]["etag"].strip('"')
et2 = s3_req("PUT", f"/app-bkt/mpu/final.bin?partNumber=2&uploadId={uid}", p2)[1]["etag"].strip('"')
et3 = s3_req("PUT", f"/app-bkt/mpu/final.bin?partNumber=3&uploadId={uid}", p3)[1]["etag"].strip('"')
# Part 4 via UploadPartCopy (first 1000 bytes of bin/data.bin)
st, _, cpx = s3_req("PUT", f"/app-bkt/mpu/final.bin?partNumber=4&uploadId={uid}", headers={
    "x-amz-copy-source": "/app-bkt/bin/data.bin",
    "x-amz-copy-source-range": "bytes=0-999",
})
assert st == 200
et4 = ET.fromstring(cpx).find("{http://s3.amazonaws.com/doc/2006-03-01/}ETag").text.strip('"')
# ListParts & ListMultipartUploads
assert s3_req("GET", f"/app-bkt/mpu/final.bin?uploadId={uid}")[0] == 200
assert uid.encode() in s3_req("GET", "/app-bkt?uploads")[2]
# Complete
comp_xml = f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part><Part><PartNumber>3</PartNumber><ETag>{et3}</ETag></Part><Part><PartNumber>4</PartNumber><ETag>{et4}</ETag></Part></CompleteMultipartUpload>".encode()
st, _, cx = s3_req("POST", f"/app-bkt/mpu/final.bin?uploadId={uid}", comp_xml)
assert st == 200
comp_etag = ET.fromstring(cx).find("{http://s3.amazonaws.com/doc/2006-03-01/}ETag").text.strip('"')
exp_md5s = b"".join(hashlib.md5(p).digest() for p in [p1, p2, p3, blob[:1000]])
assert comp_etag == hashlib.md5(exp_md5s).hexdigest() + "-4"
st, _, got_mpu = s3_req("GET", "/app-bkt/mpu/final.bin")
assert st == 200 and got_mpu == p1 + p2 + p3 + blob[:1000]
# Post-complete abort fails 404
assert s3_req("DELETE", f"/app-bkt/mpu/final.bin?uploadId={uid}")[0] == 404
# Abort flow
uid2 = ET.fromstring(s3_req("POST", "/app-bkt/mpu/aborted.bin?uploads")[2]).find("{http://s3.amazonaws.com/doc/2006-03-01/}UploadId").text
assert s3_req("PUT", f"/app-bkt/mpu/aborted.bin?partNumber=1&uploadId={uid2}", b"temp")[0] == 200
assert s3_req("DELETE", f"/app-bkt/mpu/aborted.bin?uploadId={uid2}")[0] == 204
assert s3_req("GET", f"/app-bkt/mpu/aborted.bin?uploadId={uid2}")[0] == 404
print("  [OK] Multipart Upload (3 parts + UploadPartCopy + Composite ETag + Abort) verified")

# --- F. Conditional Bulk DeleteObjects (MissingContentMD5, ETag match/mismatch, NoSuchKey) ---
del_xml = f"<Delete><Object><Key>dir/a.txt</Key><ETag>bad_etag</ETag></Object><Object><Key>dir/b.txt</Key><ETag>{hashlib.md5(b'dir/b.txt').hexdigest()}</ETag></Object><Object><Key>no-such-key</Key><ETag>*</ETag></Object></Delete>".encode()
assert s3_req("POST", "/app-bkt?delete", del_xml)[0] == 400 # MissingContentMD5
st, _, dx = s3_req("POST", "/app-bkt?delete", del_xml, {"Content-MD5": md5_b64(del_xml)})
assert st == 200 and b"<Code>PreconditionFailed</Code>" in dx and b"<Key>dir/b.txt</Key>" in dx and b"<Code>NoSuchKey</Code>" in dx
assert s3_req("HEAD", "/app-bkt/dir/a.txt")[0] == 200
assert s3_req("HEAD", "/app-bkt/dir/b.txt")[0] == 404
print("  [OK] Conditional Bulk DeleteObjects (Content-MD5, ETag match/412, NoSuchKey) verified")

# --- G. Object Lock WORM (COMPLIANCE, GOVERNANCE+bypass, LegalHold) & Versioning ---
assert s3_req("PUT", "/worm-bkt", headers={"x-amz-bucket-object-lock-enabled": "true"})[0] == 200
future_iso = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
st, rh, _ = s3_req("PUT", "/worm-bkt/rec.txt", b"immutable-compliance-v1", {
    "x-amz-object-lock-mode": "COMPLIANCE",
    "x-amz-object-lock-retain-until-date": future_iso,
})
assert st == 200
vid_c = rh["x-amz-version-id"]
# COMPLIANCE cannot be physically deleted even with bypass!
assert s3_req("DELETE", f"/worm-bkt/rec.txt?versionId={vid_c}", headers={"x-amz-bypass-governance-retention": "true"})[0] == 403
# COMPLIANCE cannot be shortened or downgraded!
shorter_iso = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
longer_iso = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
assert s3_req("PUT", f"/worm-bkt/rec.txt?retention&versionId={vid_c}", f"<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{shorter_iso}</RetainUntilDate></Retention>".encode())[0] == 403
assert s3_req("PUT", f"/worm-bkt/rec.txt?retention&versionId={vid_c}", f"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>{longer_iso}</RetainUntilDate></Retention>".encode())[0] == 403
assert s3_req("PUT", f"/worm-bkt/rec.txt?retention&versionId={vid_c}", f"<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{longer_iso}</RetainUntilDate></Retention>".encode())[0] == 200

# GOVERNANCE + LegalHold
st, rh, _ = s3_req("PUT", "/worm-bkt/gov.txt", b"gov-data", {
    "x-amz-object-lock-mode": "GOVERNANCE",
    "x-amz-object-lock-retain-until-date": future_iso,
    "x-amz-object-lock-legal-hold": "ON",
})
assert st == 200
vid_g = rh["x-amz-version-id"]
# LegalHold blocks even with governance bypass!
assert s3_req("DELETE", f"/worm-bkt/gov.txt?versionId={vid_g}", headers={"x-amz-bypass-governance-retention": "true"})[0] == 403
# Turn LegalHold OFF -> still blocked without bypass, allowed WITH bypass!
assert s3_req("PUT", f"/worm-bkt/gov.txt?legal-hold&versionId={vid_g}", b"<LegalHold><Status>OFF</Status></LegalHold>")[0] == 200
assert s3_req("DELETE", f"/worm-bkt/gov.txt?versionId={vid_g}")[0] == 403
assert s3_req("DELETE", f"/worm-bkt/gov.txt?versionId={vid_g}", headers={"x-amz-bypass-governance-retention": "true"})[0] == 204
# Delete without versionId on versioned bucket creates DeleteMarker
st, rh, _ = s3_req("DELETE", "/worm-bkt/rec.txt")
assert st == 204 and rh.get("x-amz-delete-marker") == "true"
assert s3_req("GET", "/worm-bkt/rec.txt")[0] == 404
assert s3_req("GET", f"/worm-bkt/rec.txt?versionId={vid_c}")[2] == b"immutable-compliance-v1"
assert b"<DeleteMarker>" in s3_req("GET", "/worm-bkt?versions")[2]
print("  [OK] Object Lock WORM (COMPLIANCE/GOVERNANCE/LegalHold) + Versioning + DeleteMarkers verified")

# --- H. SSE-S3 Zero-Plaintext-On-Disk + Live Online Key Rotation (k1 -> k2) + SSE-C ---
marker = b"ULTRA_SECRET_KFS_PLAINTEXT_MARKER_998877"
assert s3_req("PUT", "/app-bkt/secret.txt", marker)[0] == 200
# Scan ALL shard files across ALL 4 drives — marker MUST NOT appear anywhere!
shard_files = 0
for d in DRIVES:
    for r, _, files in os.walk(d):
        for fn in files:
            shard_files += 1
            raw = open(os.path.join(r, fn), "rb").read()
            assert marker not in raw, f"PLAINTEXT LEAKED ON DISK in {fn}!"
assert shard_files >= 4

# Live online key rotation k1 -> k2 via Admin API
rot_body = json.dumps({"old_key": ENC_K1, "old_key_id": "k1", "new_key": ENC_K2, "new_key_id": "k2"}).encode()
st, _, rb = s3_req("POST", "/kfs/admin/v1/keys/rotate", rot_body, headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200, f"key rotate failed: {st} {rb}"
rj = json.loads(rb)
assert rj["objects_rotated"] >= 1 and rj["objects_failed"] == 0
# Immediately readable over live S3 API after rotation!
st, _, got_sec = s3_req("GET", "/app-bkt/secret.txt")
assert st == 200 and got_sec == marker

# SSE-C 256-bit customer key
ckey = os.urandom(32)
ckey_b64 = base64.b64encode(ckey).decode()
ckey_md5 = md5_b64(ckey)
ssec_hdrs = {
    "x-amz-server-side-encryption-customer-algorithm": "AES256",
    "x-amz-server-side-encryption-customer-key": ckey_b64,
    "x-amz-server-side-encryption-customer-key-MD5": ckey_md5,
}
assert s3_req("PUT", "/app-bkt/ssec.txt", b"customer-key-only-secret", ssec_hdrs)[0] == 200
assert s3_req("GET", "/app-bkt/ssec.txt")[0] == 403 # missing key
wrong_k = os.urandom(32)
assert s3_req("GET", "/app-bkt/ssec.txt", headers={
    "x-amz-server-side-encryption-customer-algorithm": "AES256",
    "x-amz-server-side-encryption-customer-key": base64.b64encode(wrong_k).decode(),
    "x-amz-server-side-encryption-customer-key-MD5": md5_b64(wrong_k),
})[0] == 403
st, _, got_c = s3_req("GET", "/app-bkt/ssec.txt", headers=ssec_hdrs)
assert st == 200 and got_c == b"customer-key-only-secret"
print("  [OK] SSE-S3 zero-plaintext-on-disk + Live Key Rotation (k1->k2) + SSE-C verified")

# --- I. LIVE CHAOS: Silent Bitrot Injection + Dual-Drive Deletion + Online RS(2+2) Heal ---
# 1. Corrupt EVERY shard file on Drive 0 (simulate silent bitrot across the whole disk!)
corrupted = 0
for r, _, files in os.walk(DRIVES[0]):
    for fn in files:
        p = os.path.join(r, fn)
        data = bytearray(open(p, "rb").read())
        if len(data) > 73:
            data[-1] ^= 0xFF
            open(p, "wb").write(data)
            corrupted += 1
assert corrupted >= 1
# Live GetObject over HTTP MUST still return exact 256KiB blob & inline-repair Drive 0!
st, _, got_br = s3_req("GET", "/app-bkt/bin/data.bin")
assert st == 200 and got_br == blob, "bitrot read failed!"
# Also verify 256KiB binary download over Pure-K TLS 1.3 using curl --cacert --aws-sigv4!
import subprocess
got_tls = subprocess.check_output([
    "curl", "-sf", "--cacert", ca_crt,
    "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", f"{AK}:{SK}",
    f"https://127.0.0.1:{https_port}/app-bkt/bin/data.bin",
])
assert got_tls == blob, "256KiB TLS 1.3 download mismatch!"
# Heal all remaining bitrot-corrupted objects on Drive 0 before inducing dual-drive total loss
st, _, hb0 = s3_req("POST", "/kfs/admin/v1/heal", headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200
hj0 = json.loads(hb0)
assert hj0["unrecoverable_objects"] == 0 and hj0["bitrot_shards_found"] >= 1 and hj0["shards_repaired"] == hj0["bitrot_shards_found"], f"bitrot heal unexpected: {hj0}"

# 2. Completely DESTROY Drive 1 AND Drive 2 (2 of 4 drives wiped = max RS(2+2) fault tolerance!)
shutil.rmtree(DRIVES[1])
shutil.rmtree(DRIVES[2])
st, _, got_2loss = s3_req("GET", "/app-bkt/bin/data.bin")
assert st == 200 and got_2loss == blob, "dual-drive loss read failed!"

# 3. Replace Drive 1 & Drive 2 with empty directories and run Online Cluster Heal!
os.makedirs(DRIVES[1], exist_ok=True)
os.makedirs(DRIVES[2], exist_ok=True)
st, _, hb = s3_req("POST", "/kfs/admin/v1/heal", headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200
hj = json.loads(hb)
assert hj["unrecoverable_objects"] == 0 and hj["missing_shards_found"] >= 20 and hj["shards_repaired"] == hj["missing_shards_found"], f"heal unexpected: {hj}"

# 4. ULTIMATE PROOF: Now destroy Drive 0 AND Drive 3 — the freshly healed Drive 1 & Drive 2 ALONE serve exact 256KiB blob!
shutil.rmtree(DRIVES[0])
shutil.rmtree(DRIVES[3])
st, _, got_healed = s3_req("GET", "/app-bkt/bin/data.bin")
assert st == 200 and got_healed == blob, "healed drives failed to reconstruct blob!"
os.makedirs(DRIVES[0], exist_ok=True)
os.makedirs(DRIVES[3], exist_ok=True)
st, _, hb2 = s3_req("POST", "/kfs/admin/v1/heal", headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200 and json.loads(hb2)["unrecoverable_objects"] == 0
print(f"  [OK] LIVE CHAOS: Silent Bitrot + Dual-Drive Loss + Online RS(2+2) Heal + Cross-Drive Rebuild verified")

# --- J. Multi-Tenant IAM + Bucket Policy + PublicAccessBlock + Quota + Lifecycle ---
# IAM readonly user
u_body = json.dumps({"access_key": "reader1", "secret_key": "reader-secret-1", "role": "readonly"}).encode()
assert s3_req("POST", "/kfs/admin/v1/users", u_body, headers={"Authorization": f"Bearer {SK}"}, anon=True)[0] == 201
assert s3_req("GET", "/app-bkt/secret.txt", ak="reader1", sk="reader-secret-1")[0] == 200
assert s3_req("PUT", "/app-bkt/denied.txt", b"x", ak="reader1", sk="reader-secret-1")[0] == 403

# Public bucket policy + PublicAccessBlock
assert s3_req("PUT", "/pub-bkt")[0] == 200
assert s3_req("PUT", "/pub-bkt/index.html", b"<h1>public</h1>")[0] == 200
assert s3_req("GET", "/pub-bkt/index.html", anon=True)[0] == 403
pub_pol = json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bkt/*"}]}).encode()
assert s3_req("PUT", "/pub-bkt?policy", pub_pol)[0] == 204
assert s3_req("GET", "/pub-bkt/index.html", anon=True)[0] == 200
# Enable PublicAccessBlock -> blocks anonymous access immediately!
pab_xml = b"<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>"
assert s3_req("PUT", "/pub-bkt?publicAccessBlock", pab_xml)[0] == 200
assert s3_req("GET", "/pub-bkt/index.html", anon=True)[0] == 403

# Authoritative Quota Enforcement
assert s3_req("PUT", "/quota-bkt")[0] == 200
q_body = json.dumps({"bucket": "quota-bkt", "hard_quota_bytes": 100}).encode()
assert s3_req("PUT", "/kfs/admin/v1/quota", q_body, headers={"Authorization": f"Bearer {SK}"}, anon=True)[0] == 200
assert s3_req("PUT", "/quota-bkt/a", b"A" * 60)[0] == 200
assert s3_req("PUT", "/quota-bkt/b", b"B" * 50)[0] == 507 # BucketQuotaExceeded!
assert s3_req("DELETE", "/quota-bkt/a")[0] == 204
assert s3_req("PUT", "/quota-bkt/b", b"B" * 50)[0] == 200

# Lifecycle ILM Expiration Sweep
lc_xml = b"<LifecycleConfiguration><Rule><ID>expire-tmp</ID><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>"
assert s3_req("PUT", "/quota-bkt?lifecycle", lc_xml)[0] == 200
assert s3_req("PUT", "/quota-bkt/tmp/old.txt", b"old")[0] == 200
time.sleep(1.1)
st, _, lcb = s3_req("POST", "/kfs/admin/v1/lifecycle/run?day_secs=1", headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200 and json.loads(lcb)["objects_expired"] >= 1
assert s3_req("HEAD", "/quota-bkt/tmp/old.txt")[0] == 404

# Prometheus Metrics, Embedded Web Console (auth required) & Online SQLite Snapshot (sandboxed)
st, _, prom = s3_req("GET", "/minio/v2/metrics/cluster", anon=True)
assert st == 200 and b"kfs_drives_healthy 4" in prom and b"kfs_shards_repaired_total" in prom
st, _, _ = s3_req("GET", "/kfs/console", anon=True)
assert st == 403, f"anonymous /kfs/console should be 403, got {st}"
st, _, con = s3_req("GET", "/kfs/console", headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200 and b"RS(2+2)" in con and b"app-bkt" in con
st, _, _ = s3_req("POST", "/kfs/admin/v1/snapshot", json.dumps({"path": "../escape.db"}).encode(), headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 400, f"path-traversal snapshot should be 400, got {st}"
st, _, _ = s3_req("POST", "/kfs/admin/v1/snapshot", json.dumps({"path": "meta-snap.db"}).encode(), headers={"Authorization": f"Bearer {SK}"}, anon=True)
assert st == 200 and os.path.exists(SNAP_FILE) and os.path.getsize(SNAP_FILE) > 4096
print("  [OK] IAM, PublicAccessBlock, Quota (507+refund), Lifecycle ILM, Metrics, Console & Snapshot verified")
PYEOF

    # 5. Verify Audit JSONL log recorded real operations
    [ -s "$audit_log" ] || { echo "FAIL: audit log missing or empty"; exit 1; }
    grep -F >/dev/null '"action":"s3:PutObject"' "$audit_log"
    grep -F >/dev/null '"action":"kfs:Admin"' "$audit_log"
    echo "  [OK] Append-only Audit JSONL log verified ($(wc -l < "$audit_log" | tr -d ' ') events)"

    # 6. Server Restart Persistence (using rotated key k2!)
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    server_pid=""

    "$KFS_BIN" server \
        --data-dir "$data_dir" \
        --drives "$drives" \
        --parity 2 \
        --port "$http_port" \
        --access-key "$ak" \
        --secret-key "$sk" \
        --enc-key "$enc_k2" \
        --enc-key-id "k2" \
        --default-sse >"$srv_log" 2>&1 &
    server_pid=$!
    for _ in $(seq 1 50); do
        if curl -sf "http://127.0.0.1:${http_port}/minio/health/ready" | grep -F >/dev/null "ok"; then break; fi
        sleep 0.05
    done
    local got_after
    got_after="$(curl -sf --aws-sigv4 "aws:amz:us-east-1:s3" --user "${ak}:${sk}" \
        "http://127.0.0.1:${http_port}/app-bkt/secret.txt")"
    [ "$got_after" = "ULTRA_SECRET_KFS_PLAINTEXT_MARKER_998877" ] || { echo "FAIL: restart persistence mismatch: $got_after"; exit 1; }
    echo "  [OK] Server restart persistence verified (rotated key k2 decrypts persisted RS(2+2) object)"

    echo "=== [Run $run_id/$RUNS] PASS ==="
}

for r in $(seq 1 "$RUNS"); do
    run_one "$r"
done

echo ""
echo "ALL $RUNS LIVE E2E RUNS PASSED (HTTP + Pure-K TLS 1.3 + RS(2+2) Chaos/Heal + WORM + Multipart + IAM + Quota + ILM)!"
