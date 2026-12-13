#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ORBCTL="${ORBCTL:-/Applications/OrbStack.app/Contents/MacOS/bin/orbctl}"
ORB="${ORB:-/Applications/OrbStack.app/Contents/MacOS/bin/orb}"
NODE1="${KFS_VM_NODE1:-kfs-node1}"
NODE2="${KFS_VM_NODE2:-kfs-node2}"

echo "=== KFS OrbStack Multi-VM Native Linux End-to-End Suite ==="
echo "Host project: $ROOT"
echo "Target VMs:   $NODE1, $NODE2"

# 1. Verify standalone Pure-K C source exists (regenerate if needed)
if [[ ! -f "$ROOT/build/kfs_linux.c" ]]; then
    echo "[step] Generating standalone Pure-K C source build/kfs_linux.c ..."
    /Volumes/GXF-Q-8T/kense/kcl/build/k --standalone -o "$ROOT/build/kfs_linux.c" "$ROOT/main.k"
fi

# 2. Ensure OrbStack VMs are running
for vm in "$NODE1" "$NODE2"; do
    if ! "$ORBCTL" list | awk '{print $1}' | grep -qx "$vm"; then
        echo "[step] Creating OrbStack Ubuntu VM: $vm"
        "$ORBCTL" create ubuntu "$vm"
    fi
done

"$ORBCTL" list

# Resolve VM IPv4 addresses
IP1="$("$ORB" -m "$NODE1" bash -lc "hostname -I | awk '{print \$1}'")"
IP2="$("$ORB" -m "$NODE2" bash -lc "hostname -I | awk '{print \$1}'")"
echo "VM IPs: $NODE1=$IP1  $NODE2=$IP2"

# 3. Install build/runtime deps inside both VMs (gcc, libsqlite3-dev, curl, python3)
echo "[step] Ensuring build & test tools inside $NODE1 and $NODE2 ..."
for vm in "$NODE1" "$NODE2"; do
    "$ORB" -m "$vm" bash -lc '
        if ! command -v gcc >/dev/null 2>&1 || ! dpkg -s libsqlite3-dev >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
            sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
            sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc libsqlite3-dev curl python3
        fi
    '
done

# 4. Compile native Linux ARM64 binary directly inside kfs-node1 from Pure-K standalone C!
echo "[step] Compiling native Linux binary /tmp/kfs_linux inside $NODE1 ..."
MAC_SRC="/mnt/mac${ROOT}/build/kfs_linux.c"
"$ORB" -m "$NODE1" bash -lc "
    set -euo pipefail
    pkill -x kfs_linux || true
    rm -f /tmp/kfs_linux
    gcc -O2 -w '$MAC_SRC' -o /tmp/kfs_linux -lm -lpthread -ldl -lsqlite3
    chmod +x /tmp/kfs_linux
    ls -lh /tmp/kfs_linux
    uname -a
    /tmp/kfs_linux doctor
"

# Copy native Linux binary to kfs-node2 via shared Mac mount
"$ORB" -m "$NODE1" bash -lc "cp /tmp/kfs_linux '/mnt/mac${ROOT}/build/kfs-linux-arm64'"
"$ORB" -m "$NODE2" bash -lc "
    set -euo pipefail
    pkill -x kfs_linux || true
    rm -f /tmp/kfs_linux
    cp '/mnt/mac${ROOT}/build/kfs-linux-arm64' /tmp/kfs_linux
    chmod +x /tmp/kfs_linux
    /tmp/kfs_linux doctor
"

# 5. PHASE A: Single-VM Full-Feature Enterprise E2E on kfs-node1
echo ""
echo "=================================================================="
echo "=== PHASE A: Single-VM Full-Feature Enterprise E2E ($NODE1) ==="
echo "=================================================================="
"$ORB" -m "$NODE1" python3 - <<'PYEOF'
import base64, hashlib, hmac, http.client, json, os, shutil, signal, ssl, struct, subprocess, tempfile, threading, time, urllib.parse, zlib
from http.server import BaseHTTPRequestHandler, HTTPServer

AK = "kfsadmin"
SK = "kfsadmin123"
REGION = "us-east-1"
OIDC_SECRET = "orbstack-oidc-secret-2026"
KMS_TOKEN = "vault-root-token-kfs"
CLUSTER_SECRET = "orbstack-cluster-secret-2026"

# --- SigV4 Helper ---
def sign_v4(method, path, query, body, host_hdr, ak=AK, sk=SK, sec_token=None, extra_hdrs=None):
    t = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", t)
    date_stamp = time.strftime("%Y%m%d", t)
    payload_hash = hashlib.sha256(body).hexdigest()
    hdrs = {"host": host_hdr, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    if sec_token:
        hdrs["x-amz-security-token"] = sec_token
    if extra_hdrs:
        for k, v in extra_hdrs.items():
            hdrs[k.lower()] = v
    signed_keys = sorted(hdrs.keys())
    canon_hdrs = "".join(f"{k}:{hdrs[k].strip()}\n" for k in signed_keys)
    signed_hdrs = ";".join(signed_keys)
    canon_req = f"{method}\n{path}\n{query}\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}"
    scope = f"{date_stamp}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"
    def h(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k_sign = h(h(h(h(("AWS4" + sk).encode(), date_stamp), REGION), "s3"), "aws4_request")
    sig = hmac.new(k_sign, sts.encode(), hashlib.sha256).hexdigest()
    out = dict(extra_hdrs or {})
    out["Host"] = host_hdr
    out["x-amz-content-sha256"] = payload_hash
    out["x-amz-date"] = amz_date
    if sec_token:
        out["x-amz-security-token"] = sec_token
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    return out

def http_req(port, method, target, body=b"", headers=None, use_tls=False, ca_file=None):
    if use_tls:
        ctx = ssl.create_default_context(cafile=ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, target, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read()
    hdrs = dict(r.getheaders())
    conn.close()
    return r.status, hdrs, data

def s3_req(port, method, path, query="", body=b"", ak=AK, sk=SK, sec_token=None, extra_hdrs=None, use_tls=False, ca_file=None):
    target = path + ("?" + query if query else "")
    hdrs = sign_v4(method, path, query, body, f"127.0.0.1:{port}", ak=ak, sk=sk, sec_token=sec_token, extra_hdrs=extra_hdrs)
    return http_req(port, method, target, body=body, headers=hdrs, use_tls=use_tls, ca_file=ca_file)

# --- Live Mock Vault Transit KMS Server (port 18200) ---
kms_state = {"online": True, "encrypt_calls": 0, "decrypt_calls": 0}
KMS_KEK = hashlib.sha256(b"vault-transit-master-kek-orbstack").digest()
class VaultHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        if not kms_state["online"]:
            self.send_response(503); self.end_headers(); return
        if self.headers.get("X-Vault-Token") != KMS_TOKEN:
            self.send_response(403); self.end_headers(); return
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode())
        if self.path.startswith("/v1/transit/encrypt/"):
            kms_state["encrypt_calls"] += 1
            raw = base64.b64decode(body["plaintext"])
            ct = bytes(raw[i] ^ KMS_KEK[i % len(KMS_KEK)] for i in range(len(raw)))
            resp = json.dumps({"data": {"ciphertext": "vault:v1:" + base64.b64encode(ct).decode()}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp))); self.end_headers(); self.wfile.write(resp)
        elif self.path.startswith("/v1/transit/decrypt/"):
            kms_state["decrypt_calls"] += 1
            cstr = body["ciphertext"]
            assert cstr.startswith("vault:v1:")
            ct = base64.b64decode(cstr[9:])
            pt = bytes(ct[i] ^ KMS_KEK[i % len(KMS_KEK)] for i in range(len(ct)))
            resp = json.dumps({"data": {"plaintext": base64.b64encode(pt).decode()}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp))); self.end_headers(); self.wfile.write(resp)
        else:
            self.send_response(404); self.end_headers()

kms_srv = HTTPServer(("127.0.0.1", 18200), VaultHandler)
threading.Thread(target=kms_srv.serve_forever, daemon=True).start()

# --- Live Webhook Receiver Server (port 18300) ---
webhook_events = []
class WebhookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        webhook_events.append(json.loads(self.rfile.read(n).decode()))
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")

hook_srv = HTTPServer(("127.0.0.1", 18300), WebhookHandler)
threading.Thread(target=hook_srv.serve_forever, daemon=True).start()

# --- Start Native Linux KFS Server ---
work = tempfile.mkdtemp(prefix="kfs-vm-e2e-")
drives = [os.path.join(work, f"d{i}") for i in range(4)]
for d in drives: os.makedirs(d, exist_ok=True)
audit_log = os.path.join(work, "audit.jsonl")

proc = subprocess.Popen([
    "/tmp/kfs_linux", "server",
    "--data-dir", work,
    "--drives", ",".join(drives),
    "--parity", "2",
    "--host", "127.0.0.1",
    "--port", "19000",
    "--enable-tls", "--https-port", "19443",
    "--access-key", AK, "--secret-key", SK,
    "--cluster-secret", CLUSTER_SECRET,
    "--kms-endpoint", "http://127.0.0.1:18200",
    "--kms-token", KMS_TOKEN,
    "--kms-key", "kfs-master",
    "--oidc-secret", OIDC_SECRET,
    "--audit-log", audit_log,
], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

try:
    for _ in range(50):
        try:
            st, _, _ = http_req(19000, "GET", "/healthz")
            if st == 200: break
        except Exception:
            time.sleep(0.1)
    else:
        raise RuntimeError("kfs failed to start: " + proc.stderr.read().decode())

    ca_pem = os.path.join(work, "tls", "ca.crt")
    assert os.path.exists(ca_pem), "Pure-K TLS CA cert missing"

    # 1. Core S3 over Native Linux OpenSSL 3 TLS 1.3 + curl --aws-sigv4
    st, _, _ = s3_req(19443, "PUT", "/ent-bkt", use_tls=True, ca_file=ca_pem)
    assert st == 200, f"TLS CreateBucket failed: {st}"
    st, _, _ = s3_req(19443, "PUT", "/ent-bkt/tls.txt", body=b"linux-openssl3-tls13-ok", use_tls=True, ca_file=ca_pem)
    assert st == 200
    st, _, data = s3_req(19443, "GET", "/ent-bkt/tls.txt", use_tls=True, ca_file=ca_pem)
    assert st == 200 and data == b"linux-openssl3-tls13-ok"
    curl_out = subprocess.check_output([
        "curl", "-sf", "--cacert", ca_pem,
        "--aws-sigv4", f"aws:amz:{REGION}:s3", "--user", f"{AK}:{SK}",
        "https://127.0.0.1:19443/ent-bkt/tls.txt"
    ])
    assert curl_out == b"linux-openssl3-tls13-ok"
    print("  [PASS] 1. Pure-K TLS 1.3 (Linux OpenSSL 3 + curl --aws-sigv4)")

    # 2. Transparent KFSZ1 Compression
    rep_body = (b"kfs-pure-k-enterprise-compression-line-0123456789abcdef\n" * 300)
    st, _, _ = s3_req(19000, "PUT", "/ent-bkt/comp.log", body=rep_body, extra_hdrs={"x-kfs-compress": "true"})
    assert st == 200
    st, _, got = s3_req(19000, "GET", "/ent-bkt/comp.log")
    assert st == 200 and got == rep_body
    print("  [PASS] 2. Pure-K KFSZ1 Transparent Compression (16.8 KiB bit-exact)")

    # 3. External KMS (Vault Transit) SSE-KMS + Fail-Closed Outage Test
    kms_secret = b"top-secret-vault-transit-dek-protected-payload!"
    st, hdrs, _ = s3_req(19000, "PUT", "/ent-bkt/kms.bin", body=kms_secret, extra_hdrs={"x-amz-server-side-encryption": "aws:kms"})
    assert st == 200 and kms_state["encrypt_calls"] == 1
    st, hdrs, got = s3_req(19000, "GET", "/ent-bkt/kms.bin")
    assert st == 200 and got == kms_secret and kms_state["decrypt_calls"] == 1
    # Simulate KMS outage -> MUST fail closed!
    kms_state["online"] = False
    st, _, _ = s3_req(19000, "GET", "/ent-bkt/kms.bin")
    assert st == 403, f"KMS outage did NOT fail closed! status={st}"
    kms_state["online"] = True
    st, _, got = s3_req(19000, "GET", "/ent-bkt/kms.bin")
    assert st == 200 and got == kms_secret
    print("  [PASS] 3. External KMS (Vault Transit) SSE-KMS + Fail-Closed Outage Proof")

    # 4. S3 Select (CSV + JSONL + Authentic AWS EventStream Binary Framing + CRC32 Verify)
    csv_data = b"name,dept,salary\nalice,eng,180\nbob,sales,120\ncharlie,eng,210\n"
    st, _, _ = s3_req(19000, "PUT", "/ent-bkt/emp.csv", body=csv_data)
    assert st == 200
    sel_xml = (b"<SelectObjectContentRequest>"
               b"<Expression>SELECT name, salary FROM S3Object WHERE dept = 'eng' AND salary >= 180</Expression>"
               b"<ExpressionType>SQL</ExpressionType>"
               b"<InputSerialization><CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV></InputSerialization>"
               b"<OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>")
    st, hdrs, es_bin = s3_req(19000, "POST", "/ent-bkt/emp.csv", query="select=&select-type=2", body=sel_xml)
    assert st == 200, f"S3 Select failed: {st}"
    # Parse AWS EventStream frames & verify EVERY prelude CRC32 + message CRC32!
    pos, events_seen, records_out = 0, [], b""
    while pos < len(es_bin):
        tlen, hlen, pcrc = struct.unpack(">III", es_bin[pos:pos+12])
        assert (zlib.crc32(es_bin[pos:pos+8]) & 0xFFFFFFFF) == pcrc, "EventStream prelude CRC mismatch"
        msg = es_bin[pos:pos+tlen]
        mcrc = struct.unpack(">I", msg[-4:])[0]
        assert (zlib.crc32(msg[:-4]) & 0xFFFFFFFF) == mcrc, "EventStream message CRC mismatch"
        # Parse headers
        hp, hbytes, etype = 0, msg[12:12+hlen], ""
        while hp < len(hbytes):
            nlen = hbytes[hp]; hp += 1
            hname = hbytes[hp:hp+nlen].decode(); hp += nlen
            htype = hbytes[hp]; hp += 1; assert htype == 7
            vlen = struct.unpack(">H", hbytes[hp:hp+2])[0]; hp += 2
            hval = hbytes[hp:hp+vlen].decode(); hp += vlen
            if hname == ":event-type": etype = hval
        payload = msg[12+hlen:-4]
        events_seen.append(etype)
        if etype == "Records": records_out += payload
        pos += tlen
    assert events_seen == ["Records", "Stats", "End"], f"unexpected frames: {events_seen}"
    assert records_out == b"alice,180\ncharlie,210\n", f"unexpected select records: {records_out}"
    print("  [PASS] 4. S3 Select SQL-over-CSV + Authentic AWS EventStream CRC32 Framing")

    # 5. S3 Tables — Apache Iceberg REST Catalog
    st, _, d = s3_req(19000, "GET", "/iceberg/v1/config")
    assert st == 200 and b"iceberg-warehouse" in d
    st, _, d = s3_req(19000, "POST", "/iceberg/v1/namespaces", body=b'{"namespace":["analytics"]}')
    assert st == 200
    st, _, d = s3_req(19000, "POST", "/iceberg/v1/namespaces/analytics/tables", body=b'{"name":"clicks"}')
    assert st == 200 and b"v1.metadata.json" in d
    st, _, d = s3_req(19000, "POST", "/iceberg/v1/namespaces/analytics/tables/clicks", body=b'{"snapshot_id":42,"manifest_list":"s3://iceberg-warehouse/snap-42.avro"}')
    assert st == 200 and b"v2.metadata.json" in d and b'"current-snapshot-id":42' in d
    st, _, d = s3_req(19000, "GET", "/iceberg/v1/namespaces/analytics/tables/clicks")
    assert st == 200 and b'"current-snapshot-id":42' in d
    print("  [PASS] 5. S3 Tables (Apache Iceberg REST Catalog + Atomic Snapshot Commit)")

    # 6. S3 Vectors
    st, _, _ = s3_req(19000, "POST", "/vectors/v1/CreateVectorBucket", body=b'{"vectorBucketName":"vec-prod"}')
    assert st == 200
    st, _, _ = s3_req(19000, "POST", "/vectors/v1/CreateIndex", body=b'{"vectorBucketName":"vec-prod","indexName":"emb","dimension":3,"distanceMetric":"cosine"}')
    assert st == 200
    for k, v, m in [("doc1", "1.0,0.0,0.0", '{"lang":"en"}'), ("doc2", "0.0,1.0,0.0", '{"lang":"zh"}'), ("doc3", "0.95,0.05,0.0", '{"lang":"en"}')]:
        st, _, _ = s3_req(19000, "POST", "/vectors/v1/PutVectors", body=json.dumps({"vectorBucketName":"vec-prod","indexName":"emb","key":k,"vector_csv":v,"metadata_json":m}).encode())
        assert st == 200
    st, _, d = s3_req(19000, "POST", "/vectors/v1/QueryVectors", body=b'{"vectorBucketName":"vec-prod","indexName":"emb","query_csv":"1.0,0.0,0.0","topK":2,"filter_key":"lang","filter_val":"en"}')
    assert st == 200
    vres = json.loads(d.decode())["vectors"]
    assert [x["key"] for x in vres] == ["doc1", "doc3"], f"unexpected vector results: {vres}"
    print("  [PASS] 6. S3 Vectors (Cosine Top-K + Metadata Filter)")

    # 7. WebDAV Gateway
    basic = "Basic " + base64.b64encode(f"{AK}:{SK}".encode()).decode()
    st, hdrs, _ = http_req(19000, "OPTIONS", "/dav/")
    assert st == 200 and "1, 2" in hdrs.get("DAV", "")
    st, _, _ = http_req(19000, "MKCOL", "/dav/dav-bkt", headers={"Authorization": basic})
    assert st == 201
    st, _, _ = http_req(19000, "PUT", "/dav/dav-bkt/a.txt", body=b"webdav-hello", headers={"Authorization": basic})
    assert st == 201
    st, _, xml = http_req(19000, "PROPFIND", "/dav/dav-bkt", headers={"Authorization": basic})
    assert st == 207 and b"dav-bkt/a.txt" in xml
    st, _, _ = http_req(19000, "MOVE", "/dav/dav-bkt/a.txt", headers={"Authorization": basic, "Destination": "http://127.0.0.1:19000/dav/dav-bkt/b.txt"})
    assert st == 201
    st, _, d = http_req(19000, "GET", "/dav/dav-bkt/b.txt", headers={"Authorization": basic})
    assert st == 200 and d == b"webdav-hello"
    print("  [PASS] 7. WebDAV Gateway (OPTIONS/MKCOL/PUT/PROPFIND/MOVE/GET)")

    # 8. OpenStack Keystone v3 & Swift API
    ks_body = json.dumps({"auth":{"identity":{"methods":["password"],"password":{"user":{"name":AK,"password":SK}}}}}).encode()
    st, hdrs, d = http_req(19000, "POST", "/v3/auth/tokens", body=ks_body, headers={"Content-Type": "application/json"})
    assert st == 201
    swift_tok = hdrs.get("X-Subject-Token") or hdrs.get("x-subject-token")
    assert swift_tok and swift_tok.startswith("gAAAAABkfs_")
    st, _, _ = http_req(19000, "PUT", "/swift/v1/AUTH_default/swift-box", headers={"X-Auth-Token": swift_tok})
    assert st in (201, 202)
    st, _, _ = http_req(19000, "PUT", "/swift/v1/AUTH_default/swift-box/item.dat", body=b"swift-payload-ok", headers={"X-Auth-Token": swift_tok})
    assert st == 201
    st, _, d = http_req(19000, "GET", "/swift/v1/AUTH_default/swift-box/item.dat", headers={"X-Auth-Token": swift_tok})
    assert st == 200 and d == b"swift-payload-ok"
    print("  [PASS] 8. OpenStack Keystone v3 + Swift Object API")

    # 9. OIDC HS256 JWT + AWS STS AssumeRoleWithWebIdentity + Revocation Fail-Closed
    def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    jwt_h = b64u(b'{"alg":"HS256","typ":"JWT"}')
    jwt_p = b64u(json.dumps({"sub": "ci-bot@orb", "role": "readwrite", "exp": int(time.time()) + 3600}).encode())
    jwt_sig = b64u(hmac.new(OIDC_SECRET.encode(), f"{jwt_h}.{jwt_p}".encode(), hashlib.sha256).digest())
    jwt = f"{jwt_h}.{jwt_p}.{jwt_sig}"
    form = urllib.parse.urlencode({"Action": "AssumeRoleWithWebIdentity", "WebIdentityToken": jwt, "DurationSeconds": "900"}).encode()
    st, _, xml = http_req(19000, "POST", "/", body=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert st == 200 and b"<AccessKeyId>KFSSTS" in xml
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    ns = {"sts": "https://sts.amazonaws.com/doc/2011-06-15/"}
    sts_ak = root.find(".//sts:AccessKeyId", ns).text
    sts_sk = root.find(".//sts:SecretAccessKey", ns).text
    sts_tok = root.find(".//sts:SessionToken", ns).text
    # Use temporary STS credentials to PUT & GET S3 object!
    st, _, _ = s3_req(19000, "PUT", "/ent-bkt/sts-file.txt", body=b"signed-by-sts", ak=sts_ak, sk=sts_sk, sec_token=sts_tok)
    assert st == 200, f"STS PUT failed: {st}"
    st, _, d = s3_req(19000, "GET", "/ent-bkt/sts-file.txt", ak=sts_ak, sk=sts_sk, sec_token=sts_tok)
    assert st == 200 and d == b"signed-by-sts"
    # Revoke STS session -> MUST immediately fail closed with 403!
    st, _, _ = http_req(19000, "POST", "/kfs/admin/v1/sts/revoke", body=json.dumps({"access_key": sts_ak}).encode(), headers={"Authorization": f"Bearer {SK}"})
    assert st == 200
    st, _, _ = s3_req(19000, "GET", "/ent-bkt/sts-file.txt", ak=sts_ak, sk=sts_sk, sec_token=sts_tok)
    assert st == 403, f"Revoked STS session did NOT fail closed! status={st}"
    print("  [PASS] 9. OIDC HS256 JWT + AWS STS AssumeRoleWithWebIdentity + Instant Revocation")

    # 10. S3 Event Notifications & Live Webhook Delivery
    nrule = json.dumps({"id": "hook1", "event_pattern": "s3:ObjectCreated:*", "prefix": "events/", "suffix": ".json", "webhook_url": "http://127.0.0.1:18300/hook"}).encode()
    st, _, _ = s3_req(19000, "PUT", "/ent-bkt", query="notification=", body=nrule)
    assert st == 200
    st, _, _ = s3_req(19000, "PUT", "/ent-bkt/events/order1.json", body=b'{"order":1}')
    assert st == 200
    assert len(webhook_events) == 1 and webhook_events[0]["Records"][0]["s3"]["object"]["key"] == "events/order1.json"
    st, _, evlog = http_req(19000, "GET", "/kfs/admin/v1/events/log", headers={"Authorization": f"Bearer {SK}"})
    assert st == 200 and b'"status":"Delivered"' in evlog
    print("  [PASS] 10. S3 Event Notifications (Live HTTP Webhook Delivered + Outbox Logged)")

    # 11. Multi-Pool Expansion & Graceful Pool Decommission
    p1_drives = [os.path.join(work, f"p1_d{i}") for i in range(2)]
    for d in p1_drives: os.makedirs(d, exist_ok=True)
    st, _, _ = http_req(19000, "POST", "/kfs/admin/v1/pools/expand",
                        body=json.dumps({"pool_id": "pool-1", "drives_csv": ",".join(p1_drives), "parity": 1}).encode(),
                        headers={"Authorization": f"Bearer {SK}"})
    assert st == 201
    st, _, d = http_req(19000, "POST", "/kfs/admin/v1/pools/decommission",
                        body=b'{"src_pool_id":"pool-0","dst_pool_id":"pool-1"}',
                        headers={"Authorization": f"Bearer {SK}"})
    assert st == 200
    dres = json.loads(d.decode())
    assert dres["retired"] is True and dres["objects_failed"] == 0 and dres["objects_migrated"] >= 5, f"unexpected decomm: {dres}"
    # Verify ALL objects survived migration from pool-0 -> pool-1 bit-exact!
    st, _, got = s3_req(19000, "GET", "/ent-bkt/comp.log")
    assert st == 200 and got == rep_body
    st, _, got = s3_req(19000, "GET", "/ent-bkt/kms.bin")
    assert st == 200 and got == kms_secret
    print(f"  [PASS] 11. Multi-Pool Expansion & Graceful Decommission ({dres['objects_migrated']} objects migrated, 0 failed, pool-0 retired)")

finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    kms_srv.shutdown()
    hook_srv.shutdown()
    shutil.rmtree(work, ignore_errors=True)
PYEOF

# 6. PHASE B: Real Multi-VM Distributed Cluster E2E across kfs-node1 + kfs-node2!
echo ""
echo "=================================================================="
echo "=== PHASE B: Multi-VM Distributed Cluster E2E ($NODE1 <-> $NODE2) ==="
echo "=================================================================="

# Clean up any leftover daemons on both VMs
"$ORB" -m "$NODE2" bash -lc 'pkill -x kfs_linux || true; rm -rf /tmp/kfs-dist-n2; mkdir -p /tmp/kfs-dist-n2/d0 /tmp/kfs-dist-n2/d1'
"$ORB" -m "$NODE1" bash -lc 'pkill -x kfs_linux || true; rm -rf /tmp/kfs-dist-n1; mkdir -p /tmp/kfs-dist-n1/d0 /tmp/kfs-dist-n1/d1'

# Start Node 2 peer daemon exposing 2 local drives + S3 endpoint on IP2:9100
"$ORB" -m "$NODE2" bash -lc '
    nohup /tmp/kfs_linux server \
        --data-dir /tmp/kfs-dist-n2 \
        --drives /tmp/kfs-dist-n2/d0,/tmp/kfs-dist-n2/d1 \
        --parity 1 \
        --host 0.0.0.0 --port 9100 \
        --access-key kfsadmin --secret-key kfsadmin123 \
        --cluster-secret dist-cluster-hmac-secret-2026 \
        >/tmp/kfs-dist-n2/node2.log 2>&1 &
    for i in $(seq 1 40); do
        curl -sf http://127.0.0.1:9100/healthz >/dev/null && exit 0
        sleep 0.1
    done
    cat /tmp/kfs-dist-n2/node2.log; exit 1
'

# Start Node 1 distributed cluster node with 4-drive RS(2+2) spanning Node 1 (local d0,d1) + Node 2 (remote shard/0, shard/1)!
"$ORB" -m "$NODE1" bash -lc "
    nohup /tmp/kfs_linux server \
        --data-dir /tmp/kfs-dist-n1 \
        --drives /tmp/kfs-dist-n1/d0,/tmp/kfs-dist-n1/d1,http://${IP2}:9100/kfs/rpc/v1/shard/0,http://${IP2}:9100/kfs/rpc/v1/shard/1 \
        --parity 2 \
        --host 0.0.0.0 --port 9200 \
        --access-key kfsadmin --secret-key kfsadmin123 \
        --cluster-secret dist-cluster-hmac-secret-2026 \
        >/tmp/kfs-dist-n1/node1.log 2>&1 &
    for i in \$(seq 1 40); do
        curl -sf http://127.0.0.1:9200/healthz >/dev/null && exit 0
        sleep 0.1
    done
    cat /tmp/kfs-dist-n1/node1.log; exit 1
"

# Run B1 (Distributed RS(2+2) write across BOTH VMs)
"$ORB" -m "$NODE1" python3 - "$IP1" "$IP2" <<'PYEOF'
import hashlib, hmac, http.client, json, os, sys, time
IP1, IP2 = sys.argv[1], sys.argv[2]
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"

def s3(host, port, method, path, query="", body=b""):
    t = time.gmtime()
    ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest()
    hh = f"{host}:{port}"
    canon = f"{method}\n{path}\n{query}\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    conn = http.client.HTTPConnection(host, port, timeout=10)
    target = path + ("?" + query if query else "")
    conn.request(method, target, body=body, headers={
        "Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}",
    })
    r = conn.getresponse(); d = r.read(); conn.close()
    return r.status, d

# Create bucket & upload 256 KiB binary payload on Node 1
payload = bytes((i * 73 + 19) & 0xFF for i in range(262144))
with open("/tmp/kfs-dist-payload.bin", "wb") as f: f.write(payload)

assert s3("127.0.0.1", 9200, "PUT", "/dist-bkt")[0] == 200
assert s3("127.0.0.1", 9200, "PUT", "/dist-bkt/big.bin", body=payload)[0] == 200
st, got = s3("127.0.0.1", 9200, "GET", "/dist-bkt/big.bin")
assert st == 200 and got == payload
print("  [PASS] B1. Distributed 2-VM RS(2+2) PutObject & GetObject (256 KiB)")
PYEOF

# Verify shards physically exist on BOTH kfs-node1 AND kfs-node2!
N1_SHARDS="$("$ORB" -m "$NODE1" bash -lc 'find /tmp/kfs-dist-n1/d0 /tmp/kfs-dist-n1/d1 -name "*.s*" | wc -l')"
N2_SHARDS="$("$ORB" -m "$NODE2" bash -lc 'find /tmp/kfs-dist-n2/d0 /tmp/kfs-dist-n2/d1 -name "*.s*" | wc -l')"
echo "  Physical shards: $NODE1=$N1_SHARDS  $NODE2=$N2_SHARDS"
test "$N1_SHARDS" -ge 2 && test "$N2_SHARDS" -ge 2
echo "  [PASS] B1b. Verified physical shards striped across BOTH VMs ($NODE1 + $NODE2)"

# Test B2: ENTIRE PEER VM OUTAGE (kill kfs on kfs-node2 -> 2 of 4 drives offline!)
"$ORB" -m "$NODE2" bash -lc 'pkill -x kfs_linux || true'
"$ORB" -m "$NODE1" python3 - <<'PYEOF'
import hashlib, hmac, http.client, time
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"
expected = open("/tmp/kfs-dist-payload.bin", "rb").read()
t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
ph = hashlib.sha256(b"").hexdigest(); hh = "127.0.0.1:9200"
canon = f"GET\n/dist-bkt/big.bin\n\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
scope = f"{ds}/{REGION}/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
conn = http.client.HTTPConnection("127.0.0.1", 9200, timeout=10)
conn.request("GET", "/dist-bkt/big.bin", headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
r = conn.getresponse(); got = r.read(); conn.close()
assert r.status == 200 and got == expected, f"Failed during peer VM outage! status={r.status}"
print("  [PASS] B2. Full Peer VM Outage Survived (256 KiB reconstructed bit-exact via RS(2+2) with kfs-node2 completely offline!)")
PYEOF

# Test B3: Wipe kfs-node2 drives, restart Node 2, trigger cross-VM RS(2+2) online heal, then wipe Node 1 local drives to prove Node 2 rebuilt shards!
"$ORB" -m "$NODE2" bash -lc '
    rm -rf /tmp/kfs-dist-n2/d0/.kfs_shards /tmp/kfs-dist-n2/d1/.kfs_shards
    nohup /tmp/kfs_linux server \
        --data-dir /tmp/kfs-dist-n2 \
        --drives /tmp/kfs-dist-n2/d0,/tmp/kfs-dist-n2/d1 \
        --parity 1 \
        --host 0.0.0.0 --port 9100 \
        --access-key kfsadmin --secret-key kfsadmin123 \
        --cluster-secret dist-cluster-hmac-secret-2026 \
        >>/tmp/kfs-dist-n2/node2.log 2>&1 &
    for i in $(seq 1 40); do curl -sf http://127.0.0.1:9100/healthz >/dev/null && exit 0; sleep 0.1; done
    exit 1
'

"$ORB" -m "$NODE1" bash -lc '
    HRES="$(curl -sf -X POST -H "Authorization: Bearer kfsadmin123" http://127.0.0.1:9200/kfs/admin/v1/heal)"
    echo "  Cross-VM Heal Result: $HRES"
    echo "$HRES" | grep -q "\"shards_repaired\":2"
'
# Now wipe Node 1's OWN local shards and prove Node 1 reconstructs 256 KiB purely from Node 2's newly healed remote shards!
"$ORB" -m "$NODE1" bash -lc 'rm -rf /tmp/kfs-dist-n1/d0/.kfs_shards /tmp/kfs-dist-n1/d1/.kfs_shards'
"$ORB" -m "$NODE1" python3 - "$IP2" <<'PYEOF'
import hashlib, hmac, http.client, json, sys, time
IP2 = sys.argv[1]
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"
expected = open("/tmp/kfs-dist-payload.bin", "rb").read()

def s3(host, port, method, path, query="", body=b""):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest(); hh = f"{host}:{port}"
    canon = f"{method}\n{path}\n{query}\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    conn = http.client.HTTPConnection(host, port, timeout=10)
    target = path + ("?" + query if query else "")
    conn.request(method, target, body=body, headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = conn.getresponse(); d = r.read(); conn.close()
    return r.status, d

def admin(port, method, path, body=b""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers={"Authorization": f"Bearer {SK}", "Content-Type": "application/json"})
    r = conn.getresponse(); d = r.read(); conn.close()
    return r.status, d

# Verify B3: Node 1 reads 256 KiB from Node 2's healed shards (and auto-repairs its own local drives!)
st, got = s3("127.0.0.1", 9200, "GET", "/dist-bkt/big.bin")
assert st == 200 and got == expected
print("  [PASS] B3. Cross-VM RS(2+2) Rebuild Verified (Node 1 local shards wiped -> 256 KiB reconstructed from Node 2!)")

# Test B4: Cross-VM Bucket Replication (with Versioned Delete Marker Propagation)
assert s3("127.0.0.1", 9200, "PUT", "/rep-src")[0] == 200
assert s3("127.0.0.1", 9200, "PUT", "/rep-src", query="versioning=", body=b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")[0] == 200
assert s3(IP2, 9100, "PUT", "/rep-dst")[0] == 200
rep_rule = json.dumps({"id": "r1", "prefix": "sync/", "target_endpoint": f"http://{IP2}:9100", "target_bucket": "rep-dst", "target_ak": AK, "target_sk": SK, "target_region": REGION}).encode()
assert s3("127.0.0.1", 9200, "PUT", "/rep-src", query="replication=", body=rep_rule)[0] == 200
assert s3("127.0.0.1", 9200, "PUT", "/rep-src/sync/doc.txt", body=b"replicated-across-orbstack-vms")[0] == 200
st, d = admin(9200, "POST", "/kfs/admin/v1/replication/sync")
assert st == 200 and json.loads(d.decode())["objects_replicated"] == 1
st, got = s3(IP2, 9100, "GET", "/rep-dst/sync/doc.txt")
assert st == 200 and got == b"replicated-across-orbstack-vms"
# Delete on Node 1 -> DeleteMarker replicated to Node 2 (never resurrected!)
assert s3("127.0.0.1", 9200, "DELETE", "/rep-src/sync/doc.txt")[0] == 204
st, d = admin(9200, "POST", "/kfs/admin/v1/replication/sync")
assert st == 200 and json.loads(d.decode())["deletes_replicated"] == 1
st, _ = s3(IP2, 9100, "GET", "/rep-dst/sync/doc.txt")
assert st == 404, f"Replicated delete did not propagate to Node 2! status={st}"
print("  [PASS] B4. Cross-VM Bucket Replication (Object Put + DeleteMarker Sync to Node 2)")

# Test B5: Cross-VM Site Replication (IAM Users + Buckets)
assert admin(9200, "POST", "/kfs/admin/v1/users", body=b'{"access_key":"siteuser","secret_key":"sitesecret123","role":"readwrite"}')[0] == 201
assert s3("127.0.0.1", 9200, "PUT", "/site-shared-bkt")[0] == 200
st, d = admin(9200, "POST", "/kfs/admin/v1/site-replication/sync", body=json.dumps({"peer_endpoint": f"http://{IP2}:9100"}).encode())
assert st == 200
# Verify siteuser & site-shared-bkt exist on Node 2!
conn = http.client.HTTPConnection(IP2, 9100, timeout=10)
conn.request("GET", "/kfs/admin/v1/users", headers={"Authorization": f"Bearer {SK}"})
r = conn.getresponse(); ud = r.read(); conn.close()
assert r.status == 200 and b"siteuser" in ud
assert s3(IP2, 9100, "HEAD", "/site-shared-bkt")[0] == 200
print("  [PASS] B5. Cross-VM Site Replication (IAM User + Bucket Metadata Synced to Node 2)")

# Test B6: Cross-VM ILM Remote Tiering & Transparent Read-Through
assert s3(IP2, 9100, "PUT", "/warm-tier-bkt")[0] == 200
assert s3("127.0.0.1", 9200, "PUT", "/hot-bkt")[0] == 200
tier_payload = b"cold-archive-payload-stored-on-node2-read-through-from-node1!"
assert s3("127.0.0.1", 9200, "PUT", "/hot-bkt/archive.dat", body=tier_payload)[0] == 200
st, _ = admin(9200, "POST", "/kfs/admin/v1/tiers", body=json.dumps({
    "tier_name": "vm2-warm", "endpoint": f"http://{IP2}:9100",
    "remote_bucket": "warm-tier-bkt", "access_key": AK, "secret_key": SK, "region": REGION
}).encode())
assert st == 201
st, _ = admin(9200, "POST", "/kfs/admin/v1/tiers/transition", body=b'{"bucket":"hot-bkt","key":"archive.dat","tier_name":"vm2-warm"}')
assert st == 200
# Transparent GET from Node 1 fetches from Node 2 warm tier!
st, got = s3("127.0.0.1", 9200, "GET", "/hot-bkt/archive.dat")
assert st == 200 and got == tier_payload
print("  [PASS] B6. Cross-VM ILM Remote Tiering (Transition to Node 2 + Transparent Read-Through)")
PYEOF

# 7. Native Linux Performance Benchmark inside kfs-node1
echo ""
echo "=================================================================="
echo "=== PHASE C: Native Linux ARM64 Benchmark inside $NODE1 ==="
echo "=================================================================="
"$ORB" -m "$NODE1" bash -lc "
    pkill -x kfs_linux || true
    python3 '/mnt/mac${ROOT}/tests/bench_kfs.py' --bin /tmp/kfs_linux --out '/mnt/mac${ROOT}/tests/bench_kfs_linux_vm.json'
"

# Clean up test daemons & temp dirs on both VMs (leave VMs running & clean)
"$ORB" -m "$NODE1" bash -lc 'pkill -x kfs_linux || true; rm -rf /tmp/kfs-dist-n1 /tmp/kfs-dist-payload.bin'
"$ORB" -m "$NODE2" bash -lc 'pkill -x kfs_linux || true; rm -rf /tmp/kfs-dist-n2'

echo ""
echo "=== ALL ORBSTACK LINUX VM E2E TESTS (SINGLE-VM ENTERPRISE + MULTI-VM DISTRIBUTED + BENCHMARK) PASSED ==="
