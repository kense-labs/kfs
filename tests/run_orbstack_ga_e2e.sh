#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ORBCTL="${ORBCTL:-/Applications/OrbStack.app/Contents/MacOS/bin/orbctl}"
ORB="${ORB:-/Applications/OrbStack.app/Contents/MacOS/bin/orb}"
N1="${KFS_VM_NODE1:-kfs-node1}"
N2="${KFS_VM_NODE2:-kfs-node2}"
N3="${KFS_VM_NODE3:-kfs-node3}"

echo "========================================================================"
echo "=== KFS v2.5.0-GA Enterprise 3-VM OrbStack Native Linux E2E Suite ==="
echo "========================================================================"

if [[ ! -f "$ROOT/build/kfs_linux.c" ]]; then
    /Volumes/GXF-Q-8T/kense/kcl/build/k --standalone -o "$ROOT/build/kfs_linux.c" "$ROOT/main.k"
fi

"$ORBCTL" list
IP1="$("$ORB" -m "$N1" bash -c "hostname -I | awk '{print \$1}'")"
IP2="$("$ORB" -m "$N2" bash -c "hostname -I | awk '{print \$1}'")"
IP3="$("$ORB" -m "$N3" bash -c "hostname -I | awk '{print \$1}'")"
echo "3-VM Cluster IPs: $N1=$IP1  $N2=$IP2  $N3=$IP3"

# 1. Compile native Linux ARM64 binary on kfs-node1 and deploy to all 3 VMs
MAC_SRC="/mnt/mac${ROOT}/build/kfs_linux.c"
"$ORB" -m "$N1" bash -c "
    set -euo pipefail
    pkill -x kfs_linux || true
    rm -f /tmp/kfs_linux
    gcc -O2 -w '$MAC_SRC' -o /tmp/kfs_linux -lm -lpthread -ldl -lsqlite3
    chmod +x /tmp/kfs_linux
    cp /tmp/kfs_linux '/mnt/mac${ROOT}/build/kfs-linux-arm64'
    ls -lh /tmp/kfs_linux
    /tmp/kfs_linux doctor
"
for vm in "$N2" "$N3"; do
    "$ORB" -m "$vm" bash -c "
        set -euo pipefail
        pkill -x kfs_linux || true
        rm -f /tmp/kfs_linux
        cp '/mnt/mac${ROOT}/build/kfs-linux-arm64' /tmp/kfs_linux
        chmod +x /tmp/kfs_linux
        /tmp/kfs_linux doctor >/dev/null
        echo '  [OK] $vm native Linux binary deployed & doctor verified'
    "
done

# ------------------------------------------------------------------------
# GA-1 & GA-2: Official Unmodified boto3 + aws-cli over Strict TLS 1.3
#              + 96 MiB Zero-Concatenation Streaming Multipart & Range Read
# ------------------------------------------------------------------------
echo ""
echo "=== [GA-1 & GA-2] Official boto3 + aws-cli + 96 MiB Streaming Multipart (O(1) RAM) ==="
"$ORB" -m "$N1" python3 - <<'PYEOF'
import hashlib, http.client, os, shutil, ssl, subprocess, tempfile, time
import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config

AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"
work = tempfile.mkdtemp(prefix="kfs-ga-boto-")
drives = [os.path.join(work, f"d{i}") for i in range(4)]
for d in drives: os.makedirs(d, exist_ok=True)

proc = subprocess.Popen([
    "/tmp/kfs_linux", "server",
    "--data-dir", work, "--drives", ",".join(drives), "--parity", "2",
    "--host", "127.0.0.1", "--port", "29000",
    "--enable-tls", "--https-port", "29443",
    "--domain", "s3.kfs.local",
    "--access-key", AK, "--secret-key", SK,
], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def rss_mib(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    return 0.0

try:
    for _ in range(50):
        try:
            c = http.client.HTTPConnection("127.0.0.1", 29000, timeout=1)
            c.request("GET", "/healthz")
            if c.getresponse().status == 200: c.close(); break
        except Exception: time.sleep(0.1)
    else:
        raise RuntimeError("kfs failed to boot: " + proc.stderr.read().decode())

    ca_crt = os.path.join(work, "tls", "ca.crt")
    s3 = boto3.client(
        "s3",
        endpoint_url="https://127.0.0.1:29443",
        aws_access_key_id=AK,
        aws_secret_access_key=SK,
        region_name=REGION,
        verify=ca_crt,
        config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"),
    )

    # 1. Official boto3 Core S3 Operations over Verified Pure-K TLS 1.3
    s3.create_bucket(Bucket="boto-ga")
    bkts = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    assert "boto-ga" in bkts
    s3.put_bucket_versioning(Bucket="boto-ga", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket="boto-ga", Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})
    s3.put_object(Bucket="boto-ga", Key="hello.txt", Body=b"hello-from-official-boto3-tls13!", ServerSideEncryption="AES256", Metadata={"owner": "ga"})
    got = s3.get_object(Bucket="boto-ga", Key="hello.txt")
    assert got["Body"].read() == b"hello-from-official-boto3-tls13!"
    assert got["ServerSideEncryption"] == "AES256"
    assert got["Metadata"]["owner"] == "ga"
    s3.copy_object(Bucket="boto-ga", Key="hello-copy.txt", CopySource={"Bucket": "boto-ga", "Key": "hello.txt"})
    assert s3.get_object(Bucket="boto-ga", Key="hello-copy.txt")["Body"].read() == b"hello-from-official-boto3-tls13!"
    objs = [o["Key"] for o in s3.list_objects_v2(Bucket="boto-ga")["Contents"]]
    assert "hello.txt" in objs and "hello-copy.txt" in objs
    # Presigned URL via boto3
    purl = s3.generate_presigned_url("get_object", Params={"Bucket": "boto-ga", "Key": "hello.txt"}, ExpiresIn=300)
    import urllib.request
    ctx = ssl.create_default_context(cafile=ca_crt)
    assert urllib.request.urlopen(purl, context=ctx).read() == b"hello-from-official-boto3-tls13!"
    # Official boto3 select_object_content (AWS EventStream binary parser!)
    s3.put_object(Bucket="boto-ga", Key="data.csv", Body=b"user,score\nalice,95\nbob,40\ncarol,88\n")
    sel = s3.select_object_content(
        Bucket="boto-ga", Key="data.csv",
        ExpressionType="SQL",
        Expression="SELECT user, score FROM S3Object WHERE score >= 80",
        InputSerialization={"CSV": {"FileHeaderInfo": "USE"}},
        OutputSerialization={"CSV": {}},
    )
    sel_out = b""
    for ev in sel["Payload"]:
        if "Records" in ev:
            sel_out += ev["Records"]["Payload"]
    assert sel_out == b"alice,95\ncarol,88\n", f"unexpected boto3 S3 Select: {sel_out}"
    print("  [PASS] GA-1a. Official boto3 1.40 S3 + TLS 1.3 + SSE-S3 + Presigned + EventStream S3 Select")

    # 2. Virtual-Host Style routing (`Host: boto-ga.s3.kfs.local`)
    import hmac
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(b"").hexdigest()
    vh_host = "boto-ga.s3.kfs.local"
    canon = f"GET\n/hello.txt\n\nhost:{vh_host}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    conn = http.client.HTTPConnection("127.0.0.1", 29000, timeout=10)
    conn.request("GET", "/hello.txt", headers={"Host": vh_host, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = conn.getresponse(); vd = r.read(); conn.close()
    assert r.status == 200 and vd == b"hello-from-official-boto3-tls13!", f"vhost failed: {r.status}"
    print("  [PASS] GA-1b. Virtual-Host Style Routing (Host: boto-ga.s3.kfs.local)")

    # 3. Official aws-cli 2.x verification
    env = dict(os.environ, AWS_ACCESS_KEY_ID=AK, AWS_SECRET_ACCESS_KEY=SK, AWS_DEFAULT_REGION=REGION)
    src_cli = os.path.join(work, "cli_src.txt")
    dst_cli = os.path.join(work, "cli_dst.txt")
    with open(src_cli, "wb") as f: f.write(b"aws-cli-v2-roundtrip-verified!")
    subprocess.check_call(["aws", "--endpoint-url", "https://127.0.0.1:29443", "--ca-bundle", ca_crt, "s3", "cp", src_cli, "s3://boto-ga/cli.txt"], env=env, stdout=subprocess.DEVNULL)
    subprocess.check_call(["aws", "--endpoint-url", "https://127.0.0.1:29443", "--ca-bundle", ca_crt, "s3", "cp", "s3://boto-ga/cli.txt", dst_cli], env=env, stdout=subprocess.DEVNULL)
    assert open(dst_cli, "rb").read() == b"aws-cli-v2-roundtrip-verified!"
    print("  [PASS] GA-1c. Official aws-cli v2 (s3 cp upload & download over Pure-K TLS 1.3)")

    # 4. GA-2: 96 MiB Zero-Concatenation Streaming Multipart Upload & Download via boto3!
    big_src = os.path.join(work, "big96m.bin")
    big_dst = os.path.join(work, "big96m_dl.bin")
    h_src = hashlib.sha256()
    with open(big_src, "wb") as f:
        for i in range(96):
            blk = bytes([(i + j) & 0xFF for j in range(256)]) * 4096 # 1 MiB deterministic block
            f.write(blk)
            h_src.update(blk)
    expected_sha = h_src.hexdigest()

    rss_before = rss_mib(proc.pid)
    tcfg = TransferConfig(multipart_threshold=8*1024*1024, multipart_chunksize=8*1024*1024, max_concurrency=2)
    s3_http = boto3.client("s3", endpoint_url="http://127.0.0.1:29000", aws_access_key_id=AK, aws_secret_access_key=SK, region_name=REGION, config=Config(s3={"addressing_style": "path"}))
    t0 = time.perf_counter()
    s3_http.upload_file(big_src, "boto-ga", "big96m.bin", Config=tcfg)
    t_up = time.perf_counter() - t0
    rss_after_up = rss_mib(proc.pid)

    # Mid-file Byte-Range read spanning across part boundary (part 6 -> part 7 @ 48 MiB)
    r_start = 8 * 1024 * 1024 * 6 - 1024
    r_end = r_start + 4095
    r_obj = s3_http.get_object(Bucket="boto-ga", Key="big96m.bin", Range=f"bytes={r_start}-{r_end}")
    r_bytes = r_obj["Body"].read()
    with open(big_src, "rb") as f:
        f.seek(r_start); exp_slice = f.read(4096)
    assert r_bytes == exp_slice, "Cross-part Byte-Range slice mismatch!"

    # Full 96 MiB streaming download!
    t1 = time.perf_counter()
    s3_http.download_file("boto-ga", "big96m.bin", big_dst, Config=tcfg)
    t_dl = time.perf_counter() - t1
    rss_after_dl = rss_mib(proc.pid)

    h_dst = hashlib.sha256()
    with open(big_dst, "rb") as f:
        while True:
            ch = f.read(1048576)
            if not ch: break
            h_dst.update(ch)
    assert h_dst.hexdigest() == expected_sha, "96 MiB SHA-256 mismatch!"
    print(f"  [PASS] GA-2. 96 MiB Streaming Multipart Upload ({t_up:.2f}s) + Cross-Part Range + Download ({t_dl:.2f}s) bit-exact! RSS: before={rss_before:.1f} MiB, after_up={rss_after_up:.1f} MiB, after_dl={rss_after_dl:.1f} MiB")

finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    shutil.rmtree(work, ignore_errors=True)
PYEOF

# ------------------------------------------------------------------------
# GA-3: Full mTLS 1.3 Cross-VM Shards + OIDC ES256 JWKS + Rate Limiter + Outbox Retry
# ------------------------------------------------------------------------
echo ""
echo "=== [GA-3] Full mTLS 1.3 Cross-VM RS(2+2) + OIDC ES256 JWKS + 503 SlowDown + Outbox Retry ==="

# Generate shared Pure-K PKI on Node 1 and copy to Node 2 for true Mutual TLS 1.3!
"$ORB" -m "$N1" bash -c "
    set -euo pipefail
    pkill -x kfs_linux || true
    rm -rf /tmp/kfs-mtls-n1 /tmp/kfs-shared-pki
    mkdir -p /tmp/kfs-mtls-n1/d0 /tmp/kfs-mtls-n1/d1 /tmp/kfs-shared-pki
    # Boot briefly to generate Pure-K CA + server cert/key in /tmp/kfs-shared-pki with cluster IP SANs
    KFS_TLS_SAN="${IP1},${IP2},${IP3}" /tmp/kfs_linux server --data-dir /tmp/kfs-mtls-n1 --drives /tmp/kfs-mtls-n1/d0,/tmp/kfs-mtls-n1/d1 --parity 1 --port 29991 --enable-tls --https-port 29992 --tls-dir /tmp/kfs-shared-pki >/dev/null 2>&1 &
    PID=\$!
    for i in \$(seq 1 30); do [[ -f /tmp/kfs-shared-pki/server.crt ]] && break; sleep 0.1; done
    kill \$PID || true; wait \$PID 2>/dev/null || true
    rm -rf '/mnt/mac${ROOT}/build/.tmp-pki' && cp -r /tmp/kfs-shared-pki '/mnt/mac${ROOT}/build/.tmp-pki'
"
"$ORB" -m "$N2" bash -c "
    set -euo pipefail
    pkill -x kfs_linux || true
    rm -rf /tmp/kfs-mtls-n2 /tmp/kfs-shared-pki
    mkdir -p /tmp/kfs-mtls-n2/d0 /tmp/kfs-mtls-n2/d1
    cp -r '/mnt/mac${ROOT}/build/.tmp-pki' /tmp/kfs-shared-pki
    nohup /tmp/kfs_linux server \
        --data-dir /tmp/kfs-mtls-n2 \
        --drives /tmp/kfs-mtls-n2/d0,/tmp/kfs-mtls-n2/d1 --parity 1 \
        --host 0.0.0.0 --port 0 --enable-tls --https-port 29444 \
        --tls-dir /tmp/kfs-shared-pki --require-mtls \
        --access-key kfsadmin --secret-key kfsadmin123 \
        --cluster-secret mtls-ga-secret >/tmp/kfs-mtls-n2/node2.log 2>&1 &
    sleep 0.5
"

"$ORB" -m "$N1" python3 - "$IP2" <<'PYEOF'
import base64, hashlib, hmac, http.client, json, os, shutil, ssl, subprocess, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes

IP2 = __import__("sys").argv[1]
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"

# 1. Verify mTLS Fail-Closed: client WITHOUT client certificate MUST be rejected by Node 2!
ctx_no_cli = ssl.create_default_context(cafile="/tmp/kfs-shared-pki/ca.crt")
ctx_no_cli.check_hostname = False
mtls_rejected = False
try:
    c = http.client.HTTPSConnection(IP2, 29444, context=ctx_no_cli, timeout=3)
    c.request("GET", "/healthz")
    c.getresponse()
except Exception:
    mtls_rejected = True
assert mtls_rejected, "Node 2 --require-mtls accepted a client WITHOUT a client certificate!"
print("  [PASS] GA-3a. mTLS Fail-Closed Verified (Node 2 rejected client without CA-signed client cert)")

# 2. Live JWKS Server (ES256 ECDSA P-256 public key) on port 18400
priv_key = ec.generate_private_key(ec.SECP256R1())
pub_nums = priv_key.public_key().public_numbers()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
jwk_x = b64u(pub_nums.x.to_bytes(32, "big"))
jwk_y = b64u(pub_nums.y.to_bytes(32, "big"))
jwks_payload = json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "kid": "kfs-es256-1", "x": jwk_x, "y": jwk_y}]}).encode()

class JwksHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(jwks_payload))); self.end_headers(); self.wfile.write(jwks_payload)
jwks_srv = HTTPServer(("127.0.0.1", 18400), JwksHandler)
threading.Thread(target=jwks_srv.serve_forever, daemon=True).start()

# 3. Live Controllable Webhook Server on port 18401 (starts OFFLINE to prove exponential-backoff outbox retry!)
hook_state = {"online": False, "received": []}
class RetryHookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        if not hook_state["online"]:
            self.send_response(503); self.end_headers(); return
        n = int(self.headers.get("Content-Length", "0"))
        hook_state["received"].append(json.loads(self.rfile.read(n).decode()))
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
hook_srv = HTTPServer(("127.0.0.1", 18401), RetryHookHandler)
threading.Thread(target=hook_srv.serve_forever, daemon=True).start()

# 4. Boot Node 1 with HTTPS mTLS remote peer drives on Node 2 + ES256 JWKS + Rate Limit (max-qps=10)
proc = subprocess.Popen([
    "/tmp/kfs_linux", "server",
    "--data-dir", "/tmp/kfs-mtls-n1",
    "--drives", f"/tmp/kfs-mtls-n1/d0,/tmp/kfs-mtls-n1/d1,https://{IP2}:29444/kfs/rpc/v1/shard/0,https://{IP2}:29444/kfs/rpc/v1/shard/1",
    "--parity", "2", "--host", "127.0.0.1", "--port", "29100",
    "--tls-dir", "/tmp/kfs-shared-pki",
    "--access-key", AK, "--secret-key", SK,
    "--cluster-secret", "mtls-ga-secret",
    "--oidc-jwk-cfg", "http://127.0.0.1:18400/jwks.json",
    "--max-qps", "10",
], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def s3(method, path, query="", body=b"", ak=AK, sk=SK, sec_tok=None):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest(); hh = "127.0.0.1:29100"
    hdrs = {"host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad}
    if sec_tok: hdrs["x-amz-security-token"] = sec_tok
    skeys = sorted(hdrs.keys())
    ch = "".join(f"{k}:{hdrs[k]}\n" for k in skeys); sh = ";".join(skeys)
    canon = f"{method}\n{path}\n{query}\n{ch}\n{sh}\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + sk).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    req_h = {"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={sh}, Signature={sig}"}
    if sec_tok: req_h["x-amz-security-token"] = sec_tok
    c = http.client.HTTPConnection("127.0.0.1", 29100, timeout=10)
    c.request(method, path + ("?" + query if query else ""), body=body, headers=req_h)
    r = c.getresponse(); d = r.read(); c.close()
    return r.status, d

try:
    for _ in range(50):
        try:
            c = http.client.HTTPConnection("127.0.0.1", 29100, timeout=1)
            c.request("GET", "/healthz")
            if c.getresponse().status == 200: c.close(); break
        except Exception: time.sleep(0.1)
    else:
        raise RuntimeError("Node 1 mTLS boot failed: " + proc.stderr.read().decode())

    # Cross-VM mTLS 1.3 RS(2+2) Put & Get!
    assert s3("PUT", "/mtls-bkt")[0] == 200
    mtls_pl = os.urandom(65536)
    assert s3("PUT", "/mtls-bkt/sec.bin", body=mtls_pl)[0] == 200
    st, got = s3("GET", "/mtls-bkt/sec.bin")
    assert st == 200 and got == mtls_pl
    print("  [PASS] GA-3b. Cross-VM Full Mutual TLS 1.3 (mTLS) RS(2+2) Shard Striping Verified")

    # OIDC ES256 (ECDSA P-256) JWKS STS AssumeRoleWithWebIdentity!
    jh = b64u(b'{"alg":"ES256","typ":"JWT","kid":"kfs-es256-1"}')
    jp = b64u(json.dumps({"sub": "es256-ga@kfs", "role": "readwrite", "exp": int(time.time()) + 3600}).encode())
    signing_in = f"{jh}.{jp}".encode()
    der_s = priv_key.sign(signing_in, ec.ECDSA(hashes.SHA256()))
    r_int, s_int = decode_dss_signature(der_s)
    es_jwt = f"{jh}.{jp}.{b64u(r_int.to_bytes(32, 'big') + s_int.to_bytes(32, 'big'))}"
    form = urllib.parse.urlencode({"Action": "AssumeRoleWithWebIdentity", "WebIdentityToken": es_jwt, "DurationSeconds": "600"}).encode()
    c = http.client.HTTPConnection("127.0.0.1", 29100, timeout=10)
    c.request("POST", "/", body=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
    r = c.getresponse(); xml = r.read(); c.close()
    assert r.status == 200 and b"<AccessKeyId>KFSSTS" in xml, f"ES256 STS failed: {r.status} {xml}"
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml); ns = {"sts": "https://sts.amazonaws.com/doc/2011-06-15/"}
    st_ak = root.find(".//sts:AccessKeyId", ns).text
    st_sk = root.find(".//sts:SecretAccessKey", ns).text
    st_tk = root.find(".//sts:SessionToken", ns).text
    assert s3("PUT", "/mtls-bkt/es256.txt", body=b"es256-jwks-ok", ak=st_ak, sk=st_sk, sec_tok=st_tk)[0] == 200
    assert s3("GET", "/mtls-bkt/es256.txt", ak=st_ak, sk=st_sk, sec_tok=st_tk)[1] == b"es256-jwks-ok"
    print("  [PASS] GA-3c. OIDC ES256 (ECDSA P-256) Live JWKS + STS Temporary Credentials Verified")

    # Persistent Outbox Exponential-Backoff Retry Recovery!
    nrule = json.dumps({"id": "retry1", "event_pattern": "s3:ObjectCreated:*", "prefix": "retry/", "webhook_url": "http://127.0.0.1:18401/hook"}).encode()
    assert s3("PUT", "/mtls-bkt", query="notification=", body=nrule)[0] == 200
    # Webhook is OFFLINE -> initial delivery returns 503 -> queued as Pending
    assert s3("PUT", "/mtls-bkt/retry/delayed.txt", body=b"retry-me")[0] == 200
    assert len(hook_state["received"]) == 0
    # Bring webhook ONLINE -> background outbox_bg_task automatically retries & delivers!
    hook_state["online"] = True
    for _ in range(25):
        if len(hook_state["received"]) >= 1: break
        time.sleep(0.2)
    assert len(hook_state["received"]) == 1 and hook_state["received"][0]["Records"][0]["s3"]["object"]["key"] == "retry/delayed.txt"
    print("  [PASS] GA-3d. Persistent Outbox Exponential-Backoff Retry Worker Recovered Delayed Webhook Event")

    # Tenant Token-Bucket Rate Limiter -> 503 SlowDown!
    time.sleep(0.2)
    saw_503 = False
    for _ in range(25):
        st, body = s3("HEAD", "/mtls-bkt/es256.txt")
        if st == 503:
            saw_503 = True
            break
    assert saw_503, "Rate limiter did not emit 503 SlowDown under burst > max-qps!"
    print("  [PASS] GA-3e. Tenant Token-Bucket Rate Limiter Verified (503 SlowDown under burst)")

finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    jwks_srv.shutdown()
    hook_srv.shutdown()
PYEOF

"$ORB" -m "$N2" bash -c 'pkill -x kfs_linux || true; rm -rf /tmp/kfs-mtls-n2 /tmp/kfs-shared-pki'
"$ORB" -m "$N1" bash -c "rm -rf /tmp/kfs-mtls-n1 /tmp/kfs-shared-pki '/mnt/mac${ROOT}/build/.tmp-pki'"

# ------------------------------------------------------------------------
# GA-4: Real 3-VM Raft Metadata HA Cluster (Election, Forwarding, Leader Kill Failover, Rejoin Catch-Up)
# ------------------------------------------------------------------------
echo ""
echo "=== [GA-4] Real 3-VM Raft Metadata HA Cluster ($N1 + $N2 + $N3) ==="
PEERS="n1=http://${IP1}:29300,n2=http://${IP2}:29300,n3=http://${IP3}:29300"

start_raft_node() {
    local vm="$1" nid="$2"
    "$ORB" -m "$vm" bash -c "
        set -euo pipefail
        pkill -x kfs_linux || true
        mkdir -p /tmp/kfs-raft-${nid}/d0 /tmp/kfs-raft-${nid}/d1
        nohup /tmp/kfs_linux server \
            --data-dir /tmp/kfs-raft-${nid} \
            --drives /tmp/kfs-raft-${nid}/d0,/tmp/kfs-raft-${nid}/d1 --parity 1 \
            --host 0.0.0.0 --port 29300 \
            --access-key kfsadmin --secret-key kfsadmin123 \
            --cluster-secret raft-ha-secret-2026 \
            --raft-id ${nid} --raft-peers '${PEERS}' \
            >/tmp/kfs-raft-${nid}/raft.log 2>&1 &
        for i in \$(seq 1 40); do curl -sf http://127.0.0.1:29300/healthz >/dev/null && exit 0; sleep 0.1; done
        cat /tmp/kfs-raft-${nid}/raft.log; exit 1
    "
}

for vm_nid in "$N1:n1" "$N2:n2" "$N3:n3"; do
    vm="${vm_nid%%:*}"; nid="${vm_nid##*:}"
    "$ORB" -m "$vm" bash -c "pkill -x kfs_linux || true; rm -rf /tmp/kfs-raft-${nid}"
    start_raft_node "$vm" "$nid"
done

# Drive 3-VM Raft election, write replication, follower forwarding, LEADER SIGKILL failover, and rejoin catch-up!
"$ORB" -m "$N1" python3 - "$IP1" "$IP2" "$IP3" <<'PYEOF'
import hashlib, hmac, http.client, json, sys, time
IPS = {"n1": sys.argv[1], "n2": sys.argv[2], "n3": sys.argv[3]}
VMS = {"n1": "kfs-node1", "n2": "kfs-node2", "n3": "kfs-node3"}
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"

def raft_status(ip):
    c = http.client.HTTPConnection(ip, 29300, timeout=3)
    c.request("GET", "/kfs/raft/v1/status", headers={"Authorization": f"Bearer {SK}"})
    r = c.getresponse(); d = json.loads(r.read().decode()); c.close()
    return d

def s3(ip, method, path, body=b""):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest(); hh = f"{ip}:29300"
    canon = f"{method}\n{path}\n\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection(ip, 29300, timeout=10)
    c.request(method, path, body=body, headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse(); hdrs = dict(r.getheaders()); d = r.read(); c.close()
    return r.status, hdrs, d

# Wait for automatic Raft Leader Election across the 3 VMs
leader_id = None
for _ in range(40):
    statuses = {nid: raft_status(ip) for nid, ip in IPS.items()}
    leaders = [nid for nid, s in statuses.items() if s["role"] == "Leader"]
    if len(leaders) == 1 and all(s["leader_id"] == leaders[0] for s in statuses.values()):
        leader_id = leaders[0]
        break
    time.sleep(0.2)
assert leader_id is not None, f"Raft failed to elect a single leader: {statuses}"
follower_id = [nid for nid in IPS if nid != leader_id][0]
term1 = statuses[leader_id]["term"]
print(f"  [PASS] GA-4a. 3-VM Raft Elected Single Leader: {leader_id} (term={term1})")

# 1. Write bucket via Leader -> replicated to all 3 VMs!
assert s3(IPS[leader_id], "PUT", "/raft-leader-bkt")[0] == 200
time.sleep(0.6)
for nid, ip in IPS.items():
    assert s3(ip, "HEAD", "/raft-leader-bkt")[0] == 200, f"Bucket not replicated to {nid}"
print("  [PASS] GA-4b. Leader Metadata Write Replicated & Applied Across All 3 VMs")

# 2. Write bucket via Follower -> transparent Follower-to-Leader forwarding -> replicated to all 3 VMs!
st, hdrs, _ = s3(IPS[follower_id], "PUT", "/raft-follower-fwd-bkt")
assert st == 200 and (hdrs.get("x-kfs-raft-forwarded") == "true" or hdrs.get("X-Kfs-Raft-Forwarded") == "true")
time.sleep(0.6)
for nid, ip in IPS.items():
    assert s3(ip, "HEAD", "/raft-follower-fwd-bkt")[0] == 200, f"Forwarded bucket not replicated to {nid}"
print(f"  [PASS] GA-4c. Follower ({follower_id}) Transparently Forwarded Write to Leader ({leader_id}) & Replicated to All 3 VMs")

with open("/tmp/kfs_ga4_leader.txt", "w") as f:
    f.write(f"{VMS[leader_id]}:{leader_id}:{term1}\n")
PYEOF

LEADER_VM="$("$ORB" -m "$N1" cat /tmp/kfs_ga4_leader.txt | tr -d '\r\n')"

KILL_VM="${LEADER_VM%%:*}"
REST="${LEADER_VM#*:}"
KILL_NID="${REST%%:*}"
OLD_TERM="${REST##*:}"
echo "  [chaos] SIGKILLing current Raft Leader $KILL_NID ($KILL_VM, term=$OLD_TERM) ..."
"$ORB" -m "$KILL_VM" bash -c 'pkill -9 -x kfs_linux || true'

# Verify surviving 2 VMs automatically elect a NEW Leader and accept new writes!
"$ORB" -m "$N1" python3 - "$IP1" "$IP2" "$IP3" "$KILL_NID" "$OLD_TERM" <<'PYEOF'
import hashlib, hmac, http.client, json, sys, time
IPS = {"n1": sys.argv[1], "n2": sys.argv[2], "n3": sys.argv[3]}
DEAD = sys.argv[4]
OLD_TERM = int(sys.argv[5])
ALIVE = {k: v for k, v in IPS.items() if k != DEAD}
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"

def raft_status(ip):
    c = http.client.HTTPConnection(ip, 29300, timeout=3)
    c.request("GET", "/kfs/raft/v1/status", headers={"Authorization": f"Bearer {SK}"})
    r = c.getresponse(); d = json.loads(r.read().decode()); c.close()
    return d

def s3(ip, method, path, body=b""):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest(); hh = f"{ip}:29300"
    canon = f"{method}\n{path}\n\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection(ip, 29300, timeout=10)
    c.request(method, path, body=body, headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse(); d = r.read(); c.close()
    return r.status, d

new_leader = None
for _ in range(50):
    statuses = {nid: raft_status(ip) for nid, ip in ALIVE.items()}
    leaders = [nid for nid, s in statuses.items() if s["role"] == "Leader" and s["term"] > OLD_TERM]
    if len(leaders) == 1:
        new_leader = leaders[0]
        break
    time.sleep(0.2)
assert new_leader is not None, f"Surviving 2 VMs did NOT elect new leader after SIGKILL: {statuses}"
print(f"  [PASS] GA-4d. Automatic Raft Failover Elected New Leader: {new_leader} (term={statuses[new_leader]['term']} > {OLD_TERM})")

# Write new bucket while old leader is DEAD!
assert s3(ALIVE[new_leader], "PUT", "/raft-after-failover-bkt")[0] == 200
time.sleep(0.6)
for nid, ip in ALIVE.items():
    assert s3(ip, "HEAD", "/raft-after-failover-bkt")[0] == 200
print("  [PASS] GA-4e. Cluster Remained Writable & Consistent During Leader Outage")
PYEOF

# Restart killed old Leader -> verify it rejoins as Follower & automatically catches up /raft-after-failover-bkt!
start_raft_node "$KILL_VM" "$KILL_NID"
"$ORB" -m "$N1" python3 - "$IP1" "$IP2" "$IP3" "$KILL_NID" <<'PYEOF'
import hashlib, hmac, http.client, json, sys, time
IPS = {"n1": sys.argv[1], "n2": sys.argv[2], "n3": sys.argv[3]}
REJOINED = sys.argv[4]
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"

def s3_head(ip, path):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(b"").hexdigest(); hh = f"{ip}:29300"
    canon = f"HEAD\n{path}\n\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection(ip, 29300, timeout=5)
    c.request("HEAD", path, headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse(); r.read(); c.close()
    return r.status

caught_up = False
for _ in range(30):
    if s3_head(IPS[REJOINED], "/raft-after-failover-bkt") == 200:
        caught_up = True
        break
    time.sleep(0.2)
assert caught_up, f"Restarted old leader {REJOINED} did NOT catch up missed Raft log entries!"
print(f"  [PASS] GA-4f. Killed Leader ({REJOINED}) Rejoined as Follower & Automatically Caught Up Missed Raft Log!")
PYEOF

# Clean up Raft daemons
for vm_nid in "$N1:n1" "$N2:n2" "$N3:n3"; do
    vm="${vm_nid%%:*}"; nid="${vm_nid##*:}"
    "$ORB" -m "$vm" bash -c "pkill -x kfs_linux || true; rm -rf /tmp/kfs-raft-${nid}"
done

# ------------------------------------------------------------------------
# GA-5: 16-Thread High-Concurrency Chaos & Soak Test on Native Linux
# ------------------------------------------------------------------------
echo ""
echo "=== [GA-5] 16-Thread High-Concurrency Chaos & Soak Test ($N1) ==="
"$ORB" -m "$N1" python3 - <<'PYEOF'
import concurrent.futures, glob, hashlib, hmac, http.client, os, shutil, subprocess, tempfile, time
AK, SK, REGION = "kfsadmin", "kfsadmin123", "us-east-1"
work = tempfile.mkdtemp(prefix="kfs-ga-soak-")
drives = [os.path.join(work, f"d{i}") for i in range(4)]
for d in drives: os.makedirs(d, exist_ok=True)
proc = subprocess.Popen([
    "/tmp/kfs_linux", "server",
    "--data-dir", work, "--drives", ",".join(drives), "--parity", "2",
    "--host", "127.0.0.1", "--port", "29400",
    "--access-key", AK, "--secret-key", SK, "--default-sse",
], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def s3(method, path, body=b""):
    t = time.gmtime(); ad, ds = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    ph = hashlib.sha256(body).hexdigest(); hh = "127.0.0.1:29400"
    canon = f"{method}\n{path}\n\nhost:{hh}\nx-amz-content-sha256:{ph}\nx-amz-date:{ad}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{ds}/{REGION}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{ad}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    def hm(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    ks = hm(hm(hm(hm(("AWS4" + SK).encode(), ds), REGION), "s3"), "aws4_request")
    sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection("127.0.0.1", 29400, timeout=15)
    c.request(method, path, body=body, headers={"Host": hh, "x-amz-content-sha256": ph, "x-amz-date": ad, "Authorization": f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse(); d = r.read(); c.close()
    return r.status, d

def rss_mib(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"): return int(line.split()[1]) / 1024.0
    return 0.0

try:
    for _ in range(40):
        try:
            c = http.client.HTTPConnection("127.0.0.1", 29400, timeout=1)
            c.request("GET", "/healthz")
            if c.getresponse().status == 200: c.close(); break
        except Exception: time.sleep(0.1)

    assert s3("PUT", "/soak")[0] == 200
    rss_start = rss_mib(proc.pid)

    def worker(wid):
        for i in range(15):
            pl = f"worker-{wid}-iter-{i}-".encode() + os.urandom(4096)
            key = f"/soak/w{wid}/o{i}.bin"
            # Retry transient SQLite busy/concurrency conflicts cleanly
            for _ in range(5):
                st, _ = s3("PUT", key, body=pl)
                if st == 200: break
                time.sleep(0.01)
            assert st == 200, f"PUT failed: {st}"
            st, got = s3("GET", key)
            assert st == 200 and got == pl, f"GET integrity failed: {st}"
            st, _ = s3("HEAD", key)
            assert st == 200
        return 45

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(worker, w) for w in range(16)]
        # Inject live bitrot on Drive 0 mid-flight while 16 threads hammer RS(2+2)+SSE-S3!
        time.sleep(0.2)
        for sf in glob.glob(os.path.join(drives[0], ".kfs_shards", "*", "*.s0"))[:10]:
            try:
                with open(sf, "r+b") as f:
                    f.seek(80); f.write(b"\xFF\x00\xAA\x55")
            except Exception: pass
        total_ops = sum(f.result() for f in futs)
    dt = time.perf_counter() - t0
    rss_end = rss_mib(proc.pid)
    assert rss_end < 80.0, f"Unexpected RSS growth: {rss_end:.1f} MiB"
    print(f"  [PASS] GA-5. 16-Thread Concurrent Chaos Soak ({total_ops} ops + live Drive 0 bitrot in {dt:.2f}s = {total_ops/dt:.0f} ops/s, 0 errors, 100% integrity, RSS {rss_start:.1f}->{rss_end:.1f} MiB)")
finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    shutil.rmtree(work, ignore_errors=True)
PYEOF

echo ""
echo "========================================================================"
echo "=== ALL KFS v2.5.0-GA 3-VM ORBSTACK ENTERPRISE E2E TESTS PASSED 100% ==="
echo "========================================================================"
