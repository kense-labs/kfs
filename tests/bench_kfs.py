#!/usr/bin/env python3
"""Reproducible Performance & Footprint Benchmark for KFS (100% Pure-K S3 Object Storage)."""

import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sign_v4(method: str, target: str, host: str, body: bytes, ak: str, sk: str):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    ph = sha256_hex(body)
    h = {"host": host, "x-amz-content-sha256": ph, "x-amz-date": amz_date}
    p = urllib.parse.urlsplit(target)
    canon_uri = urllib.parse.quote(urllib.parse.unquote(p.path or "/"), safe="/-_.~")
    qpairs = []
    if p.query:
        for part in p.query.split("&"):
            if not part:
                continue
            k, v = part.split("=", 1) if "=" in part else (part, "")
            qpairs.append((urllib.parse.quote(urllib.parse.unquote(k), safe="-_.~"),
                           urllib.parse.quote(urllib.parse.unquote(v), safe="-_.~")))
    qpairs.sort()
    canon_q = "&".join(f"{k}={v}" for k, v in qpairs)
    skeys = sorted(h.keys())
    ch = "".join(f"{k}:{h[k]}\n" for k in skeys)
    sh = ";".join(skeys)
    creq = f"{method}\n{canon_uri}\n{canon_q}\n{ch}\n{sh}\n{ph}"
    scope = f"{date_stamp}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{sha256_hex(creq.encode())}"

    def H(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()

    skey = H(H(H(H(("AWS4" + sk).encode(), date_stamp), "us-east-1"), "s3"), "aws4_request")
    sig = hmac.new(skey, sts.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={sh}, Signature={sig}"
    return h


def rss_mib(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) / 1024.0 if out else 0.0


def pct(xs, p):
    s = sorted(xs)
    idx = min(len(s) - 1, max(0, int(len(s) * p / 100.0)))
    return s[idx]


def bench_loop(port: int, n: int, fn):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    lats = []
    t0 = time.perf_counter()
    for i in range(n):
        s0 = time.perf_counter()
        fn(conn, i)
        lats.append((time.perf_counter() - s0) * 1000.0)
    dt = time.perf_counter() - t0
    conn.close()
    return {
        "ops": n,
        "qps": round(n / dt, 1),
        "p50_ms": round(statistics.median(lats), 3),
        "p99_ms": round(pct(lats, 99), 3),
    }


def main():
    import argparse
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(root, "build", "kfs"))
    ap.add_argument("--out", default=os.path.join(root, "tests", "bench_kfs.json"))
    args = ap.parse_args()
    kfs_bin = args.bin
    if not os.path.exists(kfs_bin):
        print(f"FATAL: {kfs_bin} not found", file=sys.stderr)
        sys.exit(1)

    bin_bytes = os.path.getsize(kfs_bin)
    port = 19880
    ak, sk = "kfsadmin", "kfs-bench-secret"
    host = f"127.0.0.1:{port}"
    tmp = tempfile.mkdtemp(prefix="kfs-bench-")
    drives = ",".join(os.path.join(tmp, f"d{i}") for i in range(4))
    for i in range(4):
        os.makedirs(os.path.join(tmp, f"d{i}"), exist_ok=True)
    data_dir = os.path.join(tmp, "data")
    os.makedirs(data_dir, exist_ok=True)

    # Measure cold start (empty data_dir + 4-drive RS(2+2) init + HTTP ready 200)
    t_start = time.perf_counter()
    proc = subprocess.Popen(
        [kfs_bin, "server", "--data-dir", data_dir, "--drives", drives, "--parity", "2",
         "--port", str(port), "--access-key", ak, "--secret-key", sk, "--default-sse"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        while True:
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                c.request("GET", "/minio/health/ready")
                r = c.getresponse()
                r.read()
                c.close()
                if r.status == 200:
                    break
            except Exception:
                time.sleep(0.005)
        cold_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        idle_rss = round(rss_mib(proc.pid), 2)

        # Create bucket
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("PUT", "/bench", b"", sign_v4("PUT", "/bench", host, b"", ak, sk))
        assert c.getresponse().status == 200
        c.close()

        payload_4k = os.urandom(4096)
        payload_64k = os.urandom(65536)

        def do_put_4k(conn, i):
            tgt = f"/bench/obj4k-{i}"
            conn.request("PUT", tgt, payload_4k, sign_v4("PUT", tgt, host, payload_4k, ak, sk))
            r = conn.getresponse()
            r.read()
            assert r.status == 200

        def do_get_4k(conn, i):
            tgt = f"/bench/obj4k-{i % 100}"
            conn.request("GET", tgt, b"", sign_v4("GET", tgt, host, b"", ak, sk))
            r = conn.getresponse()
            data = r.read()
            assert r.status == 200 and len(data) == 4096

        def do_head_4k(conn, i):
            tgt = f"/bench/obj4k-{i % 100}"
            conn.request("HEAD", tgt, b"", sign_v4("HEAD", tgt, host, b"", ak, sk))
            r = conn.getresponse()
            r.read()
            assert r.status == 200

        def do_list(conn, _):
            tgt = "/bench?list-type=2&prefix=obj4k-"
            conn.request("GET", tgt, b"", sign_v4("GET", tgt, host, b"", ak, sk))
            r = conn.getresponse()
            r.read()
            assert r.status == 200

        def do_put_64k(conn, i):
            tgt = f"/bench/obj64k-{i}"
            conn.request("PUT", tgt, payload_64k, sign_v4("PUT", tgt, host, payload_64k, ak, sk))
            r = conn.getresponse()
            r.read()
            assert r.status == 200

        def do_get_64k(conn, i):
            tgt = f"/bench/obj64k-{i % 40}"
            conn.request("GET", tgt, b"", sign_v4("GET", tgt, host, b"", ak, sk))
            r = conn.getresponse()
            data = r.read()
            assert r.status == 200 and len(data) == 65536

        res_put_4k = bench_loop(port, 100, do_put_4k)
        res_get_4k = bench_loop(port, 300, do_get_4k)
        res_head_4k = bench_loop(port, 300, do_head_4k)
        res_list = bench_loop(port, 50, do_list)
        res_put_64k = bench_loop(port, 40, do_put_64k)
        res_get_64k = bench_loop(port, 100, do_get_64k)

        # Concurrent 4-thread GET 4 KiB
        def worker_get(_):
            return bench_loop(port, 100, do_get_4k)

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            wres = list(ex.map(worker_get, range(4)))
        dt_conc = time.perf_counter() - t0
        conc_get = {
            "ops": 400,
            "qps": round(400 / dt_conc, 1),
            "p50_ms": round(statistics.median([w["p50_ms"] for w in wres]), 3),
            "p99_ms": round(max(w["p99_ms"] for w in wres), 3),
        }

        peak_rss = round(rss_mib(proc.pid), 2)

        report = {
            "binary_bytes": bin_bytes,
            "binary_kib": round(bin_bytes / 1024.0, 1),
            "erasure_geometry": "RS(2+2) + Default SSE-S3 + SigV4",
            "cold_start_ms": cold_ms,
            "idle_rss_mib": idle_rss,
            "peak_rss_mib": peak_rss,
            "put_4k_rs22_sse": res_put_4k,
            "get_4k_rs22_sse": res_get_4k,
            "head_4k": res_head_4k,
            "list_100_objs": res_list,
            "put_64k_rs22_sse": res_put_64k,
            "get_64k_rs22_sse": res_get_64k,
            "concurrent_4t_get_4k": conc_get,
        }
        print(json.dumps(report, indent=2))
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
