# KFS — 100% Pure-K S3-Compatible Object Storage

**A lightweight, single-binary, formally verified replacement for RustFS written in 100% Pure K.**

> **879 KiB single binary · 9.7 ms cold start · 23 MiB RSS · GF(2^8) Cauchy Reed-Solomon RS(k+m) · Native Pure-K TLS 1.3 · 6 TLA+ Specs (21/21 Invariants, 21/21 Mutants Killed) · 0 C / 0 Rust / 0 OpenSSL**

---

## Why KFS vs RustFS

| Dimension | **KFS (Pure K Edition)** | **RustFS (`./rustfs`)** |
| :--- | :--- | :--- |
| **Implementation** | **100% Pure K** — **8,267 LOC** across 18 clean DDD modules (**0 C, 0 Rust**) | **2,891 `.rs` files** across **74 workspace crates** (~288K LOC in `ecstore` alone) |
| **Binary Footprint** | **879.0 KiB** (`900,064 B`) single native binary | Multi-tens-of-MiB Rust binary + console assets |
| **Cold Start** | **9.72 ms** (4-drive RS(2+2) init + HTTP ready) | Multi-hundred ms to seconds |
| **Memory Footprint** | **23.1 MiB idle / 25.1 MiB peak RSS** (zero GC pauses) | Higher multi-crate async/pool baseline |
| **Architecture** | Strict **KBoot 4-Layer DDD** (`src/domain/` has **0 I/O**, audited on every build) | Documented structural debt (`ecstore` monolith, duplicated serialization types) |
| **Erasure Coding** | **GF(2^8) Systematic Cauchy RS(k+m)** (MDS-optimal, zero-decode healthy fast path, CRC32C+SHA-256 bitrot guard, inline read-repair & online heal) | `ecstore` Reed-Solomon |
| **TLS & Crypto** | **Built-in Pure-K ECDSA P-256 X.509v3 PKI + TLS 1.3**, MD5, CRC32C, SHA-256, SigV4, binary SSE-S3/SSE-C + online key rotation | External rustls/openssl/crypto crate graph |
| **Formal Verification** | **6 code-anchored TLA+ specs (21/21 invariants, Base + `+1`, 21/21 mutants killed, 0 escape hatches)** | No formal TLA+ proofs |
| **License** | Apache-2.0 | Apache-2.0 |

---

## Supported S3, Security & Operations Features

- **S3 Core**: `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`, `PutObject`, `GetObject`, `HeadObject`, `CopyObject` (`COPY`/`REPLACE` metadata & tags), `DeleteObject`, `DeleteObjects` (with RustFS conditional `<ETag>` & `Content-MD5` parity), `ListObjects` (v1 & v2, prefix, delimiter, `CommonPrefixes`, pagination).
- **Multipart Upload**: `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy` (with `x-amz-copy-source-range`), `ListParts`, `ListMultipartUploads`, `CompleteMultipartUpload` (atomic CAS + composite S3 ETag), `AbortMultipartUpload`.
- **Durability & Compliance**: Multi-drive `RS(k+m)` erasure coding, silent bitrot detection + inline read-repair + `POST /kfs/admin/v1/heal` / `kfs heal`, Bucket Versioning + DeleteMarkers + `ListObjectVersions`, Object Lock WORM (`COMPLIANCE`, `GOVERNANCE` + bypass, `LegalHold`), Conditional Writes (`If-None-Match: *`, `If-Match`) & Reads (`If-None-Match` 304, `If-Match` 412, Byte-Range 206/416), Checksums (`Content-MD5`, `x-amz-checksum-crc32c`, `x-amz-checksum-sha256`).
- **Security & Governance**: AWS SigV4 Header Auth + Presigned GET/PUT URLs (with expiry enforcement), Multi-tenant IAM Users + JSON Bucket/IAM Policies (explicit Deny precedence), Public Access Block, Binary SSE-S3 with online zero-downtime key rotation (`k1 -> k2`), SSE-C (zero key persistence), Native Pure-K TLS 1.3, Append-only Audit JSONL.
- **Operations**: Authoritative Bucket Hard Quota (`507 BucketQuotaExceeded` + delete refund), Lifecycle ILM Sweeper (expiration, noncurrent purge, stale MPU abort, WORM-safe), Prometheus metrics (`/minio/v2/metrics/cluster`), Health probes (`/minio/health/live|ready|cluster`), Embedded Web Console (`/kfs/console`), Online Crash-Consistent SQLite Snapshots (`VACUUM INTO`), Declarative Cordis CLI (`kfs server|heal|admin|doctor|version|completion`).

---

## Quick Start

```bash
# 1. Lock, audit DDD boundaries, run Pure-K unit/integration tests, and build
make lock audit test build

# 2. Run self-diagnostics (RS(2+2) dual-drive reconstruction, Crypto, SQLite WAL)
./build/kfs doctor

# 3. Launch 4-drive RS(2+2) S3 server with default SSE-S3 and Pure-K TLS 1.3
./build/kfs server \
    --data-dir ./kfs-data \
    --drives ./kfs-data/d0,./kfs-data/d1,./kfs-data/d2,./kfs-data/d3 \
    --parity 2 \
    --port 9000 \
    --https-port 9443 --enable-tls \
    --access-key kfsadmin --secret-key kfsadmin123 \
    --default-sse

# 4. Use with standard AWS SigV4 clients (e.g. curl --aws-sigv4)
curl --aws-sigv4 "aws:amz:us-east-1:s3" --user "kfsadmin:kfsadmin123" -X PUT http://127.0.0.1:9000/demo
echo "hello kfs" | curl --aws-sigv4 "aws:amz:us-east-1:s3" --user "kfsadmin:kfsadmin123" -X PUT --data-binary @- http://127.0.0.1:9000/demo/hi.txt
curl --aws-sigv4 "aws:amz:us-east-1:s3" --user "kfsadmin:kfsadmin123" http://127.0.0.1:9000/demo/hi.txt
```

---

## Verification & Benchmark Results

All gates run reproducibly via `make all` and `make bench`:

- **Pure-K Unit & Integration Suite (`make test`)**: `11 passed, 0 failed` (GF(2^8) Cauchy RS across all `C(4,2)` and `C(6,2)` dual-drive failures, MD5/CRC32C/SigV4/Presigned vectors, SSE-S3/SSE-C, 4-drive bitrot/heal, CQRS SQLite WAL, S3 HTTP Router).
- **Live End-to-End S3 + TLS 1.3 + Chaos Suite (`make e2e`)**: **3/3 consecutive clean runs passed** (real `curl --aws-sigv4` HTTP + Pure-K TLS 1.3, 256 KiB binary payloads, 8-thread `If-None-Match:*` CAS race, Presigned URLs, Multipart + UploadPartCopy, Conditional Bulk Delete, Object Lock WORM, SSE-S3 zero-plaintext + live key rotation `k1 -> k2`, SSE-C, **live silent bitrot + dual-drive destruction + online RS(2+2) heal + cross-drive rebuild**, IAM, PublicAccessBlock, Quota, Lifecycle ILM, Metrics, Console, Snapshot, Audit JSONL, Restart persistence).
- **TLA+ Formal Verification (`make verify`)**: **6/6 specs, 21/21 invariants PASS at Base & `+1` sizes, 21/21 mutants killed (`ABLE TO FAIL`), 0 escape hatches** (sync commit `4e8e6784f01e`, full log in [`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)).
- **Measured Performance (`make bench`, macOS APFS, 4-drive RS(2+2) + Default SSE-S3 + SigV4)**:
  - Binary size: **879.0 KiB** · Cold start: **9.72 ms** · Idle / Peak RSS: **23.08 / 25.08 MiB**
  - `HEAD` 4 KiB (SigV4): **7,174.8 req/s** (`p50 0.140 ms`, `p99 0.188 ms`)
  - `ListObjectsV2` (100 objects, SigV4): **5,699.5 req/s** (`p50 0.171 ms`, `p99 0.336 ms`)
  - `GET` 4 KiB (SigV4 + RS(2+2) CRC32C/SHA-256 verify + SSE-S3 decrypt): **2,861.8 req/s** (1T) / **4,416.3 req/s** (4T, `p50 0.861 ms`)
  - `GET` 64 KiB (SigV4 + RS(2+2) verify + SSE-S3 decrypt): **463.2 req/s** (`p50 2.099 ms`)
  - `PUT` 4 KiB / 64 KiB (4-drive `fsync` atomic RS(2+2) + SSE-S3 + SQLite WAL): **34.5 / 31.4 req/s** (`p50 29.0 / 31.9 ms`, bounded by 4× APFS `F_FULLFSYNC`)
