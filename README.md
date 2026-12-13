# KFS — 100% Pure-K Enterprise Object Storage

English | [简体中文](README.zh-CN.md) · [GitHub Actions](https://github.com/kense-labs/kfs/actions/workflows/release.yml) · [Releases](https://github.com/kense-labs/kfs/releases/latest)

**A complete, single-binary, formally verified Enterprise GA replacement for RustFS written in 100% Pure K.**

> **1.63 MiB Linux ELF / 1.76 MiB macOS binary · 8.36 ms Linux cold start · 25.8 MiB RSS · 100% RustFS `ceph/s3-tests` Parity (536/536 + 6/6 Real-Time ILM) · 3-VM Raft Metadata HA · Zero-Concatenation Streaming Multipart (O(1) RAM) · Full Mutual TLS 1.3 (mTLS) · OIDC ES256 JWKS + STS · Official `boto3` & `aws-cli` Verified · 12 TLA+ Specs (41/41 Invariants, 41/41 Mutants Killed) · 0 C / 0 Rust / 0 OpenSSL**

---

## Install Prebuilt Binary

Download the latest release archive (`linux-x64`, `linux-arm64`, or `macos-arm64`) from [GitHub Releases](https://github.com/kense-labs/kfs/releases/latest):

```bash
# Example: Linux ARM64 (replace platform with linux-x64 or macos-arm64)
TAG=v2.6.0
PLATFORM=linux-arm64
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/kfs-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/SHA256SUMS"
grep "kfs-${TAG}-${PLATFORM}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar xzf "kfs-${TAG}-${PLATFORM}.tar.gz"
./kfs-${TAG}-${PLATFORM}/kfs doctor
```

---

## Why KFS vs RustFS

| Dimension | **KFS v2.6.0-GA (Pure K Edition)** | **RustFS (`./rustfs`)** |
| :--- | :--- | :--- |
| **Implementation** | **100% Pure K** — **19,195 LOC** across 25 strict DDD modules (**0 C, 0 Rust**) | **2,891 `.rs` files** across **74 workspace crates** (~288K LOC in `ecstore` alone) |
| **S3 Compatibility Suite** | **536 / 536** unmodified RustFS `ceph/s3-tests` + **6 / 6** real-time ILM behavior tests (**100% parity**) | Reference `implemented_tests.txt` (536) + `lifecycle_behavior_tests.txt` (6) |
| **Binary Footprint** | **1,668.0 KiB** (`1,708,032 B` Linux ARM64) / **1,797.5 KiB** (`1,840,608 B` macOS ARM64) | Multi-tens-of-MiB Rust binary + console assets |
| **Cold Start (Linux)** | **8.36 ms** (4-drive RS(2+2) + SQLite WAL + HTTP ready) | Multi-hundred ms to seconds |
| **Memory Footprint** | **25.76 MiB idle / 27.84 MiB peak RSS** (zero GC pauses; flat RSS under 16-thread soak) | Higher multi-crate async/pool baseline |
| **Architecture** | Strict **KBoot 4-Layer DDD** (`src/domain/` has **0 I/O**, audited on every build) | Documented structural debt (`ecstore` monolith, duplicated serialization types) |
| **Metadata HA Consensus** | **Built-in Pure-K Raft Consensus** (SQLite WAL term/log, automatic Leader election, transparent Follower-to-Leader write forwarding, `SIGKILL` failover & rejoin catch-up) | Distributed metadata / lock layer |
| **Distributed Erasure** | **GF(2^8) Systematic Cauchy RS(k+m)** across local POSIX drives AND signed **Mutual TLS 1.3 (`https://`)** remote peer RPC drives, with inline read-repair & cross-VM rebuild | `ecstore` Reed-Solomon |
| **Large-Object Streaming** | **Zero-Concatenation Composite Multipart** (`content_id = "mp:<upload_id>"`) with O(1) RAM `CompleteMultipartUpload`, Range-aware multi-part streaming `GET`, `GetObjectAttributes`, `?partNumber=N`, and refcounted GC | Multi-part assembly |
| **Protocols & Ecosystem** | **542/542 `ceph/s3-tests`** + **Official `boto3 1.40` & `aws-cli 2.31` verified** (Virtual-Host Style, `aws-chunked` trailers, Flexible Checksums, Browser POST Object, CORS, ACLs, Full ILM, S3 Select EventStream CRC32) + **Apache Iceberg REST** + **S3 Vectors** + **WebDAV** + **Keystone v3 & Swift** | S3 + select/tables/vectors |
| **TLS, Identity & Resilience** | **Full Mutual TLS 1.3 (`--require-mtls`)** with Pure-K ECDSA P-256 PKI (RFC 5280 SKI/AKI, OpenSSL 3.5 strict), **OIDC ES256 (ECDSA P-256) live JWKS** + HS256 + AWS STS, IAM Policy `Condition` + Explicit `Deny`, External Vault KMS, Persistent Exponential-Backoff Outbox Retry Worker, Tenant Token-Bucket Rate Limiter (`503 SlowDown`) | External rustls/openssl/crypto crate graph |
| **Formal Verification** | **12 code-anchored TLA+ specs (41/41 invariants, Base + `+1`, 41/41 mutants killed, 0 escape hatches)** | No formal TLA+ proofs |
| **License** | Apache-2.0 | Apache-2.0 |

---

## Complete Feature Matrix

- **S3 Core, Streaming Multipart & Full `ceph/s3-tests` Parity**: Verified 100% against RustFS's unmodified **`ceph/s3-tests`** (`536/536` functional + `6/6` real-time ILM) and official **`boto3 1.40`** & **`aws-cli 2.31`**. Full support for `aws-chunked` trailers, Virtual-Host Style `--domain` routing, Presigned URLs, Browser-Based **`POST /{bucket}`** (`multipart/form-data` + HMAC-SHA1 policy), Flexible Checksums (`SHA256`, `CRC64NVME`, `CRC32`, `CRC32C`), `GetObjectAttributes`, `GET ?partNumber=N`, Conditional Reads/Writes (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `x-amz-copy-source-if-*`), `response-*` query overrides, `x-amz-expected-bucket-owner`, CORS (including unauthenticated `OPTIONS` preflight), Bucket/Object ACLs (preserving `mtime`), `?encryption`, `?policyStatus`, `?logging`, zero-concatenation composite multipart with O(1) RAM completion, `UploadPartCopy`, `DeleteObjects` conditional bulk delete, and `ListObjects` v1/v2.
- **Distributed HA Consensus & Durability**: Multi-node **Pure-K Raft Consensus** (`--raft-id`, `--raft-peers`, `/kfs/raft/v1/{vote,append,status}`) with SQLite WAL persistence, transparent Follower-to-Leader write forwarding, automatic `SIGKILL` Leader failover, and rejoin log catch-up. Multi-drive & cross-VM `RS(k+m)` erasure coding over **HTTP or Full Mutual TLS 1.3 (`https://` mTLS)**, 256-entry LUT CRC32C + SHA-256 silent bitrot detection + inline read-repair + cross-VM online heal, Multi-Pool Expansion & Graceful Pool Decommission, transparent `KFSZ1` lossless compression.
- **ILM Lifecycle, Replication, Durable Events & Traffic Shaping**: Full S3 Lifecycle v1 `<Prefix>` & v2 `<Filter>` (`<Filter/>`, `<Tag>`, `<And>`) configuration, `Expiration` (`Days`, midnight-UTC `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration`, `AbortIncompleteMultipartUpload`, `x-amz-expiration` response headers, configurable `--day-secs` sweeper, Bucket Replication (with DeleteMarker propagation), Multi-Site Replication, S3 Event Notifications with **Persistent Exponential-Backoff Outbox Retry Worker** (`kfs_outbox_retry`, dead-letter threshold), **Tenant Token-Bucket Rate Limiter** (`--max-qps` → `503 SlowDown`), and Remote Tiering with transparent read-through.
- **Analytics, AI & Multi-Protocol Gateways**: **S3 Select** SQL-over-CSV & JSONL with authentic AWS EventStream binary framing + IEEE CRC32 checksums, **S3 Tables** (Apache Iceberg REST Catalog `/iceberg/v1/*`), **S3 Vectors** (`/vectors/v1/*` Cosine & Euclidean Top-K + metadata filtering), **WebDAV Gateway** (`/dav/*`), **OpenStack Keystone v3** & **Swift API** (`/swift/v1/*`).
- **Security, Compliance & Governance**: AWS SigV4 Header + Presigned URLs, **OIDC ES256 (ECDSA P-256) live JWKS + HS256** + AWS STS `AssumeRoleWithWebIdentity` (+ instant revocation), Multi-tenant IAM Users & Bucket Policies (`Condition` evaluation + Explicit `Deny` precedence), Public Access Block, Object Lock WORM (`COMPLIANCE`, `GOVERNANCE` + bypass, `LegalHold`), Bucket Hard Quota (`507`), Full SSE-S3 (+ live key rotation) / SSE-C / SSE-KMS (External Vault Transit fail-closed + local dev keyring) copy & MPU matrix, **Full Mutual TLS 1.3 (`--tls-dir`, `--require-mtls`)**, Append-only Audit JSONL, Prometheus metrics, Health probes, Embedded Web Console (`/kfs/console`), Online SQLite `VACUUM INTO` Snapshots.

---

## Quick Start (Build from Source)

```bash
# 1. Lock, audit DDD boundaries, run all 24 Pure-K tests, and build
make lock audit test build

# 2. Run self-diagnostics (RS(2+2) dual-drive reconstruction, Crypto, SQLite WAL)
./build/kfs doctor

# 3. Launch Enterprise GA node (RS(2+2) + Full mTLS 1.3 + Raft HA + Virtual-Host + Rate Limiter)
./build/kfs server \
    --data-dir ./kfs-data \
    --drives ./kfs-data/d0,./kfs-data/d1,./kfs-data/d2,./kfs-data/d3 \
    --parity 2 \
    --port 9000 --https-port 9443 --enable-tls --tls-dir ./pki --require-mtls \
    --domain s3.kfs.local --max-qps 500 \
    --raft-id n1 --raft-peers n1=https://10.0.0.1:9443,n2=https://10.0.0.2:9443,n3=https://10.0.0.3:9443 \
    --access-key kfsadmin --secret-key kfsadmin123 \
    --cluster-secret my-cluster-hmac \
    --oidc-jwk-cfg http://idp.local/.well-known/jwks.json \
    --kms-endpoint https://vault.local:8200 --kms-token root-token \
    --default-sse

# 4. Run full RustFS ceph/s3-tests suites (536 functional + 6 real-time ILM behavior)
bash tests/run_s3_tests.sh
LIST_FILE=../rustfs/scripts/s3-tests/lifecycle_behavior_tests.txt DAY_SECS=10 TICK_MS=2000 XDIST=0 bash tests/run_s3_tests.sh

# 5. Run 3-VM OrbStack Enterprise GA E2E Suite (boto3, aws-cli, 96 MiB streaming, mTLS, ES256, Raft HA, 16T chaos soak)
make orbstack-ga-e2e

# 6. Run 2-VM OrbStack Multi-Protocol & Distributed RS(2+2) + Benchmark Suite
make orbstack-e2e
```

---

## Verification & Benchmark Results

All verification gates run reproducibly via `make all`, `tests/run_s3_tests.sh`, `make orbstack-ga-e2e`, and `make orbstack-e2e`:

- **RustFS `ceph/s3-tests` Full Functional Suite (`tests/run_s3_tests.sh`)**: **536 / 536 passed** (`0` failed, `0` errors, `237.27s`) against unmodified `implemented_tests.txt` + all 8 RustFS patches.
- **RustFS Real-Time ILM Lifecycle Behavior Suite**: **6 / 6 passed** (`0` failed, `0` errors, `162.27s`, `DAY_SECS=10`, `TICK_MS=2000`) covering current expiration, date expiration, ListObjectsV2 expiration, noncurrent version purge, expired delete marker cleanup, and stale multipart abort.
- **Pure-K Unit & Integration Suite (`make test`)**: **24 passed, 0 failed** (GF(2^8) Cauchy RS, Crypto/SigV4/Presigned/SHA-1/SHA-512, SSE-S3/SSE-C/KMS, KFSZ1, S3 Select, S3 Vectors, Iceberg REST, OIDC HS256 & ES256, STS/Keystone, Pool Expand/Decommission, Site Sync, Raft consensus & Rule 5 log truncation + WAL replay, Streaming Multipart Range partitioner, Outbox backoff & Token-Bucket rate limiter, HTTP framing & authz security audit, Bitrot/Heal, CQRS, S3 Router).
- **Live macOS S3 + TLS 1.3 + Chaos Suite (`make e2e`)**: **3/3 consecutive runs passed**.
- **3-VM OrbStack Enterprise GA E2E Suite (`make orbstack-ga-e2e`)** across `kfs-node1`, `kfs-node2`, `kfs-node3` (Ubuntu Resolute `Linux 7.2.12-orbstack aarch64`):
  - **GA-1 (`boto3 1.40` + `aws-cli 2.31` + Virtual-Host)**: Official `boto3` S3 over Pure-K TLS 1.3 (`PutObject` with `aws-chunked` trailers, `SSE-S3`, Presigned URL, `select_object_content` EventStream), Virtual-Host Style (`Host: boto-ga.s3.kfs.local`), official `aws s3 cp` upload/download.
  - **GA-2 (96 MiB Streaming Multipart + Cross-Part Range)**: 16 × 6 MiB zero-concatenation streaming multipart upload (`2.48s`) + cross-part Range read + full download (`1.32s`), bit-exact SHA-256.
  - **GA-3 (Full mTLS 1.3 + OIDC ES256 JWKS + Outbox Retry + Rate Limiter)**: Node 2 `--require-mtls` fail-closed rejection, cross-VM mTLS 1.3 `RS(2+2)` shard striping, live ES256 ECDSA P-256 JWKS + AWS STS, delayed webhook recovered by exponential-backoff outbox retry worker, `503 SlowDown` under burst.
  - **GA-4 (Real 3-VM Raft Metadata HA Cluster)**: Automatic Leader election (`n1`), Leader write replicated across all 3 VMs, transparent Follower (`n2`) forwarding to Leader, **`SIGKILL` on Leader `n1`** → automatic failover electing `n2`, writes sustained during outage, restarted `n1` rejoined as Follower and automatically caught up missed Raft log entries.
  - **GA-5 (16-Thread Chaos Soak)**: **720 concurrent ops + live Drive 0 bitrot in `0.21s` (`3,370 ops/s`)**, `0` errors, `100%` data integrity, flat RSS (`26.2 → 26.9 MiB`).
- **2-VM OrbStack Multi-Protocol & Distributed RS(2+2) Suite (`make orbstack-e2e`)**: **Phase A (11/11 PASS)** + **Phase B (7/7 PASS)** (full peer VM outage survival, cross-VM online RS(2+2) rebuild, Bucket/Site Replication, ILM Remote Tiering).
- **TLA+ Formal Verification (`make verify`)**: **12/12 specs, 41/41 invariants PASS at Base & `+1` sizes, 41/41 mutants killed (`ABLE TO FAIL`), 0 escape hatches** (full log in [`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)):
  1. `ErasureQuorumAndHeal` (4 invariants)
  2. `ObjectCASAndVersioning` (4 invariants)
  3. `MultipartUploadLifecycle` (3 invariants)
  4. `ObjectLockWORM` (3 invariants)
  5. `EncryptionEnvelopeAndKeyRotation` (4 invariants)
  6. `BucketQuotaAndDeleteSafety` (3 invariants)
  7. `DistributedShardAndPoolDecommission` (4 invariants)
  8. `ReplicationAndEventOutbox` (3 invariants)
  9. `StsSessionAndKmsEnvelope` (3 invariants)
  10. `RaftMetadataConsensus` (4 invariants)
  11. `StreamingMultipartAndRangeRead` (3 invariants)
  12. `OutboxRetryAndRateLimitSafety` (3 invariants)
- **Measured Native Linux ARM64 Performance (`tests/bench_kfs_linux_vm.json`, OrbStack Ubuntu VM, 4-drive RS(2+2) + Default SSE-S3 + SigV4)**:
  - Binary size: **1,668.0 KiB** (`1,708,032 B`) · Cold start: **8.36 ms** · Idle / Peak RSS: **25.76 / 27.84 MiB**
  - `HEAD` 4 KiB (SigV4): **5,334.5 req/s** (`p50 0.163 ms`, `p99 0.455 ms`)
  - `GET` 4 KiB (SigV4 + RS(2+2) verify + SSE-S3 decrypt): **3,205.2 req/s** (1T, `p50 0.301 ms`) / **4,345.2 req/s** (4T, `p50 0.674 ms`)
  - `PUT` 4 KiB (4-drive atomic RS(2+2) + SSE-S3 + SQLite WAL): **2,303.5 req/s** (`p50 0.430 ms`, `p99 0.735 ms`)
  - `PUT` 64 KiB (RS(2+2) + SSE-S3): **391.1 req/s** (`p50 2.256 ms`, `p99 7.943 ms`)
