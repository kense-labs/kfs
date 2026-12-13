# KFS — 100% Pure-K Enterprise Object Storage

English | [简体中文](README.zh-CN.md) · [GitHub Actions](https://github.com/kense-labs/kfs/actions/workflows/release.yml) · [Releases](https://github.com/kense-labs/kfs/releases/latest)

**A complete, single-binary, formally verified Enterprise GA replacement for RustFS written in 100% Pure K.**

> **1.29 MiB Linux ELF / 1.39 MiB macOS binary · 7.78 ms Linux cold start · 24.4 MiB RSS · 3-VM Raft Metadata HA · Zero-Concatenation Streaming Multipart (O(1) RAM) · Full Mutual TLS 1.3 (mTLS) · OIDC ES256 JWKS + STS · Official `boto3` & `aws-cli` Verified · 12 TLA+ Specs (41/41 Invariants, 41/41 Mutants Killed) · 0 C / 0 Rust / 0 OpenSSL**

---

## Install Prebuilt Binary

Download the latest release archive (`linux-x64`, `linux-arm64`, or `macos-arm64`) from [GitHub Releases](https://github.com/kense-labs/kfs/releases/latest):

```bash
# Example: Linux ARM64 (replace platform with linux-x64 or macos-arm64)
TAG=v2.5.0
PLATFORM=linux-arm64
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/kfs-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/SHA256SUMS"
grep "kfs-${TAG}-${PLATFORM}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar xzf "kfs-${TAG}-${PLATFORM}.tar.gz"
./kfs-${TAG}-${PLATFORM}/kfs doctor
```

---

## Why KFS vs RustFS

| Dimension | **KFS v2.5.0-GA (Pure K Edition)** | **RustFS (`./rustfs`)** |
| :--- | :--- | :--- |
| **Implementation** | **100% Pure K** — **14,300 LOC** across 25 strict DDD modules (**0 C, 0 Rust**) | **2,891 `.rs` files** across **74 workspace crates** (~288K LOC in `ecstore` alone) |
| **Binary Footprint** | **1,324.4 KiB** (`1,356,208 B` Linux ARM64) / **1,423.9 KiB** (macOS ARM64) | Multi-tens-of-MiB Rust binary + console assets |
| **Cold Start (Linux)** | **7.78 ms** (4-drive RS(2+2) + SQLite WAL + HTTP ready) | Multi-hundred ms to seconds |
| **Memory Footprint** | **24.41 MiB idle / 26.16 MiB peak RSS** (zero GC pauses; flat RSS under 16-thread soak) | Higher multi-crate async/pool baseline |
| **Architecture** | Strict **KBoot 4-Layer DDD** (`src/domain/` has **0 I/O**, audited on every build) | Documented structural debt (`ecstore` monolith, duplicated serialization types) |
| **Metadata HA Consensus** | **Built-in Pure-K Raft Consensus** (SQLite WAL term/log, automatic Leader election, transparent Follower-to-Leader write forwarding, `SIGKILL` failover & rejoin catch-up) | Distributed metadata / lock layer |
| **Distributed Erasure** | **GF(2^8) Systematic Cauchy RS(k+m)** across local POSIX drives AND signed **Mutual TLS 1.3 (`https://`)** remote peer RPC drives, with inline read-repair & cross-VM rebuild | `ecstore` Reed-Solomon |
| **Large-Object Streaming** | **Zero-Concatenation Composite Multipart** (`content_id = "mp:<upload_id>"`) with O(1) RAM `CompleteMultipartUpload`, Range-aware multi-part streaming `GET`, and refcounted GC | Multi-part assembly |
| **Protocols & Ecosystem** | **Official `boto3 1.40` & `aws-cli 2.31` verified** (Virtual-Host Style, `aws-chunked` trailers, S3 Select EventStream CRC32) + **Apache Iceberg REST** + **S3 Vectors** + **WebDAV** + **Keystone v3 & Swift** | S3 + select/tables/vectors |
| **TLS, Identity & Resilience** | **Full Mutual TLS 1.3 (`--require-mtls`)** with Pure-K ECDSA P-256 PKI (RFC 5280 SKI/AKI, OpenSSL 3.5 strict), **OIDC ES256 (ECDSA P-256) live JWKS** + HS256 + AWS STS, External Vault KMS, Persistent Exponential-Backoff Outbox Retry Worker, Tenant Token-Bucket Rate Limiter (`503 SlowDown`) | External rustls/openssl/crypto crate graph |
| **Formal Verification** | **12 code-anchored TLA+ specs (41/41 invariants, Base + `+1`, 41/41 mutants killed, 0 escape hatches)** | No formal TLA+ proofs |
| **License** | Apache-2.0 | Apache-2.0 |

---

## Complete Feature Matrix

- **S3 Core, Streaming Multipart & SDK Compatibility**: Verified against official **`boto3 1.40`** & **`aws-cli 2.31`** (including `aws-chunked` / `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, Virtual-Host Style routing via `--domain`, Presigned URLs, AWS XML notification). Zero-concatenation streaming composite multipart objects (`> 1 MiB`) with O(1) RAM completion, cross-part `Range` streaming reads, refcounted part GC, `UploadPartCopy`, `DeleteObjects` conditional bulk delete, `ListObjects` v1/v2.
- **Distributed HA Consensus & Durability**: Multi-node **Pure-K Raft Consensus** (`--raft-id`, `--raft-peers`, `/kfs/raft/v1/{vote,append,status}`) with SQLite WAL persistence, transparent Follower-to-Leader write forwarding, automatic `SIGKILL` Leader failover, and rejoin log catch-up. Multi-drive & cross-VM `RS(k+m)` erasure coding over **HTTP or Full Mutual TLS 1.3 (`https://` mTLS)**, silent bitrot detection (CRC32C + SHA-256) + inline read-repair + cross-VM online heal, Multi-Pool Expansion & Graceful Pool Decommission, transparent `KFSZ1` lossless compression.
- **Replication, Durable Events & Traffic Shaping**: Bucket Replication (with DeleteMarker propagation), Multi-Site Replication (IAM users, buckets, policies), S3 Event Notifications with **Persistent Exponential-Backoff Outbox Retry Worker** (`kfs_outbox_retry`, dead-letter threshold), **Tenant Token-Bucket Rate Limiter** (`--max-qps` → `503 SlowDown`), ILM Lifecycle Sweeper & Remote Tiering with transparent read-through.
- **Analytics, AI & Multi-Protocol Gateways**: **S3 Select** SQL-over-CSV & JSONL with authentic AWS EventStream binary framing + IEEE CRC32 checksums, **S3 Tables** (Apache Iceberg REST Catalog `/iceberg/v1/*`), **S3 Vectors** (`/vectors/v1/*` Cosine & Euclidean Top-K + metadata filtering), **WebDAV Gateway** (`/dav/*`), **OpenStack Keystone v3** & **Swift API** (`/swift/v1/*`).
- **Security, Compliance & Governance**: AWS SigV4 Header + Presigned URLs, **OIDC ES256 (ECDSA P-256) live JWKS + HS256** + AWS STS `AssumeRoleWithWebIdentity` (+ instant revocation), Multi-tenant IAM Users & Policies (Explicit Deny precedence), Public Access Block, Object Lock WORM (`COMPLIANCE`, `GOVERNANCE` + bypass, `LegalHold`), Bucket Hard Quota (`507`), SSE-S3 (+ live key rotation), SSE-C (zero key persistence), External Vault Transit KMS (`aws:kms`, fail-closed), **Full Mutual TLS 1.3 (`--tls-dir`, `--require-mtls`)**, Append-only Audit JSONL, Prometheus metrics, Health probes, Embedded Web Console (`/kfs/console`), Online SQLite `VACUUM INTO` Snapshots.

---

## Quick Start (Build from Source)

```bash
# 1. Lock, audit DDD boundaries, run all 19 Pure-K tests, and build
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

# 4. Run 3-VM OrbStack Enterprise GA E2E Suite (boto3, aws-cli, 96 MiB streaming, mTLS, ES256, Raft HA, 16T chaos soak)
make orbstack-ga-e2e

# 5. Run 2-VM OrbStack Multi-Protocol & Distributed RS(2+2) + Benchmark Suite
make orbstack-e2e
```

---

## Verification & Benchmark Results

All verification gates run reproducibly via `make all`, `make orbstack-ga-e2e`, and `make orbstack-e2e`:

- **Pure-K Unit & Integration Suite (`make test`)**: **19 passed, 0 failed** (GF(2^8) Cauchy RS, Crypto/SigV4/Presigned, SSE-S3/SSE-C/KMS, KFSZ1, S3 Select, S3 Vectors, Iceberg REST, OIDC HS256 & ES256, STS/Keystone, Pool Expand/Decommission, Site Sync, Raft consensus guards & SQLite WAL replay, Streaming Multipart Range partitioner, Outbox backoff & Token-Bucket rate limiter, Bitrot/Heal, CQRS, S3 Router).
- **Live macOS S3 + TLS 1.3 + Chaos Suite (`make e2e`)**: **3/3 consecutive runs passed**.
- **3-VM OrbStack Enterprise GA E2E Suite (`make orbstack-ga-e2e`)** across `kfs-node1`, `kfs-node2`, `kfs-node3` (Ubuntu Resolute `Linux 7.2.12-orbstack aarch64`):
  - **GA-1 (`boto3 1.40` + `aws-cli 2.31` + Virtual-Host)**: Official `boto3` S3 over Pure-K TLS 1.3 (`PutObject` with `aws-chunked` trailers, `SSE-S3`, Presigned URL, `select_object_content` EventStream), Virtual-Host Style (`Host: boto-ga.s3.kfs.local`), official `aws s3 cp` upload/download.
  - **GA-2 (96 MiB Streaming Multipart + Cross-Part Range)**: 16 × 6 MiB zero-concatenation streaming multipart upload (`2.81s`) + cross-part Range read + full download (`2.27s`), bit-exact SHA-256.
  - **GA-3 (Full mTLS 1.3 + OIDC ES256 JWKS + Outbox Retry + Rate Limiter)**: Node 2 `--require-mtls` fail-closed rejection, cross-VM mTLS 1.3 `RS(2+2)` shard striping, live ES256 ECDSA P-256 JWKS + AWS STS, delayed webhook recovered by exponential-backoff outbox retry worker, `503 SlowDown` under burst.
  - **GA-4 (Real 3-VM Raft Metadata HA Cluster)**: Automatic Leader election (`n1`), Leader write replicated across all 3 VMs, transparent Follower (`n2`) forwarding to Leader, **`SIGKILL` on Leader `n1`** → automatic failover electing `n2`, writes sustained during outage, restarted `n1` rejoined as Follower and automatically caught up missed Raft log entries.
  - **GA-5 (16-Thread Chaos Soak)**: **720 concurrent ops + live Drive 0 bitrot in `0.28s` (`2,581 ops/s`)**, `0` errors, `100%` data integrity, flat RSS (`26.4 → 26.7 MiB`).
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
  - Binary size: **1,324.4 KiB** (`1,356,208 B`) · Cold start: **7.78 ms** · Idle / Peak RSS: **24.41 / 26.16 MiB**
  - `HEAD` 4 KiB (SigV4): **7,711.3 req/s** (`p50 0.124 ms`, `p99 0.255 ms`)
  - `GET` 4 KiB (SigV4 + RS(2+2) verify + SSE-S3 decrypt): **3,502.1 req/s** (1T, `p50 0.273 ms`) / **4,681.2 req/s** (4T, `p50 0.806 ms`)
  - `PUT` 4 KiB (4-drive atomic RS(2+2) + SSE-S3 + SQLite WAL): **2,556.1 req/s** (`p50 0.377 ms`, `p99 0.586 ms`)
  - `ListObjectsV2` (100 objects, SigV4): **3,475.3 req/s** (`p50 0.272 ms`)
  - `GET` / `PUT` 64 KiB (RS(2+2) + SSE-S3): **375.7 / 259.0 req/s** (`p50 2.456 / 3.768 ms`)
