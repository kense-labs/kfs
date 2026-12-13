# KFS v2.0 — 100% Pure-K Full-Feature Enterprise Object Storage

**A complete, single-binary, formally verified replacement for RustFS written in 100% Pure K.**

> **1.19 MiB Linux ELF / 1.29 MiB macOS binary · 7.6 ms Linux cold start · 24 MiB RSS · Distributed Multi-Node RS(k+m) · S3 + WebDAV + Keystone/Swift + Apache Iceberg + S3 Vectors + S3 Select · External Vault KMS · OIDC/STS · Native Pure-K TLS 1.3 (OpenSSL 3.5 Strict) · 9 TLA+ Specs (31/31 Invariants, 31/31 Mutants Killed) · 0 C / 0 Rust / 0 OpenSSL**

---

## Why KFS vs RustFS

| Dimension | **KFS v2.0 (Pure K Edition)** | **RustFS (`./rustfs`)** |
| :--- | :--- | :--- |
| **Implementation** | **100% Pure K** — **12,459 LOC** across 22 strict DDD modules (**0 C, 0 Rust**) | **2,891 `.rs` files** across **74 workspace crates** (~288K LOC in `ecstore` alone) |
| **Binary Footprint** | **1,186.8 KiB** (`1,215,280 B` Linux ARM64) / **1,287.9 KiB** (macOS ARM64) | Multi-tens-of-MiB Rust binary + console assets |
| **Cold Start (Linux)** | **7.64 ms** (4-drive RS(2+2) + SQLite WAL + HTTP ready) | Multi-hundred ms to seconds |
| **Memory Footprint** | **24.28 MiB idle / 27.84 MiB peak RSS** (zero GC pauses) | Higher multi-crate async/pool baseline |
| **Architecture** | Strict **KBoot 4-Layer DDD** (`src/domain/` has **0 I/O**, audited on every build) | Documented structural debt (`ecstore` monolith, duplicated serialization types) |
| **Distributed Erasure** | **GF(2^8) Systematic Cauchy RS(k+m)** seamlessly spanning local POSIX drives AND HMAC-authenticated remote peer HTTP RPC drives (`http://peer:port/kfs/rpc/v1/shard/<idx>`), with inline read-repair & cross-VM rebuild | `ecstore` Reed-Solomon |
| **Protocols & Lakehouse** | **S3 + S3 Select (AWS EventStream CRC32) + S3 Tables (Apache Iceberg REST Catalog) + S3 Vectors (Cosine/Euclidean Top-K) + WebDAV + OpenStack Keystone v3 & Swift** | S3 + select/tables/vectors |
| **TLS & Security** | **Built-in Pure-K ECDSA P-256 X.509v3 PKI (RFC 5280 SKI/AKI, OpenSSL 3.5 strict) + TLS 1.3**, SigV4 + Presigned URLs, OIDC HS256 JWT + AWS STS `AssumeRoleWithWebIdentity`, SSE-S3 (live key rotation), SSE-C, **External KMS (HashiCorp Vault Transit)** | External rustls/openssl/crypto crate graph |
| **Formal Verification** | **9 code-anchored TLA+ specs (31/31 invariants, Base + `+1`, 31/31 mutants killed, 0 escape hatches)** | No formal TLA+ proofs |
| **License** | Apache-2.0 | Apache-2.0 |

---

## Complete Feature Matrix

- **S3 Core & Multipart**: `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`, `PutObject`, `GetObject`, `HeadObject`, `CopyObject` (`COPY`/`REPLACE` metadata & tags), `DeleteObject`, `DeleteObjects` (conditional `<ETag>` & `Content-MD5`), `ListObjects` (v1 & v2, delimiter, `CommonPrefixes`), `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy` (with range), `ListParts`, `ListMultipartUploads`, `CompleteMultipartUpload` (CAS), `AbortMultipartUpload`.
- **Distributed Storage & Durability**: Multi-drive & multi-node distributed `RS(k+m)` erasure coding across local drives + signed remote peer RPC drives, silent bitrot detection (CRC32C + SHA-256) + inline read-repair + cross-VM online heal (`POST /kfs/admin/v1/heal`), Multi-Pool Expansion (`/kfs/admin/v1/pools/expand`) & Graceful Pool Decommission (`/kfs/admin/v1/pools/decommission`), transparent Pure-K `KFSZ1` lossless compression (`x-kfs-compress: true` / `--compress`).
- **Replication, Events & Tiering**: Bucket Replication (`?replication` + `/kfs/admin/v1/replication/sync` with DeleteMarker propagation), Multi-Site Replication (`/kfs/admin/v1/site-replication/sync` for IAM users, buckets & policies), S3 Event Notifications (`?notification` + transactional event outbox + live HTTP webhook delivery), ILM Lifecycle Sweeper + ILM Remote Tiering (`/kfs/admin/v1/tiers` + `/tiers/transition` with transparent read-through).
- **Analytics, AI & Multi-Protocol Gateways**: **S3 Select** SQL-over-CSV & JSONL (`WHERE`/`AND`/`OR`/`LIKE`/`LIMIT`/`COUNT`/`SUM`/`MIN`/`MAX`) with authentic AWS EventStream binary framing + IEEE CRC32 checksums, **S3 Tables** (Apache Iceberg REST Catalog `/iceberg/v1/*` with optimistic-concurrency snapshot commits), **S3 Vectors** (`/vectors/v1/*` Cosine & Euclidean Top-K + metadata filtering), **WebDAV Gateway** (`/dav/*`: `OPTIONS`/`PROPFIND`/`MKCOL`/`GET`/`HEAD`/`PUT`/`DELETE`/`COPY`/`MOVE`), **OpenStack Keystone v3** (`/v3/auth/tokens`) & **Swift API** (`/swift/v1/*`).
- **Security, Compliance & Governance**: AWS SigV4 Header + Presigned URLs, OIDC HS256 JWT + AWS STS `AssumeRoleWithWebIdentity` (`X-Amz-Security-Token` + instant revocation), Multi-tenant IAM Users + JSON Policies (Explicit Deny precedence), Public Access Block, Object Lock WORM (`COMPLIANCE`, `GOVERNANCE` + bypass, `LegalHold`), Bucket Hard Quota (`507`), Binary SSE-S3 (+ online key rotation `k1 -> k2`), SSE-C (zero key persistence), External KMS Vault Transit (`aws:kms`, fail-closed), Native Pure-K TLS 1.3, Append-only Audit JSONL, Prometheus metrics, Health probes, Embedded Web Console (`/kfs/console`), Online SQLite `VACUUM INTO` Snapshots.

---

## Quick Start

```bash
# 1. Lock, audit DDD boundaries, run all 16 Pure-K tests, and build
make lock audit test build

# 2. Run self-diagnostics (RS(2+2) dual-drive reconstruction, Crypto, SQLite WAL)
./build/kfs doctor

# 3. Launch 4-drive RS(2+2) S3 + Enterprise server with Pure-K TLS 1.3
./build/kfs server \
    --data-dir ./kfs-data \
    --drives ./kfs-data/d0,./kfs-data/d1,./kfs-data/d2,./kfs-data/d3 \
    --parity 2 \
    --port 9000 --https-port 9443 --enable-tls \
    --access-key kfsadmin --secret-key kfsadmin123 \
    --cluster-secret my-cluster-hmac \
    --oidc-secret my-oidc-hs256-secret \
    --kms-endpoint http://127.0.0.1:8200 --kms-token root-token \
    --default-sse

# 4. Run full OrbStack Multi-VM Native Linux E2E & Benchmark (2 Ubuntu ARM64 VMs)
make orbstack-e2e
```

---

## Verification & Benchmark Results

All verification gates run reproducibly via `make all` and `make orbstack-e2e`:

- **Pure-K Unit & Integration Suite (`make test`)**: **16 passed, 0 failed** (GF(2^8) Cauchy RS across all dual-drive failures, MD5/CRC32C/SigV4/Presigned, SSE-S3/SSE-C/SSE-KMS, KFSZ1 compression, S3 Select CSV/JSONL, S3 Vectors, Iceberg REST Catalog, OIDC/STS/Keystone, Pool Expand & Decommission, Site Sync, Bitrot/Heal, CQRS SQLite WAL, S3 Router).
- **Live macOS S3 + TLS 1.3 + Chaos Suite (`make e2e`)**: **3/3 consecutive runs passed** (HTTP + Pure-K TLS 1.3, 256 KiB binary, 8-thread CAS race, Multipart + UploadPartCopy, Conditional Bulk Delete, WORM, SSE-S3 + live key rotation, SSE-C, bitrot + dual-drive wipe + RS(2+2) heal + cross-drive rebuild, IAM/PAB/Quota/ILM/Metrics/Console/Snapshot/Audit/Restart).
- **OrbStack Real Multi-VM Native Linux E2E Suite (`make orbstack-e2e`)** across `kfs-node1` & `kfs-node2` (Ubuntu Resolute `Linux 7.2.12-orbstack aarch64`):
  - **Phase A (Single-VM Enterprise, 11/11 PASS)**: Native Linux OpenSSL 3.5 strict TLS 1.3 + `curl --aws-sigv4`, KFSZ1 Compression, External Vault KMS + Fail-Closed Outage, S3 Select AWS EventStream CRC32, Apache Iceberg REST Catalog, S3 Vectors Top-K + Filter, WebDAV, Keystone v3 + Swift, OIDC/STS + Revocation, Live Webhook Event Notifications, Multi-Pool Expansion & Graceful Decommission (`8` objects migrated, `0` failed, `pool-0` retired).
  - **Phase B (Multi-VM Distributed Cluster `kfs-node1` ↔ `kfs-node2`, 7/7 PASS)**: 2-VM 4-drive `RS(2+2)` distributed striping (shards verified on BOTH VMs), **full peer VM outage survival** (`kfs-node2` killed -> 256 KiB reconstructed bit-exact), **cross-VM online RS(2+2) rebuild** (Node 2 wiped & healed -> Node 1 wiped -> 256 KiB reconstructed purely from Node 2!), Cross-VM Bucket Replication (+ DeleteMarker sync), Cross-VM Site Replication (IAM users + buckets), Cross-VM ILM Remote Tiering (+ transparent read-through).
- **TLA+ Formal Verification (`make verify`)**: **9/9 specs, 31/31 invariants PASS at Base & `+1` sizes, 31/31 mutants killed (`ABLE TO FAIL`), 0 escape hatches** (full log in [`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)):
  1. `ErasureQuorumAndHeal` (4 invariants)
  2. `ObjectCASAndVersioning` (4 invariants)
  3. `MultipartUploadLifecycle` (3 invariants)
  4. `ObjectLockWORM` (3 invariants)
  5. `EncryptionEnvelopeAndKeyRotation` (4 invariants)
  6. `BucketQuotaAndDeleteSafety` (3 invariants)
  7. `DistributedShardAndPoolDecommission` (4 invariants)
  8. `ReplicationAndEventOutbox` (3 invariants)
  9. `StsSessionAndKmsEnvelope` (3 invariants)
- **Measured Native Linux ARM64 Performance (`tests/bench_kfs_linux_vm.json`, OrbStack Ubuntu VM, 4-drive RS(2+2) + Default SSE-S3 + SigV4)**:
  - Binary size: **1,186.8 KiB** (`1,215,280 B`) · Cold start: **7.64 ms** · Idle / Peak RSS: **24.28 / 27.84 MiB**
  - `HEAD` 4 KiB (SigV4): **9,875.9 req/s** (`p50 0.105 ms`, `p99 0.179 ms`)
  - `GET` 4 KiB (SigV4 + RS(2+2) verify + SSE-S3 decrypt): **3,876.5 req/s** (1T, `p50 0.252 ms`) / **5,019.9 req/s** (4T, `p50 0.740 ms`)
  - `PUT` 4 KiB (4-drive atomic RS(2+2) + SSE-S3 + SQLite WAL): **2,627.2 req/s** (`p50 0.364 ms`, `p99 0.618 ms`)
  - `ListObjectsV2` (100 objects, SigV4): **4,818.2 req/s** (`p50 0.197 ms`)
  - `GET` / `PUT` 64 KiB (RS(2+2) + SSE-S3): **396.5 / 282.7 req/s** (`p50 2.465 / 3.415 ms`)
