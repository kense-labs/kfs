# KFS Architecture — 100% Pure-K S3 Object Storage

KFS is a single-binary, S3-compatible object storage system written in **100% Pure K** (zero C shims, zero Rust, zero OpenSSL) following strict **KBoot 4-Layer Domain-Driven Design (DDD)**, verified by **6 code-anchored TLA+ formal specifications (21 invariants)**.

---

## 1. Strict 4-Layer DDD Dependency Graph

Enforced by `make audit` (`k audit`):

```mermaid
flowchart TD
    IF["Interfaces Layer (src/interfaces/)<br/>cli.k (cordis_cli), s3_router.k (S3 + Admin + Console + Metrics),<br/>s3_auth.k (SigV4 + Presigned + IAM + Audit JSONL), s3_xml.k"]
    APP["Application Layer (src/application/)<br/>bucket_service.k, object_service.k,<br/>multipart_service.k, admin_service.k"]
    INF["Infrastructure Layer (src/infrastructure/)<br/>shard_store.k (RS Multi-Drive + Bitrot/Heal), sse_cipher.k (SSE-S3/SSE-C),<br/>crypto_hash.k (MD5/CRC32C/SigV4), schema.k (SQLite WAL), net_tls.k (TLS 1.3 + HTTP/1.1)"]
    DOM["Domain Layer (src/domain/) — ZERO I/O<br/>erasure_ctx.k (GF(2^8) Cauchy RS), bucket_ctx.k, object_ctx.k (WORM/CAS/Range),<br/>multipart_ctx.k, iam_ctx.k (Policy Engine)"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
```

### Layer Purity Rules

| Layer | Path | Responsibility |
| :--- | :--- | :--- |
| **Domain** | `src/domain/*.k` | Pure aggregates, value objects, GF(2^8) Cauchy Reed-Solomon MDS codec, WORM Object Lock state machine, IAM/Bucket policy evaluator, byte-range & conditional precondition evaluators. **Zero I/O, zero SQL, zero HTTP, zero `os`/FFI.** |
| **Infrastructure** | `src/infrastructure/*.k` | Multi-drive atomic shard store (`write_file_atomic`, 72-byte CRC32C + SHA-256 bitrot frame header, read-repair & healing), binary SSE-S3/SSE-C authenticated envelope cipher, RFC 1321 MD5 + Castagnoli CRC32C + AWS SigV4 (header & presigned), SQLite WAL metadata schema + `kfs_seq`, Pure-K ECDSA P-256 X.509v3 PKI + TLS 1.3 + S3-grade HTTP/1.1 framing + `VACUUM INTO` snapshots. |
| **Application** | `src/application/*.k` | CQRS command & query handlers running inside SQLite `BEGIN IMMEDIATE` + `kboot_ddd::UnitOfWork` + transactional outbox: buckets, objects, conditional CAS, versioning, WORM, authoritative quota accounting, multipart uploads, IAM users, online SSE-S3 key rotation, ILM lifecycle sweeper, cluster erasure heal. |
| **Interfaces** | `src/interfaces/*.k` | S3 XML serializer/parser, SigV4/Presigned/Bearer/Anonymous auth + append-only Audit JSONL, full S3 & Admin REST router + Prometheus metrics + embedded HTML Web Console (`/kfs/console`), declarative `cordis_cli` command tree. |

---

## 2. Storage Engine & Data Durability

### GF(2^8) Systematic Cauchy Reed-Solomon (`erasure_ctx.k` + `shard_store.k`)
- **Field**: `GF(2^8)` with primitive polynomial `0x11d` (`x^8 + x^4 + x^3 + x^2 + 1`).
- **Systematic Cauchy Matrix**: Top `k` rows form `I_k` (zero-decode fast path on healthy reads); bottom `m` rows form Cauchy matrix `C[i][j] = inv((k + i) ^ j)`. Every `k x k` submatrix is mathematically guaranteed invertible (MDS-optimal), recovering exact original data + all parity shards from ANY `k` of `k + m` surviving drives.
- **Bitrot Protection**: Every shard file (`<drive>/.kfs_shards/<p2>/<content_id>.s<i>`) carries a 72-byte binary header (`KFS1` magic, shard index, `(k, m)`, original/shard lengths, Castagnoli CRC32C, SHA-256). Every read verifies both digests; corrupted shards are rejected before decoding and repaired inline.
- **Atomic Commit Protocol**: Shards are written immutably via `write_file_atomic` under a fresh UUID `content_id`. If fewer than `write_quorum(k, m)` drives succeed, partial shards are deleted and the previous object remains untouched. Metadata swaps happen atomically in SQLite WAL; old shards are GC'd only post-commit after verifying refcount `== 0`.

### Encryption at Rest (`sse_cipher.k`)
- **SSE-S3**: Binary envelope (`KFS_SSE1 | kid_len | kid | nonce(16) | ciphertext | hmac_sha256(32)`), zero hex bloat, domain-separated SHA-256-CTR + Encrypt-then-MAC HMAC-SHA256 with constant-time tag verification and online zero-downtime key rotation (`k1 -> k2`).
- **SSE-C**: 256-bit customer key verified against `x-amz-server-side-encryption-customer-key-MD5`; raw key is transient in memory only and **never persisted** to disk or SQLite.

---

## 3. Formal Verification (`specs/tla/`)

All 6 critical state machines are modeled in TLA+, anchored to exact source lines at commit `4e8e6784f01e`, exhaustively checked by TLC at Base and `+1` scales, and validated with planted mutants (`able-to-fail`) and 0 escape hatches:

| Spec | Invariants Verified | Base States | +1 States | Mutants Killed |
| :--- | :--- | ---: | ---: | :---: |
| `ErasureQuorumAndHeal.tla` | `CommittedObjectAlwaysReadable`, `BitrotNeverReturnedToClient`, `HealPreservesExactData`, `FailedWriteLeavesNoPartialVisible` | 2,372 | 3,808 | 4 / 4 |
| `ObjectCASAndVersioning.tla` | `IfNoneMatchAtMostOneWinner`, `ExactlyOneCurrentVersion`, `MonotonicObjectSeq`, `OutboxMatchesCommittedMutations` | 20 | 104 | 4 / 4 |
| `MultipartUploadLifecycle.tla` | `CompleteAndAbortMutuallyExclusive`, `CompleteRequiresAllDeclaredParts`, `NoOrphanStagingAfterTerminal` | 50 | 290 | 3 / 3 |
| `ObjectLockWORM.tla` | `ComplianceNeverDeletedBeforeExpiry`, `ComplianceRetentionNeverShortened`, `LegalHoldBlocksAllDeletes` | 90 | 170 | 3 / 3 |
| `EncryptionEnvelopeAndKeyRotation.tla` | `NoPlaintextShardPersisted`, `TamperAlwaysRejected`, `SsecKeyNeverPersisted`, `RotationPreservesReadability` | 137 | 559 | 4 / 4 |
| `BucketQuotaAndDeleteSafety.tla` | `QuotaNeverExceeded`, `NonEmptyBucketNeverDeleted`, `QuotaLedgerMatchesLiveBytes` | 71 | 170 | 3 / 3 |
| **Total** | **21 Safety Invariants** | **2,740** | **5,101** | **21 / 21** |
