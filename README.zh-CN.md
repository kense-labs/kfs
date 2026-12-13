# KFS — 100% 纯 K 语言企业级对象存储

[English](README.md) | 简体中文 · [GitHub Actions](https://github.com/kense-labs/kfs/actions/workflows/release.yml) · [Releases](https://github.com/kense-labs/kfs/releases/latest)

**基于 100% 纯 K 语言编写、单二进制交付、经 TLA+ 形式化验证的企业 GA 级 RustFS 替代品。**

> **1.63 MiB Linux ELF / 1.76 MiB macOS 单二进制 · 8.36 ms Linux 冷启动 · 25.8 MiB 常驻内存 · 100% 通过 RustFS 全套 `ceph/s3-tests`（536/536 + 6/6 实时 ILM） · 3 节点 Raft 元数据高可用 · 零拼接流式分片大对象（O(1) 内存） · 全链路双向 TLS 1.3（mTLS） · OIDC ES256 JWKS + STS · 官方 `boto3` & `aws-cli` 实测通过 · 12 份 TLA+ 形式化验证（41/41 不变量、41/41 变异体全杀） · 0 C / 0 Rust / 0 OpenSSL**

---

## 安装预编译二进制

前往 [GitHub Releases](https://github.com/kense-labs/kfs/releases/latest) 下载对应平台压缩包（`linux-x64`、`linux-arm64` 或 `macos-arm64`）：

```bash
# 示例：Linux ARM64（按需替换为 linux-x64 或 macos-arm64）
TAG=v2.6.0
PLATFORM=linux-arm64
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/kfs-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/kense-labs/kfs/releases/download/${TAG}/SHA256SUMS"
grep "kfs-${TAG}-${PLATFORM}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar xzf "kfs-${TAG}-${PLATFORM}.tar.gz"
./kfs-${TAG}-${PLATFORM}/kfs doctor
```

---

## KFS 与 RustFS 核心对比

| 维度 | **KFS v2.6.0-GA（纯 K 版）** | **RustFS（`./rustfs`）** |
| :--- | :--- | :--- |
| **实现方式** | **100% 纯 K 语言** — 25 个严格 DDD 模块共 **19,195 行代码**（**0 C、0 Rust**） | **2,891 个 `.rs` 文件**、**74 个 Cargo Crate**（仅 `ecstore` 约 28.8 万行） |
| **S3 兼容测试套件** | 无修改通过 RustFS 全部 `ceph/s3-tests` **536 / 536** + 实时 ILM 行为 **6 / 6**（**100% 持平**） | 基准 `implemented_tests.txt`（536）+ `lifecycle_behavior_tests.txt`（6） |
| **二进制体积** | **1,668.0 KiB**（Linux ARM64 `1,708,032 B`） / **1,797.5 KiB**（macOS ARM64 `1,840,608 B`） | 数十 MiB Rust 二进制及前端静态资产 |
| **冷启动速度（Linux）** | **8.36 ms**（4 盘 RS(2+2) + SQLite WAL + HTTP 服务就绪） | 数百毫秒至秒级 |
| **内存占用** | **25.76 MiB 空闲 / 27.84 MiB 峰值 RSS**（无 GC 停顿；16 线程混沌压测 RSS 平稳） | 多 Crate 异步池基础内存更高 |
| **架构洁净度** | 严格 **KBoot 四层 DDD**（`src/domain/` 零 I/O，每次构建自动静态审计） | 存在 `ecstore` 单体耦合与重复序列化结构 |
| **元数据高可用共识** | **内置纯 K Raft 共识引擎**（SQLite WAL 持久化 Term/Log、自动选主、Follower 透明转发写入、`SIGKILL` 故障自动切换与重启日志追赶） | 分布式元数据与锁层 |
| **分布式纠删码** | **GF(2^8) 系统 Cauchy RS(k+m)**，无缝跨越本地盘与 **双向 mTLS 1.3 (`https://`)** 远端节点分片 RPC，支持读时自愈与跨机在线重建 | `ecstore` Reed-Solomon |
| **大对象流式存储** | **零拼接复合分片对象**（`content_id = "mp:<upload_id>"`），O(1) 内存完成合并、跨分片 `Range` 流式读取、`GetObjectAttributes`、`?partNumber=N` 与引用计数 GC | 多分片合并 |
| **协议与生态兼容** | **542/542 `ceph/s3-tests`** + **官方 `boto3 1.40` & `aws-cli 2.31` 实测通过**（Virtual-Host Style、`aws-chunked` trailer、柔性校验和、浏览器表单 POST Object、CORS、ACL、完整 ILM、S3 Select EventStream CRC32）+ **Apache Iceberg REST** + **S3 Vectors** + **WebDAV** + **Keystone v3 & Swift** | S3 + select/tables/vectors |
| **安全、身份与韧性** | **全链路双向 TLS 1.3（`--require-mtls`）** 与纯 K ECDSA P-256 PKI（RFC 5280 SKI/AKI，兼容 OpenSSL 3.5 严格校验）、**OIDC ES256 (ECDSA P-256) 实时 JWKS** + HS256 + AWS STS、IAM 策略 `Condition` 与显式 `Deny`、外部 Vault KMS、持久指数退避 Outbox 重试、租户令牌桶限流（`503 SlowDown`） | 外部 rustls/openssl/crypto 依赖图 |
| **形式化验证** | **12 份代码锚定 TLA+ 规格（41/41 不变量、Base + `+1` 穷举、41/41 变异体全杀、0 逃生舱）** | 无 TLA+ 形式化证明 |
| **开源协议** | Apache-2.0 | Apache-2.0 |

---

## 全功能矩阵

- **S3 核心、流式分片与全量 `ceph/s3-tests` 兼容**：100% 通过未经修改的 RustFS **`ceph/s3-tests`**（`536/536` 功能用例 + `6/6` 实时 ILM 行为用例）以及官方 **`boto3 1.40`** 与 **`aws-cli 2.31`**。完整支持 `aws-chunked` trailer、Virtual-Host Style `--domain` 路由、Presigned URL、浏览器 **`POST /{bucket}`** 表单上传（`multipart/form-data` + HMAC-SHA1 策略）、柔性校验和（`SHA256`、`CRC64NVME`、`CRC32`、`CRC32C`）、`GetObjectAttributes`、`GET ?partNumber=N`、条件读写（`If-Match`、`If-None-Match`、`If-Modified-Since`、`If-Unmodified-Since`、`x-amz-copy-source-if-*`）、`response-*` 查询头覆写、`x-amz-expected-bucket-owner`、CORS（含匿名 `OPTIONS` 预检）、桶/对象 ACL（保留 `mtime`）、`?encryption`、`?policyStatus`、`?logging`、零拼接复合分片 O(1) 内存合并、`UploadPartCopy`、`DeleteObjects` 条件批量删除与 `ListObjects` v1/v2。
- **分布式 HA 共识与持久性**：内置多节点 **纯 K Raft 共识**（`--raft-id`、`--raft-peers`、`/kfs/raft/v1/{vote,append,status}`），SQLite WAL 持久化、Follower 透明转发写入、Leader `SIGKILL` 自动故障转移、重启自动追赶。本地与跨机 `RS(k+m)` 纠删码支持 **HTTP 或全链路双向 mTLS 1.3 (`https://`)**、256 项查表 CRC32C + SHA-256 静默位翻转检测与读时自愈、跨机在线重建（`/kfs/admin/v1/heal`）、多存储池在线扩容与平滑退服、透明 `KFSZ1` 无损压缩。
- **ILM 生命周期、复制、可靠事件与流控**：完整 S3 生命周期 v1 `<Prefix>` 与 v2 `<Filter>`（`<Filter/>`、`<Tag>`、`<And>`）配置、`Expiration`（`Days`、UTC 零点 `Date`、`ExpiredObjectDeleteMarker`）、`NoncurrentVersionExpiration`、`AbortIncompleteMultipartUpload`、`x-amz-expiration` 响应头与可配置 `--day-secs` 扫描器；桶复制（含 DeleteMarker 同步）、多站点复制、S3 事件通知 + **持久指数退避 Outbox 重试队列**（`kfs_outbox_retry` + 死信阈值）、**租户令牌桶限流**（`--max-qps` → `503 SlowDown`）与远端分层透明回源。
- **分析、AI 与多协议网关**：**S3 Select**（CSV/JSONL SQL 查询 + 真实 AWS EventStream 二进制帧与 IEEE CRC32 校验）、**S3 Tables**（Apache Iceberg REST Catalog `/iceberg/v1/*`）、**S3 Vectors**（`/vectors/v1/*` 余弦/欧氏 Top-K + 元数据过滤）、**WebDAV 网关**（`/dav/*`）、**OpenStack Keystone v3** 与 **Swift API**（`/swift/v1/*`）。
- **安全、合规与治理**：AWS SigV4 Header & Presigned URL、**OIDC ES256 (ECDSA P-256) 实时 JWKS + HS256** + AWS STS `AssumeRoleWithWebIdentity`（支持即时吊销）、多租户 IAM 用户与桶策略（`Condition` 评估 + Explicit `Deny` 优先）、Public Access Block、Object Lock WORM（`COMPLIANCE`、`GOVERNANCE` + bypass、`LegalHold`）、桶硬配额（`507`）、全矩阵 SSE-S3（在线密钥轮转）/ SSE-C / SSE-KMS（外部 HashiCorp Vault Transit fail-closed + 本地开发 Keyring）加密复制与分片上传、**全链路双向 TLS 1.3（`--tls-dir`、`--require-mtls`）**、只追加 Audit JSONL、Prometheus 指标、健康探针、内嵌 Web 控制台（`/kfs/console`）、在线 SQLite `VACUUM INTO` 快照。

---

## 快速开始（源码构建）

```bash
# 1. 锁定依赖、审计 DDD 边界、运行全部 24 项纯 K 测试并编译
make lock audit test build

# 2. 运行内建自检（RS(2+2) 双盘损坏重构、密码学、SQLite WAL）
./build/kfs doctor

# 3. 启动企业 GA 节点（RS(2+2) + 全链路 mTLS 1.3 + Raft HA + Virtual-Host + 限流）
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

# 4. 运行 RustFS 全套 ceph/s3-tests 套件（536 功能用例 + 6 实时 ILM 行为用例）
bash tests/run_s3_tests.sh
LIST_FILE=../rustfs/scripts/s3-tests/lifecycle_behavior_tests.txt DAY_SECS=10 TICK_MS=2000 XDIST=0 bash tests/run_s3_tests.sh

# 5. 运行 3-VM OrbStack 企业 GA 端到端套件（boto3、aws-cli、96 MiB 流式分片、mTLS、ES256、Raft HA、16 线程混沌压测）
make orbstack-ga-e2e

# 6. 运行 2-VM OrbStack 多协议 & 分布式 RS(2+2) + Linux 基准压测
make orbstack-e2e
```

---

## 验证与原生 Linux 基准压测结果

所有验证门禁均可通过 `make all`、`tests/run_s3_tests.sh`、`make orbstack-ga-e2e` 与 `make orbstack-e2e` 一键复现：

- **RustFS `ceph/s3-tests` 全套功能验证（`tests/run_s3_tests.sh`）**：**536 / 536 通过**（`0` 失败、`0` 错误，`237.27s`），完整对应未修改的 `implemented_tests.txt` + 全部 8 个 RustFS 补丁。
- **RustFS 实时 ILM 生命周期行为验证**：**6 / 6 通过**（`0` 失败、`0` 错误，`162.27s`，`DAY_SECS=10`、`TICK_MS=2000`），覆盖按天过期、按日期过期、ListObjectsV2 过期、非当前版本回收、孤立 DeleteMarker 清理与过期 Multipart 中止。
- **纯 K 单元与集成测试（`make test`）**：**24 通过、0 失败**（GF(2^8) Cauchy RS、密码学/SigV4/Presigned/SHA-1/SHA-512、SSE-S3/SSE-C/KMS、KFSZ1、S3 Select、S3 Vectors、Iceberg REST、OIDC HS256 & ES256、STS/Keystone、存储池扩缩容、站点同步、Raft 共识与 Rule 5 日志截断/WAL 回放、流式分片 Range 切片器、Outbox 指数退避与令牌桶限流、HTTP 帧与鉴权安全审计、Bitrot/自愈、CQRS、S3 路由）。
- **macOS 实时 S3 + TLS 1.3 + 混沌套件（`make e2e`）**：**连续 3/3 轮全部通过**。
- **3-VM OrbStack 原生 Linux 企业 GA 端到端套件（`make orbstack-ga-e2e`）**（`kfs-node1` / `kfs-node2` / `kfs-node3`，Ubuntu Resolute `Linux 7.2.12-orbstack aarch64`）：
  - **GA-1（`boto3 1.40` + `aws-cli 2.31` + Virtual-Host）**：官方 `boto3` 通过纯 K TLS 1.3 完成 `aws-chunked` trailer 上传、SSE-S3、Presigned URL、EventStream S3 Select；Virtual-Host Style (`Host: boto-ga.s3.kfs.local`) 与官方 `aws s3 cp` 全绿。
  - **GA-2（96 MiB 流式分片 + 跨分片 Range）**：16 × 6 MiB 零拼接分片上传（`2.48s`）+ 跨分片 Range 读取 + 完整下载（`1.32s`），SHA-256 比特级一致。
  - **GA-3（双向 mTLS 1.3 + OIDC ES256 JWKS + Outbox 重试 + 限流）**：Node 2 `--require-mtls` 无证书 fail-closed 拒连、跨 VM mTLS 1.3 `RS(2+2)` 条带存储、实时 ES256 ECDSA P-256 JWKS + STS、延迟 Webhook 由指数退避重试队列自动投递恢复、突发流量精准触发 `503 SlowDown`。
  - **GA-4（真实 3-VM Raft 元数据 HA 集群）**：自动选主 (`n1`)、Leader 写入同步 3 机、Follower (`n2`) 透明转发至 Leader、**`SIGKILL` 击杀 Leader `n1`** → 存活节点自动选出新 Leader (`n2`) 且持续可写、重启 `n1` 自动作为 Follower 追赶缺失日志。
  - **GA-5（16 线程并发混沌压测）**：**720 次并发读写 + 实时 Drive 0 bitrot 注入，0.21s 完成（`3,370 ops/s`）**，`0` 错误，`100%` 数据完整，RSS 平稳（`26.2 → 26.9 MiB`）。
- **2-VM OrbStack 多协议 & 分布式 RS(2+2) 套件（`make orbstack-e2e`）**：**Phase A（11/11 PASS）+ Phase B（7/7 PASS）**（整机离线存活、跨机在线 RS(2+2) 重建、桶/站点复制、ILM 远端分层回源）。
- **TLA+ 形式化验证（`make verify`）**：**12/12 规格、41/41 不变量在 Base 与 `+1` 规模全部 PASS、41/41 注入变异体全部检出（`ABLE TO FAIL`）、0 逃生舱**（完整报告见 [`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)）：
  1. `ErasureQuorumAndHeal`（4 条不变量）
  2. `ObjectCASAndVersioning`（4 条不变量）
  3. `MultipartUploadLifecycle`（3 条不变量）
  4. `ObjectLockWORM`（3 条不变量）
  5. `EncryptionEnvelopeAndKeyRotation`（4 条不变量）
  6. `BucketQuotaAndDeleteSafety`（3 条不变量）
  7. `DistributedShardAndPoolDecommission`（4 条不变量）
  8. `ReplicationAndEventOutbox`（3 条不变量）
  9. `StsSessionAndKmsEnvelope`（3 条不变量）
  10. `RaftMetadataConsensus`（4 条不变量）
  11. `StreamingMultipartAndRangeRead`（3 条不变量）
  12. `OutboxRetryAndRateLimitSafety`（3 条不变量）
- **原生 Linux ARM64 实测基准（`tests/bench_kfs_linux_vm.json`，OrbStack Ubuntu VM，4 盘 RS(2+2) + 默认 SSE-S3 + SigV4）**：
  - 二进制体积：**1,668.0 KiB**（`1,708,032 B`） · 冷启动：**8.36 ms** · 空闲 / 峰值 RSS：**25.76 / 27.84 MiB**
  - `HEAD` 4 KiB（SigV4）：**5,334.5 req/s**（`p50 0.163 ms`，`p99 0.455 ms`）
  - `GET` 4 KiB（SigV4 + RS(2+2) 校验 + SSE-S3 解密）：**3,205.2 req/s**（单线程 `p50 0.301 ms`） / **4,345.2 req/s**（4 线程 `p50 0.674 ms`）
  - `PUT` 4 KiB（4 盘原子 RS(2+2) + SSE-S3 + SQLite WAL）：**2,303.5 req/s**（`p50 0.430 ms`，`p99 0.735 ms`）
  - `PUT` 64 KiB（RS(2+2) + SSE-S3）：**391.1 req/s**（`p50 2.256 ms`，`p99 7.943 ms`）
