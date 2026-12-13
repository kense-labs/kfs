// Infrastructure Layer: SQLite3 WAL Metadata Store for KFS
// Atomic CAS metadata, monotonic global sequence (`kfs_seq`), buckets, object versions,
// WORM Object Lock, tags, lifecycle rules, multipart uploads/parts, IAM users, and KBoot Outbox.

namespace schema;

import std;
import kboot;
import kboot_ddd;
import kboot_orm;

fn migrate_all(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    let e0 = kboot::bootstrap_storage(db);
    if kboot_ddd::is_err(e0) { return e0; }

    let ddl = """
CREATE TABLE IF NOT EXISTS kfs_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL DEFAULT 1
);
INSERT OR IGNORE INTO kfs_seq (id, seq) VALUES (1, 1);

CREATE TABLE IF NOT EXISTS kfs_buckets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    region TEXT NOT NULL DEFAULT 'us-east-1',
    owner_id TEXT NOT NULL DEFAULT 'kfsadmin',
    versioning TEXT NOT NULL DEFAULT 'Unversioned',
    object_lock_enabled INTEGER NOT NULL DEFAULT 0,
    default_retention_mode TEXT NOT NULL DEFAULT '',
    default_retention_days INTEGER NOT NULL DEFAULT 0,
    hard_quota_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    object_count INTEGER NOT NULL DEFAULT 0,
    pab_block_public_acls INTEGER NOT NULL DEFAULT 0,
    pab_ignore_public_acls INTEGER NOT NULL DEFAULT 0,
    pab_block_public_policy INTEGER NOT NULL DEFAULT 0,
    pab_restrict_public_buckets INTEGER NOT NULL DEFAULT 0,
    policy_json TEXT NOT NULL DEFAULT '',
    cors_json TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kfs_objects (
    id TEXT PRIMARY KEY,
    bucket TEXT NOT NULL,
    obj_key TEXT NOT NULL,
    version_id TEXT NOT NULL DEFAULT 'null',
    is_latest INTEGER NOT NULL DEFAULT 1,
    is_delete_marker INTEGER NOT NULL DEFAULT 0,
    content_id TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    stored_len INTEGER NOT NULL DEFAULT 0,
    etag TEXT NOT NULL DEFAULT '',
    sha256_hex TEXT NOT NULL DEFAULT '',
    crc32c_hex TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    user_meta_json TEXT NOT NULL DEFAULT '{}',
    sse_mode TEXT NOT NULL DEFAULT 'NONE',
    sse_key_id TEXT NOT NULL DEFAULT '',
    ssec_key_md5 TEXT NOT NULL DEFAULT '',
    erasure_k INTEGER NOT NULL DEFAULT 1,
    erasure_m INTEGER NOT NULL DEFAULT 0,
    shard_size INTEGER NOT NULL DEFAULT 0,
    retention_mode TEXT NOT NULL DEFAULT '',
    retain_until_sec INTEGER NOT NULL DEFAULT 0,
    legal_hold INTEGER NOT NULL DEFAULT 0,
    seq INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(bucket, obj_key, version_id)
);
CREATE INDEX IF NOT EXISTS idx_kfs_objects_latest ON kfs_objects(bucket, is_latest, obj_key);
CREATE INDEX IF NOT EXISTS idx_kfs_objects_key ON kfs_objects(bucket, obj_key, seq DESC);
CREATE INDEX IF NOT EXISTS idx_kfs_objects_cid ON kfs_objects(content_id);

CREATE TABLE IF NOT EXISTS kfs_bucket_tags (
    bucket TEXT NOT NULL,
    tag_key TEXT NOT NULL,
    tag_val TEXT NOT NULL,
    PRIMARY KEY(bucket, tag_key)
);

CREATE TABLE IF NOT EXISTS kfs_object_tags (
    bucket TEXT NOT NULL,
    obj_key TEXT NOT NULL,
    version_id TEXT NOT NULL,
    tag_key TEXT NOT NULL,
    tag_val TEXT NOT NULL,
    PRIMARY KEY(bucket, obj_key, version_id, tag_key)
);

CREATE TABLE IF NOT EXISTS kfs_lifecycle_rules (
    bucket TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    prefix TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    expiration_days INTEGER NOT NULL DEFAULT 0,
    noncurrent_days INTEGER NOT NULL DEFAULT 0,
    abort_mpu_days INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(bucket, rule_id)
);

CREATE TABLE IF NOT EXISTS kfs_multipart_uploads (
    id TEXT PRIMARY KEY,
    upload_id TEXT NOT NULL UNIQUE,
    bucket TEXT NOT NULL,
    obj_key TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    user_meta_json TEXT NOT NULL DEFAULT '{}',
    sse_mode TEXT NOT NULL DEFAULT 'NONE',
    sse_key_id TEXT NOT NULL DEFAULT '',
    ssec_key_md5 TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kfs_mpu_bkt ON kfs_multipart_uploads(bucket, status);

CREATE TABLE IF NOT EXISTS kfs_multipart_parts (
    upload_id TEXT NOT NULL,
    part_number INTEGER NOT NULL,
    content_id TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    stored_len INTEGER NOT NULL,
    etag TEXT NOT NULL,
    erasure_k INTEGER NOT NULL DEFAULT 1,
    erasure_m INTEGER NOT NULL DEFAULT 0,
    shard_size INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY(upload_id, part_number)
);

CREATE TABLE IF NOT EXISTS kfs_iam_users (
    id TEXT PRIMARY KEY,
    access_key TEXT NOT NULL UNIQUE,
    secret_key TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    policy_json TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
""";
    return kboot_orm::db_exec(db, ddl);
}

// Atomically increment and return the monotonic global object sequence inside an active SQLite transaction.
// Anchored in ObjectCASAndVersioning.tla (`MonotonicObjectSeq`).
fn next_seq(db: const kboot_orm::Db&) -> i64, kboot_ddd::DomainError {
    let e = kboot_orm::db_exec(db, "UPDATE kfs_seq SET seq = seq + 1 WHERE id = 1");
    if kboot_ddd::is_err(e) { return 0, e; }
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT seq FROM kfs_seq WHERE id = 1");
    if kboot_ddd::is_err(perr) { return 0, perr; }
    let rc = kboot_orm::sqlite_step(stmt);
    var v: i64 = 1;
    if rc == kboot_orm::SQLITE_ROW {
        v = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return v, kboot_ddd::ok_err();
}
