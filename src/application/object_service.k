// Application Layer: Object CQRS Command & Query Handlers
// Implements: PutObject (CAS If-None-Match/If-Match, Quota, Checksums, SSE-S3/SSE-C, RS Erasure),
// GetObject / HeadObject (Range, Conditional, Bitrot Detection & Read-Repair), CopyObject,
// DeleteObject (Versioning + Object Lock WORM), Conditional Bulk DeleteObjects,
// ListObjects v1/v2, ListObjectVersions, Object Tagging, Retention & Legal Hold.

namespace object_service;

import std;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.enterprise_ctx;
import src.domain.raft_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.sse_cipher;
import src.infrastructure.shard_store;
import src.infrastructure.peer_rpc;
import src.infrastructure.schema;
import src.application.bucket_service;

struct CryptoConfig {
    default_sse_s3: bool = false,
    default_compress: bool = false,
    master_key: u8[..127] = "",
    key_id: u8[..31] = "k1",
    prev_master_key: u8[..127] = "",
    prev_key_id: u8[..31] = "",
    kms_endpoint: u8[..255] = "",
    kms_token: u8[..127] = "",
    kms_key_name: u8[..127] = "kfs-master",
}

struct PutObjectOpts {
    content_type: u8[..127] = "application/octet-stream",
    user_meta_json: u8[..2047] = "{}",
    content_md5_b64: u8[..63] = "",
    checksum_algo: u8[..15] = "",
    checksum_crc32_b64: u8[..31] = "",
    checksum_crc32c_b64: u8[..31] = "",
    checksum_sha256_b64: u8[..63] = "",
    checksum_crc64nvme_b64: u8[..31] = "",
    if_none_match: u8[..127] = "",
    if_match: u8[..127] = "",
    sse_mode: u8[..15] = "",      // "" (default), "AES256" (SSE-S3), "SSE-C", "aws:kms"
    ssec_raw_key: u8[..32] = "",  // Transient in-memory only; NEVER persisted!
    ssec_key_md5: u8[..32] = "",
    kms_key_id: u8[..127] = "",
    compress: bool = false,
    pool_id: u8[..31] = "pool-0",
    retention_mode: u8[..15] = "",
    retain_until_sec: i64 = 0,
    legal_hold: bool = false,
    override_etag: u8[..63] = "", // Used by CompleteMultipartUpload for composite ETag
}

struct DeleteObjectResult {
    deleted: bool = false,
    delete_marker: bool = false,
    version_id: u8[..63] = "",
}

struct BulkDeleteReqItem {
    key: u8[..511] = "",
    version_id: u8[..63] = "",
    has_etag: bool = false,
    etag: u8[..63] = "",
}

struct BulkDeleteRespItem {
    key: u8[..511] = "",
    version_id: u8[..63] = "",
    ok: bool = false,
    delete_marker: bool = false,
    delete_marker_vid: u8[..63] = "",
    err_code: u8[..63] = "",
    err_msg: u8[..255] = "",
}

struct ListPrefixEntry {
    prefix: u8[..511] = "",
}

root struct ListObjectsResult {
    objects: object_ctx::ObjectAggregate[>..<] = [],
    common_prefixes: ListPrefixEntry[>..<] = [],
    is_truncated: bool = false,
    next_token: u8[..511] = "",
}

root struct ListVersionsResult {
    versions: object_ctx::ObjectAggregate[>..<] = [],
    common_prefixes: ListPrefixEntry[>..<] = [],
    is_truncated: bool = false,
    next_key_marker: u8[..511] = "",
    next_version_id_marker: u8[..63] = "",
}

let OBJ_SELECT_COLS: const u8[:] = "id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms";

fn read_object_row(stmt: u64, stored_len_out: i64&) -> object_ctx::ObjectAggregate {
    var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
    var bkt: u8[>..] = []; bucket_service::col_str(stmt, 1, bkt);
    var key: u8[>..] = []; bucket_service::col_str(stmt, 2, key);
    var vid: u8[>..] = []; bucket_service::col_str(stmt, 3, vid);
    let is_lat = kboot_orm::sqlite_col_int(stmt, 4) != 0;
    let is_dm = kboot_orm::sqlite_col_int(stmt, 5) != 0;
    var cid: u8[>..] = []; bucket_service::col_str(stmt, 6, cid);
    let sz = kboot_orm::sqlite_col_int(stmt, 7);
    stored_len_out = kboot_orm::sqlite_col_int(stmt, 8);
    var etag: u8[>..] = []; bucket_service::col_str(stmt, 9, etag);
    var sha: u8[>..] = []; bucket_service::col_str(stmt, 10, sha);
    var crc: u8[>..] = []; bucket_service::col_str(stmt, 11, crc);
    var ct: u8[>..] = []; bucket_service::col_str(stmt, 12, ct);
    var um: u8[>..] = []; bucket_service::col_str(stmt, 13, um);
    var sse_m: u8[>..] = []; bucket_service::col_str(stmt, 14, sse_m);
    var sse_k: u8[>..] = []; bucket_service::col_str(stmt, 15, sse_k);
    var ssec_m: u8[>..] = []; bucket_service::col_str(stmt, 16, ssec_m);
    let ek = kboot_orm::sqlite_col_int(stmt, 17);
    let em = kboot_orm::sqlite_col_int(stmt, 18);
    let ss = kboot_orm::sqlite_col_int(stmt, 19);
    var rmode: u8[>..] = []; bucket_service::col_str(stmt, 20, rmode);
    let runtil = kboot_orm::sqlite_col_int(stmt, 21);
    let lhold = kboot_orm::sqlite_col_int(stmt, 22) != 0;
    let seq = kboot_orm::sqlite_col_int(stmt, 23);
    let ver = kboot_orm::sqlite_col_int(stmt, 24);
    let c_at = kboot_orm::sqlite_col_int(stmt, 25);
    let u_at = kboot_orm::sqlite_col_int(stmt, 26);
    return object_ctx::ObjectAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        bucket: kboot_ddd::clip(bkt[..], 63),
        key: kboot_ddd::clip(key[..], 511),
        version_id: kboot_ddd::clip(vid[..], 63),
        is_latest: is_lat,
        is_delete_marker: is_dm,
        content_id: kboot_ddd::clip(cid[..], 63),
        size_bytes: sz,
        etag: kboot_ddd::clip(etag[..], 63),
        sha256_hex: kboot_ddd::clip(sha[..], 64),
        crc32c_hex: kboot_ddd::clip(crc[..], 15),
        content_type: kboot_ddd::clip(ct[..], 127),
        user_meta_json: kboot_ddd::clip(um[..], 2047),
        sse_mode: kboot_ddd::clip(sse_m[..], 15),
        sse_key_id: kboot_ddd::clip(sse_k[..], 127),
        ssec_key_md5: kboot_ddd::clip(ssec_m[..], 32),
        erasure_k: ek,
        erasure_m: em,
        shard_size: ss,
        retention_mode: kboot_ddd::clip(rmode[..], 15),
        retain_until_sec: runtil,
        legal_hold: lhold,
        seq: seq,
    };
}

fn qry_get_object_meta(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                       version_id: const u8[:], out: object_ctx::ObjectAggregate&,
                       stored_len_out: i64&) -> bool, kboot_ddd::DomainError {
    var sql: u8[>..] = [];
    if version_id.len > 0 {
        format(sql, "SELECT ", OBJ_SELECT_COLS, " FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    } else {
        format(sql, "SELECT ", OBJ_SELECT_COLS, " FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
    }
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, key);
    if version_id.len > 0 {
        let _ = kboot_orm::sqlite_bind_text(stmt, 3, version_id);
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = read_object_row(stmt, stored_len_out);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

fn qry_object_ext(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                  version_id: const u8[:], pool_id_out: u8[>..]&, tier_name_out: u8[>..]&,
                  tier_key_out: u8[>..]&, compressed_out: bool&, kms_key_out: u8[>..]&) {
    pool_id_out.clear(); pool_id_out.append("pool-0");
    tier_name_out.clear(); tier_key_out.clear(); kms_key_out.clear();
    compressed_out = false;
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT pool_id, tier_name, tier_key, compressed, kms_key_id FROM kfs_object_ext WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, version_id);
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        pool_id_out.clear(); bucket_service::col_str(stmt, 0, pool_id_out);
        bucket_service::col_str(stmt, 1, tier_name_out);
        bucket_service::col_str(stmt, 2, tier_key_out);
        compressed_out = kboot_orm::sqlite_col_int(stmt, 3) != 0;
        bucket_service::col_str(stmt, 4, kms_key_out);
    }
    kboot_orm::sqlite_finalize(stmt);
}

fn is_pool_writable(db: const kboot_orm::Db&, pool_id: const u8[:]) -> bool {
    if pool_id.len == 0 || pool_id == "pool-0" {
        let stmt, err = kboot_orm::db_prepare(db, "SELECT status FROM kfs_pools WHERE pool_id = 'pool-0'");
        if kboot_ddd::is_err(err) { return true; }
        var ok = true;
        if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
            var st: u8[>..] = []; bucket_service::col_str(stmt, 0, st);
            if st[..] != "Active" { ok = false; }
        }
        kboot_orm::sqlite_finalize(stmt);
        return ok;
    }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT status FROM kfs_pools WHERE pool_id = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pool_id);
    var ok = false;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var st: u8[>..] = []; bucket_service::col_str(stmt, 0, st);
        ok = st[..] == "Active";
    }
    kboot_orm::sqlite_finalize(stmt);
    return ok;
}

fn load_pool_by_id(db: const kboot_orm::Db&, default_pool: const shard_store::DrivePool&,
                   pool_id: const u8[:], out: shard_store::DrivePool&) -> bool {
    if pool_id.len == 0 || pool_id == "pool-0" {
        out = default_pool;
        return true;
    }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT drives_csv, parity FROM kfs_pools WHERE pool_id = ?");
    if kboot_ddd::is_err(err) { out = default_pool; return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pool_id);
    var ok = false;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var csv: u8[>..] = []; bucket_service::col_str(stmt, 0, csv);
        let par = kboot_orm::sqlite_col_int(stmt, 1);
        let p, perr = shard_store::pool_from_csv(csv[..], par);
        if !kboot_ddd::is_err(perr) {
            out = p;
            out.cluster_secret = default_pool.cluster_secret;
            ok = true;
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    if !ok { out = default_pool; }
    return ok;
}

fn fetch_tiered_bytes(db: const kboot_orm::Db&, tier_name: const u8[:], tier_key: const u8[:],
                      out: u8[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT endpoint, remote_bucket, access_key, secret_key, region FROM kfs_tiers WHERE tier_name = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, tier_name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return kboot_ddd::err_not_found("TierNotFound", tier_name);
    }
    var ep: u8[>..] = []; bucket_service::col_str(stmt, 0, ep);
    var rb: u8[>..] = []; bucket_service::col_str(stmt, 1, rb);
    var ak: u8[>..] = []; bucket_service::col_str(stmt, 2, ak);
    var sk: u8[>..] = []; bucket_service::col_str(stmt, 3, sk);
    var rg: u8[>..] = []; bucket_service::col_str(stmt, 4, rg);
    kboot_orm::sqlite_finalize(stmt);
    let st = peer_rpc::s3_remote_get(ep[..], rb[..], tier_key, rg[..], ak[..], sk[..], out);
    if st != 200 {
        return kboot_ddd::err_infra("TierReadFailed", "failed reading tiered object from remote storage");
    }
    return kboot_ddd::ok_err();
}

struct ObjectPartMeta {
    part_number: i64 = 0,
    content_id: u8[..63] = "",
    size_bytes: i64 = 0,
    stored_len: i64 = 0,
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
    sse_mode: u8[..15] = "NONE",
    sse_key_id: u8[..127] = "",
}

fn kms_wrap_for_cfg(crypto: const CryptoConfig&, key_name: const u8[:],
                    dek: const u8[:], wrapped_out: u8[>..]&) -> kboot_ddd::DomainError {
    if crypto.kms_endpoint.len > 0 {
        return peer_rpc::kms_wrap_dek(crypto.kms_endpoint[..], crypto.kms_token[..], key_name, dek, wrapped_out);
    }
    return sse_cipher::local_kms_wrap_dek(crypto.master_key[..], key_name, dek, wrapped_out);
}

fn kms_unwrap_for_cfg(crypto: const CryptoConfig&, key_name: const u8[:],
                      wrapped_dek: const u8[:], dek_out: u8[>..]&) -> kboot_ddd::DomainError {
    if crypto.kms_endpoint.len > 0 {
        return peer_rpc::kms_unwrap_dek(crypto.kms_endpoint[..], crypto.kms_token[..], key_name, wrapped_dek, dek_out);
    }
    return sse_cipher::local_kms_unwrap_dek(crypto.master_key[..], key_name, wrapped_dek, dek_out);
}

fn qry_object_parts(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                    version_id: const u8[:], out: ObjectPartMeta[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT part_number, content_id, size_bytes, stored_len, erasure_k, erasure_m, shard_size, sse_mode, sse_key_id FROM kfs_object_parts WHERE bucket = ? AND obj_key = ? AND version_id = ? ORDER BY part_number ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, version_id);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var cid: u8[>..] = []; bucket_service::col_str(stmt, 1, cid);
        var sm: u8[>..] = []; bucket_service::col_str(stmt, 7, sm);
        var sk: u8[>..] = []; bucket_service::col_str(stmt, 8, sk);
        out.push(ObjectPartMeta {
            part_number: kboot_orm::sqlite_col_int(stmt, 0),
            content_id: kboot_ddd::clip(cid[..], 63),
            size_bytes: kboot_orm::sqlite_col_int(stmt, 2),
            stored_len: kboot_orm::sqlite_col_int(stmt, 3),
            erasure_k: kboot_orm::sqlite_col_int(stmt, 4),
            erasure_m: kboot_orm::sqlite_col_int(stmt, 5),
            shard_size: kboot_orm::sqlite_col_int(stmt, 6),
            sse_mode: kboot_ddd::clip(sm[..], 15),
            sse_key_id: kboot_ddd::clip(sk[..], 127),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// Active streaming-reader pin table so concurrent Delete/Overwrite GC never deletes parts mid-stream!
struct PinnedCid {
    cid: u8[..63] = "",
    refs: i64 = 0,
}
var g_pinned_cids: PinnedCid[256] = [PinnedCid { .. }; 256];

fn pin_content_id(cid: const u8[:]) {
    if cid.len == 0 { return; }
    var empty: i64 = -1;
    for i in 256 {
        if g_pinned_cids[i].refs > 0 && g_pinned_cids[i].cid[..] == cid {
            g_pinned_cids[i].refs += 1;
            return;
        }
        if empty < 0 && g_pinned_cids[i].refs == 0 { empty = i; }
    }
    if empty >= 0 {
        g_pinned_cids[empty] = PinnedCid { cid: kboot_ddd::clip(cid, 63), refs: 1 };
    }
}

fn unpin_content_id(cid: const u8[:]) {
    if cid.len == 0 { return; }
    for i in 256 {
        if g_pinned_cids[i].refs > 0 && g_pinned_cids[i].cid[..] == cid {
            g_pinned_cids[i].refs -= 1;
            if g_pinned_cids[i].refs <= 0 {
                g_pinned_cids[i].refs = 0;
                g_pinned_cids[i].cid = "";
            }
            return;
        }
    }
}

fn pinned_content_refs(cid: const u8[:]) -> i64 {
    if cid.len == 0 { return 0; }
    for i in 256 {
        if g_pinned_cids[i].refs > 0 && g_pinned_cids[i].cid[..] == cid {
            return g_pinned_cids[i].refs;
        }
    }
    return 0;
}

// Check if any remaining row in kfs_objects, kfs_object_parts, OR active streaming reader references `content_id`.
// Anchored in StreamingMultipartAndRangeRead.tla (`PartGCRespectsActiveRefs`).
fn content_id_refcount(db: const kboot_orm::Db&, content_id: const u8[:]) -> i64 {
    if content_id.len == 0 { return 0; }
    var cnt: i64 = pinned_content_refs(content_id);
    let stmt, err = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kfs_objects WHERE content_id = ?");
    if kboot_ddd::is_err(err) { return 1; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, content_id);
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        cnt += kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);

    let s2, e2 = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kfs_object_parts WHERE content_id = ?");
    if !kboot_ddd::is_err(e2) {
        let _ = kboot_orm::sqlite_bind_text(s2, 1, content_id);
        if kboot_orm::sqlite_step(s2) == kboot_orm::SQLITE_ROW {
            cnt += kboot_orm::sqlite_col_int(s2, 0);
        }
        kboot_orm::sqlite_finalize(s2);
    }
    return cnt;
}

// ---------------------------------------------------------------------------
// PutObject (Checksums -> SSE-S3/SSE-C -> RS Erasure Quorum -> Atomic CAS + Quota)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandler("PutObject")
fn cmd_put_object(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                  crypto: const CryptoConfig&, bucket: const u8[:], key: const u8[:],
                  payload: const u8[:], opts: const PutObjectOpts&,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: object_ctx::ObjectAggregate&) -> kboot_ddd::DomainError {
    if !object_ctx::object_key_valid(key) {
        return kboot_ddd::err_validation("InvalidArgument", "invalid S3 object key");
    }

    // 1. Verify client-supplied checksums before writing any disk bytes
    var md5_h: u8[>..] = [];
    crypto_hash::md5_hex(payload, md5_h);
    if opts.content_md5_b64.len > 0 {
        var calc_md5_b64: u8[>..] = [];
        crypto_hash::md5_b64(payload, calc_md5_b64);
        if !kboot_auth::ct_eq(trim(opts.content_md5_b64[..]), calc_md5_b64[..]) {
            return kboot_ddd::err_validation("BadDigest", "The Content-MD5 you specified did not match what we received");
        }
    }
    var sha_h: u8[>..] = [];
    crypto_hash::sha256_hex(payload, sha_h);
    if opts.checksum_sha256_b64.len > 0 {
        var calc_sha_b64: u8[>..] = [];
        crypto_hash::sha256_b64(payload, calc_sha_b64);
        if !kboot_auth::ct_eq(trim(opts.checksum_sha256_b64[..]), calc_sha_b64[..]) {
            return kboot_ddd::err_validation("BadDigest", "x-amz-checksum-sha256 mismatch");
        }
    }
    var crc_h: u8[>..] = [];
    crypto_hash::crc32c_hex(payload, crc_h);
    if opts.checksum_crc32c_b64.len > 0 {
        var calc_crc_b64: u8[>..] = [];
        crypto_hash::crc32c_b64(payload, calc_crc_b64);
        if !kboot_auth::ct_eq(trim(opts.checksum_crc32c_b64[..]), calc_crc_b64[..]) {
            return kboot_ddd::err_validation("BadDigest", "x-amz-checksum-crc32c mismatch");
        }
    }
    if opts.checksum_crc32_b64.len > 0 {
        var calc_c32: u8[>..] = [];
        crypto_hash::crc32_b64(payload, calc_c32);
        if !kboot_auth::ct_eq(trim(opts.checksum_crc32_b64[..]), calc_c32[..]) {
            return kboot_ddd::err_validation("BadDigest", "x-amz-checksum-crc32 mismatch");
        }
    }
    if opts.checksum_crc64nvme_b64.len > 0 {
        var calc_c64: u8[>..] = [];
        crypto_hash::crc64nvme_b64(payload, calc_c64);
        if !kboot_auth::ct_eq(trim(opts.checksum_crc64nvme_b64[..]), calc_c64[..]) {
            return kboot_ddd::err_validation("BadDigest", "x-amz-checksum-crc64nvme mismatch");
        }
    }

    // 2. Optional Pure-K KFSZ1 lossless compression before encryption
    let do_comp = opts.compress || crypto.default_compress;
    var work_plain: u8[>..] = [];
    if do_comp {
        enterprise_ctx::compress_bytes(payload, work_plain);
    } else {
        work_plain.append(payload);
    }

    // 2b. Apply Server-Side Encryption (SSE-C, SSE-KMS, or SSE-S3) before RS erasure sharding
    var eff_sse: u8[..15] = "NONE";
    var eff_kid: u8[..127] = "";
    var eff_ssec_md5: u8[..32] = "";
    var eff_kms_key: u8[..127] = "";
    var to_store: u8[>..] = [];

    if opts.sse_mode[..] == "SSE-C" {
        let eerr = sse_cipher::encrypt_sse_c(opts.ssec_raw_key[..], work_plain[..], to_store);
        if kboot_ddd::is_err(eerr) { return eerr; }
        eff_sse = "SSE-C";
        eff_ssec_md5 = opts.ssec_key_md5;
    } else if opts.sse_mode[..] == "aws:kms" {
        let kname = if opts.kms_key_id.len > 0 { opts.kms_key_id[..] } else { crypto.kms_key_name[..] };
        var dek: u8[32] = [0; 32];
        if !sse_cipher::generate_dek(dek) {
            return kboot_ddd::err_infra("rng_failed", "OS CSPRNG failed generating SSE-KMS DEK");
        }
        var wrapped: u8[>..] = [];
        let werr = kms_wrap_for_cfg(crypto, kname, dek[..], wrapped);
        if kboot_ddd::is_err(werr) { return werr; }
        let eerr = sse_cipher::encrypt_sse_kms(dek[..], wrapped[..], work_plain[..], to_store);
        if kboot_ddd::is_err(eerr) { return eerr; }
        eff_sse = "aws:kms";
        eff_kid = kboot_ddd::clip(kname, 127);
        eff_kms_key = kboot_ddd::clip(kname, 127);
    } else if opts.sse_mode[..] == "AES256" || (opts.sse_mode.len == 0 && crypto.default_sse_s3 && crypto.master_key.len >= 16) {
        let eerr = sse_cipher::encrypt_sse_s3(crypto.master_key[..], crypto.key_id[..], work_plain[..], to_store);
        if kboot_ddd::is_err(eerr) { return eerr; }
        eff_sse = "AES256";
        eff_kid = kboot_ddd::clip(crypto.key_id[..], 127);
    } else {
        to_store.append(work_plain[..]);
    }

    // Resolve target storage pool (default pool-0 or explicitly routed pool) and reject non-Active pools!
    var eff_pool_id: u8[..31] = if opts.pool_id.len > 0 { opts.pool_id } else { "pool-0" };
    if !is_pool_writable(db, eff_pool_id[..]) {
        return kboot_ddd::err_conflict("PoolNotActive", "target storage pool is draining or retired");
    }
    var target_pool = shard_store::DrivePool { .. };
    let _ = load_pool_by_id(db, pool, eff_pool_id[..], target_pool);

    // 3. Write immutable RS erasure-coded shards under unique content_id (enforces write quorum!)
    var cid: u8[>..] = [];
    kboot_ddd::uuid_v4(cid);
    let slen, _, serr = shard_store::put_content(target_pool, cid[..], to_store[..]);
    if kboot_ddd::is_err(serr) { return serr; }
    let total_sh = target_pool.erasure.data_shards + target_pool.erasure.parity_shards;

    // 4. Atomic SQLite WAL transaction: CAS conditional check + quota check + metadata commit
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) {
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return eb;
    }

    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) || !bfound {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        if kboot_ddd::is_err(berr) { return berr; }
        return kboot_ddd::err_not_found("NoSuchBucket", bucket);
    }

    // Load current latest version (if any) for conditional write & quota delta
    var cur = object_ctx::ObjectAggregate { .. };
    var cur_stored_len: i64 = 0;
    let has_cur, cerr = qry_get_object_meta(db, bucket, key, "", cur, cur_stored_len);
    if kboot_ddd::is_err(cerr) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return cerr;
    }
    let exists_live = has_cur && !cur.is_delete_marker;

    // Anchored in ObjectCASAndVersioning.tla (`IfNoneMatchAtMostOneWinner`)
    let cond_rc = object_ctx::eval_conditional_write(opts.if_none_match[..], opts.if_match[..], exists_live, cur.etag[..]);
    if cond_rc == 501 {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_validation("NotImplemented", "If-None-Match header only supports '*'");
    }
    if cond_rc == 404 {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_not_found("NoSuchKey", key);
    }
    if cond_rc == 412 {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_conflict("PreconditionFailed", "At least one of the preconditions you specified did not hold");
    }

    // Directory marker in versioned bucket uses null version (RustFS / MinIO parity)
    let is_dir_marker = ends_with(key, "/");
    let use_versioning = b.versioning[..] == "Enabled" && !is_dir_marker;

    // Resolve Object Lock retention (explicit header or bucket default)
    var eff_rmode: u8[..15] = opts.retention_mode;
    var eff_runtil: i64 = opts.retain_until_sec;
    var eff_lhold: bool = opts.legal_hold;
    if (eff_rmode.len > 0 || eff_lhold) && !b.object_lock_enabled {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_validation("InvalidRequest", "Bucket is missing ObjectLockConfiguration");
    }
    if b.object_lock_enabled && eff_rmode.len == 0 && b.default_retention_mode.len > 0 && b.default_retention_days > 0 {
        eff_rmode = b.default_retention_mode;
        eff_runtil = kboot_ddd::now_sec() + b.default_retention_days * 86400;
    }

    // When !use_versioning (Unversioned or Suspended), check if ANY existing 'null' version exists
    // (handles Unversioned -> Enabled -> Suspended transition without SQLITE_CONSTRAINT_UNIQUE!)
    var old_null = object_ctx::ObjectAggregate { .. };
    var old_null_sl: i64 = 0;
    var has_old_null = false;
    if !use_versioning {
        let fn_ok, fn_err = qry_get_object_meta(db, bucket, key, "null", old_null, old_null_sl);
        if kboot_ddd::is_err(fn_err) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(target_pool, cid[..], total_sh);
            return fn_err;
        }
        has_old_null = fn_ok;
    }

    // Calculate authoritative quota delta & capture overwritten shards/parts/pool for post-commit GC
    var old_cid_gc: u8[>..] = [];
    var old_total_sh: i64 = 0;
    var old_pool_id: u8[>..] = [];
    var old_mp_parts: ObjectPartMeta[>..] = [];
    var delta_bytes: i64 = payload.len;
    var delta_count: i64 = 1;
    if has_old_null && !old_null.is_delete_marker {
        delta_bytes = payload.len - old_null.size_bytes;
        delta_count = 0;
        var dummy_tn: u8[>..] = []; var dummy_tk: u8[>..] = []; var dummy_c = false; var dummy_k: u8[>..] = [];
        qry_object_ext(db, bucket, key, "null", old_pool_id, dummy_tn, dummy_tk, dummy_c, dummy_k);
        if starts_with(old_null.content_id[..], "mp:") {
            let _ = qry_object_parts(db, bucket, key, "null", old_mp_parts);
        } else {
            old_cid_gc.append(old_null.content_id[..]);
            old_total_sh = old_null.erasure_k + old_null.erasure_m;
        }
    }
    let qspec = bucket_ctx::spec_quota_allows(b, delta_bytes);
    if !qspec.satisfied {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_invariant("BucketQuotaExceeded", qspec.reason[..]);
    }

    let now_m = kboot_ddd::now_ms();
    // Clean up any existing 'null' version when !use_versioning AND demote any remaining is_latest = 1 row
    if has_old_null {
        let sd, ed = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE id = ?");
        if kboot_ddd::is_err(ed) { let _ = kboot_orm::db_rollback(db); shard_store::delete_content(target_pool, cid[..], total_sh); return ed; }
        let _ = kboot_orm::sqlite_bind_text(sd, 1, old_null.meta.id[..]);
        let _ = kboot_orm::sqlite_step(sd);
        kboot_orm::sqlite_finalize(sd);
        let sdp, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_parts WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
        let _ = kboot_orm::sqlite_bind_text(sdp, 1, bucket); let _ = kboot_orm::sqlite_bind_text(sdp, 2, key);
        let _ = kboot_orm::sqlite_step(sdp); kboot_orm::sqlite_finalize(sdp);
        let sdt, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
        let _ = kboot_orm::sqlite_bind_text(sdt, 1, bucket); let _ = kboot_orm::sqlite_bind_text(sdt, 2, key);
        let _ = kboot_orm::sqlite_step(sdt); kboot_orm::sqlite_finalize(sdt);
        let sdck, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_checksums WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
        let _ = kboot_orm::sqlite_bind_text(sdck, 1, bucket); let _ = kboot_orm::sqlite_bind_text(sdck, 2, key);
        let _ = kboot_orm::sqlite_step(sdck); kboot_orm::sqlite_finalize(sdck);
        let sdpc, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_obj_part_checksums WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
        let _ = kboot_orm::sqlite_bind_text(sdpc, 1, bucket); let _ = kboot_orm::sqlite_bind_text(sdpc, 2, key);
        let _ = kboot_orm::sqlite_step(sdpc); kboot_orm::sqlite_finalize(sdpc);
    }
    if has_cur && (!has_old_null || cur.version_id[..] != "null") {
        let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, version = version + 1, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
        if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); shard_store::delete_content(target_pool, cid[..], total_sh); return eu; }
        let _ = kboot_orm::sqlite_bind_int(su, 1, now_m);
        let _ = kboot_orm::sqlite_bind_text(su, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(su, 3, key);
        let _ = kboot_orm::sqlite_step(su);
        kboot_orm::sqlite_finalize(su);
    }

    let seq, seq_err = schema::next_seq(db);
    if kboot_ddd::is_err(seq_err) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return seq_err;
    }

    var vid: u8[>..] = [];
    if use_versioning {
        kboot_ddd::uuid_v4(vid);
    } else {
        vid.append("null");
    }

    var eff_etag: u8[>..] = [];
    if opts.override_etag.len > 0 { eff_etag.append(opts.override_etag[..]); } else { eff_etag.append(md5_h[..]); }
    var eff_ct: u8[>..] = [];
    if opts.content_type.len > 0 { eff_ct.append(opts.content_type[..]); } else { eff_ct.append("application/octet-stream"); }
    var eff_um: u8[>..] = [];
    if opts.user_meta_json.len > 0 { eff_um.append(opts.user_meta_json[..]); } else { eff_um.append("{}"); }
    let meta = kboot_ddd::aggregate_create("obj");

    let sins, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return perr;
    }
    let _ = kboot_orm::sqlite_bind_text(sins, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 2, bucket);
    let _ = kboot_orm::sqlite_bind_text(sins, 3, key);
    let _ = kboot_orm::sqlite_bind_text(sins, 4, vid[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 5, cid[..]);
    let _ = kboot_orm::sqlite_bind_int(sins, 6, payload.len);
    let _ = kboot_orm::sqlite_bind_int(sins, 7, to_store.len);
    let _ = kboot_orm::sqlite_bind_text(sins, 8, eff_etag[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 9, sha_h[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 10, crc_h[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 11, eff_ct[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 12, eff_um[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 13, eff_sse[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 14, eff_kid[..]);
    let _ = kboot_orm::sqlite_bind_text(sins, 15, eff_ssec_md5[..]);
    let _ = kboot_orm::sqlite_bind_int(sins, 16, target_pool.erasure.data_shards);
    let _ = kboot_orm::sqlite_bind_int(sins, 17, target_pool.erasure.parity_shards);
    let _ = kboot_orm::sqlite_bind_int(sins, 18, slen);
    let _ = kboot_orm::sqlite_bind_text(sins, 19, eff_rmode[..]);
    let _ = kboot_orm::sqlite_bind_int(sins, 20, eff_runtil);
    let _ = kboot_orm::sqlite_bind_int(sins, 21, if eff_lhold { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(sins, 22, seq);
    let _ = kboot_orm::sqlite_bind_int(sins, 23, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(sins, 24, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(sins);
    kboot_orm::sqlite_finalize(sins);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_infra("db_insert", "failed persisting object metadata");
    }

    // Record extended metadata (pool_id, compression flag, KMS key)
    let sext, eext = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_object_ext (bucket, obj_key, version_id, pool_id, tier_name, tier_key, compressed, kms_key_id) VALUES (?, ?, ?, ?, '', '', ?, ?)");
    if !kboot_ddd::is_err(eext) {
        let _ = kboot_orm::sqlite_bind_text(sext, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(sext, 2, key);
        let _ = kboot_orm::sqlite_bind_text(sext, 3, vid[..]);
        let _ = kboot_orm::sqlite_bind_text(sext, 4, eff_pool_id[..]);
        let _ = kboot_orm::sqlite_bind_int(sext, 5, if do_comp { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_text(sext, 6, eff_kms_key[..]);
        let _ = kboot_orm::sqlite_step(sext);
        kboot_orm::sqlite_finalize(sext);
    }

    // Update authoritative bucket quota ledger atomically inside same tx
    let sbq, ebq = kboot_orm::db_prepare(db,
        "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes + ?), object_count = MAX(0, object_count + ?), version = version + 1, updated_at_ms = ? WHERE name = ? AND version = ?");
    if kboot_ddd::is_err(ebq) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return ebq;
    }
    let _ = kboot_orm::sqlite_bind_int(sbq, 1, delta_bytes);
    let _ = kboot_orm::sqlite_bind_int(sbq, 2, delta_count);
    let _ = kboot_orm::sqlite_bind_int(sbq, 3, meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(sbq, 4, bucket);
    let _ = kboot_orm::sqlite_bind_int(sbq, 5, b.meta.version);
    let _ = kboot_orm::sqlite_step(sbq);
    kboot_orm::sqlite_finalize(sbq);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return kboot_ddd::err_concurrency("concurrent bucket quota update conflict");
    }

    var events = kboot_ddd::EventCollector { .. };
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", bucket, "\",\"key\":\"", key, "\",\"version_id\":\"", vid[..], "\",\"seq\":", seq, "}");
    let _ = kboot_ddd::collector_record(events, "object.put", "Object", meta, corr, pl[..]);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = bucket_service::commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) {
        shard_store::delete_content(target_pool, cid[..], total_sh);
        return ec;
    }

    // Post-commit GC of overwritten unversioned shard files & composite parts on their actual pool!
    if old_mp_parts.len > 0 {
        for pi in old_mp_parts.len {
            let p = old_mp_parts[pi];
            if p.content_id.len > 0 && content_id_refcount(db, p.content_id[..]) == 0 {
                shard_store::delete_content(pool, p.content_id[..], p.erasure_k + p.erasure_m);
            }
        }
    } else if old_cid_gc.len > 0 && content_id_refcount(db, old_cid_gc[..]) == 0 {
        var old_pool = shard_store::DrivePool { .. };
        let _ = load_pool_by_id(db, pool, old_pool_id[..], old_pool);
        shard_store::delete_content(old_pool, old_cid_gc[..], old_total_sh);
    }

    out = object_ctx::ObjectAggregate { .. };
    out.meta = meta;
    out.bucket = kboot_ddd::clip(bucket, 63);
    out.key = kboot_ddd::clip(key, 511);
    out.version_id = kboot_ddd::clip(vid[..], 63);
    out.is_latest = true;
    out.is_delete_marker = false;
    out.content_id = kboot_ddd::clip(cid[..], 63);
    out.size_bytes = payload.len;
    out.stored_len = to_store.len;
    out.etag = kboot_ddd::clip(eff_etag[..], 63);
    out.sha256_hex = kboot_ddd::clip(sha_h[..], 64);
    out.crc32c_hex = kboot_ddd::clip(crc_h[..], 15);
    out.content_type = kboot_ddd::clip(eff_ct[..], 127);
    out.user_meta_json = kboot_ddd::clip(eff_um[..], 2047);
    out.sse_mode = eff_sse[..];
    out.sse_key_id = eff_kid[..];
    out.ssec_key_md5 = eff_ssec_md5[..];
    out.erasure_k = target_pool.erasure.data_shards;
    out.erasure_m = target_pool.erasure.parity_shards;
    out.shard_size = slen;
    out.retention_mode = eff_rmode[..];
    out.retain_until_sec = eff_runtil;
    out.legal_hold = eff_lhold;
    out.seq = seq;
    return kboot_ddd::ok_err();
}

// Persist & Query Object / Object-Part Checksums (`SHA256`, `CRC64NVME`, `CRC32`, `CRC32C`)
fn cmd_save_object_checksum(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                            version_id: const u8[:], algo: const u8[:], value_b64: const u8[:]) {
    if algo.len == 0 || value_b64.len == 0 { return; }
    let vid: const u8[:] = if version_id.len > 0 { version_id } else { "null" };
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_object_checksums (bucket, obj_key, version_id, algo, value_b64) VALUES (?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(st, 2, key);
    let _ = kboot_orm::sqlite_bind_text(st, 3, vid);
    let _ = kboot_orm::sqlite_bind_text(st, 4, algo);
    let _ = kboot_orm::sqlite_bind_text(st, 5, value_b64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
}

fn qry_get_object_checksum(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                           version_id: const u8[:], algo_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    algo_out.clear(); val_out.clear();
    let vid: const u8[:] = if version_id.len > 0 { version_id } else { "null" };
    let st, err = kboot_orm::db_prepare(db,
        "SELECT algo, value_b64 FROM kfs_object_checksums WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(st, 2, key);
    let _ = kboot_orm::sqlite_bind_text(st, 3, vid);
    var ok = false;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        bucket_service::col_str(st, 0, algo_out);
        bucket_service::col_str(st, 1, val_out);
        ok = algo_out.len > 0 && val_out.len > 0;
    }
    kboot_orm::sqlite_finalize(st);
    return ok;
}

fn cmd_save_obj_part_checksum(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                              version_id: const u8[:], part_number: i64,
                              algo: const u8[:], value_b64: const u8[:]) {
    if algo.len == 0 || value_b64.len == 0 { return; }
    let vid: const u8[:] = if version_id.len > 0 { version_id } else { "null" };
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_obj_part_checksums (bucket, obj_key, version_id, part_number, algo, value_b64) VALUES (?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(st, 2, key);
    let _ = kboot_orm::sqlite_bind_text(st, 3, vid);
    let _ = kboot_orm::sqlite_bind_int(st, 4, part_number);
    let _ = kboot_orm::sqlite_bind_text(st, 5, algo);
    let _ = kboot_orm::sqlite_bind_text(st, 6, value_b64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
}

fn qry_get_obj_part_checksum(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                             version_id: const u8[:], part_number: i64,
                             algo_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    algo_out.clear(); val_out.clear();
    let vid: const u8[:] = if version_id.len > 0 { version_id } else { "null" };
    let st, err = kboot_orm::db_prepare(db,
        "SELECT algo, value_b64 FROM kfs_obj_part_checksums WHERE bucket = ? AND obj_key = ? AND version_id = ? AND part_number = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(st, 2, key);
    let _ = kboot_orm::sqlite_bind_text(st, 3, vid);
    let _ = kboot_orm::sqlite_bind_int(st, 4, part_number);
    var ok = false;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        bucket_service::col_str(st, 0, algo_out);
        bucket_service::col_str(st, 1, val_out);
        ok = algo_out.len > 0 && val_out.len > 0;
    }
    kboot_orm::sqlite_finalize(st);
    return ok;
}

// ---------------------------------------------------------------------------
// GetObject / HeadObject (RS Decode + Bitrot Detection + Inline Read-Repair + SSE Decrypt)
// ---------------------------------------------------------------------------

fn decrypt_object_bytes(obj: const object_ctx::ObjectAggregate&, crypto: const CryptoConfig&,
                        ssec_raw_key: const u8[:], ssec_key_md5: const u8[:],
                        raw_stored: const u8[:], plain_out: u8[>..]&) -> kboot_ddd::DomainError {
    if obj.sse_mode[..] == "NONE" || obj.sse_mode.len == 0 {
        plain_out.clear();
        plain_out.append(raw_stored);
        return kboot_ddd::ok_err();
    }
    if obj.sse_mode[..] == "SSE-C" {
        if ssec_raw_key.len != 32 || !kboot_auth::ct_eq(ssec_key_md5, obj.ssec_key_md5[..]) {
            return kboot_ddd::err_validation("InvalidArgument", "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.");
        }
        return sse_cipher::decrypt_sse_c(ssec_raw_key, raw_stored, plain_out);
    }
    if obj.sse_mode[..] == "aws:kms" {
        var wrapped: u8[>..] = [];
        if !sse_cipher::extract_kms_wrapped_dek(raw_stored, wrapped) {
            return kboot_ddd::err_forbidden("corrupt SSE-KMS envelope");
        }
        let kname = if obj.sse_key_id.len > 0 { obj.sse_key_id[..] } else { crypto.kms_key_name[..] };
        var dek: u8[>..] = [];
        let uerr = kms_unwrap_for_cfg(crypto, kname, wrapped[..], dek);
        if kboot_ddd::is_err(uerr) { return uerr; }
        return sse_cipher::decrypt_sse_kms(dek[..], raw_stored, plain_out);
    }
    if obj.sse_mode[..] == "AES256" {
        let derr = sse_cipher::decrypt_sse_s3(crypto.master_key[..], obj.sse_key_id[..], raw_stored, plain_out);
        if !kboot_ddd::is_err(derr) { return derr; }
        // Zero-downtime key rotation fallback to previous key
        if crypto.prev_master_key.len >= 16 {
            return sse_cipher::decrypt_sse_s3(crypto.prev_master_key[..], obj.sse_key_id[..], raw_stored, plain_out);
        }
        return derr;
    }
    return kboot_ddd::err_infra("sse_mode", "unsupported SSE mode");
}

@kboot_ddd::QueryHandler("HeadObject")
fn qry_head_object(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                   version_id: const u8[:], out: object_ctx::ObjectAggregate&) -> bool, kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) { return false, berr; }
    if !bfound { return false, kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    var sl: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, out, sl);
    if kboot_ddd::is_err(err) { return false, err; }
    if !found { return false, kboot_ddd::err_not_found("NoSuchKey", key); }
    if out.is_delete_marker {
        return false, kboot_ddd::err_not_found("DeleteMarker", key);
    }
    return true, kboot_ddd::ok_err();
}

fn qry_read_one_part_ex(pool: const shard_store::DrivePool&, crypto: const CryptoConfig&,
                        part: const ObjectPartMeta&, ssec_raw_key: const u8[:],
                        plain_out: u8[>..]&, rmetrics: shard_store::ReadMetrics&) -> kboot_ddd::DomainError {
    plain_out.clear();
    var raw: u8[>..] = [];
    let rerr = shard_store::get_content(
        pool, part.content_id[..], part.stored_len,
        part.erasure_k, part.erasure_m, part.shard_size,
        true, raw, rmetrics
    );
    if kboot_ddd::is_err(rerr) { return rerr; }
    if part.sse_mode[..] == "SSE-C" {
        if ssec_raw_key.len != 32 {
            return kboot_ddd::err_validation("InvalidArgument", "SSE-C customer encryption key required");
        }
        return sse_cipher::decrypt_sse_c(ssec_raw_key, raw[..], plain_out);
    }
    if part.sse_mode[..] == "aws:kms" {
        var wrapped: u8[>..] = [];
        if !sse_cipher::extract_kms_wrapped_dek(raw[..], wrapped) {
            return kboot_ddd::err_forbidden("corrupt SSE-KMS part envelope");
        }
        let kname = if part.sse_key_id.len > 0 { part.sse_key_id[..] } else { crypto.kms_key_name[..] };
        var dek: u8[>..] = [];
        let uerr = kms_unwrap_for_cfg(crypto, kname, wrapped[..], dek);
        if kboot_ddd::is_err(uerr) { return uerr; }
        return sse_cipher::decrypt_sse_kms(dek[..], raw[..], plain_out);
    }
    if part.sse_mode[..] == "AES256" {
        let derr = sse_cipher::decrypt_sse_s3(crypto.master_key[..], part.sse_key_id[..], raw[..], plain_out);
        if !kboot_ddd::is_err(derr) { return derr; }
        if crypto.prev_master_key.len >= 16 {
            return sse_cipher::decrypt_sse_s3(crypto.prev_master_key[..], part.sse_key_id[..], raw[..], plain_out);
        }
        return derr;
    }
    plain_out.append(raw[..]);
    return kboot_ddd::ok_err();
}

fn qry_read_one_part(pool: const shard_store::DrivePool&, crypto: const CryptoConfig&,
                     part: const ObjectPartMeta&, plain_out: u8[>..]&,
                     rmetrics: shard_store::ReadMetrics&) -> kboot_ddd::DomainError {
    return qry_read_one_part_ex(pool, crypto, part, "", plain_out, rmetrics);
}

@kboot_ddd::QueryHandler("GetObject")
fn qry_get_object(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                  crypto: const CryptoConfig&, bucket: const u8[:], key: const u8[:],
                  version_id: const u8[:], ssec_raw_key: const u8[:], ssec_key_md5: const u8[:],
                  meta_out: object_ctx::ObjectAggregate&, payload_out: u8[>..]&,
                  rmetrics: shard_store::ReadMetrics&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) { return berr; }
    if !bfound { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    var stored_len: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, meta_out, stored_len);
    if kboot_ddd::is_err(err) { return err; }
    if !found { return kboot_ddd::err_not_found("NoSuchKey", key); }
    if meta_out.is_delete_marker { return kboot_ddd::err_not_found("DeleteMarker", key); }

    // Validate SSE-C key upfront before disk I/O (covers both single-blob AND composite multipart!)
    if meta_out.sse_mode[..] == "SSE-C" {
        if ssec_raw_key.len != 32 || !kboot_auth::ct_eq(ssec_key_md5, meta_out.ssec_key_md5[..]) {
            return kboot_ddd::err_validation("InvalidArgument", "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.");
        }
    } else if ssec_raw_key.len > 0 {
        return kboot_ddd::err_validation("InvalidRequest", "The object was not stored using SSE-C.");
    }

    // Composite zero-concatenation multipart object fast path
    if starts_with(meta_out.content_id[..], "mp:") {
        var parts: ObjectPartMeta[>..] = [];
        let perr = qry_object_parts(db, bucket, key, meta_out.version_id[..], parts);
        if kboot_ddd::is_err(perr) { return perr; }
        payload_out.clear();
        var pbuf: u8[>..] = [];
        for i in parts.len {
            let rerr = qry_read_one_part_ex(pool, crypto, parts[i], ssec_raw_key, pbuf, rmetrics);
            if kboot_ddd::is_err(rerr) { return rerr; }
            payload_out.append(pbuf[..]);
        }
        return kboot_ddd::ok_err();
    }

    var obj_pool_id: u8[>..] = [];
    var tier_name: u8[>..] = [];
    var tier_key: u8[>..] = [];
    var is_comp = false;
    var kms_kid: u8[>..] = [];
    qry_object_ext(db, bucket, key, meta_out.version_id[..], obj_pool_id, tier_name, tier_key, is_comp, kms_kid);

    var raw_stored: u8[>..] = [];
    if tier_name.len > 0 {
        let terr = fetch_tiered_bytes(db, tier_name[..], tier_key[..], raw_stored);
        if kboot_ddd::is_err(terr) { return terr; }
    } else {
        var read_pool = shard_store::DrivePool { .. };
        let _ = load_pool_by_id(db, pool, obj_pool_id[..], read_pool);
        let rerr = shard_store::get_content(
            read_pool, meta_out.content_id[..], stored_len,
            meta_out.erasure_k, meta_out.erasure_m, meta_out.shard_size,
            true, raw_stored, rmetrics
        );
        if kboot_ddd::is_err(rerr) { return rerr; }
    }

    var dec_buf: u8[>..] = [];
    let derr = decrypt_object_bytes(meta_out, crypto, ssec_raw_key, ssec_key_md5, raw_stored[..], dec_buf);
    if kboot_ddd::is_err(derr) { return derr; }

    if is_comp {
        return enterprise_ctx::decompress_bytes(dec_buf[..], payload_out);
    }
    payload_out.clear();
    payload_out.append(dec_buf[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// DeleteObject (Versioning DeleteMarker + Object Lock WORM + Quota Refund)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandler("DeleteObject")
fn cmd_delete_object(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                     bucket: const u8[:], key: const u8[:], version_id: const u8[:],
                     bypass_governance: bool, caller_can_bypass: bool,
                     corr: const kboot_ddd::CorrelationContext&,
                     res_out: DeleteObjectResult&) -> kboot_ddd::DomainError {
    res_out = DeleteObjectResult { .. };
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) || !bfound {
        let _ = kboot_orm::db_rollback(db);
        if kboot_ddd::is_err(berr) { return berr; }
        return kboot_ddd::err_not_found("NoSuchBucket", bucket);
    }

    let now_s = kboot_ddd::now_sec();
    let now_m = kboot_ddd::now_ms();

    // Case 1: Versioned bucket with no explicit versionId -> insert DeleteMarker!
    if (b.versioning[..] == "Enabled" || b.versioning[..] == "Suspended") && version_id.len == 0 {
        var old_null_dm = object_ctx::ObjectAggregate { .. };
        var old_null_sl: i64 = 0;
        var has_old_null = false;
        var old_mp_parts: ObjectPartMeta[>..] = [];
        var old_pool_id: u8[>..] = [];
        if b.versioning[..] == "Suspended" {
            let fn_ok, _ = qry_get_object_meta(db, bucket, key, "null", old_null_dm, old_null_sl);
            if fn_ok {
                has_old_null = true;
                if !old_null_dm.is_delete_marker {
                    var dt1: u8[>..] = []; var dt2: u8[>..] = []; var dc = false; var dk: u8[>..] = [];
                    qry_object_ext(db, bucket, key, "null", old_pool_id, dt1, dt2, dc, dk);
                    if starts_with(old_null_dm.content_id[..], "mp:") {
                        let _ = qry_object_parts(db, bucket, key, "null", old_mp_parts);
                    }
                    let sbq, _ = kboot_orm::db_prepare(db,
                        "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes - ?), object_count = MAX(0, object_count - 1), version = version + 1, updated_at_ms = ? WHERE name = ?");
                    let _ = kboot_orm::sqlite_bind_int(sbq, 1, old_null_dm.size_bytes);
                    let _ = kboot_orm::sqlite_bind_int(sbq, 2, now_m);
                    let _ = kboot_orm::sqlite_bind_text(sbq, 3, bucket);
                    let _ = kboot_orm::sqlite_step(sbq);
                    kboot_orm::sqlite_finalize(sbq);
                }
                let srm, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srm, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srm, 2, key);
                let _ = kboot_orm::sqlite_step(srm); kboot_orm::sqlite_finalize(srm);
                let srmp, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_parts WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srmp, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srmp, 2, key);
                let _ = kboot_orm::sqlite_step(srmp); kboot_orm::sqlite_finalize(srmp);
                let srmt, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srmt, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srmt, 2, key);
                let _ = kboot_orm::sqlite_step(srmt); kboot_orm::sqlite_finalize(srmt);
                let srme, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_ext WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srme, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srme, 2, key);
                let _ = kboot_orm::sqlite_step(srme); kboot_orm::sqlite_finalize(srme);
                let srmck, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_checksums WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srmck, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srmck, 2, key);
                let _ = kboot_orm::sqlite_step(srmck); kboot_orm::sqlite_finalize(srmck);
                let srmpc, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_obj_part_checksums WHERE bucket = ? AND obj_key = ? AND version_id = 'null'");
                let _ = kboot_orm::sqlite_bind_text(srmpc, 1, bucket); let _ = kboot_orm::sqlite_bind_text(srmpc, 2, key);
                let _ = kboot_orm::sqlite_step(srmpc); kboot_orm::sqlite_finalize(srmpc);
            }
        }
        let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, version = version + 1, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
        if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); return eu; }
        let _ = kboot_orm::sqlite_bind_int(su, 1, now_m);
        let _ = kboot_orm::sqlite_bind_text(su, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(su, 3, key);
        let _ = kboot_orm::sqlite_step(su);
        kboot_orm::sqlite_finalize(su);

        let seq, seq_err = schema::next_seq(db);
        if kboot_ddd::is_err(seq_err) { let _ = kboot_orm::db_rollback(db); return seq_err; }

        var dm_vid: u8[>..] = [];
        if b.versioning[..] == "Enabled" { kboot_ddd::uuid_v4(dm_vid); } else { dm_vid.append("null"); }
        let meta = kboot_ddd::aggregate_create("dm");

        let si, ei = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 1, '', 0, 0, '', '', '', '', '{}', 'NONE', '', '', 1, 0, 0, '', 0, 0, ?, 1, ?, ?)");
        if kboot_ddd::is_err(ei) { let _ = kboot_orm::db_rollback(db); return ei; }
        let _ = kboot_orm::sqlite_bind_text(si, 1, meta.id[..]);
        let _ = kboot_orm::sqlite_bind_text(si, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(si, 3, key);
        let _ = kboot_orm::sqlite_bind_text(si, 4, dm_vid[..]);
        let _ = kboot_orm::sqlite_bind_int(si, 5, seq);
        let _ = kboot_orm::sqlite_bind_int(si, 6, now_m);
        let _ = kboot_orm::sqlite_bind_int(si, 7, now_m);
        let _ = kboot_orm::sqlite_step(si);
        kboot_orm::sqlite_finalize(si);

        var events = kboot_ddd::EventCollector { .. };
        var pl: u8[>..] = [];
        format(pl, "{\"bucket\":\"", bucket, "\",\"key\":\"", key, "\",\"delete_marker\":\"", dm_vid[..], "\"}");
        let _ = kboot_ddd::collector_record(events, "object.deleted", "Object", meta, corr, pl[..]);
        let _ = kboot_ddd::uow_mark_dirty(uow);
        let ec = bucket_service::commit_uow(db, uow, events);
        if kboot_ddd::is_err(ec) { return ec; }
        if has_old_null && !old_null_dm.is_delete_marker {
            if old_mp_parts.len > 0 {
                for pi in old_mp_parts.len {
                    let p = old_mp_parts[pi];
                    if p.content_id.len > 0 && content_id_refcount(db, p.content_id[..]) == 0 {
                        shard_store::delete_content(pool, p.content_id[..], p.erasure_k + p.erasure_m);
                    }
                }
            } else if old_null_dm.content_id.len > 0 && content_id_refcount(db, old_null_dm.content_id[..]) == 0 {
                var op = shard_store::DrivePool { .. };
                let _ = load_pool_by_id(db, pool, old_pool_id[..], op);
                shard_store::delete_content(op, old_null_dm.content_id[..], old_null_dm.erasure_k + old_null_dm.erasure_m);
            }
        }
        res_out = DeleteObjectResult { deleted: true, delete_marker: true, version_id: kboot_ddd::clip(dm_vid[..], 63) };
        return kboot_ddd::ok_err();
    }

    // Case 2: Physical deletion of specific version (or unversioned latest)
    var target = object_ctx::ObjectAggregate { .. };
    var sl: i64 = 0;
    let found, qerr = qry_get_object_meta(db, bucket, key, version_id, target, sl);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found {
        let _ = kboot_orm::db_rollback(db);
        // S3 DeleteObject on missing key is idempotent 204
        res_out = DeleteObjectResult { deleted: false, delete_marker: false, version_id: "" };
        return kboot_ddd::ok_err();
    }

    // Enforce Object Lock WORM (anchored in ObjectLockWORM.tla!)
    let werr = object_ctx::worm_can_delete(target, now_s, bypass_governance, caller_can_bypass);
    if kboot_ddd::is_err(werr) {
        let _ = kboot_orm::db_rollback(db);
        return werr;
    }

    // Capture pool_id from kfs_object_ext & composite multipart part references before deleting metadata rows
    var del_pool_id: u8[>..] = [];
    var d_tn: u8[>..] = []; var d_tk: u8[>..] = []; var d_c = false; var d_k: u8[>..] = [];
    qry_object_ext(db, bucket, key, target.version_id[..], del_pool_id, d_tn, d_tk, d_c, d_k);

    var mp_parts: ObjectPartMeta[>..] = [];
    if !target.is_delete_marker && starts_with(target.content_id[..], "mp:") {
        let _ = qry_object_parts(db, bucket, key, target.version_id[..], mp_parts);
        let sdp, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_parts WHERE bucket = ? AND obj_key = ? AND version_id = ?");
        let _ = kboot_orm::sqlite_bind_text(sdp, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(sdp, 2, key);
        let _ = kboot_orm::sqlite_bind_text(sdp, 3, target.version_id[..]);
        let _ = kboot_orm::sqlite_step(sdp);
        kboot_orm::sqlite_finalize(sdp);
    }

    let sd, ed = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE id = ?");
    if kboot_ddd::is_err(ed) { let _ = kboot_orm::db_rollback(db); return ed; }
    let _ = kboot_orm::sqlite_bind_text(sd, 1, target.meta.id[..]);
    let _ = kboot_orm::sqlite_step(sd);
    kboot_orm::sqlite_finalize(sd);

    let sde, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_ext WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sde, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sde, 2, key);
    let _ = kboot_orm::sqlite_bind_text(sde, 3, target.version_id[..]);
    let _ = kboot_orm::sqlite_step(sde);
    kboot_orm::sqlite_finalize(sde);

    let sdt, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sdt, 2, key);
    let _ = kboot_orm::sqlite_bind_text(sdt, 3, target.version_id[..]);
    let _ = kboot_orm::sqlite_step(sdt);
    kboot_orm::sqlite_finalize(sdt);

    let sdck2, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_checksums WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdck2, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sdck2, 2, key);
    let _ = kboot_orm::sqlite_bind_text(sdck2, 3, target.version_id[..]);
    let _ = kboot_orm::sqlite_step(sdck2);
    kboot_orm::sqlite_finalize(sdck2);

    let sdpc2, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_obj_part_checksums WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdpc2, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sdpc2, 2, key);
    let _ = kboot_orm::sqlite_bind_text(sdpc2, 3, target.version_id[..]);
    let _ = kboot_orm::sqlite_step(sdpc2);
    kboot_orm::sqlite_finalize(sdpc2);

    // If we deleted the latest version, promote the next most recent version (highest seq) to is_latest = 1
    if target.is_latest {
        let sp, ep = kboot_orm::db_prepare(db,
            "UPDATE kfs_objects SET is_latest = 1 WHERE id = (SELECT id FROM kfs_objects WHERE bucket = ? AND obj_key = ? ORDER BY seq DESC LIMIT 1)");
        if !kboot_ddd::is_err(ep) {
            let _ = kboot_orm::sqlite_bind_text(sp, 1, bucket);
            let _ = kboot_orm::sqlite_bind_text(sp, 2, key);
            let _ = kboot_orm::sqlite_step(sp);
            kboot_orm::sqlite_finalize(sp);
        }
    }

    // Refund authoritative quota ledger if physical object (not delete marker)
    if !target.is_delete_marker {
        let sbq, _ = kboot_orm::db_prepare(db,
            "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes - ?), object_count = MAX(0, object_count - 1), version = version + 1, updated_at_ms = ? WHERE name = ?");
        let _ = kboot_orm::sqlite_bind_int(sbq, 1, target.size_bytes);
        let _ = kboot_orm::sqlite_bind_int(sbq, 2, now_m);
        let _ = kboot_orm::sqlite_bind_text(sbq, 3, bucket);
        let _ = kboot_orm::sqlite_step(sbq);
        kboot_orm::sqlite_finalize(sbq);
    }

    let _, _ = schema::next_seq(db);
    var events = kboot_ddd::EventCollector { .. };
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", bucket, "\",\"key\":\"", key, "\",\"version_id\":\"", target.version_id[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "object.deleted", "Object", target.meta, corr, pl[..]);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = bucket_service::commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) { return ec; }

    // Post-commit GC of shard files on their actual pool (only when unreferenced!)
    if !target.is_delete_marker {
        if starts_with(target.content_id[..], "mp:") {
            for pi in mp_parts.len {
                let p = mp_parts[pi];
                if p.content_id.len > 0 && content_id_refcount(db, p.content_id[..]) == 0 {
                    shard_store::delete_content(pool, p.content_id[..], p.erasure_k + p.erasure_m);
                }
            }
        } else if target.content_id.len > 0 && content_id_refcount(db, target.content_id[..]) == 0 {
            var del_pool = shard_store::DrivePool { .. };
            let _ = load_pool_by_id(db, pool, del_pool_id[..], del_pool);
            shard_store::delete_content(del_pool, target.content_id[..], target.erasure_k + target.erasure_m);
        }
    }
    res_out = DeleteObjectResult {
        deleted: true,
        delete_marker: target.is_delete_marker,
        version_id: target.version_id,
    };
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Conditional Bulk DeleteObjects (RustFS Parity: ETag, *, PreconditionFailed, NoSuchKey)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandler("DeleteObjectsBulk")
fn cmd_delete_objects_bulk(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                           bucket: const u8[:], items: const BulkDeleteReqItem[:],
                           bypass_governance: bool, caller_can_bypass: bool,
                           corr: const kboot_ddd::CorrelationContext&,
                           results_out: BulkDeleteRespItem[>..]&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) { return berr; }
    if !bfound { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    for i in items.len {
        let it = items[i];
        var resp = BulkDeleteRespItem { key: it.key, version_id: it.version_id, .. };

        if it.has_etag {
            // RustFS conditional bulk delete rules:
            if it.version_id.len > 0 {
                resp.err_code = "InvalidRequest";
                resp.err_msg = "Conditional ETag delete cannot be combined with explicit VersionId";
                results_out.push(resp);
                continue;
            }
            if object_ctx::etag_is_weak_or_empty(it.etag[..]) {
                resp.err_code = "InvalidArgument";
                resp.err_msg = "Explicit empty or weak ETag is not allowed";
                results_out.push(resp);
                continue;
            }
            var cur = object_ctx::ObjectAggregate { .. };
            var sl: i64 = 0;
            let found, _ = qry_get_object_meta(db, bucket, it.key[..], "", cur, sl);
            if !found || cur.is_delete_marker {
                resp.err_code = "NoSuchKey";
                resp.err_msg = "The specified key does not exist";
                results_out.push(resp);
                continue;
            }
            if !object_ctx::etag_matches(it.etag[..], true, cur.etag[..]) {
                resp.err_code = "PreconditionFailed";
                resp.err_msg = "At least one of the preconditions you specified did not hold";
                results_out.push(resp);
                continue;
            }
        }

        var dres = DeleteObjectResult { .. };
        let derr = cmd_delete_object(db, pool, bucket, it.key[..], it.version_id[..], bypass_governance, caller_can_bypass, corr, dres);
        if kboot_ddd::is_err(derr) {
            if kboot_ddd::error_http_status(derr) == 403 || derr.code[..] == "forbidden" {
                resp.err_code = "AccessDenied";
            } else if derr.code.len > 0 && derr.code[..] != "validation_failed" {
                resp.err_code = derr.code[..];
            } else if derr.field.len > 0 {
                resp.err_code = derr.field[..];
            } else {
                resp.err_code = "InternalError";
            }
            resp.err_msg = derr.message;
        } else {
            resp.ok = true;
            resp.delete_marker = dres.delete_marker;
            resp.delete_marker_vid = dres.version_id;
        }
        results_out.push(resp);
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// ListObjects v1/v2 & ListObjectVersions (Prefix, Delimiter, Pagination)
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandler("ListObjects")
fn qry_list_objects(db: const kboot_orm::Db&, bucket: const u8[:],
                    prefix: const u8[:], delimiter: const u8[:],
                    start_after: const u8[:], max_keys_in: i64,
                    out: ListObjectsResult&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) { return berr; }
    if !bfound { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    if max_keys_in < 0 {
        return kboot_ddd::err_validation("InvalidArgument", "Argument max-keys must be an integer between 0 and 2147483647");
    }
    if max_keys_in == 0 {
        out.is_truncated = false;
        return kboot_ddd::ok_err();
    }
    let max_keys = if max_keys_in > 1000 { 1000 } else { max_keys_in };
    var sql: u8[>..] = [];
    format(sql, "SELECT ", OBJ_SELECT_COLS, " FROM kfs_objects WHERE bucket = ? AND is_latest = 1 AND is_delete_marker = 0 ORDER BY obj_key ASC");
    let stmt, perr = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);

    var emitted: i64 = 0;
    var last_cp: u8[..511] = "";
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var sl: i64 = 0;
        let obj = read_object_row(stmt, sl);
        let k = obj.key[..];
        if prefix.len > 0 && !starts_with(k, prefix) { continue; }
        if start_after.len > 0 {
            if crypto_hash::lex_cmp(k, start_after) <= 0 { continue; }
            // Advance cleanly past an already-emitted CommonPrefix ending with delimiter (no infinite loop!)
            if delimiter.len > 0 && ends_with(start_after, delimiter) && starts_with(k, start_after) { continue; }
        }

        if delimiter.len > 0 {
            let rest = k[prefix.len..];
            let dpos = find(rest, delimiter);
            if dpos >= 0 {
                let cp_end = prefix.len + dpos + delimiter.len;
                let cp = kboot_ddd::clip(k[..cp_end], 511);
                if cp[..] == last_cp[..] { continue; }
                if emitted >= max_keys {
                    out.is_truncated = true;
                    break;
                }
                last_cp = cp;
                out.common_prefixes.push(ListPrefixEntry { prefix: cp });
                out.next_token = cp;
                emitted += 1;
                continue;
            }
        }
        if emitted >= max_keys {
            out.is_truncated = true;
            break;
        }
        out.objects.push(obj);
        out.next_token = obj.key;
        emitted += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListObjectVersionsEx")
fn qry_list_object_versions_ex(db: const kboot_orm::Db&, bucket: const u8[:],
                               prefix: const u8[:], delimiter: const u8[:],
                               key_marker: const u8[:], vid_marker: const u8[:],
                               max_keys_in: i64, out: ListVersionsResult&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bfound, berr = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(berr) { return berr; }
    if !bfound { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    if max_keys_in < 0 {
        return kboot_ddd::err_validation("InvalidArgument", "Argument max-keys must be >= 0");
    }
    if max_keys_in == 0 {
        out.is_truncated = false;
        return kboot_ddd::ok_err();
    }
    let max_keys = if max_keys_in > 1000 { 1000 } else { max_keys_in };
    var sql: u8[>..] = [];
    format(sql, "SELECT ", OBJ_SELECT_COLS, " FROM kfs_objects WHERE bucket = ? ORDER BY obj_key ASC, seq DESC, rowid DESC");
    let stmt, perr = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);

    var passed_marker = key_marker.len == 0;
    var emitted: i64 = 0;
    var last_cp: u8[..511] = "";
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var sl: i64 = 0;
        let obj = read_object_row(stmt, sl);
        let k = obj.key[..];
        if prefix.len > 0 && !starts_with(k, prefix) { continue; }

        if !passed_marker {
            let cmp = crypto_hash::lex_cmp(k, key_marker);
            if cmp < 0 { continue; }
            if cmp == 0 {
                if vid_marker.len == 0 { continue; }
                if obj.version_id[..] == vid_marker {
                    passed_marker = true;
                }
                continue;
            }
            if delimiter.len > 0 && ends_with(key_marker, delimiter) && starts_with(k, key_marker) { continue; }
            passed_marker = true;
        }

        if delimiter.len > 0 {
            let rest = k[prefix.len..];
            let dpos = find(rest, delimiter);
            if dpos >= 0 {
                let cp_end = prefix.len + dpos + delimiter.len;
                let cp = kboot_ddd::clip(k[..cp_end], 511);
                if cp[..] == last_cp[..] { continue; }
                if emitted >= max_keys {
                    out.is_truncated = true;
                    break;
                }
                last_cp = cp;
                out.common_prefixes.push(ListPrefixEntry { prefix: cp });
                out.next_key_marker = cp;
                out.next_version_id_marker = "";
                emitted += 1;
                continue;
            }
        }
        if emitted >= max_keys {
            out.is_truncated = true;
            break;
        }
        out.versions.push(obj);
        out.next_key_marker = obj.key;
        out.next_version_id_marker = obj.version_id;
        emitted += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListObjectVersions")
fn qry_list_object_versions(db: const kboot_orm::Db&, bucket: const u8[:],
                            prefix: const u8[:], max_keys_in: i64,
                            out: object_ctx::ObjectAggregate[>..]&) -> kboot_ddd::DomainError {
    var res = ListVersionsResult { .. };
    let err = qry_list_object_versions_ex(db, bucket, prefix, "", "", "", max_keys_in, res);
    if kboot_ddd::is_err(err) { return err; }
    for i in res.versions.len { out.push(res.versions[i]); }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Object Tagging, Object Lock Retention & Legal Hold
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandler("GetObjectTags")
fn qry_get_object_tags(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                       version_id: const u8[:], out: bucket_service::TagKV[>..]&) -> kboot_ddd::DomainError {
    var obj = object_ctx::ObjectAggregate { .. };
    var sl: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, obj, sl);
    if kboot_ddd::is_err(err) { return err; }
    if !found || obj.is_delete_marker { return kboot_ddd::err_not_found("NoSuchKey", key); }

    let stmt, perr = kboot_orm::db_prepare(db,
        "SELECT tag_key, tag_val FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = ? ORDER BY tag_key ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, obj.version_id[..]);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var k: u8[>..] = []; bucket_service::col_str(stmt, 0, k);
        var v: u8[>..] = []; bucket_service::col_str(stmt, 1, v);
        out.push(bucket_service::TagKV { key: kboot_ddd::clip(k[..], 129), value: kboot_ddd::clip(v[..], 257) });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("CountObjectTags")
fn qry_count_object_tags(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                         version_id: const u8[:]) -> i64 {
    let vid: const u8[:] = if version_id.len > 0 { version_id } else { "null" };
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT COUNT(*) FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, vid);
    var cnt: i64 = 0;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        cnt = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return cnt;
}

@kboot_ddd::CommandHandler("PutObjectTags")
fn cmd_put_object_tags(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                       version_id: const u8[:], tags: const bucket_service::TagKV[:]) -> kboot_ddd::DomainError {
    if tags.len > 10 {
        return kboot_ddd::err_validation("InvalidTag", "Object tags cannot be greater than 10");
    }
    for i in tags.len {
        if !bucket_ctx::tag_kv_valid(tags[i].key[..], tags[i].value[..]) {
            return kboot_ddd::err_validation("InvalidTag", "invalid object tag key or value");
        }
        for j in (i + 1)..tags.len {
            if tags[i].key[..] == tags[j].key[..] {
                return kboot_ddd::err_validation("InvalidTag", "Cannot provide multiple Tags with the same key");
            }
        }
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var obj = object_ctx::ObjectAggregate { .. };
    var sl: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, obj, sl);
    if kboot_ddd::is_err(err) || !found || obj.is_delete_marker {
        let _ = kboot_orm::db_rollback(db);
        if kboot_ddd::is_err(err) { return err; }
        return kboot_ddd::err_not_found("NoSuchKey", key);
    }
    let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdel, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sdel, 2, key);
    let _ = kboot_orm::sqlite_bind_text(sdel, 3, obj.version_id[..]);
    let _ = kboot_orm::sqlite_step(sdel);
    kboot_orm::sqlite_finalize(sdel);

    for i in tags.len {
        let si, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO kfs_object_tags (bucket, obj_key, version_id, tag_key, tag_val) VALUES (?, ?, ?, ?, ?)");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
        let _ = kboot_orm::sqlite_bind_text(si, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(si, 2, key);
        let _ = kboot_orm::sqlite_bind_text(si, 3, obj.version_id[..]);
        let _ = kboot_orm::sqlite_bind_text(si, 4, tags[i].key[..]);
        let _ = kboot_orm::sqlite_bind_text(si, 5, tags[i].value[..]);
        let _ = kboot_orm::sqlite_step(si);
        kboot_orm::sqlite_finalize(si);
    }
    return bucket_service::db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutObjectRetention")
fn cmd_put_object_retention(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                            version_id: const u8[:], mode: const u8[:], retain_until_sec: i64,
                            bypass_governance: bool, caller_can_bypass: bool) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, be = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(be) || !bf { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    if !b.object_lock_enabled {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_validation("InvalidRequest", "Bucket is missing ObjectLockConfiguration");
    }
    var obj = object_ctx::ObjectAggregate { .. };
    var sl: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, obj, sl);
    if kboot_ddd::is_err(err) || !found || obj.is_delete_marker {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_not_found("NoSuchKey", key);
    }
    let old_ver = obj.meta.version;
    let werr = object_ctx::worm_update_retention(obj, mode, retain_until_sec, kboot_ddd::now_sec(), bypass_governance, caller_can_bypass);
    if kboot_ddd::is_err(werr) { let _ = kboot_orm::db_rollback(db); return werr; }

    let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET retention_mode = ?, retain_until_sec = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); return eu; }
    let _ = kboot_orm::sqlite_bind_text(su, 1, obj.retention_mode[..]);
    let _ = kboot_orm::sqlite_bind_int(su, 2, obj.retain_until_sec);
    let _ = kboot_orm::sqlite_bind_int(su, 3, obj.meta.version);
    let _ = kboot_orm::sqlite_bind_int(su, 4, obj.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(su, 5, obj.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(su, 6, old_ver);
    let _ = kboot_orm::sqlite_step(su);
    kboot_orm::sqlite_finalize(su);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("concurrent object retention update conflict");
    }
    return bucket_service::db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutObjectLegalHold")
fn cmd_put_object_legal_hold(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                             version_id: const u8[:], legal_hold_on: bool) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, be = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(be) || !bf { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    if !b.object_lock_enabled {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_validation("InvalidRequest", "Bucket is missing ObjectLockConfiguration");
    }
    var obj = object_ctx::ObjectAggregate { .. };
    var sl: i64 = 0;
    let found, err = qry_get_object_meta(db, bucket, key, version_id, obj, sl);
    if kboot_ddd::is_err(err) || !found || obj.is_delete_marker {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_not_found("NoSuchKey", key);
    }
    let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET legal_hold = ?, version = version + 1, updated_at_ms = ? WHERE id = ?");
    if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); return eu; }
    let _ = kboot_orm::sqlite_bind_int(su, 1, if legal_hold_on { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(su, 2, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(su, 3, obj.meta.id[..]);
    let _ = kboot_orm::sqlite_step(su);
    kboot_orm::sqlite_finalize(su);
    return bucket_service::db_commit_or_rollback(db);
}

// ---------------------------------------------------------------------------
// CopyObject (COPY / REPLACE Metadata & Tagging Directives)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandler("CopyObject")
fn cmd_copy_object(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                   crypto: const CryptoConfig&,
                   src_bucket: const u8[:], src_key: const u8[:], src_vid: const u8[:],
                   dst_bucket: const u8[:], dst_key: const u8[:],
                   replace_meta: bool, replace_tags: bool,
                   dst_opts_in: const PutObjectOpts&,
                   src_ssec_key: const u8[:], src_ssec_md5: const u8[:],
                   new_tags: const bucket_service::TagKV[:],
                   corr: const kboot_ddd::CorrelationContext&,
                   out: object_ctx::ObjectAggregate&) -> kboot_ddd::DomainError {
    var src_meta = object_ctx::ObjectAggregate { .. };
    var payload: u8[>..] = [];
    var rm = shard_store::ReadMetrics { .. };
    let gerr = qry_get_object(db, pool, crypto, src_bucket, src_key, src_vid, src_ssec_key, src_ssec_md5, src_meta, payload, rm);
    if kboot_ddd::is_err(gerr) { return gerr; }

    var opts = dst_opts_in;
    if !replace_meta {
        opts.content_type = src_meta.content_type;
        opts.user_meta_json = src_meta.user_meta_json;
    }
    let perr = cmd_put_object(db, pool, crypto, dst_bucket, dst_key, payload[..], opts, corr, out);
    if kboot_ddd::is_err(perr) { return perr; }

    if replace_tags {
        if new_tags.len > 0 {
            let _ = cmd_put_object_tags(db, dst_bucket, dst_key, out.version_id[..], new_tags);
        }
    } else {
        var src_tags: bucket_service::TagKV[>..] = [];
        let terr = qry_get_object_tags(db, src_bucket, src_key, src_meta.version_id[..], src_tags);
        if !kboot_ddd::is_err(terr) && src_tags.len > 0 {
            let _ = cmd_put_object_tags(db, dst_bucket, dst_key, out.version_id[..], src_tags[..]);
        }
    }
    return kboot_ddd::ok_err();
}
