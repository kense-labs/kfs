// Application Layer: Multipart Upload CQRS Handlers
// Atomic CAS transitions (Active -> Completed | Aborted) anchored in MultipartUploadLifecycle.tla.

namespace multipart_service;

import std;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.multipart_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.sse_cipher;
import src.infrastructure.shard_store;
import src.infrastructure.schema;
import src.application.bucket_service;
import src.application.object_service;

struct PartRowFull {
    part: multipart_ctx::MultipartPart = multipart_ctx::MultipartPart { .. },
    stored_len: i64 = 0,
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
}

struct MpuExt {
    checksum_algo: u8[..15] = "",
    retention_mode: u8[..15] = "",
    retain_until_sec: i64 = 0,
    legal_hold: bool = false,
}

fn cmd_save_mpu_ext(db: const kboot_orm::Db&, upload_id: const u8[:], ext: const MpuExt&) {
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_mpu_ext (upload_id, checksum_algo, retention_mode, retain_until_sec, legal_hold) VALUES (?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_text(st, 2, ext.checksum_algo[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, ext.retention_mode[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 4, ext.retain_until_sec);
    let _ = kboot_orm::sqlite_bind_int(st, 5, if ext.legal_hold { 1 } else { 0 });
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
}

fn qry_get_mpu_ext(db: const kboot_orm::Db&, upload_id: const u8[:], out: MpuExt&) {
    out = MpuExt { .. };
    let st, err = kboot_orm::db_prepare(db,
        "SELECT checksum_algo, retention_mode, retain_until_sec, legal_hold FROM kfs_mpu_ext WHERE upload_id = ?");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, upload_id);
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var ca: u8[>..] = []; bucket_service::col_str(st, 0, ca); out.checksum_algo = kboot_ddd::clip(ca[..], 15);
        var rm: u8[>..] = []; bucket_service::col_str(st, 1, rm); out.retention_mode = kboot_ddd::clip(rm[..], 15);
        out.retain_until_sec = kboot_orm::sqlite_col_int(st, 2);
        out.legal_hold = kboot_orm::sqlite_col_int(st, 3) != 0;
    }
    kboot_orm::sqlite_finalize(st);
}

fn cmd_save_part_checksum(db: const kboot_orm::Db&, upload_id: const u8[:], part_number: i64,
                          algo: const u8[:], val_b64: const u8[:]) {
    if algo.len == 0 || val_b64.len == 0 { return; }
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_part_checksums (upload_id, part_number, algo, value_b64) VALUES (?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, part_number);
    let _ = kboot_orm::sqlite_bind_text(st, 3, algo);
    let _ = kboot_orm::sqlite_bind_text(st, 4, val_b64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
}

fn qry_get_part_checksum(db: const kboot_orm::Db&, upload_id: const u8[:], part_number: i64,
                         algo_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    algo_out.clear(); val_out.clear();
    let st, err = kboot_orm::db_prepare(db,
        "SELECT algo, value_b64 FROM kfs_part_checksums WHERE upload_id = ? AND part_number = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, part_number);
    var ok = false;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        bucket_service::col_str(st, 0, algo_out);
        bucket_service::col_str(st, 1, val_out);
        ok = algo_out.len > 0 && val_out.len > 0;
    }
    kboot_orm::sqlite_finalize(st);
    return ok;
}

fn read_upload_row(stmt: u64) -> multipart_ctx::MultipartUploadAggregate {
    var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
    var uid: u8[>..] = []; bucket_service::col_str(stmt, 1, uid);
    var bkt: u8[>..] = []; bucket_service::col_str(stmt, 2, bkt);
    var key: u8[>..] = []; bucket_service::col_str(stmt, 3, key);
    var ct: u8[>..] = []; bucket_service::col_str(stmt, 4, ct);
    var um: u8[>..] = []; bucket_service::col_str(stmt, 5, um);
    var sse_m: u8[>..] = []; bucket_service::col_str(stmt, 6, sse_m);
    var sse_k: u8[>..] = []; bucket_service::col_str(stmt, 7, sse_k);
    var ssec: u8[>..] = []; bucket_service::col_str(stmt, 8, ssec);
    var st: u8[>..] = []; bucket_service::col_str(stmt, 9, st);
    let ver = kboot_orm::sqlite_col_int(stmt, 10);
    let c_at = kboot_orm::sqlite_col_int(stmt, 11);
    let u_at = kboot_orm::sqlite_col_int(stmt, 12);
    return multipart_ctx::MultipartUploadAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        upload_id: kboot_ddd::clip(uid[..], 63),
        bucket: kboot_ddd::clip(bkt[..], 63),
        key: kboot_ddd::clip(key[..], 511),
        content_type: kboot_ddd::clip(ct[..], 127),
        user_meta_json: kboot_ddd::clip(um[..], 2047),
        sse_mode: kboot_ddd::clip(sse_m[..], 15),
        sse_key_id: kboot_ddd::clip(sse_k[..], 127),
        ssec_key_md5: kboot_ddd::clip(ssec[..], 32),
        status: kboot_ddd::clip(st[..], 15),
    };
}

let MPU_COLS: const u8[:] = "id, upload_id, bucket, obj_key, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, status, version, created_at_ms, updated_at_ms";

@kboot_ddd::QueryHandler("GetMultipartUpload")
fn qry_get_upload(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                  upload_id: const u8[:], out: multipart_ctx::MultipartUploadAggregate&) -> bool, kboot_ddd::DomainError {
    var sql: u8[>..] = [];
    format(sql, "SELECT ", MPU_COLS, " FROM kfs_multipart_uploads WHERE upload_id = ? AND bucket = ? AND obj_key = ?");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, key);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = read_upload_row(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListMultipartUploads")
fn qry_list_uploads(db: const kboot_orm::Db&, bucket: const u8[:], prefix: const u8[:],
                    out: multipart_ctx::MultipartUploadAggregate[>..]&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, be = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(be) { return be; }
    if !bf { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    var sql: u8[>..] = [];
    format(sql, "SELECT ", MPU_COLS, " FROM kfs_multipart_uploads WHERE bucket = ? AND status = 'Active' ORDER BY obj_key ASC, created_at_ms ASC");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let row = read_upload_row(stmt);
        if prefix.len > 0 && !starts_with(row.key[..], prefix) { continue; }
        out.push(row);
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_list_parts_full(db: const kboot_orm::Db&, upload_id: const u8[:],
                       out: PartRowFull[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT part_number, content_id, size_bytes, stored_len, etag, erasure_k, erasure_m, shard_size, created_at_ms FROM kfs_multipart_parts WHERE upload_id = ? ORDER BY part_number ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, upload_id);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let pnum = kboot_orm::sqlite_col_int(stmt, 0);
        var cid: u8[>..] = []; bucket_service::col_str(stmt, 1, cid);
        let sz = kboot_orm::sqlite_col_int(stmt, 2);
        let slen = kboot_orm::sqlite_col_int(stmt, 3);
        var et: u8[>..] = []; bucket_service::col_str(stmt, 4, et);
        let ek = kboot_orm::sqlite_col_int(stmt, 5);
        let em = kboot_orm::sqlite_col_int(stmt, 6);
        let ss = kboot_orm::sqlite_col_int(stmt, 7);
        let cat = kboot_orm::sqlite_col_int(stmt, 8);
        out.push(PartRowFull {
            part: multipart_ctx::MultipartPart {
                upload_id: kboot_ddd::clip(upload_id, 63),
                part_number: pnum,
                content_id: kboot_ddd::clip(cid[..], 63),
                size_bytes: sz,
                etag: kboot_ddd::clip(et[..], 63),
                created_at_ms: cat,
            },
            stored_len: slen,
            erasure_k: ek,
            erasure_m: em,
            shard_size: ss,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListParts")
fn qry_list_parts(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                  upload_id: const u8[:], out: multipart_ctx::MultipartPart[>..]&) -> kboot_ddd::DomainError {
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    let found, err = qry_get_upload(db, bucket, key, upload_id, up);
    if kboot_ddd::is_err(err) { return err; }
    if !found || up.status[..] != "Active" {
        return kboot_ddd::err_not_found("NoSuchUpload", upload_id);
    }
    var full: PartRowFull[>..] = [];
    let perr = qry_list_parts_full(db, upload_id, full);
    if kboot_ddd::is_err(perr) { return perr; }
    for i in full.len { out.push(full[i].part); }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateMultipartUpload")
fn cmd_create_upload(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                     content_type: const u8[:], user_meta_json: const u8[:],
                     sse_mode: const u8[:], sse_key_id: const u8[:], ssec_key_md5: const u8[:],
                     corr: const kboot_ddd::CorrelationContext&,
                     out: multipart_ctx::MultipartUploadAggregate&) -> kboot_ddd::DomainError {
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, be = bucket_service::qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(be) { return be; }
    if !bf { return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    var events = kboot_ddd::EventCollector { .. };
    let agg, derr = multipart_ctx::multipart_create(bucket, key, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let stmt, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_multipart_uploads (id, upload_id, bucket, obj_key, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, status, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', 1, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, agg.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, agg.upload_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, agg.bucket[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, agg.key[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, agg.content_type[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, agg.user_meta_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, agg.sse_mode[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, agg.sse_key_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, agg.ssec_key_md5[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, agg.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, agg.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_infra("mpu_create", "failed inserting multipart upload");
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = bucket_service::commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) { return ec; }
    out = agg;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("UploadPart")
fn cmd_upload_part_ex(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                      crypto: const object_service::CryptoConfig&,
                      bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                      part_number: i64, payload: const u8[:],
                      content_md5_b64: const u8[:],
                      ssec_raw_key: const u8[:], ssec_key_md5: const u8[:],
                      etag_out: u8[>..]&) -> kboot_ddd::DomainError {
    if !multipart_ctx::part_number_valid(part_number) {
        return kboot_ddd::err_validation("InvalidArgument", "partNumber must be between 1 and 10000");
    }
    var md5_h: u8[>..] = [];
    crypto_hash::md5_hex(payload, md5_h);
    if content_md5_b64.len > 0 {
        var calc_b64: u8[>..] = [];
        crypto_hash::md5_b64(payload, calc_b64);
        if !kboot_auth::ct_eq(trim(content_md5_b64), calc_b64[..]) {
            return kboot_ddd::err_validation("BadDigest", "Content-MD5 mismatch on UploadPart");
        }
    }

    // Look up active upload upfront so SSE-C / SSE-KMS parts are encrypted BEFORE hitting disk!
    var pre_up = multipart_ctx::MultipartUploadAggregate { .. };
    let pre_f, pre_e = qry_get_upload(db, bucket, key, upload_id, pre_up);
    if kboot_ddd::is_err(pre_e) { return pre_e; }
    if !pre_f { return kboot_ddd::err_not_found("NoSuchUpload", upload_id); }
    let pre_a = multipart_ctx::multipart_assert_active(pre_up);
    if kboot_ddd::is_err(pre_a) { return pre_a; }

    var to_store: u8[>..] = [];
    if pre_up.sse_mode[..] == "SSE-C" {
        if ssec_raw_key.len != 32 || !kboot_auth::ct_eq(ssec_key_md5, pre_up.ssec_key_md5[..]) {
            return kboot_ddd::err_validation("InvalidArgument", "SSE-C encryption key does not match multipart upload");
        }
        let eerr = sse_cipher::encrypt_sse_c(ssec_raw_key, payload, to_store);
        if kboot_ddd::is_err(eerr) { return eerr; }
    } else if pre_up.sse_mode[..] == "aws:kms" {
        let kname = if pre_up.sse_key_id.len > 0 { pre_up.sse_key_id[..] } else { crypto.kms_key_name[..] };
        var dek: u8[32] = [0; 32];
        if !sse_cipher::generate_dek(dek) {
            return kboot_ddd::err_infra("rng_failed", "OS CSPRNG failed generating SSE-KMS part DEK");
        }
        var wrapped: u8[>..] = [];
        let werr = object_service::kms_wrap_for_cfg(crypto, kname, dek[..], wrapped);
        if kboot_ddd::is_err(werr) { return werr; }
        let eerr = sse_cipher::encrypt_sse_kms(dek[..], wrapped[..], payload, to_store);
        if kboot_ddd::is_err(eerr) { return eerr; }
    } else {
        if ssec_raw_key.len > 0 {
            return kboot_ddd::err_validation("InvalidArgument", "SSE-C headers provided for non-SSE-C multipart upload");
        }
        to_store.append(payload);
    }

    var cid: u8[>..] = [];
    kboot_ddd::uuid_v4(cid);
    let slen, _, serr = shard_store::put_content(pool, cid[..], to_store[..]);
    if kboot_ddd::is_err(serr) { return serr; }
    let total_sh = pool.erasure.data_shards + pool.erasure.parity_shards;

    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) {
        shard_store::delete_content(pool, cid[..], total_sh);
        return eb;
    }

    // Verify upload is STILL Active inside transaction (anchored in MultipartUploadLifecycle.tla: `NoOrphanStagingAfterTerminal`)
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    let found, qerr = qry_get_upload(db, bucket, key, upload_id, up);
    if kboot_ddd::is_err(qerr) || !found {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(pool, cid[..], total_sh);
        return kboot_ddd::err_not_found("NoSuchUpload", upload_id);
    }
    let aerr = multipart_ctx::multipart_assert_active(up);
    if kboot_ddd::is_err(aerr) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(pool, cid[..], total_sh);
        return aerr;
    }

    // Check if replacing an existing part_number so we can GC its old shards post-commit
    var old_cid: u8[>..] = [];
    var old_sh: i64 = 0;
    let sold, _ = kboot_orm::db_prepare(db, "SELECT content_id, erasure_k + erasure_m FROM kfs_multipart_parts WHERE upload_id = ? AND part_number = ?");
    let _ = kboot_orm::sqlite_bind_text(sold, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_int(sold, 2, part_number);
    if kboot_orm::sqlite_step(sold) == kboot_orm::SQLITE_ROW {
        bucket_service::col_str(sold, 0, old_cid);
        old_sh = kboot_orm::sqlite_col_int(sold, 1);
    }
    kboot_orm::sqlite_finalize(sold);

    let sins, perr = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_multipart_parts (upload_id, part_number, content_id, size_bytes, stored_len, etag, erasure_k, erasure_m, shard_size, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(pool, cid[..], total_sh);
        return perr;
    }
    let _ = kboot_orm::sqlite_bind_text(sins, 1, upload_id);
    let _ = kboot_orm::sqlite_bind_int(sins, 2, part_number);
    let _ = kboot_orm::sqlite_bind_text(sins, 3, cid[..]);
    let _ = kboot_orm::sqlite_bind_int(sins, 4, payload.len);
    let _ = kboot_orm::sqlite_bind_int(sins, 5, to_store.len);
    let _ = kboot_orm::sqlite_bind_text(sins, 6, md5_h[..]);
    let _ = kboot_orm::sqlite_bind_int(sins, 7, pool.erasure.data_shards);
    let _ = kboot_orm::sqlite_bind_int(sins, 8, pool.erasure.parity_shards);
    let _ = kboot_orm::sqlite_bind_int(sins, 9, slen);
    let _ = kboot_orm::sqlite_bind_int(sins, 10, kboot_ddd::now_ms());
    let rc_ins = kboot_orm::sqlite_step(sins);
    kboot_orm::sqlite_finalize(sins);
    if rc_ins != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        shard_store::delete_content(pool, cid[..], total_sh);
        return kboot_ddd::err_infra("db_insert", "failed persisting multipart part metadata");
    }

    let ec = bucket_service::db_commit_or_rollback(db);
    if kboot_ddd::is_err(ec) {
        shard_store::delete_content(pool, cid[..], total_sh);
        return ec;
    }
    if old_cid.len > 0 {
        shard_store::delete_content(pool, old_cid[..], old_sh);
    }
    etag_out.clear();
    etag_out.append(md5_h[..]);
    return kboot_ddd::ok_err();
}

fn cmd_upload_part(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                   bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                   part_number: i64, payload: const u8[:],
                   content_md5_b64: const u8[:],
                   etag_out: u8[>..]&) -> kboot_ddd::DomainError {
    let dummy_crypto = object_service::CryptoConfig { .. };
    return cmd_upload_part_ex(db, pool, dummy_crypto, bucket, key, upload_id, part_number, payload, content_md5_b64, "", "", etag_out);
}

// Strict AWS S3 x-amz-copy-source-range parser: MUST be `bytes=first-last` with 0 <= first <= last < total_size.
fn parse_copy_source_range(header: const u8[:], total_size: i64, start_out: i64&, end_out: i64&) -> bool {
    let h = trim(header);
    if !starts_with(h, "bytes=") { return false; }
    let spec = trim(h[6..]);
    if spec.len == 0 || find(spec, ",") >= 0 { return false; }
    let dash = find(spec, "-");
    if dash <= 0 || dash + 1 >= spec.len { return false; }
    let left = spec[..dash];
    let right = spec[dash + 1..];
    let s, ok1 = parse_int(left, 10);
    let e, ok2 = parse_int(right, 10);
    if !ok1 || !ok2 || s < 0 || e < s || e >= total_size { return false; }
    start_out = s;
    end_out = e;
    return true;
}

@kboot_ddd::CommandHandler("UploadPartCopy")
fn cmd_upload_part_copy_ex(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                           crypto: const object_service::CryptoConfig&,
                           dst_bucket: const u8[:], dst_key: const u8[:], upload_id: const u8[:],
                           part_number: i64,
                           src_bucket: const u8[:], src_key: const u8[:], src_vid: const u8[:],
                           copy_range: const u8[:],
                           src_ssec_key: const u8[:], src_ssec_md5: const u8[:],
                           dst_ssec_key: const u8[:], dst_ssec_md5: const u8[:],
                           etag_out: u8[>..]&) -> kboot_ddd::DomainError {
    var src_meta = object_ctx::ObjectAggregate { .. };
    var src_data: u8[>..] = [];
    var rm = shard_store::ReadMetrics { .. };
    let gerr = object_service::qry_get_object(db, pool, crypto, src_bucket, src_key, src_vid, src_ssec_key, src_ssec_md5, src_meta, src_data, rm);
    if kboot_ddd::is_err(gerr) { return gerr; }

    var slice_data: u8[>..] = [];
    if copy_range.len > 0 {
        var rs: i64 = 0; var re: i64 = 0;
        if !parse_copy_source_range(copy_range, src_data.len, rs, re) {
            return kboot_ddd::err_validation("InvalidArgument", "The x-amz-copy-source-range value must be of the form bytes=first-last where first and last are the zero-based offsets of the first and last bytes to copy");
        }
        slice_data.append(src_data[rs..re + 1]);
    } else {
        slice_data.append(src_data[..]);
    }
    return cmd_upload_part_ex(db, pool, crypto, dst_bucket, dst_key, upload_id, part_number, slice_data[..], "", dst_ssec_key, dst_ssec_md5, etag_out);
}

fn cmd_upload_part_copy(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                        crypto: const object_service::CryptoConfig&,
                        dst_bucket: const u8[:], dst_key: const u8[:], upload_id: const u8[:],
                        part_number: i64,
                        src_bucket: const u8[:], src_key: const u8[:], src_vid: const u8[:],
                        copy_range: const u8[:],
                        etag_out: u8[>..]&) -> kboot_ddd::DomainError {
    return cmd_upload_part_copy_ex(db, pool, crypto, dst_bucket, dst_key, upload_id, part_number, src_bucket, src_key, src_vid, copy_range, "", "", "", "", etag_out);
}

// CompleteMultipartUpload:
//  1. Validate requested parts against staged parts (ascending order + ETag match)
//  2. Assemble payload & compute S3 composite ETag (`<md5-of-concatenated-part-md5-bytes>-<N>`)
//  3. Atomically transition upload Active -> Completed via CAS (`WHERE status='Active' AND version=?`)
//  4. Commit final RS-erasure-coded object via `object_service::cmd_put_object`
//  5. Clean up staging part rows & shard files
@kboot_ddd::CommandHandler("CompleteMultipartUpload")
fn cmd_complete_upload_ex(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                          crypto: const object_service::CryptoConfig&,
                          bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                          requested_parts: const multipart_ctx::CompletedPartSpec[:],
                          ssec_raw_key: const u8[:],
                          if_none_match: const u8[:], if_match: const u8[:],
                          req_checksum_sha256: const u8[:],
                          enforce_min_part_size: bool,
                          corr: const kboot_ddd::CorrelationContext&,
                          out: object_ctx::ObjectAggregate&,
                          final_ck_algo_out: u8[>..]&, final_ck_val_out: u8[>..]&) -> kboot_ddd::DomainError {
    final_ck_algo_out.clear();
    final_ck_val_out.clear();
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    let found, qerr = qry_get_upload(db, bucket, key, upload_id, up);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("NoSuchUpload", upload_id); }
    let aerr = multipart_ctx::multipart_assert_active(up);
    if kboot_ddd::is_err(aerr) { return aerr; }

    var full_parts: PartRowFull[>..] = [];
    let lerr = qry_list_parts_full(db, upload_id, full_parts);
    if kboot_ddd::is_err(lerr) { return lerr; }

    var uploaded_meta: multipart_ctx::MultipartPart[>..] = [];
    for i in full_parts.len { uploaded_meta.push(full_parts[i].part); }
    let verr = multipart_ctx::validate_complete_parts(requested_parts, uploaded_meta[..]);
    if kboot_ddd::is_err(verr) { return verr; }
    if enforce_min_part_size {
        let mserr = multipart_ctx::validate_complete_part_min_sizes(requested_parts, uploaded_meta[..], 5242880);
        if kboot_ddd::is_err(mserr) { return mserr; }
    }

    var mext = MpuExt { .. };
    qry_get_mpu_ext(db, upload_id, mext);

    // Compute total size, S3 composite ETag, and optional composite SHA256 checksum
    var total_size: i64 = 0;
    var md5_concat: u8[>..] = [];
    var sha_concat: u8[>..] = [];
    var part_ck_vals: u8[..63][>..] = [];
    var sel_indices: i64[>..] = [];
    let want_sha256_ck = mext.checksum_algo[..] == "SHA256";
    for i in requested_parts.len {
        let pnum = requested_parts[i].part_number;
        for j in full_parts.len {
            if full_parts[j].part.part_number == pnum {
                total_size += full_parts[j].part.size_bytes;
                var raw_md5: u8[>..] = [];
                let _ = kboot_auth::hex_decode(full_parts[j].part.etag[..], raw_md5);
                md5_concat.append(raw_md5[..]);
                sel_indices.push(j);
                if want_sha256_ck {
                    var pa: u8[>..] = []; var pv: u8[>..] = [];
                    if !qry_get_part_checksum(db, upload_id, pnum, pa, pv) {
                        return kboot_ddd::err_validation("BadDigest", "Missing stored SHA256 checksum for uploaded part");
                    }
                    let req_pv = trim(requested_parts[i].checksum_sha256[..]);
                    if req_pv.len > 0 && !kboot_auth::ct_eq(req_pv, pv[..]) {
                        return kboot_ddd::err_validation("BadDigest", "Part ChecksumSHA256 mismatch in CompleteMultipartUpload");
                    }
                    if req_pv.len == 0 && trim(req_checksum_sha256).len > 0 {
                        return kboot_ddd::err_validation("BadDigest", "Part ChecksumSHA256 missing in CompleteMultipartUpload");
                    }
                    var raw_sha: u8[>..] = [];
                    if !base64::decode(raw_sha, pv[..]) || raw_sha.len != 32 {
                        return kboot_ddd::err_validation("BadDigest", "Malformed SHA256 part checksum");
                    }
                    sha_concat.append(raw_sha[..]);
                    part_ck_vals.push(kboot_ddd::clip(pv[..], 63));
                }
                break;
            }
        }
    }

    if want_sha256_ck {
        let comp_raw = kboot_auth::sha256(sha_concat[..]);
        var comp_b64: u8[>..] = [];
        base64::encode(comp_b64, comp_raw[..]);
        format(comp_b64, "-", requested_parts.len);
        let req_ck = trim(req_checksum_sha256);
        if req_ck.len > 0 && !kboot_auth::ct_eq(req_ck, comp_b64[..]) {
            return kboot_ddd::err_validation("BadDigest", "CompleteMultipartUpload composite ChecksumSHA256 mismatch");
        }
        final_ck_algo_out.append("SHA256");
        final_ck_val_out.append(comp_b64[..]);
    }

    var comp_etag: u8[>..] = [];
    crypto_hash::md5_hex(md5_concat[..], comp_etag);
    format(comp_etag, "-", requested_parts.len);

    // Unified Zero-Concatenation Composite Multipart Commit for ALL multipart uploads:
    // Keeps each uploaded part as its own immutable RS(k+m) stripe in `kfs_object_parts`,
    // supporting GetObjectAttributes, ?partNumber=N, Range streaming, SSE-S3/SSE-C/SSE-KMS, and Object Lock!
    if true {
        let is_ssec = up.sse_mode[..] == "SSE-C";
        let is_kms = up.sse_mode[..] == "aws:kms";
        let want_sse_s3 = !is_ssec && !is_kms && ((up.sse_mode[..] == "AES256") ||
            (up.sse_mode[..] == "NONE" && crypto.default_sse_s3 && crypto.master_key.len >= 16));
        let eff_sse: const u8[:] = if is_ssec { "SSE-C" }
            else if is_kms { "aws:kms" }
            else if want_sse_s3 { "AES256" }
            else { "NONE" };
        let eff_kid: const u8[:] = if is_kms {
                if up.sse_key_id.len > 0 { up.sse_key_id[..] } else { crypto.kms_key_name[..] }
            } else if want_sse_s3 { crypto.key_id[..] }
            else { "" };
        let eff_ssec_md5: const u8[:] = if is_ssec { up.ssec_key_md5[..] } else { "" };

        // Prepare final part metadata (encrypting part-by-part in O(1 part) RAM if SSE-S3 is active)
        var final_parts: object_service::ObjectPartMeta[>..] = [];
        var newly_created_cids: object_service::ObjectPartMeta[>..] = [];
        var total_stored_len: i64 = 0;
        if want_sse_s3 {
            var pbuf: u8[>..] = [];
            var enc_buf: u8[>..] = [];
            var rm = shard_store::ReadMetrics { .. };
            for si in sel_indices.len {
                let fp = full_parts[sel_indices[si]];
                pbuf.clear(); enc_buf.clear();
                let rerr = shard_store::get_content(pool, fp.part.content_id[..], fp.stored_len, fp.erasure_k, fp.erasure_m, fp.shard_size, true, pbuf, rm);
                if kboot_ddd::is_err(rerr) {
                    for ci in newly_created_cids.len {
                        shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                    }
                    return rerr;
                }
                let eerr = sse_cipher::encrypt_sse_s3(crypto.master_key[..], crypto.key_id[..], pbuf[..], enc_buf);
                if kboot_ddd::is_err(eerr) {
                    for ci in newly_created_cids.len {
                        shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                    }
                    return eerr;
                }
                var ecid: u8[>..] = []; kboot_ddd::uuid_v4(ecid);
                let eslen, _, werr = shard_store::put_content(pool, ecid[..], enc_buf[..]);
                if kboot_ddd::is_err(werr) {
                    for ci in newly_created_cids.len {
                        shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                    }
                    return werr;
                }
                let pm = object_service::ObjectPartMeta {
                    part_number: si + 1,
                    content_id: kboot_ddd::clip(ecid[..], 63),
                    size_bytes: fp.part.size_bytes,
                    stored_len: enc_buf.len,
                    erasure_k: pool.erasure.data_shards,
                    erasure_m: pool.erasure.parity_shards,
                    shard_size: eslen,
                    sse_mode: "AES256",
                    sse_key_id: kboot_ddd::clip(eff_kid, 127),
                };
                final_parts.push(pm);
                newly_created_cids.push(pm);
                total_stored_len += enc_buf.len;
            }
        } else {
            for si in sel_indices.len {
                let fp = full_parts[sel_indices[si]];
                final_parts.push(object_service::ObjectPartMeta {
                    part_number: si + 1,
                    content_id: fp.part.content_id,
                    size_bytes: fp.part.size_bytes,
                    stored_len: fp.stored_len,
                    erasure_k: fp.erasure_k,
                    erasure_m: fp.erasure_m,
                    shard_size: fp.shard_size,
                    sse_mode: kboot_ddd::clip(eff_sse, 15),
                    sse_key_id: kboot_ddd::clip(eff_kid, 127),
                });
                total_stored_len += fp.stored_len;
            }
        }

        let old_ver = up.meta.version;
        var events = kboot_ddd::EventCollector { .. };
        let merr = multipart_ctx::multipart_mark_completed(up, comp_etag[..], events, corr);
        if kboot_ddd::is_err(merr) {
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return merr;
        }

        var uow = kboot_ddd::UnitOfWork { .. };
        let _ = kboot_ddd::uow_begin(uow);
        let eb = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(eb) {
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return eb;
        }

        // Reload staging parts inside transaction so no concurrent UploadPart leaks shards
        var tx_parts: PartRowFull[>..] = [];
        let _ = qry_list_parts_full(db, upload_id, tx_parts);

        var b = bucket_ctx::BucketAggregate { .. };
        let bf, be = bucket_service::qry_get_bucket(db, bucket, b);
        if kboot_ddd::is_err(be) || !bf {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return kboot_ddd::err_not_found("NoSuchBucket", bucket);
        }

        let use_v = b.versioning[..] == "Enabled";
        // Conditional Write preconditions (If-None-Match / If-Match) on CompleteMultipartUpload
        if if_none_match.len > 0 || if_match.len > 0 {
            var cur_obj = object_ctx::ObjectAggregate { .. };
            var cur_sl: i64 = 0;
            let has_cur, _ = object_service::qry_get_object_meta(db, bucket, key, "", cur_obj, cur_sl);
            let exists_live = has_cur && !cur_obj.is_delete_marker;
            let crc = object_ctx::eval_conditional_write(if_none_match, if_match, exists_live, cur_obj.etag[..]);
            if crc != 0 {
                let _ = kboot_orm::db_rollback(db);
                for ci in newly_created_cids.len {
                    shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                }
                if crc == 501 { return kboot_ddd::err_validation("NotImplemented", "If-None-Match only supports '*'"); }
                if crc == 404 { return kboot_ddd::err_not_found("NoSuchKey", key); }
                return kboot_ddd::err_conflict("PreconditionFailed", "At least one of the preconditions you specified did not hold");
            }
        }
        var old_null = object_ctx::ObjectAggregate { .. };
        var old_null_sl: i64 = 0;
        var has_old_null = false;
        var old_mp_parts: object_service::ObjectPartMeta[>..] = [];
        var old_pool_id: u8[>..] = [];
        var delta_bytes: i64 = total_size;
        var delta_count: i64 = 1;
        if !use_v {
            let fn_ok, _ = object_service::qry_get_object_meta(db, bucket, key, "null", old_null, old_null_sl);
            if fn_ok {
                has_old_null = true;
                if !old_null.is_delete_marker {
                    delta_bytes = total_size - old_null.size_bytes;
                    delta_count = 0;
                    var dt1: u8[>..] = []; var dt2: u8[>..] = []; var dc = false; var dk: u8[>..] = [];
                    object_service::qry_object_ext(db, bucket, key, "null", old_pool_id, dt1, dt2, dc, dk);
                    if starts_with(old_null.content_id[..], "mp:") {
                        let _ = object_service::qry_object_parts(db, bucket, key, "null", old_mp_parts);
                    }
                }
            }
        }
        let qspec = bucket_ctx::spec_quota_allows(b, delta_bytes);
        if !qspec.satisfied {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return kboot_ddd::err_invariant("BucketQuotaExceeded", qspec.reason[..]);
        }

        let su, eu = kboot_orm::db_prepare(db,
            "UPDATE kfs_multipart_uploads SET status = 'Completed', version = ?, updated_at_ms = ? WHERE upload_id = ? AND status = 'Active' AND version = ?");
        if kboot_ddd::is_err(eu) {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return eu;
        }
        let _ = kboot_orm::sqlite_bind_int(su, 1, up.meta.version);
        let _ = kboot_orm::sqlite_bind_int(su, 2, up.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(su, 3, upload_id);
        let _ = kboot_orm::sqlite_bind_int(su, 4, old_ver);
        let _ = kboot_orm::sqlite_step(su);
        kboot_orm::sqlite_finalize(su);
        if kboot_orm::sqlite_changes(db.handle) == 0 {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return kboot_ddd::err_not_found("NoSuchUpload", "multipart upload already completed or aborted concurrently");
        }

        let now_m = kboot_ddd::now_ms();
        var vid: u8[>..] = [];
        if use_v { kboot_ddd::uuid_v4(vid); } else { vid.append("null"); }
        if has_old_null {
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
        // Always demote any existing is_latest = 1 row (handles both Enabled AND Suspended buckets cleanly!)
        let sdm, _ = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, version = version + 1, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
        let _ = kboot_orm::sqlite_bind_int(sdm, 1, now_m);
        let _ = kboot_orm::sqlite_bind_text(sdm, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(sdm, 3, key);
        let _ = kboot_orm::sqlite_step(sdm);
        kboot_orm::sqlite_finalize(sdm);

        // Apply explicit MPU Object Lock WORM retention/legal-hold or bucket default retention
        var eff_rmode: u8[..15] = mext.retention_mode;
        var eff_runtil: i64 = mext.retain_until_sec;
        let eff_lhold: bool = mext.legal_hold;
        if (eff_rmode.len > 0 || eff_lhold) && !b.object_lock_enabled {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return kboot_ddd::err_validation("InvalidRequest", "Bucket is missing ObjectLockConfiguration");
        }
        if b.object_lock_enabled && eff_rmode.len == 0 && b.default_retention_mode.len > 0 && b.default_retention_days > 0 {
            eff_rmode = b.default_retention_mode;
            eff_runtil = kboot_ddd::now_sec() + b.default_retention_days * 86400;
        }

        let seq, seq_e = schema::next_seq(db);
        if kboot_ddd::is_err(seq_e) {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return seq_e;
        }
        let meta = kboot_ddd::aggregate_create("obj");
        var mp_cid: u8[>..] = [];
        format(mp_cid, "mp:", upload_id);

        let so, eo = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 1, ?, ?)");
        if kboot_ddd::is_err(eo) {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return eo;
        }
        let _ = kboot_orm::sqlite_bind_text(so, 1, meta.id[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(so, 3, key);
        let _ = kboot_orm::sqlite_bind_text(so, 4, vid[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 5, mp_cid[..]);
        let _ = kboot_orm::sqlite_bind_int(so, 6, total_size);
        let _ = kboot_orm::sqlite_bind_int(so, 7, total_stored_len);
        let _ = kboot_orm::sqlite_bind_text(so, 8, comp_etag[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 9, up.content_type[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 10, up.user_meta_json[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 11, eff_sse);
        let _ = kboot_orm::sqlite_bind_text(so, 12, eff_kid);
        let _ = kboot_orm::sqlite_bind_text(so, 13, eff_ssec_md5);
        let _ = kboot_orm::sqlite_bind_int(so, 14, pool.erasure.data_shards);
        let _ = kboot_orm::sqlite_bind_int(so, 15, pool.erasure.parity_shards);
        let _ = kboot_orm::sqlite_bind_text(so, 16, eff_rmode[..]);
        let _ = kboot_orm::sqlite_bind_int(so, 17, eff_runtil);
        let _ = kboot_orm::sqlite_bind_int(so, 18, if eff_lhold { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(so, 19, seq);
        let _ = kboot_orm::sqlite_bind_int(so, 20, meta.created_at_ms);
        let _ = kboot_orm::sqlite_bind_int(so, 21, meta.updated_at_ms);
        let rc_so = kboot_orm::sqlite_step(so);
        kboot_orm::sqlite_finalize(so);
        if rc_so != kboot_orm::SQLITE_DONE {
            let _ = kboot_orm::db_rollback(db);
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return kboot_ddd::err_infra("db_insert", "failed inserting composite multipart object");
        }

        for si in final_parts.len {
            let fp = final_parts[si];
            let sp, esp = kboot_orm::db_prepare(db,
                "INSERT INTO kfs_object_parts (bucket, obj_key, version_id, part_number, content_id, size_bytes, stored_len, erasure_k, erasure_m, shard_size, sse_mode, sse_key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
            if kboot_ddd::is_err(esp) {
                let _ = kboot_orm::db_rollback(db);
                for ci in newly_created_cids.len {
                    shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                }
                return esp;
            }
            let _ = kboot_orm::sqlite_bind_text(sp, 1, bucket);
            let _ = kboot_orm::sqlite_bind_text(sp, 2, key);
            let _ = kboot_orm::sqlite_bind_text(sp, 3, vid[..]);
            let _ = kboot_orm::sqlite_bind_int(sp, 4, fp.part_number);
            let _ = kboot_orm::sqlite_bind_text(sp, 5, fp.content_id[..]);
            let _ = kboot_orm::sqlite_bind_int(sp, 6, fp.size_bytes);
            let _ = kboot_orm::sqlite_bind_int(sp, 7, fp.stored_len);
            let _ = kboot_orm::sqlite_bind_int(sp, 8, fp.erasure_k);
            let _ = kboot_orm::sqlite_bind_int(sp, 9, fp.erasure_m);
            let _ = kboot_orm::sqlite_bind_int(sp, 10, fp.shard_size);
            let _ = kboot_orm::sqlite_bind_text(sp, 11, fp.sse_mode[..]);
            let _ = kboot_orm::sqlite_bind_text(sp, 12, fp.sse_key_id[..]);
            let rc_sp = kboot_orm::sqlite_step(sp);
            kboot_orm::sqlite_finalize(sp);
            if rc_sp != kboot_orm::SQLITE_DONE {
                let _ = kboot_orm::db_rollback(db);
                for ci in newly_created_cids.len {
                    shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
                }
                return kboot_ddd::err_infra("db_insert", "failed inserting composite part row");
            }
        }

        let sbq, esbq = kboot_orm::db_prepare(db,
            "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes + ?), object_count = MAX(0, object_count + ?), version = version + 1, updated_at_ms = ? WHERE name = ?");
        if !kboot_ddd::is_err(esbq) {
            let _ = kboot_orm::sqlite_bind_int(sbq, 1, delta_bytes);
            let _ = kboot_orm::sqlite_bind_int(sbq, 2, delta_count);
            let _ = kboot_orm::sqlite_bind_int(sbq, 3, meta.updated_at_ms);
            let _ = kboot_orm::sqlite_bind_text(sbq, 4, bucket);
            let _ = kboot_orm::sqlite_step(sbq);
            kboot_orm::sqlite_finalize(sbq);
        }

        if want_sha256_ck {
            object_service::cmd_save_object_checksum(db, bucket, key, vid[..], final_ck_algo_out[..], final_ck_val_out[..]);
            for si in part_ck_vals.len {
                object_service::cmd_save_obj_part_checksum(db, bucket, key, vid[..], si + 1, "SHA256", part_ck_vals[si][..]);
            }
        }

        let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_multipart_parts WHERE upload_id = ?");
        let _ = kboot_orm::sqlite_bind_text(sdel, 1, upload_id);
        let _ = kboot_orm::sqlite_step(sdel);
        kboot_orm::sqlite_finalize(sdel);
        let sdel_ck, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_part_checksums WHERE upload_id = ?");
        let _ = kboot_orm::sqlite_bind_text(sdel_ck, 1, upload_id);
        let _ = kboot_orm::sqlite_step(sdel_ck);
        kboot_orm::sqlite_finalize(sdel_ck);
        let sdel_ex, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_mpu_ext WHERE upload_id = ?");
        let _ = kboot_orm::sqlite_bind_text(sdel_ex, 1, upload_id);
        let _ = kboot_orm::sqlite_step(sdel_ex);
        kboot_orm::sqlite_finalize(sdel_ex);

        let _ = kboot_ddd::uow_mark_dirty(uow);
        let ec = bucket_service::commit_uow(db, uow, events);
        if kboot_ddd::is_err(ec) {
            for ci in newly_created_cids.len {
                shard_store::delete_content(pool, newly_created_cids[ci].content_id[..], newly_created_cids[ci].erasure_k + newly_created_cids[ci].erasure_m);
            }
            return ec;
        }

        // Post-commit GC: unreferenced staging parts (including raw parts replaced by encrypted parts) + overwritten object/parts!
        for i in tx_parts.len {
            let cid = tx_parts[i].part.content_id[..];
            if object_service::content_id_refcount(db, cid) == 0 {
                shard_store::delete_content(pool, cid, tx_parts[i].erasure_k + tx_parts[i].erasure_m);
            }
        }
        if old_mp_parts.len > 0 {
            for pi in old_mp_parts.len {
                let p = old_mp_parts[pi];
                if p.content_id.len > 0 && object_service::content_id_refcount(db, p.content_id[..]) == 0 {
                    shard_store::delete_content(pool, p.content_id[..], p.erasure_k + p.erasure_m);
                }
            }
        } else if has_old_null && !old_null.is_delete_marker && old_null.content_id.len > 0 &&
                  !starts_with(old_null.content_id[..], "mp:") &&
                  object_service::content_id_refcount(db, old_null.content_id[..]) == 0 {
            var op = shard_store::DrivePool { .. };
            let _ = object_service::load_pool_by_id(db, pool, old_pool_id[..], op);
            shard_store::delete_content(op, old_null.content_id[..], old_null.erasure_k + old_null.erasure_m);
        }

        out = object_ctx::ObjectAggregate {
            meta: meta,
            bucket: kboot_ddd::clip(bucket, 63),
            key: kboot_ddd::clip(key, 511),
            version_id: kboot_ddd::clip(vid[..], 63),
            is_latest: true,
            is_delete_marker: false,
            content_id: kboot_ddd::clip(mp_cid[..], 63),
            size_bytes: total_size,
            stored_len: total_stored_len,
            etag: kboot_ddd::clip(comp_etag[..], 63),
            content_type: up.content_type,
            user_meta_json: up.user_meta_json,
            sse_mode: kboot_ddd::clip(eff_sse, 15),
            sse_key_id: kboot_ddd::clip(eff_kid, 127),
            ssec_key_md5: kboot_ddd::clip(eff_ssec_md5, 32),
            erasure_k: pool.erasure.data_shards,
            erasure_m: pool.erasure.parity_shards,
            retention_mode: eff_rmode,
            retain_until_sec: eff_runtil,
            legal_hold: eff_lhold,
            seq: seq,
            ..
        };
        return kboot_ddd::ok_err();
    }
    return kboot_ddd::ok_err();
}

fn cmd_complete_upload(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                       crypto: const object_service::CryptoConfig&,
                       bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                       requested_parts: const multipart_ctx::CompletedPartSpec[:],
                       ssec_raw_key: const u8[:],
                       corr: const kboot_ddd::CorrelationContext&,
                       out: object_ctx::ObjectAggregate&) -> kboot_ddd::DomainError {
    var da: u8[>..] = []; var dv: u8[>..] = [];
    return cmd_complete_upload_ex(db, pool, crypto, bucket, key, upload_id, requested_parts, ssec_raw_key, "", "", "", false, corr, out, da, dv);
}

@kboot_ddd::CommandHandler("AbortMultipartUpload")
fn cmd_abort_upload(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                    bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    let found, qerr = qry_get_upload(db, bucket, key, upload_id, up);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found || up.status[..] != "Active" {
        return kboot_ddd::err_not_found("NoSuchUpload", upload_id);
    }

    let old_ver = up.meta.version;
    var events = kboot_ddd::EventCollector { .. };
    let merr = multipart_ctx::multipart_mark_aborted(up, events, corr);
    if kboot_ddd::is_err(merr) { return merr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    // Snapshot staging parts INSIDE BEGIN IMMEDIATE so concurrent UploadPart cannot orphan shards
    var full_parts: PartRowFull[>..] = [];
    let _ = qry_list_parts_full(db, upload_id, full_parts);

    let su, eu = kboot_orm::db_prepare(db,
        "UPDATE kfs_multipart_uploads SET status = 'Aborted', version = ?, updated_at_ms = ? WHERE upload_id = ? AND status = 'Active' AND version = ?");
    if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); return eu; }
    let _ = kboot_orm::sqlite_bind_int(su, 1, up.meta.version);
    let _ = kboot_orm::sqlite_bind_int(su, 2, up.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(su, 3, upload_id);
    let _ = kboot_orm::sqlite_bind_int(su, 4, old_ver);
    let _ = kboot_orm::sqlite_step(su);
    kboot_orm::sqlite_finalize(su);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_not_found("NoSuchUpload", "multipart upload already finalized concurrently");
    }

    let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_multipart_parts WHERE upload_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdel, 1, upload_id);
    let _ = kboot_orm::sqlite_step(sdel);
    kboot_orm::sqlite_finalize(sdel);

    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = bucket_service::commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) { return ec; }

    for i in full_parts.len {
        shard_store::delete_content(pool, full_parts[i].part.content_id[..], full_parts[i].erasure_k + full_parts[i].erasure_m);
    }
    return kboot_ddd::ok_err();
}
