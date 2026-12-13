// Application Layer: Multipart Upload CQRS Handlers
// Atomic CAS transitions (Active -> Completed | Aborted) anchored in MultipartUploadLifecycle.tla.

namespace multipart_service;

import std;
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
        sse_key_id: kboot_ddd::clip(sse_k[..], 31),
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
fn cmd_upload_part(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                   bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                   part_number: i64, payload: const u8[:],
                   content_md5_b64: const u8[:],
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

    var cid: u8[>..] = [];
    kboot_ddd::uuid_v4(cid);
    let slen, _, serr = shard_store::put_content(pool, cid[..], payload);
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
    let _ = kboot_orm::sqlite_bind_int(sins, 5, payload.len);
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

@kboot_ddd::CommandHandler("UploadPartCopy")
fn cmd_upload_part_copy(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                        crypto: const object_service::CryptoConfig&,
                        dst_bucket: const u8[:], dst_key: const u8[:], upload_id: const u8[:],
                        part_number: i64,
                        src_bucket: const u8[:], src_key: const u8[:], src_vid: const u8[:],
                        copy_range: const u8[:],
                        etag_out: u8[>..]&) -> kboot_ddd::DomainError {
    var src_meta = object_ctx::ObjectAggregate { .. };
    var src_data: u8[>..] = [];
    var rm = shard_store::ReadMetrics { .. };
    let gerr = object_service::qry_get_object(db, pool, crypto, src_bucket, src_key, src_vid, "", "", src_meta, src_data, rm);
    if kboot_ddd::is_err(gerr) { return gerr; }

    var slice_data: u8[>..] = [];
    if copy_range.len > 0 {
        let br = object_ctx::parse_byte_range(copy_range, src_data.len);
        if !br.valid || !br.satisfiable {
            return kboot_ddd::err_validation("InvalidRange", "x-amz-copy-source-range is invalid or out of bounds");
        }
        slice_data.append(src_data[br.start..br.end + 1]);
    } else {
        slice_data.append(src_data[..]);
    }
    return cmd_upload_part(db, pool, dst_bucket, dst_key, upload_id, part_number, slice_data[..], "", etag_out);
}

// CompleteMultipartUpload:
//  1. Validate requested parts against staged parts (ascending order + ETag match)
//  2. Assemble payload & compute S3 composite ETag (`<md5-of-concatenated-part-md5-bytes>-<N>`)
//  3. Atomically transition upload Active -> Completed via CAS (`WHERE status='Active' AND version=?`)
//  4. Commit final RS-erasure-coded object via `object_service::cmd_put_object`
//  5. Clean up staging part rows & shard files
@kboot_ddd::CommandHandler("CompleteMultipartUpload")
fn cmd_complete_upload(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                       crypto: const object_service::CryptoConfig&,
                       bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                       requested_parts: const multipart_ctx::CompletedPartSpec[:],
                       ssec_raw_key: const u8[:],
                       corr: const kboot_ddd::CorrelationContext&,
                       out: object_ctx::ObjectAggregate&) -> kboot_ddd::DomainError {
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

    // Compute total size & S3 composite ETag directly from recorded part MD5s (O(1) RAM, ZERO part disk reads!)
    var total_size: i64 = 0;
    var md5_concat: u8[>..] = [];
    var sel_indices: i64[>..] = [];
    for i in requested_parts.len {
        let pnum = requested_parts[i].part_number;
        for j in full_parts.len {
            if full_parts[j].part.part_number == pnum {
                total_size += full_parts[j].part.size_bytes;
                var raw_md5: u8[>..] = [];
                let _ = kboot_auth::hex_decode(full_parts[j].part.etag[..], raw_md5);
                md5_concat.append(raw_md5[..]);
                sel_indices.push(j);
                break;
            }
        }
    }

    var comp_etag: u8[>..] = [];
    crypto_hash::md5_hex(md5_concat[..], comp_etag);
    format(comp_etag, "-", requested_parts.len);

    // Zero-Concatenation Streaming Composite Fast Path for large multipart objects (> 1 MiB, non-SSE-C/KMS):
    // Keeps each uploaded part as its own immutable RS(k+m) stripe in `kfs_object_parts`!
    // When SSE-S3 / --default-sse is active, encrypts each part individually in O(1 part) RAM so zero plaintext hits disk!
    if total_size > 1048576 && up.sse_mode[..] != "SSE-C" && up.sse_mode[..] != "aws:kms" {
        let want_sse_s3 = (up.sse_mode[..] == "AES256") ||
            (up.sse_mode[..] == "NONE" && crypto.default_sse_s3 && crypto.master_key.len >= 16);
        let eff_sse: const u8[:] = if want_sse_s3 { "AES256" } else { "NONE" };
        let eff_kid: const u8[:] = if want_sse_s3 { crypto.key_id[..] } else { "" };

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
                    sse_key_id: kboot_ddd::clip(eff_kid, 31),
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
                    sse_mode: "NONE",
                    sse_key_id: "",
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
        }
        // Always demote any existing is_latest = 1 row (handles both Enabled AND Suspended buckets cleanly!)
        let sdm, _ = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, version = version + 1, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
        let _ = kboot_orm::sqlite_bind_int(sdm, 1, now_m);
        let _ = kboot_orm::sqlite_bind_text(sdm, 2, bucket);
        let _ = kboot_orm::sqlite_bind_text(sdm, 3, key);
        let _ = kboot_orm::sqlite_step(sdm);
        kboot_orm::sqlite_finalize(sdm);

        // Apply bucket default Object Lock WORM retention when configured
        var eff_rmode: u8[..15] = "";
        var eff_runtil: i64 = 0;
        if b.object_lock_enabled && b.default_retention_mode.len > 0 && b.default_retention_days > 0 {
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
            "INSERT INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?, '', '', ?, ?, ?, ?, '', ?, ?, 0, ?, ?, 0, ?, 1, ?, ?)");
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
        let _ = kboot_orm::sqlite_bind_int(so, 13, pool.erasure.data_shards);
        let _ = kboot_orm::sqlite_bind_int(so, 14, pool.erasure.parity_shards);
        let _ = kboot_orm::sqlite_bind_text(so, 15, eff_rmode[..]);
        let _ = kboot_orm::sqlite_bind_int(so, 16, eff_runtil);
        let _ = kboot_orm::sqlite_bind_int(so, 17, seq);
        let _ = kboot_orm::sqlite_bind_int(so, 18, meta.created_at_ms);
        let _ = kboot_orm::sqlite_bind_int(so, 19, meta.updated_at_ms);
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

        let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_multipart_parts WHERE upload_id = ?");
        let _ = kboot_orm::sqlite_bind_text(sdel, 1, upload_id);
        let _ = kboot_orm::sqlite_step(sdel);
        kboot_orm::sqlite_finalize(sdel);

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
            sse_key_id: kboot_ddd::clip(eff_kid, 31),
            erasure_k: pool.erasure.data_shards,
            erasure_m: pool.erasure.parity_shards,
            retention_mode: eff_rmode,
            retain_until_sec: eff_runtil,
            seq: seq,
            ..
        };
        return kboot_ddd::ok_err();
    }

    // Small object / SSE-C / SSE-KMS assembly path (<= 1 MiB)
    var assembled: u8[>..] = [];
    var rm = shard_store::ReadMetrics { .. };
    var pbuf: u8[>..] = [];
    for si in sel_indices.len {
        let fp = full_parts[sel_indices[si]];
        pbuf.clear();
        let rerr = shard_store::get_content(
            pool, fp.part.content_id[..], fp.stored_len,
            fp.erasure_k, fp.erasure_m, fp.shard_size,
            true, pbuf, rm
        );
        if kboot_ddd::is_err(rerr) { return rerr; }
        assembled.append(pbuf[..]);
    }

    // Commit assembled final object BEFORE finalizing upload & deleting staging parts so failed PutObject never destroys client data!
    var popts = object_service::PutObjectOpts {
        content_type: up.content_type,
        user_meta_json: up.user_meta_json,
        sse_mode: if up.sse_mode[..] == "NONE" { "" } else { up.sse_mode[..] },
        ssec_raw_key: kboot_ddd::clip(ssec_raw_key, 32),
        ssec_key_md5: up.ssec_key_md5,
        override_etag: kboot_ddd::clip(comp_etag[..], 63),
        ..
    };
    let perr = object_service::cmd_put_object(db, pool, crypto, bucket, key, assembled[..], popts, corr, out);
    if kboot_ddd::is_err(perr) { return perr; }

    // CAS transition: Active -> Completed (anchored in MultipartUploadLifecycle.tla: `CompleteAndAbortMutuallyExclusive`)
    let old_ver = up.meta.version;
    var events = kboot_ddd::EventCollector { .. };
    let merr = multipart_ctx::multipart_mark_completed(up, comp_etag[..], events, corr);
    if kboot_ddd::is_err(merr) { return merr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var tx_parts: PartRowFull[>..] = [];
    let _ = qry_list_parts_full(db, upload_id, tx_parts);

    let su, eu = kboot_orm::db_prepare(db,
        "UPDATE kfs_multipart_uploads SET status = 'Completed', version = ?, updated_at_ms = ? WHERE upload_id = ? AND status = 'Active' AND version = ?");
    if kboot_ddd::is_err(eu) { let _ = kboot_orm::db_rollback(db); return eu; }
    let _ = kboot_orm::sqlite_bind_int(su, 1, up.meta.version);
    let _ = kboot_orm::sqlite_bind_int(su, 2, up.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(su, 3, upload_id);
    let _ = kboot_orm::sqlite_bind_int(su, 4, old_ver);
    let _ = kboot_orm::sqlite_step(su);
    kboot_orm::sqlite_finalize(su);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_not_found("NoSuchUpload", "multipart upload already completed or aborted concurrently");
    }

    let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_multipart_parts WHERE upload_id = ?");
    let _ = kboot_orm::sqlite_bind_text(sdel, 1, upload_id);
    let _ = kboot_orm::sqlite_step(sdel);
    kboot_orm::sqlite_finalize(sdel);

    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = bucket_service::commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) { return ec; }

    // Clean up all staging part shard files only after BOTH object and Completed state durably committed
    for i in tx_parts.len {
        if object_service::content_id_refcount(db, tx_parts[i].part.content_id[..]) == 0 {
            shard_store::delete_content(pool, tx_parts[i].part.content_id[..], tx_parts[i].erasure_k + tx_parts[i].erasure_m);
        }
    }
    return kboot_ddd::ok_err();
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
