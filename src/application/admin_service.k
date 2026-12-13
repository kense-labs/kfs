// Application Layer: Admin, IAM, Erasure Heal, Lifecycle ILM Sweeper,
// Online SSE-S3 Key Rotation, Cluster Telemetry & Prometheus Metrics.

namespace admin_service;

import std;
import json;
import kboot_ddd;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.iam_ctx;
import src.infrastructure.sse_cipher;
import src.infrastructure.shard_store;
import src.application.bucket_service;
import src.application.object_service;
import src.application.multipart_service;

struct HealSummary {
    objects_scanned: i64 = 0,
    objects_degraded: i64 = 0,
    bitrot_shards_found: i64 = 0,
    missing_shards_found: i64 = 0,
    shards_repaired: i64 = 0,
    unrecoverable_objects: i64 = 0,
}

struct LifecycleSummary {
    buckets_scanned: i64 = 0,
    objects_expired: i64 = 0,
    noncurrent_purged: i64 = 0,
    mpus_aborted: i64 = 0,
    worm_skipped: i64 = 0,
}

struct KeyRotationSummary {
    objects_scanned: i64 = 0,
    objects_rotated: i64 = 0,
    objects_failed: i64 = 0,
}

// ---------------------------------------------------------------------------
// 1. IAM User Management
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandler("GetIamUser")
fn qry_get_iam_user(db: const kboot_orm::Db&, access_key: const u8[:],
                    out: iam_ctx::IamUserAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT id, access_key, secret_key, role, policy_json, enabled, version, created_at_ms, updated_at_ms FROM kfs_iam_users WHERE access_key = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, access_key);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
    var ak: u8[>..] = []; bucket_service::col_str(stmt, 1, ak);
    var sk: u8[>..] = []; bucket_service::col_str(stmt, 2, sk);
    var role: u8[>..] = []; bucket_service::col_str(stmt, 3, role);
    var pol: u8[>..] = []; bucket_service::col_str(stmt, 4, pol);
    let en = kboot_orm::sqlite_col_int(stmt, 5) != 0;
    let ver = kboot_orm::sqlite_col_int(stmt, 6);
    let cat = kboot_orm::sqlite_col_int(stmt, 7);
    let uat = kboot_orm::sqlite_col_int(stmt, 8);
    kboot_orm::sqlite_finalize(stmt);
    out = iam_ctx::IamUserAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, cat, uat, 0),
        access_key: kboot_ddd::clip(ak[..], 63),
        secret_key: kboot_ddd::clip(sk[..], 127),
        role: kboot_ddd::clip(role[..], 31),
        policy_json: kboot_ddd::clip(pol[..], 4095),
        enabled: en,
    };
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListIamUsers")
fn qry_list_iam_users(db: const kboot_orm::Db&, out: iam_ctx::IamUserAggregate[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT id, access_key, secret_key, role, policy_json, enabled, version, created_at_ms, updated_at_ms FROM kfs_iam_users ORDER BY access_key ASC");
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
        var ak: u8[>..] = []; bucket_service::col_str(stmt, 1, ak);
        var sk: u8[>..] = []; bucket_service::col_str(stmt, 2, sk);
        var role: u8[>..] = []; bucket_service::col_str(stmt, 3, role);
        var pol: u8[>..] = []; bucket_service::col_str(stmt, 4, pol);
        let en = kboot_orm::sqlite_col_int(stmt, 5) != 0;
        let ver = kboot_orm::sqlite_col_int(stmt, 6);
        let cat = kboot_orm::sqlite_col_int(stmt, 7);
        let uat = kboot_orm::sqlite_col_int(stmt, 8);
        out.push(iam_ctx::IamUserAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, cat, uat, 0),
            access_key: kboot_ddd::clip(ak[..], 63),
            secret_key: kboot_ddd::clip(sk[..], 127),
            role: kboot_ddd::clip(role[..], 31),
            policy_json: kboot_ddd::clip(pol[..], 4095),
            enabled: en,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateIamUser")
fn cmd_create_iam_user(db: const kboot_orm::Db&, access_key: const u8[:], secret_key: const u8[:],
                       role: const u8[:], policy_json: const u8[:]) -> kboot_ddd::DomainError {
    if !iam_ctx::access_key_valid(access_key) {
        return kboot_ddd::err_validation("access_key", "access_key must be 3..63 alphanumeric/_/- chars");
    }
    if !iam_ctx::secret_key_valid(secret_key) {
        return kboot_ddd::err_validation("secret_key", "secret_key must be 8..127 chars");
    }
    let eff_role: const u8[:] = if role.len > 0 { role } else { "user" };
    let meta = kboot_ddd::aggregate_create("usr");
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let stmt, perr = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_iam_users (id, access_key, secret_key, role, policy_json, enabled, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, 1, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, access_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, secret_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, eff_role);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, policy_json);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, meta.updated_at_ms);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return bucket_service::db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("DeleteIamUser")
fn cmd_delete_iam_user(db: const kboot_orm::Db&, access_key: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM kfs_iam_users WHERE access_key = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, access_key);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    // Revoke any active Keystone/Swift tokens belonging to the deleted user
    let st2, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_swift_tokens WHERE access_key = ?");
    let _ = kboot_orm::sqlite_bind_text(st2, 1, access_key);
    let _ = kboot_orm::sqlite_step(st2);
    kboot_orm::sqlite_finalize(st2);
    return bucket_service::db_commit_or_rollback(db);
}

// ---------------------------------------------------------------------------
// 2. Full Cluster Erasure Heal Scanner (Bitrot & Missing Drive Recovery)
// ---------------------------------------------------------------------------

struct ObjectHealTarget {
    content_id: u8[..63] = "",
    stored_len: i64 = 0,
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
    pool_id: u8[..31] = "pool-0",
}

@kboot_ddd::CommandHandler("HealAll")
fn cmd_heal_all(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                summary: HealSummary&) -> kboot_ddd::DomainError {
    summary = HealSummary { .. };
    let _ = shard_store::pool_init_dirs(pool);

    var targets: ObjectHealTarget[>..<] = [];
    // Join kfs_object_ext to resolve actual pool_id and skip cold-tiered objects (tier_name != '')
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT DISTINCT o.content_id, o.stored_len, o.erasure_k, o.erasure_m, o.shard_size, COALESCE(e.pool_id, 'pool-0') FROM kfs_objects o LEFT JOIN kfs_object_ext e ON o.bucket = e.bucket AND o.obj_key = e.obj_key AND o.version_id = e.version_id WHERE o.is_delete_marker = 0 AND o.content_id != '' AND o.content_id NOT LIKE 'mp:%' AND COALESCE(e.tier_name, '') = '' UNION SELECT DISTINCT content_id, stored_len, erasure_k, erasure_m, shard_size, 'pool-0' FROM kfs_object_parts WHERE content_id != ''");
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var cid: u8[>..] = []; bucket_service::col_str(stmt, 0, cid);
        var pid: u8[>..] = []; bucket_service::col_str(stmt, 5, pid);
        targets.push(ObjectHealTarget {
            content_id: kboot_ddd::clip(cid[..], 63),
            stored_len: kboot_orm::sqlite_col_int(stmt, 1),
            erasure_k: kboot_orm::sqlite_col_int(stmt, 2),
            erasure_m: kboot_orm::sqlite_col_int(stmt, 3),
            shard_size: kboot_orm::sqlite_col_int(stmt, 4),
            pool_id: kboot_ddd::clip(if pid.len > 0 { pid[..] } else { "pool-0" }, 31),
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    for i in targets.len {
        let t = targets[i];
        var tpool = shard_store::DrivePool { .. };
        let _ = object_service::load_pool_by_id(db, pool, t.pool_id[..], tpool);
        summary.objects_scanned += 1;
        let hr = shard_store::heal_content(tpool, t.content_id[..], t.stored_len, t.erasure_k, t.erasure_m, t.shard_size);
        if hr.bitrot_found > 0 || hr.missing_found > 0 {
            summary.objects_degraded += 1;
        }
        summary.bitrot_shards_found += hr.bitrot_found;
        summary.missing_shards_found += hr.missing_found;
        summary.shards_repaired += hr.repaired;
        if hr.unrecoverable {
            summary.unrecoverable_objects += 1;
        }
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 3. Lifecycle ILM Sweeper (Expiration, Noncurrent Purge, Stale MPU Abort)
// ---------------------------------------------------------------------------

struct SweepRow {
    key: u8[..511] = "",
    version_id: u8[..63] = "",
    is_latest: bool = false,
    created_at_ms: i64 = 0,
    updated_at_ms: i64 = 0,
}

@kboot_ddd::CommandHandler("RunLifecycleSweep")
fn cmd_run_lifecycle_sweep(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                           now_ms: i64, day_secs_in: i64,
                           corr: const kboot_ddd::CorrelationContext&,
                           summary: LifecycleSummary&) -> kboot_ddd::DomainError {
    summary = LifecycleSummary { .. };
    let day_ms: i64 = (if day_secs_in > 0 { day_secs_in } else { 86400 }) * 1000;

    var buckets: bucket_ctx::BucketAggregate[>..] = [];
    let berr = bucket_service::qry_list_buckets(db, buckets);
    if kboot_ddd::is_err(berr) { return berr; }

    for bi in buckets.len {
        let bname = buckets[bi].name[..];
        let is_ver_bkt = buckets[bi].versioning[..] == "Enabled";
        summary.buckets_scanned += 1;
        var rules: bucket_ctx::LifecycleRule[>..] = [];
        let _ = bucket_service::qry_list_lifecycle_rules(db, bname, rules);
        if rules.len == 0 { continue; }

        // Paginate across ALL object versions (no 1,000-row cap!)
        var last_id: u8[..63] = "";
        while true {
            var batch: SweepRow[>..] = [];
            let qs, qe = kboot_orm::db_prepare(db,
                "SELECT id, obj_key, version_id, is_latest, created_at_ms, updated_at_ms FROM kfs_objects WHERE bucket = ? AND is_delete_marker = 0 AND id > ? ORDER BY id ASC LIMIT 500");
            if kboot_ddd::is_err(qe) { break; }
            let _ = kboot_orm::sqlite_bind_text(qs, 1, bname);
            let _ = kboot_orm::sqlite_bind_text(qs, 2, last_id[..]);
            while kboot_orm::sqlite_step(qs) == kboot_orm::SQLITE_ROW {
                var rid: u8[>..] = []; bucket_service::col_str(qs, 0, rid);
                var rk: u8[>..] = []; bucket_service::col_str(qs, 1, rk);
                var rv: u8[>..] = []; bucket_service::col_str(qs, 2, rv);
                last_id = kboot_ddd::clip(rid[..], 63);
                batch.push(SweepRow {
                    key: kboot_ddd::clip(rk[..], 511),
                    version_id: kboot_ddd::clip(rv[..], 63),
                    is_latest: kboot_orm::sqlite_col_int(qs, 3) != 0,
                    created_at_ms: kboot_orm::sqlite_col_int(qs, 4),
                    updated_at_ms: kboot_orm::sqlite_col_int(qs, 5),
                });
            }
            kboot_orm::sqlite_finalize(qs);
            if batch.len == 0 { break; }

            let now_sec = now_ms / 1000;
            for oi in batch.len {
                let obj = batch[oi];
                let cur_age_ms = now_ms - obj.created_at_ms;
                // Noncurrent age measured from demotion time (updated_at_ms) rather than original creation!
                let nc_age_ms = now_ms - (if obj.updated_at_ms > 0 { obj.updated_at_ms } else { obj.created_at_ms });
                var tags_loaded = false;
                var obj_tags: bucket_service::TagKV[>..] = [];
                for ri in rules.len {
                    let r = rules[ri];
                    if !r.enabled { continue; }
                    if r.prefix.len > 0 && !starts_with(obj.key[..], r.prefix[..]) { continue; }
                    if r.filter_tags_json.len > 0 {
                        if !tags_loaded {
                            let _ = object_service::qry_get_object_tags(db, bname, obj.key[..], obj.version_id[..], obj_tags);
                            tags_loaded = true;
                        }
                        if !bucket_service::lifecycle_tags_match(r.filter_tags_json[..], obj_tags[..]) { continue; }
                    }

                    let exp_by_days = r.expiration_days > 0 && cur_age_ms >= r.expiration_days * day_ms;
                    let exp_by_date = r.expiration_date_sec > 0 && now_sec >= r.expiration_date_sec;
                    if obj.is_latest && (exp_by_days || exp_by_date) {
                        var dres = object_service::DeleteObjectResult { .. };
                        // In versioned buckets pass "" to insert a DeleteMarker instead of resurrecting older versions!
                        let del_vid: const u8[:] = if is_ver_bkt { "" } else { obj.version_id[..] };
                        let derr = object_service::cmd_delete_object(db, pool, bname, obj.key[..], del_vid, false, false, corr, dres);
                        if kboot_ddd::is_err(derr) {
                            summary.worm_skipped += 1;
                        } else if dres.deleted {
                            summary.objects_expired += 1;
                        }
                        break;
                    }
                    if !obj.is_latest && r.noncurrent_days > 0 && nc_age_ms >= r.noncurrent_days * day_ms {
                        var dres = object_service::DeleteObjectResult { .. };
                        let derr = object_service::cmd_delete_object(db, pool, bname, obj.key[..], obj.version_id[..], false, false, corr, dres);
                        if kboot_ddd::is_err(derr) {
                            summary.worm_skipped += 1;
                        } else if dres.deleted {
                            summary.noncurrent_purged += 1;
                        }
                        break;
                    }
                }
            }
            if batch.len < 500 { break; }
        }

        // Remove expired object delete markers (sole remaining version for a key)
        var has_eodm_rule = false;
        for ri in rules.len {
            if rules[ri].enabled && rules[ri].expired_object_delete_marker {
                has_eodm_rule = true;
                break;
            }
        }
        if has_eodm_rule {
            var dms: SweepRow[>..] = [];
            let qdm, qdme = kboot_orm::db_prepare(db,
                "SELECT o.obj_key, o.version_id FROM kfs_objects o WHERE o.bucket = ? AND o.is_latest = 1 AND o.is_delete_marker = 1 AND NOT EXISTS (SELECT 1 FROM kfs_objects o2 WHERE o2.bucket = o.bucket AND o2.obj_key = o.obj_key AND o2.id != o.id) LIMIT 500");
            if !kboot_ddd::is_err(qdme) {
                let _ = kboot_orm::sqlite_bind_text(qdm, 1, bname);
                while kboot_orm::sqlite_step(qdm) == kboot_orm::SQLITE_ROW {
                    var dk: u8[>..] = []; bucket_service::col_str(qdm, 0, dk);
                    var dv: u8[>..] = []; bucket_service::col_str(qdm, 1, dv);
                    dms.push(SweepRow {
                        key: kboot_ddd::clip(dk[..], 511),
                        version_id: kboot_ddd::clip(dv[..], 63),
                    });
                }
                kboot_orm::sqlite_finalize(qdm);
            }
            for di in dms.len {
                for ri in rules.len {
                    let r = rules[ri];
                    if !r.enabled || !r.expired_object_delete_marker { continue; }
                    if r.prefix.len > 0 && !starts_with(dms[di].key[..], r.prefix[..]) { continue; }
                    var dres = object_service::DeleteObjectResult { .. };
                    let derr = object_service::cmd_delete_object(db, pool, bname, dms[di].key[..], dms[di].version_id[..], false, false, corr, dres);
                    if !kboot_ddd::is_err(derr) && dres.deleted {
                        summary.objects_expired += 1;
                    }
                    break;
                }
            }
        }

        // Abort stale incomplete multipart uploads
        var mpus: multipart_ctx::MultipartUploadAggregate[>..] = [];
        let _ = multipart_service::qry_list_uploads(db, bname, "", mpus);
        for mi in mpus.len {
            let up = mpus[mi];
            let age_ms = now_ms - up.meta.created_at_ms;
            for ri in rules.len {
                let r = rules[ri];
                if !r.enabled || r.abort_mpu_days <= 0 { continue; }
                if r.prefix.len > 0 && !starts_with(up.key[..], r.prefix[..]) { continue; }
                if age_ms >= r.abort_mpu_days * day_ms {
                    let aerr = multipart_service::cmd_abort_upload(db, pool, bname, up.key[..], up.upload_id[..], corr);
                    if !kboot_ddd::is_err(aerr) {
                        summary.mpus_aborted += 1;
                    }
                    break;
                }
            }
        }
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. Online SSE-S3 Key Rotation (k1 -> k2, Zero-Downtime Atomic Swap)
// ---------------------------------------------------------------------------

struct RotateRow {
    id: u8[..63] = "",
    content_id: u8[..63] = "",
    stored_len: i64 = 0,
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
    sse_key_id: u8[..31] = "",
    version: i64 = 1,
    pool_id: u8[..31] = "pool-0",
}

struct RotatePartRow {
    bucket: u8[..63] = "",
    key: u8[..511] = "",
    version_id: u8[..63] = "",
    part_number: i64 = 0,
    content_id: u8[..63] = "",
    stored_len: i64 = 0,
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
}

@kboot_ddd::CommandHandler("RotateSseKey")
fn cmd_rotate_sse_key(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                      old_key: const u8[:], old_kid: const u8[:],
                      new_key: const u8[:], new_kid: const u8[:],
                      summary: KeyRotationSummary&) -> kboot_ddd::DomainError {
    summary = KeyRotationSummary { .. };
    if old_key.len < 16 || new_key.len < 16 {
        return kboot_ddd::err_validation("key", "SSE-S3 keys must be >= 16 bytes");
    }
    var rows: RotateRow[>..<] = [];
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT o.id, o.content_id, o.stored_len, o.erasure_k, o.erasure_m, o.shard_size, o.sse_key_id, o.version, COALESCE(e.pool_id, 'pool-0') FROM kfs_objects o LEFT JOIN kfs_object_ext e ON o.bucket = e.bucket AND o.obj_key = e.obj_key AND o.version_id = e.version_id WHERE o.sse_mode = 'AES256' AND o.sse_key_id = ? AND o.is_delete_marker = 0 AND o.content_id NOT LIKE 'mp:%' AND COALESCE(e.tier_name, '') = ''");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, old_kid);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
        var cid: u8[>..] = []; bucket_service::col_str(stmt, 1, cid);
        var kid: u8[>..] = []; bucket_service::col_str(stmt, 6, kid);
        var pid: u8[>..] = []; bucket_service::col_str(stmt, 8, pid);
        rows.push(RotateRow {
            id: kboot_ddd::clip(id[..], 63),
            content_id: kboot_ddd::clip(cid[..], 63),
            stored_len: kboot_orm::sqlite_col_int(stmt, 2),
            erasure_k: kboot_orm::sqlite_col_int(stmt, 3),
            erasure_m: kboot_orm::sqlite_col_int(stmt, 4),
            shard_size: kboot_orm::sqlite_col_int(stmt, 5),
            sse_key_id: kboot_ddd::clip(kid[..], 31),
            version: kboot_orm::sqlite_col_int(stmt, 7),
            pool_id: kboot_ddd::clip(if pid.len > 0 { pid[..] } else { "pool-0" }, 31),
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    for i in rows.len {
        let r = rows[i];
        var tpool = shard_store::DrivePool { .. };
        let _ = object_service::load_pool_by_id(db, pool, r.pool_id[..], tpool);
        summary.objects_scanned += 1;
        var raw_env: u8[>..] = [];
        var rm = shard_store::ReadMetrics { .. };
        let gerr = shard_store::get_content(tpool, r.content_id[..], r.stored_len, r.erasure_k, r.erasure_m, r.shard_size, true, raw_env, rm);
        if kboot_ddd::is_err(gerr) { summary.objects_failed += 1; continue; }

        var pt: u8[>..] = [];
        let derr = sse_cipher::decrypt_sse_s3(old_key, old_kid, raw_env[..], pt);
        if kboot_ddd::is_err(derr) { summary.objects_failed += 1; continue; }

        var new_env: u8[>..] = [];
        let eerr = sse_cipher::encrypt_sse_s3(new_key, new_kid, pt[..], new_env);
        if kboot_ddd::is_err(eerr) { summary.objects_failed += 1; continue; }

        var new_cid: u8[>..] = [];
        kboot_ddd::uuid_v4(new_cid);
        let new_slen, _, perr = shard_store::put_content(tpool, new_cid[..], new_env[..]);
        if kboot_ddd::is_err(perr) { summary.objects_failed += 1; continue; }

        let eb = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(eb) {
            shard_store::delete_content(tpool, new_cid[..], tpool.erasure.data_shards + tpool.erasure.parity_shards);
            summary.objects_failed += 1;
            continue;
        }
        let su, eu = kboot_orm::db_prepare(db,
            "UPDATE kfs_objects SET content_id = ?, stored_len = ?, sse_key_id = ?, erasure_k = ?, erasure_m = ?, shard_size = ?, version = version + 1, updated_at_ms = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(eu) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(tpool, new_cid[..], tpool.erasure.data_shards + tpool.erasure.parity_shards);
            summary.objects_failed += 1;
            continue;
        }
        let _ = kboot_orm::sqlite_bind_text(su, 1, new_cid[..]);
        let _ = kboot_orm::sqlite_bind_int(su, 2, new_env.len);
        let _ = kboot_orm::sqlite_bind_text(su, 3, new_kid);
        let _ = kboot_orm::sqlite_bind_int(su, 4, tpool.erasure.data_shards);
        let _ = kboot_orm::sqlite_bind_int(su, 5, tpool.erasure.parity_shards);
        let _ = kboot_orm::sqlite_bind_int(su, 6, new_slen);
        let _ = kboot_orm::sqlite_bind_int(su, 7, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(su, 8, r.id[..]);
        let _ = kboot_orm::sqlite_bind_int(su, 9, r.version);
        let _ = kboot_orm::sqlite_step(su);
        kboot_orm::sqlite_finalize(su);
        let chg = kboot_orm::sqlite_changes(db.handle);
        if chg == 0 || kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(tpool, new_cid[..], tpool.erasure.data_shards + tpool.erasure.parity_shards);
            summary.objects_failed += 1;
            continue;
        }
        if object_service::content_id_refcount(db, r.content_id[..]) == 0 {
            shard_store::delete_content(tpool, r.content_id[..], r.erasure_k + r.erasure_m);
        }
        summary.objects_rotated += 1;
    }

    // Also rotate encrypted composite multipart parts (`kfs_object_parts`)!
    var prows: RotatePartRow[>..] = [];
    let spq, epq = kboot_orm::db_prepare(db,
        "SELECT bucket, obj_key, version_id, part_number, content_id, stored_len, erasure_k, erasure_m, shard_size FROM kfs_object_parts WHERE sse_mode = 'AES256' AND sse_key_id = ?");
    if !kboot_ddd::is_err(epq) {
        let _ = kboot_orm::sqlite_bind_text(spq, 1, old_kid);
        while kboot_orm::sqlite_step(spq) == kboot_orm::SQLITE_ROW {
            var b: u8[>..] = []; bucket_service::col_str(spq, 0, b);
            var k: u8[>..] = []; bucket_service::col_str(spq, 1, k);
            var v: u8[>..] = []; bucket_service::col_str(spq, 2, v);
            var c: u8[>..] = []; bucket_service::col_str(spq, 4, c);
            prows.push(RotatePartRow {
                bucket: kboot_ddd::clip(b[..], 63),
                key: kboot_ddd::clip(k[..], 511),
                version_id: kboot_ddd::clip(v[..], 63),
                part_number: kboot_orm::sqlite_col_int(spq, 3),
                content_id: kboot_ddd::clip(c[..], 63),
                stored_len: kboot_orm::sqlite_col_int(spq, 5),
                erasure_k: kboot_orm::sqlite_col_int(spq, 6),
                erasure_m: kboot_orm::sqlite_col_int(spq, 7),
                shard_size: kboot_orm::sqlite_col_int(spq, 8),
            });
        }
        kboot_orm::sqlite_finalize(spq);
    }
    for i in prows.len {
        let pr = prows[i];
        summary.objects_scanned += 1;
        var raw_env: u8[>..] = [];
        var rm = shard_store::ReadMetrics { .. };
        if kboot_ddd::is_err(shard_store::get_content(pool, pr.content_id[..], pr.stored_len, pr.erasure_k, pr.erasure_m, pr.shard_size, true, raw_env, rm)) {
            summary.objects_failed += 1; continue;
        }
        var pt: u8[>..] = [];
        if kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(old_key, old_kid, raw_env[..], pt)) {
            summary.objects_failed += 1; continue;
        }
        var new_env: u8[>..] = [];
        if kboot_ddd::is_err(sse_cipher::encrypt_sse_s3(new_key, new_kid, pt[..], new_env)) {
            summary.objects_failed += 1; continue;
        }
        var new_cid: u8[>..] = []; kboot_ddd::uuid_v4(new_cid);
        let new_slen, _, perr = shard_store::put_content(pool, new_cid[..], new_env[..]);
        if kboot_ddd::is_err(perr) { summary.objects_failed += 1; continue; }
        let eb = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(eb) {
            shard_store::delete_content(pool, new_cid[..], pool.erasure.data_shards + pool.erasure.parity_shards);
            summary.objects_failed += 1; continue;
        }
        let sup, eup = kboot_orm::db_prepare(db,
            "UPDATE kfs_object_parts SET content_id = ?, stored_len = ?, sse_key_id = ?, erasure_k = ?, erasure_m = ?, shard_size = ? WHERE bucket = ? AND obj_key = ? AND version_id = ? AND part_number = ?");
        if kboot_ddd::is_err(eup) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(pool, new_cid[..], pool.erasure.data_shards + pool.erasure.parity_shards);
            summary.objects_failed += 1; continue;
        }
        let _ = kboot_orm::sqlite_bind_text(sup, 1, new_cid[..]);
        let _ = kboot_orm::sqlite_bind_int(sup, 2, new_env.len);
        let _ = kboot_orm::sqlite_bind_text(sup, 3, new_kid);
        let _ = kboot_orm::sqlite_bind_int(sup, 4, pool.erasure.data_shards);
        let _ = kboot_orm::sqlite_bind_int(sup, 5, pool.erasure.parity_shards);
        let _ = kboot_orm::sqlite_bind_int(sup, 6, new_slen);
        let _ = kboot_orm::sqlite_bind_text(sup, 7, pr.bucket[..]);
        let _ = kboot_orm::sqlite_bind_text(sup, 8, pr.key[..]);
        let _ = kboot_orm::sqlite_bind_text(sup, 9, pr.version_id[..]);
        let _ = kboot_orm::sqlite_bind_int(sup, 10, pr.part_number);
        let _ = kboot_orm::sqlite_step(sup);
        kboot_orm::sqlite_finalize(sup);
        if kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) {
            shard_store::delete_content(pool, new_cid[..], pool.erasure.data_shards + pool.erasure.parity_shards);
            summary.objects_failed += 1; continue;
        }
        if object_service::content_id_refcount(db, pr.content_id[..]) == 0 {
            shard_store::delete_content(pool, pr.content_id[..], pr.erasure_k + pr.erasure_m);
        }
        summary.objects_rotated += 1;
    }
    if summary.objects_failed > 0 {
        return kboot_ddd::err_infra("rotation_incomplete", "one or more objects failed SSE-S3 key rotation");
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 5. Cluster Status JSON & Prometheus Metrics
// ---------------------------------------------------------------------------

fn render_cluster_status_json(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                              out: u8[>..]&) {
    var buckets: bucket_ctx::BucketAggregate[>..] = [];
    let _ = bucket_service::qry_list_buckets(db, buckets);
    var total_bytes: i64 = 0;
    var total_objs: i64 = 0;
    for i in buckets.len {
        total_bytes += buckets[i].used_bytes;
        total_objs += buckets[i].object_count;
    }
    let healthy_drives = shard_store::pool_healthy_drive_count(pool);
    format(out,
        "{\"engine\":\"kfs-pure-k\",\"version\":\"1.0.0\",\"drives_total\":", pool.drive_count,
        ",\"drives_healthy\":", healthy_drives,
        ",\"erasure_data\":", pool.erasure.data_shards,
        ",\"erasure_parity\":", pool.erasure.parity_shards,
        ",\"buckets\":", buckets.len,
        ",\"objects\":", total_objs,
        ",\"used_bytes\":", total_bytes, "}"
    );
}

fn render_prometheus_metrics(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                             req_total: i64, bitrot_total: i64, repair_total: i64,
                             out: u8[>..]&) {
    var buckets: bucket_ctx::BucketAggregate[>..] = [];
    let _ = bucket_service::qry_list_buckets(db, buckets);
    var total_bytes: i64 = 0;
    var total_objs: i64 = 0;
    for i in buckets.len {
        total_bytes += buckets[i].used_bytes;
        total_objs += buckets[i].object_count;
    }
    let healthy_drives = shard_store::pool_healthy_drive_count(pool);
    format(out,
        "# HELP kfs_drives_total Total configured erasure drives\n",
        "# TYPE kfs_drives_total gauge\n",
        "kfs_drives_total ", pool.drive_count, "\n",
        "# HELP kfs_drives_healthy Currently online healthy drives\n",
        "# TYPE kfs_drives_healthy gauge\n",
        "kfs_drives_healthy ", healthy_drives, "\n",
        "# HELP kfs_buckets_total Total S3 buckets\n",
        "# TYPE kfs_buckets_total gauge\n",
        "kfs_buckets_total ", buckets.len, "\n",
        "# HELP kfs_objects_total Total live object versions\n",
        "# TYPE kfs_objects_total gauge\n",
        "kfs_objects_total ", total_objs, "\n",
        "# HELP kfs_used_bytes_total Total stored object bytes\n",
        "# TYPE kfs_used_bytes_total gauge\n",
        "kfs_used_bytes_total ", total_bytes, "\n",
        "# HELP kfs_s3_requests_total Total S3 API requests served\n",
        "# TYPE kfs_s3_requests_total counter\n",
        "kfs_s3_requests_total ", req_total, "\n",
        "# HELP kfs_bitrot_detected_total Total bitrot shards detected\n",
        "# TYPE kfs_bitrot_detected_total counter\n",
        "kfs_bitrot_detected_total ", bitrot_total, "\n",
        "# HELP kfs_shards_repaired_total Total shards auto-repaired\n",
        "# TYPE kfs_shards_repaired_total counter\n",
        "kfs_shards_repaired_total ", repair_total, "\n"
    );
}
