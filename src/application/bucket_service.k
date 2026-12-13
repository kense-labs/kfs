// Application Layer: Bucket CQRS Command & Query Handlers
// Every mutation runs inside SQLite BEGIN IMMEDIATE + KBoot UnitOfWork + Outbox.

namespace bucket_service;

import std;
import json;
import kboot_ddd;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.iam_ctx;

struct TagKV {
    key: u8[..129] = "",
    value: u8[..257] = "",
}

struct BucketConfig {
    pab_set: bool = false,
    sse_algo: u8[..15] = "",
    kms_key_id: u8[..127] = "",
    acl: u8[..31] = "private",
    logging_xml: u8[..2047] = "",
}

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

// Rollback-safe SQLite commit helper (prevents wedging the shared DB connection on COMMIT error)
fn db_commit_or_rollback(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) {
        let _ = kboot_orm::db_rollback(db);
    }
    return ec;
}

// Shared transactional commit helper (SQLite WAL + KBoot Outbox)
fn commit_uow(db: const kboot_orm::Db&, uow: kboot_ddd::UnitOfWork&,
              events: kboot_ddd::EventCollector&) -> kboot_ddd::DomainError {
    let es = kboot_ddd::uow_stage_events(uow, events);
    if kboot_ddd::is_err(es) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return es;
    }
    let _, ef = kboot_orm::flush_uow_outbox(db, uow);
    if kboot_ddd::is_err(ef) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ef;
    }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ec;
    }
    let _ = kboot_ddd::uow_commit(uow);
    return kboot_ddd::ok_err();
}

fn read_bucket_row(stmt: u64) -> bucket_ctx::BucketAggregate {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nm: u8[>..] = []; col_str(stmt, 1, nm);
    var reg: u8[>..] = []; col_str(stmt, 2, reg);
    var own: u8[>..] = []; col_str(stmt, 3, own);
    var ver_st: u8[>..] = []; col_str(stmt, 4, ver_st);
    let olock = kboot_orm::sqlite_col_int(stmt, 5) != 0;
    var drm: u8[>..] = []; col_str(stmt, 6, drm);
    let drd = kboot_orm::sqlite_col_int(stmt, 7);
    let hq = kboot_orm::sqlite_col_int(stmt, 8);
    let used = kboot_orm::sqlite_col_int(stmt, 9);
    let ocnt = kboot_orm::sqlite_col_int(stmt, 10);
    let pab1 = kboot_orm::sqlite_col_int(stmt, 11) != 0;
    let pab2 = kboot_orm::sqlite_col_int(stmt, 12) != 0;
    let pab3 = kboot_orm::sqlite_col_int(stmt, 13) != 0;
    let pab4 = kboot_orm::sqlite_col_int(stmt, 14) != 0;
    var pol: u8[>..] = []; col_str(stmt, 15, pol);
    var cors: u8[>..] = []; col_str(stmt, 16, cors);
    let agg_v = kboot_orm::sqlite_col_int(stmt, 17);
    let c_at = kboot_orm::sqlite_col_int(stmt, 18);
    let u_at = kboot_orm::sqlite_col_int(stmt, 19);
    return bucket_ctx::BucketAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], agg_v, c_at, u_at, 0),
        name: kboot_ddd::clip(nm[..], 63),
        region: kboot_ddd::clip(reg[..], 31),
        owner_id: kboot_ddd::clip(own[..], 63),
        versioning: kboot_ddd::clip(ver_st[..], 15),
        object_lock_enabled: olock,
        default_retention_mode: kboot_ddd::clip(drm[..], 15),
        default_retention_days: drd,
        hard_quota_bytes: hq,
        used_bytes: used,
        object_count: ocnt,
        pab: bucket_ctx::PublicAccessBlock {
            block_public_acls: pab1,
            ignore_public_acls: pab2,
            block_public_policy: pab3,
            restrict_public_buckets: pab4,
        },
        policy_json: kboot_ddd::clip(pol[..], 4095),
        cors_json: kboot_ddd::clip(cors[..], 2047),
    };
}

let BUCKET_SELECT_COLS: const u8[:] = "id, name, region, owner_id, versioning, object_lock_enabled, default_retention_mode, default_retention_days, hard_quota_bytes, used_bytes, object_count, pab_block_public_acls, pab_ignore_public_acls, pab_block_public_policy, pab_restrict_public_buckets, policy_json, cors_json, version, created_at_ms, updated_at_ms";

@kboot_ddd::QueryHandler("GetBucket")
fn qry_get_bucket(db: const kboot_orm::Db&, name: const u8[:],
                  out: bucket_ctx::BucketAggregate&) -> bool, kboot_ddd::DomainError {
    var sql: u8[>..] = [];
    format(sql, "SELECT ", BUCKET_SELECT_COLS, " FROM kfs_buckets WHERE name = ?");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = read_bucket_row(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListBuckets")
fn qry_list_buckets(db: const kboot_orm::Db&,
                    out: bucket_ctx::BucketAggregate[>..]&) -> kboot_ddd::DomainError {
    var sql: u8[>..] = [];
    format(sql, "SELECT ", BUCKET_SELECT_COLS, " FROM kfs_buckets ORDER BY name ASC");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(read_bucket_row(stmt));
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateBucket")
fn cmd_create_bucket(db: const kboot_orm::Db&, name: const u8[:], region: const u8[:],
                     owner_id: const u8[:], object_lock_enabled: bool,
                     corr: const kboot_ddd::CorrelationContext&,
                     out: bucket_ctx::BucketAggregate&) -> kboot_ddd::DomainError {
    var existing = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if found { return kboot_ddd::err_conflict("BucketAlreadyOwnedByYou", name); }

    var events = kboot_ddd::EventCollector { .. };
    let b, derr = bucket_ctx::bucket_create(name, region, owner_id, object_lock_enabled, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let stmt, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_buckets (id, name, region, owner_id, versioning, object_lock_enabled, default_retention_mode, default_retention_days, hard_quota_bytes, used_bytes, object_count, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, '', 0, 0, 0, 0, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, b.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, b.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, b.region[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, b.owner_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, b.versioning[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, if b.object_lock_enabled { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, b.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, b.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, b.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("BucketAlreadyExists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events);
    if kboot_ddd::is_err(ec) { return ec; }
    out = b;
    return kboot_ddd::ok_err();
}

// Anchored in BucketQuotaAndDeleteSafety.tla (`NonEmptyBucketNeverDeleted`).
@kboot_ddd::CommandHandler("DeleteBucket")
fn cmd_delete_bucket(db: const kboot_orm::Db&, name: const u8[:],
                     corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_not_found("NoSuchBucket", name);
    }

    // Count all existing object rows (including versions & delete markers) and active multiparts inside tx
    let s1, e1 = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kfs_objects WHERE bucket = ?");
    if kboot_ddd::is_err(e1) { let _ = kboot_orm::db_rollback(db); return e1; }
    let _ = kboot_orm::sqlite_bind_text(s1, 1, name);
    var obj_cnt: i64 = 0;
    if kboot_orm::sqlite_step(s1) == kboot_orm::SQLITE_ROW { obj_cnt = kboot_orm::sqlite_col_int(s1, 0); }
    kboot_orm::sqlite_finalize(s1);

    let s2, e2 = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kfs_multipart_uploads WHERE bucket = ? AND status = 'Active'");
    if kboot_ddd::is_err(e2) { let _ = kboot_orm::db_rollback(db); return e2; }
    let _ = kboot_orm::sqlite_bind_text(s2, 1, name);
    var mpu_cnt: i64 = 0;
    if kboot_orm::sqlite_step(s2) == kboot_orm::SQLITE_ROW { mpu_cnt = kboot_orm::sqlite_col_int(s2, 0); }
    kboot_orm::sqlite_finalize(s2);

    let empty_spec = bucket_ctx::spec_bucket_empty_for_delete(obj_cnt, mpu_cnt);
    if !empty_spec.satisfied {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("BucketNotEmpty", empty_spec.reason[..]);
    }

    let sd1, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_bucket_tags WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd1, 1, name); let _ = kboot_orm::sqlite_step(sd1); kboot_orm::sqlite_finalize(sd1);
    let sd2, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_lifecycle_rules WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd2, 1, name); let _ = kboot_orm::sqlite_step(sd2); kboot_orm::sqlite_finalize(sd2);
    let sd2e, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_lifecycle_ext WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd2e, 1, name); let _ = kboot_orm::sqlite_step(sd2e); kboot_orm::sqlite_finalize(sd2e);
    let sd_n, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_notifications WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_n, 1, name); let _ = kboot_orm::sqlite_step(sd_n); kboot_orm::sqlite_finalize(sd_n);
    let sd_r, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_replication_rules WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_r, 1, name); let _ = kboot_orm::sqlite_step(sd_r); kboot_orm::sqlite_finalize(sd_r);
    let sd_rl, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_replication_ledger WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_rl, 1, name); let _ = kboot_orm::sqlite_step(sd_rl); kboot_orm::sqlite_finalize(sd_rl);
    let sd_cfg, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_bucket_config WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_cfg, 1, name); let _ = kboot_orm::sqlite_step(sd_cfg); kboot_orm::sqlite_finalize(sd_cfg);
    let sd_e, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_ext WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_e, 1, name); let _ = kboot_orm::sqlite_step(sd_e); kboot_orm::sqlite_finalize(sd_e);
    let sd_ot, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sd_ot, 1, name); let _ = kboot_orm::sqlite_step(sd_ot); kboot_orm::sqlite_finalize(sd_ot);
    let sd_mp, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_multipart_uploads WHERE bucket = ? AND status != 'Active'");
    let _ = kboot_orm::sqlite_bind_text(sd_mp, 1, name); let _ = kboot_orm::sqlite_step(sd_mp); kboot_orm::sqlite_finalize(sd_mp);
    let sd3, ed3 = kboot_orm::db_prepare(db, "DELETE FROM kfs_buckets WHERE name = ? AND version = ?");
    if kboot_ddd::is_err(ed3) { let _ = kboot_orm::db_rollback(db); return ed3; }
    let _ = kboot_orm::sqlite_bind_text(sd3, 1, name);
    let _ = kboot_orm::sqlite_bind_int(sd3, 2, b.meta.version);
    let _ = kboot_orm::sqlite_step(sd3);
    kboot_orm::sqlite_finalize(sd3);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("concurrent bucket modification during delete");
    }

    var events = kboot_ddd::EventCollector { .. };
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", name, "\"}");
    let _ = kboot_ddd::collector_record(events, "bucket.deleted", "Bucket", b.meta, corr, pl[..]);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return commit_uow(db, uow, events);
}

@kboot_ddd::CommandHandler("PutBucketVersioning")
fn cmd_put_bucket_versioning(db: const kboot_orm::Db&, name: const u8[:], status: const u8[:],
                             corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    let old_ver = b.meta.version;
    var events = kboot_ddd::EventCollector { .. };
    let derr = bucket_ctx::bucket_set_versioning(b, status, events, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_buckets SET versioning = ?, version = ?, updated_at_ms = ? WHERE name = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, b.versioning[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, b.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, b.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, old_ver);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("concurrent bucket versioning update conflict");
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return commit_uow(db, uow, events);
}

@kboot_ddd::CommandHandler("PutBucketObjectLock")
fn cmd_put_bucket_object_lock(db: const kboot_orm::Db&, name: const u8[:],
                              mode: const u8[:], days: i64) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    let old_ver = b.meta.version;
    let derr = bucket_ctx::bucket_set_default_retention(b, mode, days);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_buckets SET object_lock_enabled = ?, default_retention_mode = ?, default_retention_days = ?, version = ?, updated_at_ms = ? WHERE name = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if b.object_lock_enabled { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, b.default_retention_mode[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, b.default_retention_days);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, b.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, b.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, old_ver);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("concurrent bucket object lock update conflict");
    }
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutBucketQuota")
fn cmd_put_bucket_quota(db: const kboot_orm::Db&, name: const u8[:], hard_quota_bytes: i64,
                        corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    let old_ver = b.meta.version;
    var events = kboot_ddd::EventCollector { .. };
    let derr = bucket_ctx::bucket_set_quota(b, hard_quota_bytes, events, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_buckets SET hard_quota_bytes = ?, version = ?, updated_at_ms = ? WHERE name = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, b.hard_quota_bytes);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, b.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, b.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, old_ver);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("concurrent bucket quota update conflict");
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return commit_uow(db, uow, events);
}

@kboot_ddd::CommandHandler("PutBucketPolicy")
fn cmd_put_bucket_policy(db: const kboot_orm::Db&, name: const u8[:], policy_json: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    if policy_json.len > 0 && b.pab.block_public_policy && iam_ctx::policy_grants_public_access(policy_json) {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_forbidden("Access Denied: PublicAccessBlock blocks public bucket policies");
    }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_buckets SET policy_json = ?, version = version + 1, updated_at_ms = ? WHERE name = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, policy_json);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutBucketPublicAccessBlock")
fn cmd_put_bucket_pab(db: const kboot_orm::Db&, name: const u8[:],
                      pab: const bucket_ctx::PublicAccessBlock&) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    let stmt, perr = kboot_orm::db_prepare(db,
        "UPDATE kfs_buckets SET pab_block_public_acls = ?, pab_ignore_public_acls = ?, pab_block_public_policy = ?, pab_restrict_public_buckets = ?, version = version + 1, updated_at_ms = ? WHERE name = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if pab.block_public_acls { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, if pab.ignore_public_acls { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, if pab.block_public_policy { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, if pab.restrict_public_buckets { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, name);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutBucketCors")
fn cmd_put_bucket_cors(db: const kboot_orm::Db&, name: const u8[:], cors_json: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, name, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", name); }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_buckets SET cors_json = ?, version = version + 1, updated_at_ms = ? WHERE name = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, cors_json);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::QueryHandler("GetBucketTags")
fn qry_get_bucket_tags(db: const kboot_orm::Db&, bucket: const u8[:], out: TagKV[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT tag_key, tag_val FROM kfs_bucket_tags WHERE bucket = ? ORDER BY tag_key ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var k: u8[>..] = []; col_str(stmt, 0, k);
        var v: u8[>..] = []; col_str(stmt, 1, v);
        out.push(TagKV { key: kboot_ddd::clip(k[..], 129), value: kboot_ddd::clip(v[..], 257) });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("PutBucketTags")
fn cmd_put_bucket_tags(db: const kboot_orm::Db&, bucket: const u8[:], tags: const TagKV[:]) -> kboot_ddd::DomainError {
    if tags.len > 50 {
        return kboot_ddd::err_validation("BadRequest", "Bucket tags cannot be greater than 50");
    }
    for i in tags.len {
        if !bucket_ctx::tag_kv_valid(tags[i].key[..], tags[i].value[..]) {
            return kboot_ddd::err_validation("InvalidTag", "tag key or value contains invalid characters");
        }
        for j in (i + 1)..tags.len {
            if tags[i].key[..] == tags[j].key[..] {
                return kboot_ddd::err_validation("InvalidTag", "Cannot provide multiple Tags with the same key");
            }
        }
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_bucket_tags WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sdel, 1, bucket);
    let _ = kboot_orm::sqlite_step(sdel);
    kboot_orm::sqlite_finalize(sdel);

    for i in tags.len {
        let sins, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO kfs_bucket_tags (bucket, tag_key, tag_val) VALUES (?, ?, ?)");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
        let _ = kboot_orm::sqlite_bind_text(sins, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(sins, 2, tags[i].key[..]);
        let _ = kboot_orm::sqlite_bind_text(sins, 3, tags[i].value[..]);
        let _ = kboot_orm::sqlite_step(sins);
        kboot_orm::sqlite_finalize(sins);
    }
    return db_commit_or_rollback(db);
}

fn lifecycle_tags_match(filter_tags_json: const u8[:], obj_tags: const TagKV[:]) -> bool {
    if filter_tags_json.len == 0 { return true; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(filter_tags_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    match doc.val {
        Arr => {
            var cur = doc.first;
            while cur {
                let rk, okk = json::as_string(json::member(cur, "k"));
                let rv, okv = json::as_string(json::member(cur, "v"));
                if !okk || !okv { return false; }
                var found = false;
                for ti in obj_tags.len {
                    if obj_tags[ti].key[..] == rk && obj_tags[ti].value[..] == rv {
                        found = true;
                        break;
                    }
                }
                if !found { return false; }
                cur .= cur.next;
            }
            return true;
        },
        _ => { return false; },
    }
}

@kboot_ddd::QueryHandler("ListLifecycleRules")
fn qry_list_lifecycle_rules(db: const kboot_orm::Db&, bucket: const u8[:],
                            out: bucket_ctx::LifecycleRule[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT r.rule_id, r.prefix, r.enabled, r.expiration_days, r.noncurrent_days, r.abort_mpu_days, COALESCE(e.expiration_date_sec, 0), COALESCE(e.expired_obj_delete_marker, 0), COALESCE(e.use_filter, 0), COALESCE(e.filter_tags_json, '') FROM kfs_lifecycle_rules r LEFT JOIN kfs_lifecycle_ext e ON e.bucket = r.bucket AND e.rule_id = r.rule_id WHERE r.bucket = ? ORDER BY COALESCE(e.rule_order, 0) ASC, r.rule_id ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var rid: u8[>..] = []; col_str(stmt, 0, rid);
        var pfx: u8[>..] = []; col_str(stmt, 1, pfx);
        let en = kboot_orm::sqlite_col_int(stmt, 2) != 0;
        let exp = kboot_orm::sqlite_col_int(stmt, 3);
        let nc = kboot_orm::sqlite_col_int(stmt, 4);
        let mpu = kboot_orm::sqlite_col_int(stmt, 5);
        let exp_dt = kboot_orm::sqlite_col_int(stmt, 6);
        let exp_dm = kboot_orm::sqlite_col_int(stmt, 7) != 0;
        let uf = kboot_orm::sqlite_col_int(stmt, 8) != 0;
        var ftj: u8[>..] = []; col_str(stmt, 9, ftj);
        out.push(bucket_ctx::LifecycleRule {
            id: kboot_ddd::clip(rid[..], 256),
            prefix: kboot_ddd::clip(pfx[..], 255),
            enabled: en,
            expiration_days: exp,
            noncurrent_days: nc,
            abort_mpu_days: mpu,
            expiration_date_sec: exp_dt,
            expired_object_delete_marker: exp_dm,
            use_filter: uf,
            filter_tags_json: kboot_ddd::clip(ftj[..], 1023),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("PutLifecycleRules")
fn cmd_put_lifecycle_rules(db: const kboot_orm::Db&, bucket: const u8[:],
                           rules: const bucket_ctx::LifecycleRule[:]) -> kboot_ddd::DomainError {
    for i in rules.len {
        let verr = bucket_ctx::lifecycle_rule_validate(rules[i]);
        if kboot_ddd::is_err(verr) { return verr; }
        for j in (i + 1)..rules.len {
            if rules[i].id[..] == rules[j].id[..] {
                return kboot_ddd::err_validation("lifecycle_id", "Rule ID must be unique");
            }
        }
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }

    let sdel, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_lifecycle_rules WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sdel, 1, bucket);
    let _ = kboot_orm::sqlite_step(sdel);
    kboot_orm::sqlite_finalize(sdel);

    let sdele, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_lifecycle_ext WHERE bucket = ?");
    let _ = kboot_orm::sqlite_bind_text(sdele, 1, bucket);
    let _ = kboot_orm::sqlite_step(sdele);
    kboot_orm::sqlite_finalize(sdele);

    for i in rules.len {
        let sins, perr = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_lifecycle_rules (bucket, rule_id, prefix, enabled, expiration_days, noncurrent_days, abort_mpu_days) VALUES (?, ?, ?, ?, ?, ?, ?)");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
        let _ = kboot_orm::sqlite_bind_text(sins, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(sins, 2, rules[i].id[..]);
        let _ = kboot_orm::sqlite_bind_text(sins, 3, rules[i].prefix[..]);
        let _ = kboot_orm::sqlite_bind_int(sins, 4, if rules[i].enabled { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(sins, 5, rules[i].expiration_days);
        let _ = kboot_orm::sqlite_bind_int(sins, 6, rules[i].noncurrent_days);
        let _ = kboot_orm::sqlite_bind_int(sins, 7, rules[i].abort_mpu_days);
        let _ = kboot_orm::sqlite_step(sins);
        kboot_orm::sqlite_finalize(sins);

        let sinse, perre = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_lifecycle_ext (bucket, rule_id, expiration_date_sec, expired_obj_delete_marker, use_filter, filter_tags_json, rule_order) VALUES (?, ?, ?, ?, ?, ?, ?)");
        if kboot_ddd::is_err(perre) { let _ = kboot_orm::db_rollback(db); return perre; }
        let _ = kboot_orm::sqlite_bind_text(sinse, 1, bucket);
        let _ = kboot_orm::sqlite_bind_text(sinse, 2, rules[i].id[..]);
        let _ = kboot_orm::sqlite_bind_int(sinse, 3, rules[i].expiration_date_sec);
        let _ = kboot_orm::sqlite_bind_int(sinse, 4, if rules[i].expired_object_delete_marker { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(sinse, 5, if rules[i].use_filter { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_text(sinse, 6, rules[i].filter_tags_json[..]);
        let _ = kboot_orm::sqlite_bind_int(sinse, 7, i);
        let _ = kboot_orm::sqlite_step(sinse);
        kboot_orm::sqlite_finalize(sinse);
    }
    return db_commit_or_rollback(db);
}

@kboot_ddd::QueryHandler("GetBucketConfig")
fn qry_get_bucket_config(db: const kboot_orm::Db&, bucket: const u8[:], out: BucketConfig&) -> kboot_ddd::DomainError {
    out = BucketConfig { .. };
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT pab_set, sse_algo, kms_key_id, acl, logging_xml FROM kfs_bucket_config WHERE bucket = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.pab_set = kboot_orm::sqlite_col_int(stmt, 0) != 0;
        var sa: u8[>..] = []; col_str(stmt, 1, sa); out.sse_algo = kboot_ddd::clip(sa[..], 15);
        var kid: u8[>..] = []; col_str(stmt, 2, kid); out.kms_key_id = kboot_ddd::clip(kid[..], 127);
        var acl: u8[>..] = []; col_str(stmt, 3, acl); out.acl = kboot_ddd::clip(if acl.len > 0 { acl[..] } else { "private" }, 31);
        var lx: u8[>..] = []; col_str(stmt, 4, lx); out.logging_xml = kboot_ddd::clip(lx[..], 2047);
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn ensure_bucket_config_row(db: const kboot_orm::Db&, bucket: const u8[:]) {
    let si, perr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO kfs_bucket_config (bucket) VALUES (?)");
    if !kboot_ddd::is_err(perr) {
        let _ = kboot_orm::sqlite_bind_text(si, 1, bucket);
        let _ = kboot_orm::sqlite_step(si);
        kboot_orm::sqlite_finalize(si);
    }
}

@kboot_ddd::CommandHandler("SetBucketPabFlag")
fn cmd_set_bucket_pab_flag(db: const kboot_orm::Db&, bucket: const u8[:], is_set: bool) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    ensure_bucket_config_row(db, bucket);
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_bucket_config SET pab_set = ? WHERE bucket = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if is_set { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, bucket);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutBucketEncryption")
fn cmd_put_bucket_encryption(db: const kboot_orm::Db&, bucket: const u8[:],
                             sse_algo: const u8[:], kms_key_id: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    ensure_bucket_config_row(db, bucket);
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_bucket_config SET sse_algo = ?, kms_key_id = ? WHERE bucket = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, sse_algo);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, kms_key_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, bucket);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("DeleteBucketEncryption")
fn cmd_delete_bucket_encryption(db: const kboot_orm::Db&, bucket: const u8[:]) -> kboot_ddd::DomainError {
    return cmd_put_bucket_encryption(db, bucket, "", "");
}

@kboot_ddd::CommandHandler("PutBucketAcl")
fn cmd_put_bucket_acl(db: const kboot_orm::Db&, bucket: const u8[:], acl: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    ensure_bucket_config_row(db, bucket);
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_bucket_config SET acl = ? WHERE bucket = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, acl);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, bucket);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}

@kboot_ddd::CommandHandler("PutBucketLogging")
fn cmd_put_bucket_logging(db: const kboot_orm::Db&, bucket: const u8[:], logging_xml: const u8[:]) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var b = bucket_ctx::BucketAggregate { .. };
    let found, qerr = qry_get_bucket(db, bucket, b);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }
    if !found { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("NoSuchBucket", bucket); }
    ensure_bucket_config_row(db, bucket);
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kfs_bucket_config SET logging_xml = ? WHERE bucket = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, logging_xml);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, bucket);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return db_commit_or_rollback(db);
}
