// Application Layer: Enterprise Storage Services
// Multi-Pool Expansion & Decommission, Event Notifications & Outbox, Bucket & Site Replication,
// ILM Remote Tiering, S3 Select, OIDC/STS AssumeRoleWithWebIdentity, Keystone v3,
// S3 Tables (Apache Iceberg REST Catalog), and S3 Vectors Similarity Search.

namespace enterprise_service;

import std;
import json;
import base64;
import crypto_tls;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.erasure_ctx;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.iam_ctx;
import src.domain.enterprise_ctx;
import src.domain.raft_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.shard_store;
import src.infrastructure.peer_rpc;
import src.application.bucket_service;
import src.application.object_service;
import src.application.admin_service;

// ---------------------------------------------------------------------------
// 1. Multi-Pool Expansion & Graceful Pool Decommission
// Anchored in DistributedShardAndPoolDecommission.tla
// ---------------------------------------------------------------------------

struct PoolDecommissionSummary {
    objects_migrated: i64 = 0,
    objects_failed: i64 = 0,
    retired: bool = false,
}

struct MigItem {
    bucket: u8[..63] = "",
    key: u8[..511] = "",
    vid: u8[..63] = "",
    cid: u8[..63] = "",
    stored_len: i64 = 0,
    ek: i64 = 1,
    em: i64 = 0,
    ss: i64 = 0,
}

struct RepRule {
    bucket: u8[..63] = "",
    rule_id: u8[..63] = "",
    prefix: u8[..255] = "",
    endpoint: u8[..255] = "",
    tbucket: u8[..63] = "",
    ak: u8[..63] = "",
    sk: u8[..127] = "",
    region: u8[..31] = "",
}

struct RepItem {
    key: u8[..511] = "",
    vid: u8[..63] = "",
    is_dm: bool = false,
    seq: i64 = 0,
    ct: u8[..127] = "",
}

struct ScoredVec {
    key: u8[..127] = "",
    dist: f64 = 0.0,
    meta: u8[..511] = "{}",
}

fn ensure_default_pool(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&) {
    var csv: u8[>..] = [];
    for i in pool.drive_count {
        if i > 0 { csv.push(','); }
        csv.append(pool.drives[i].path[..]);
    }
    let now_m = kboot_ddd::now_ms();
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR IGNORE INTO kfs_pools (pool_id, drives_csv, parity, status, created_at_ms, updated_at_ms) VALUES ('pool-0', ?, ?, 'Active', ?, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, csv[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, pool.erasure.parity_shards);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, now_m);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, now_m);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
}

fn qry_list_pools_json(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT pool_id, drives_csv, parity, status FROM kfs_pools ORDER BY pool_id");
    if kboot_ddd::is_err(err) { return err; }
    out.append("{\"pools\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var pid: u8[>..] = []; bucket_service::col_str(stmt, 0, pid);
        var csv: u8[>..] = []; bucket_service::col_str(stmt, 1, csv);
        let par = kboot_orm::sqlite_col_int(stmt, 2);
        var st: u8[>..] = []; bucket_service::col_str(stmt, 3, st);
        out.append("{\"pool_id\":"); json::format_string(out, pid[..]);
        out.append(",\"drives_csv\":"); json::format_string(out, csv[..]);
        out.append(",\"parity\":"); format(out, par);
        out.append(",\"status\":"); json::format_string(out, st[..]);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("ExpandPool")
fn cmd_pool_expand(db: const kboot_orm::Db&, default_pool: const shard_store::DrivePool&,
                   pool_id: const u8[:], drives_csv: const u8[:], parity: i64) -> kboot_ddd::DomainError {
    if pool_id.len == 0 || pool_id.len > 31 {
        return kboot_ddd::err_validation("pool_id", "pool_id must be 1..31 chars");
    }
    var new_p, perr = shard_store::pool_from_csv(drives_csv, parity);
    if kboot_ddd::is_err(perr) { return perr; }
    new_p.cluster_secret = default_pool.cluster_secret;
    let healthy = shard_store::pool_init_dirs(new_p);
    if healthy < erasure_ctx::write_quorum(new_p.erasure) {
        return kboot_ddd::err_infra("pool_expand", "new pool does not meet erasure write quorum");
    }
    let now_m = kboot_ddd::now_ms();
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_pools (pool_id, drives_csv, parity, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 'Active', ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pool_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, drives_csv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, new_p.erasure.parity_shards);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, now_m);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, now_m);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_conflict("PoolAlreadyExists", pool_id);
    }
    return kboot_ddd::ok_err();
}

// Gracefully drain and retire `src_pool_id` by migrating every live object to `dst_pool_id`.
@kboot_ddd::CommandHandler("DecommissionPool")
fn cmd_pool_decommission(db: const kboot_orm::Db&, default_pool: const shard_store::DrivePool&,
                         src_pool_id: const u8[:], dst_pool_id: const u8[:],
                         sum: PoolDecommissionSummary&) -> kboot_ddd::DomainError {
    sum = PoolDecommissionSummary { .. };
    ensure_default_pool(db, default_pool);
    if src_pool_id == dst_pool_id {
        return kboot_ddd::err_validation("pool_id", "source and destination pools must differ");
    }

    // Verify source status and count other Active pools
    var src_status: u8[>..] = [];
    var other_active: i64 = 0;
    var dst_active = false;
    let s1, e1 = kboot_orm::db_prepare(db, "SELECT pool_id, status FROM kfs_pools");
    if kboot_ddd::is_err(e1) { return e1; }
    while kboot_orm::sqlite_step(s1) == kboot_orm::SQLITE_ROW {
        var pid: u8[>..] = []; bucket_service::col_str(s1, 0, pid);
        var st: u8[>..] = []; bucket_service::col_str(s1, 1, st);
        if pid[..] == src_pool_id { src_status.append(st[..]); }
        else if st[..] == "Active" {
            other_active += 1;
            if pid[..] == dst_pool_id { dst_active = true; }
        }
    }
    kboot_orm::sqlite_finalize(s1);
    if src_status.len == 0 { return kboot_ddd::err_not_found("NoSuchPool", src_pool_id); }
    if !dst_active { return kboot_ddd::err_validation("dst_pool_id", "destination pool must be Active"); }

    let dguard = enterprise_ctx::spec_pool_can_start_decommission(src_status[..], other_active);
    if !dguard.satisfied {
        return kboot_ddd::err_invariant("PoolDecommissionDenied", dguard.reason[..]);
    }

    // Transition src_pool_id -> Draining
    let su1, _ = kboot_orm::db_prepare(db, "UPDATE kfs_pools SET status = 'Draining', updated_at_ms = ? WHERE pool_id = ?");
    let _ = kboot_orm::sqlite_bind_int(su1, 1, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(su1, 2, src_pool_id);
    let _ = kboot_orm::sqlite_step(su1);
    kboot_orm::sqlite_finalize(su1);

    var src_pool = shard_store::DrivePool { .. };
    var dst_pool = shard_store::DrivePool { .. };
    let _ = object_service::load_pool_by_id(db, default_pool, src_pool_id, src_pool);
    let _ = object_service::load_pool_by_id(db, default_pool, dst_pool_id, dst_pool);

    // Find all objects residing on src_pool_id (including rows without kfs_object_ext if src == pool-0)
    var qsql: u8[>..] = [];
    if src_pool_id == "pool-0" {
        qsql.append("SELECT o.bucket, o.obj_key, o.version_id, o.content_id, o.stored_len, o.erasure_k, o.erasure_m, o.shard_size FROM kfs_objects o LEFT JOIN kfs_object_ext e ON o.bucket=e.bucket AND o.obj_key=e.obj_key AND o.version_id=e.version_id WHERE o.is_delete_marker = 0 AND o.content_id != '' AND (e.pool_id IS NULL OR e.pool_id = 'pool-0') AND (e.tier_name IS NULL OR e.tier_name = '')");
    } else {
        qsql.append("SELECT o.bucket, o.obj_key, o.version_id, o.content_id, o.stored_len, o.erasure_k, o.erasure_m, o.shard_size FROM kfs_objects o JOIN kfs_object_ext e ON o.bucket=e.bucket AND o.obj_key=e.obj_key AND o.version_id=e.version_id WHERE o.is_delete_marker = 0 AND o.content_id != '' AND e.pool_id = ? AND e.tier_name = ''");
    }
    let sq, eq = kboot_orm::db_prepare(db, qsql[..]);
    if kboot_ddd::is_err(eq) { return eq; }
    if src_pool_id != "pool-0" {
        let _ = kboot_orm::sqlite_bind_text(sq, 1, src_pool_id);
    }

    var items: MigItem[>..] = [];
    while kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
        var b: u8[>..] = []; bucket_service::col_str(sq, 0, b);
        var k: u8[>..] = []; bucket_service::col_str(sq, 1, k);
        var v: u8[>..] = []; bucket_service::col_str(sq, 2, v);
        var c: u8[>..] = []; bucket_service::col_str(sq, 3, c);
        items.push(MigItem {
            bucket: kboot_ddd::clip(b[..], 63),
            key: kboot_ddd::clip(k[..], 511),
            vid: kboot_ddd::clip(v[..], 63),
            cid: kboot_ddd::clip(c[..], 63),
            stored_len: kboot_orm::sqlite_col_int(sq, 4),
            ek: kboot_orm::sqlite_col_int(sq, 5),
            em: kboot_orm::sqlite_col_int(sq, 6),
            ss: kboot_orm::sqlite_col_int(sq, 7),
        });
    }
    kboot_orm::sqlite_finalize(sq);

    for i in items.len {
        let it = items[i];
        var raw: u8[>..] = [];
        var rmet = shard_store::ReadMetrics { .. };
        let rerr = shard_store::get_content(src_pool, it.cid[..], it.stored_len, it.ek, it.em, it.ss, false, raw, rmet);
        if kboot_ddd::is_err(rerr) {
            sum.objects_failed += 1;
            continue;
        }
        var new_cid: u8[>..] = [];
        kboot_ddd::uuid_v4(new_cid);
        let new_ss, _, werr = shard_store::put_content(dst_pool, new_cid[..], raw[..]);
        if kboot_ddd::is_err(werr) {
            sum.objects_failed += 1;
            continue;
        }
        // Wrap kfs_objects + kfs_object_ext pool pointer updates in one atomic transaction
        if kboot_ddd::is_err(kboot_orm::db_begin(db)) {
            shard_store::delete_content(dst_pool, new_cid[..], dst_pool.erasure.data_shards + dst_pool.erasure.parity_shards);
            sum.objects_failed += 1;
            continue;
        }
        let uo, euo = kboot_orm::db_prepare(db,
            "UPDATE kfs_objects SET content_id = ?, erasure_k = ?, erasure_m = ?, shard_size = ?, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND version_id = ?");
        if kboot_ddd::is_err(euo) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(dst_pool, new_cid[..], dst_pool.erasure.data_shards + dst_pool.erasure.parity_shards);
            sum.objects_failed += 1;
            continue;
        }
        let _ = kboot_orm::sqlite_bind_text(uo, 1, new_cid[..]);
        let _ = kboot_orm::sqlite_bind_int(uo, 2, dst_pool.erasure.data_shards);
        let _ = kboot_orm::sqlite_bind_int(uo, 3, dst_pool.erasure.parity_shards);
        let _ = kboot_orm::sqlite_bind_int(uo, 4, new_ss);
        let _ = kboot_orm::sqlite_bind_int(uo, 5, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(uo, 6, it.bucket[..]);
        let _ = kboot_orm::sqlite_bind_text(uo, 7, it.key[..]);
        let _ = kboot_orm::sqlite_bind_text(uo, 8, it.vid[..]);
        let rc_uo = kboot_orm::sqlite_step(uo);
        kboot_orm::sqlite_finalize(uo);
        if rc_uo != kboot_orm::SQLITE_DONE {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(dst_pool, new_cid[..], dst_pool.erasure.data_shards + dst_pool.erasure.parity_shards);
            sum.objects_failed += 1;
            continue;
        }

        let ue, eue = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_object_ext (bucket, obj_key, version_id, pool_id, tier_name, tier_key, compressed, kms_key_id) VALUES (?, ?, ?, ?, '', '', 0, '') ON CONFLICT(bucket, obj_key, version_id) DO UPDATE SET pool_id = excluded.pool_id");
        if kboot_ddd::is_err(eue) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(dst_pool, new_cid[..], dst_pool.erasure.data_shards + dst_pool.erasure.parity_shards);
            sum.objects_failed += 1;
            continue;
        }
        let _ = kboot_orm::sqlite_bind_text(ue, 1, it.bucket[..]);
        let _ = kboot_orm::sqlite_bind_text(ue, 2, it.key[..]);
        let _ = kboot_orm::sqlite_bind_text(ue, 3, it.vid[..]);
        let _ = kboot_orm::sqlite_bind_text(ue, 4, dst_pool_id);
        let rc_ue = kboot_orm::sqlite_step(ue);
        kboot_orm::sqlite_finalize(ue);
        if rc_ue != kboot_orm::SQLITE_DONE || kboot_ddd::is_err(kboot_orm::db_commit(db)) {
            let _ = kboot_orm::db_rollback(db);
            shard_store::delete_content(dst_pool, new_cid[..], dst_pool.erasure.data_shards + dst_pool.erasure.parity_shards);
            sum.objects_failed += 1;
            continue;
        }

        if object_service::content_id_refcount(db, it.cid[..]) == 0 {
            shard_store::delete_content(src_pool, it.cid[..], it.ek + it.em);
        }
        sum.objects_migrated += 1;
    }

    let rguard = enterprise_ctx::spec_pool_can_retire("Draining", sum.objects_failed);
    if rguard.satisfied {
        let su2, _ = kboot_orm::db_prepare(db, "UPDATE kfs_pools SET status = 'Retired', updated_at_ms = ? WHERE pool_id = ?");
        let _ = kboot_orm::sqlite_bind_int(su2, 1, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(su2, 2, src_pool_id);
        let _ = kboot_orm::sqlite_step(su2);
        kboot_orm::sqlite_finalize(su2);
        sum.retired = true;
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 2. Bucket Event Notifications & Transactional Webhook Outbox
// Anchored in ReplicationAndEventOutbox.tla
// ---------------------------------------------------------------------------

fn cmd_put_notification_rule(db: const kboot_orm::Db&, bucket: const u8[:],
                             r: const enterprise_ctx::NotificationRule&) -> kboot_ddd::DomainError {
    if r.id.len == 0 || r.webhook_url.len == 0 {
        return kboot_ddd::err_validation("notification", "rule id and webhook_url required");
    }
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_notifications (bucket, rule_id, event_pattern, prefix, suffix, webhook_url) VALUES (?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, r.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, r.event_pattern[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, r.prefix[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, r.suffix[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, r.webhook_url[..]);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_get_notifications_json(db: const kboot_orm::Db&, bucket: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT rule_id, event_pattern, prefix, suffix, webhook_url FROM kfs_notifications WHERE bucket = ? ORDER BY rule_id");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    out.append("{\"rules\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var rid: u8[>..] = []; bucket_service::col_str(stmt, 0, rid);
        var ep: u8[>..] = []; bucket_service::col_str(stmt, 1, ep);
        var pfx: u8[>..] = []; bucket_service::col_str(stmt, 2, pfx);
        var sfx: u8[>..] = []; bucket_service::col_str(stmt, 3, sfx);
        var url: u8[>..] = []; bucket_service::col_str(stmt, 4, url);
        out.append("{\"id\":"); json::format_string(out, rid[..]);
        out.append(",\"event_pattern\":"); json::format_string(out, ep[..]);
        out.append(",\"prefix\":"); json::format_string(out, pfx[..]);
        out.append(",\"suffix\":"); json::format_string(out, sfx[..]);
        out.append(",\"webhook_url\":"); json::format_string(out, url[..]);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_emit_object_event(db: const kboot_orm::Db&, bucket: const u8[:], key: const u8[:],
                         event_name: const u8[:], size_bytes: i64, etag: const u8[:]) {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT rule_id, event_pattern, prefix, suffix, webhook_url FROM kfs_notifications WHERE bucket = ?");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    var rules: enterprise_ctx::NotificationRule[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var rid: u8[>..] = []; bucket_service::col_str(stmt, 0, rid);
        var ep: u8[>..] = []; bucket_service::col_str(stmt, 1, ep);
        var pfx: u8[>..] = []; bucket_service::col_str(stmt, 2, pfx);
        var sfx: u8[>..] = []; bucket_service::col_str(stmt, 3, sfx);
        var url: u8[>..] = []; bucket_service::col_str(stmt, 4, url);
        rules.push(enterprise_ctx::NotificationRule {
            id: kboot_ddd::clip(rid[..], 127),
            event_pattern: kboot_ddd::clip(ep[..], 63),
            prefix: kboot_ddd::clip(pfx[..], 255),
            suffix: kboot_ddd::clip(sfx[..], 127),
            webhook_url: kboot_ddd::clip(url[..], 511),
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    for i in rules.len {
        let r = rules[i];
        if !enterprise_ctx::notification_matches(r, event_name, key) { continue; }
        var eid: u8[>..] = [];
        kboot_ddd::uuid_v4(eid);
        let now_m = kboot_ddd::now_ms();
        var pl: u8[>..] = [];
        pl.append("{\"Records\":[{\"eventName\":");
        json::format_string(pl, event_name);
        pl.append(",\"eventTimeMs\":"); format(pl, now_m);
        pl.append(",\"s3\":{\"bucket\":{\"name\":");
        json::format_string(pl, bucket);
        pl.append("},\"object\":{\"key\":");
        json::format_string(pl, key);
        pl.append(",\"size\":"); format(pl, size_bytes);
        pl.append(",\"eTag\":"); json::format_string(pl, etag);
        pl.append("}}}]}");

        let http_st = peer_rpc::deliver_webhook_json(r.webhook_url[..], pl[..]);
        let st_str = if http_st >= 200 && http_st < 300 { "Delivered" } else { "Pending" };

        let si, ei = kboot_orm::db_prepare(db,
            "INSERT INTO kfs_event_outbox (id, bucket, obj_key, event_name, webhook_url, payload_json, status, attempts, last_http_status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)");
        if !kboot_ddd::is_err(ei) {
            let _ = kboot_orm::sqlite_bind_text(si, 1, eid[..]);
            let _ = kboot_orm::sqlite_bind_text(si, 2, bucket);
            let _ = kboot_orm::sqlite_bind_text(si, 3, key);
            let _ = kboot_orm::sqlite_bind_text(si, 4, event_name);
            let _ = kboot_orm::sqlite_bind_text(si, 5, r.webhook_url[..]);
            let _ = kboot_orm::sqlite_bind_text(si, 6, pl[..]);
            let _ = kboot_orm::sqlite_bind_text(si, 7, st_str);
            let _ = kboot_orm::sqlite_bind_int(si, 8, http_st);
            let _ = kboot_orm::sqlite_bind_int(si, 9, now_m);
            let _ = kboot_orm::sqlite_bind_int(si, 10, now_m);
            let _ = kboot_orm::sqlite_step(si);
            kboot_orm::sqlite_finalize(si);
        }
        if st_str == "Pending" {
            let sr, esr = kboot_orm::db_prepare(db,
                "INSERT OR REPLACE INTO kfs_outbox_retry (event_id, next_retry_ms) VALUES (?, ?)");
            if !kboot_ddd::is_err(esr) {
                let _ = kboot_orm::sqlite_bind_text(sr, 1, eid[..]);
                let _ = kboot_orm::sqlite_bind_int(sr, 2, now_m + raft_ctx::calc_outbox_backoff_ms(1));
                let _ = kboot_orm::sqlite_step(sr);
                kboot_orm::sqlite_finalize(sr);
            }
        }
    }
}

struct OutboxRetryItem {
    id: u8[..63] = "",
    url: u8[..511] = "",
    payload: u8[..2047] = "",
    status: u8[..31] = "",
    attempts: i64 = 0,
}

// Persistent Exponential-Backoff Outbox Retry Worker.
// Anchored in OutboxRetryAndRateLimitSafety.tla (`OutboxEventuallyDeliveredOrDeadLetter`, `NoDuplicateSuccessDelivery`).
fn cmd_retry_event_outbox(db: const kboot_orm::Db&, now_ms: i64) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT o.id, o.webhook_url, o.payload_json, o.status, o.attempts FROM kfs_event_outbox o LEFT JOIN kfs_outbox_retry r ON o.id = r.event_id WHERE o.status = 'Pending' AND (r.next_retry_ms IS NULL OR r.next_retry_ms <= ?) ORDER BY o.created_at_ms ASC LIMIT 32");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, now_ms);
    var items: OutboxRetryItem[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
        var u: u8[>..] = []; bucket_service::col_str(stmt, 1, u);
        var p: u8[>..] = []; bucket_service::col_str(stmt, 2, p);
        var st: u8[>..] = []; bucket_service::col_str(stmt, 3, st);
        let att = kboot_orm::sqlite_col_int(stmt, 4);
        items.push(OutboxRetryItem {
            id: kboot_ddd::clip(id[..], 63),
            url: kboot_ddd::clip(u[..], 511),
            payload: kboot_ddd::clip(p[..], 2047),
            status: kboot_ddd::clip(st[..], 31),
            attempts: att,
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    var delivered_cnt: i64 = 0;
    for i in items.len {
        let it = items[i];
        let http_st = peer_rpc::deliver_webhook_json(it.url[..], it.payload[..]);
        let next_att = it.attempts + 1;
        let next_st = raft_ctx::spec_outbox_next_status(it.status[..], next_att, http_st);
        if next_st == "Delivered" { delivered_cnt += 1; }

        let su, esu = kboot_orm::db_prepare(db,
            "UPDATE kfs_event_outbox SET status = ?, attempts = ?, last_http_status = ?, updated_at_ms = ? WHERE id = ? AND status = 'Pending'");
        if !kboot_ddd::is_err(esu) {
            let _ = kboot_orm::sqlite_bind_text(su, 1, next_st);
            let _ = kboot_orm::sqlite_bind_int(su, 2, next_att);
            let _ = kboot_orm::sqlite_bind_int(su, 3, http_st);
            let _ = kboot_orm::sqlite_bind_int(su, 4, now_ms);
            let _ = kboot_orm::sqlite_bind_text(su, 5, it.id[..]);
            let _ = kboot_orm::sqlite_step(su);
            kboot_orm::sqlite_finalize(su);
        }
        if next_st == "Pending" {
            let sr, esr = kboot_orm::db_prepare(db,
                "INSERT OR REPLACE INTO kfs_outbox_retry (event_id, next_retry_ms) VALUES (?, ?)");
            if !kboot_ddd::is_err(esr) {
                let _ = kboot_orm::sqlite_bind_text(sr, 1, it.id[..]);
                let _ = kboot_orm::sqlite_bind_int(sr, 2, now_ms + raft_ctx::calc_outbox_backoff_ms(next_att));
                let _ = kboot_orm::sqlite_step(sr);
                kboot_orm::sqlite_finalize(sr);
            }
        } else {
            let sd, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_outbox_retry WHERE event_id = ?");
            let _ = kboot_orm::sqlite_bind_text(sd, 1, it.id[..]);
            let _ = kboot_orm::sqlite_step(sd);
            kboot_orm::sqlite_finalize(sd);
        }
    }
    return delivered_cnt;
}

// Non-blocking async outbox retry worker for task_scope (never blocks HTTP/TLS workers!)
async fn cmd_retry_event_outbox_async(db: kboot_orm::Db, now_ms: i64) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT o.id, o.webhook_url, o.payload_json, o.status, o.attempts FROM kfs_event_outbox o LEFT JOIN kfs_outbox_retry r ON o.id = r.event_id WHERE o.status = 'Pending' AND (r.next_retry_ms IS NULL OR r.next_retry_ms <= ?) ORDER BY o.created_at_ms ASC LIMIT 32");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, now_ms);
    var items: OutboxRetryItem[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
        var u: u8[>..] = []; bucket_service::col_str(stmt, 1, u);
        var p: u8[>..] = []; bucket_service::col_str(stmt, 2, p);
        var st: u8[>..] = []; bucket_service::col_str(stmt, 3, st);
        let att = kboot_orm::sqlite_col_int(stmt, 4);
        items.push(OutboxRetryItem {
            id: kboot_ddd::clip(id[..], 63),
            url: kboot_ddd::clip(u[..], 511),
            payload: kboot_ddd::clip(p[..], 2047),
            status: kboot_ddd::clip(st[..], 31),
            attempts: att,
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    var delivered_cnt: i64 = 0;
    for i in items.len {
        let it = items[i];
        let http_st = await peer_rpc::deliver_webhook_json_async(it.url[..], it.payload[..]);
        let next_att = it.attempts + 1;
        let next_st = raft_ctx::spec_outbox_next_status(it.status[..], next_att, http_st);
        if next_st == "Delivered" { delivered_cnt += 1; }

        let su, esu = kboot_orm::db_prepare(db,
            "UPDATE kfs_event_outbox SET status = ?, attempts = ?, last_http_status = ?, updated_at_ms = ? WHERE id = ? AND status = 'Pending'");
        if !kboot_ddd::is_err(esu) {
            let _ = kboot_orm::sqlite_bind_text(su, 1, next_st);
            let _ = kboot_orm::sqlite_bind_int(su, 2, next_att);
            let _ = kboot_orm::sqlite_bind_int(su, 3, http_st);
            let _ = kboot_orm::sqlite_bind_int(su, 4, kboot_ddd::now_ms());
            let _ = kboot_orm::sqlite_bind_text(su, 5, it.id[..]);
            let _ = kboot_orm::sqlite_step(su);
            kboot_orm::sqlite_finalize(su);
        }
        if next_st == "Pending" {
            let sr, esr = kboot_orm::db_prepare(db,
                "INSERT OR REPLACE INTO kfs_outbox_retry (event_id, next_retry_ms) VALUES (?, ?)");
            if !kboot_ddd::is_err(esr) {
                let _ = kboot_orm::sqlite_bind_text(sr, 1, it.id[..]);
                let _ = kboot_orm::sqlite_bind_int(sr, 2, kboot_ddd::now_ms() + raft_ctx::calc_outbox_backoff_ms(next_att));
                let _ = kboot_orm::sqlite_step(sr);
                kboot_orm::sqlite_finalize(sr);
            }
        } else {
            let sd, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_outbox_retry WHERE event_id = ?");
            let _ = kboot_orm::sqlite_bind_text(sd, 1, it.id[..]);
            let _ = kboot_orm::sqlite_step(sd);
            kboot_orm::sqlite_finalize(sd);
        }
    }
    return delivered_cnt;
}

fn qry_event_log_json(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT id, bucket, obj_key, event_name, webhook_url, status, attempts, last_http_status FROM kfs_event_outbox ORDER BY created_at_ms DESC LIMIT 100");
    if kboot_ddd::is_err(err) { return err; }
    out.append("{\"events\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var id: u8[>..] = []; bucket_service::col_str(stmt, 0, id);
        var b: u8[>..] = []; bucket_service::col_str(stmt, 1, b);
        var k: u8[>..] = []; bucket_service::col_str(stmt, 2, k);
        var en: u8[>..] = []; bucket_service::col_str(stmt, 3, en);
        var u: u8[>..] = []; bucket_service::col_str(stmt, 4, u);
        var st: u8[>..] = []; bucket_service::col_str(stmt, 5, st);
        let att = kboot_orm::sqlite_col_int(stmt, 6);
        let hst = kboot_orm::sqlite_col_int(stmt, 7);
        out.append("{\"id\":"); json::format_string(out, id[..]);
        out.append(",\"bucket\":"); json::format_string(out, b[..]);
        out.append(",\"key\":"); json::format_string(out, k[..]);
        out.append(",\"event\":"); json::format_string(out, en[..]);
        out.append(",\"webhook_url\":"); json::format_string(out, u[..]);
        out.append(",\"status\":"); json::format_string(out, st[..]);
        out.append(",\"attempts\":"); format(out, att);
        out.append(",\"http_status\":"); format(out, hst);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 3. Bucket Replication & Multi-Site IAM/Bucket Replication
// Anchored in ReplicationAndEventOutbox.tla
// ---------------------------------------------------------------------------

struct ReplicationSummary {
    objects_replicated: i64 = 0,
    deletes_replicated: i64 = 0,
    failed: i64 = 0,
}

fn cmd_put_replication_rule(db: const kboot_orm::Db&, bucket: const u8[:], rule_id: const u8[:],
                            prefix: const u8[:], endpoint: const u8[:], target_bucket: const u8[:],
                            target_ak: const u8[:], target_sk: const u8[:],
                            target_region: const u8[:]) -> kboot_ddd::DomainError {
    if rule_id.len == 0 || endpoint.len == 0 || target_bucket.len == 0 {
        return kboot_ddd::err_validation("replication", "rule_id, target_endpoint, target_bucket required");
    }
    let reg = if target_region.len > 0 { target_region } else { "us-east-1" };
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_replication_rules (bucket, rule_id, prefix, target_endpoint, target_bucket, target_ak, target_sk, target_region, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, rule_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, prefix);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, endpoint);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, target_bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, target_ak);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, target_sk);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, reg);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_get_replication_json(db: const kboot_orm::Db&, bucket: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT rule_id, prefix, target_endpoint, target_bucket, target_region, enabled FROM kfs_replication_rules WHERE bucket = ? ORDER BY rule_id");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    out.append("{\"rules\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var rid: u8[>..] = []; bucket_service::col_str(stmt, 0, rid);
        var pfx: u8[>..] = []; bucket_service::col_str(stmt, 1, pfx);
        var ep: u8[>..] = []; bucket_service::col_str(stmt, 2, ep);
        var tb: u8[>..] = []; bucket_service::col_str(stmt, 3, tb);
        var rg: u8[>..] = []; bucket_service::col_str(stmt, 4, rg);
        let en = kboot_orm::sqlite_col_int(stmt, 5) != 0;
        out.append("{\"id\":"); json::format_string(out, rid[..]);
        out.append(",\"prefix\":"); json::format_string(out, pfx[..]);
        out.append(",\"target_endpoint\":"); json::format_string(out, ep[..]);
        out.append(",\"target_bucket\":"); json::format_string(out, tb[..]);
        out.append(",\"target_region\":"); json::format_string(out, rg[..]);
        out.append(",\"enabled\":"); out.append(if en { "true" } else { "false" });
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_delete_replication_rules(db: const kboot_orm::Db&, bucket: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM kfs_replication_rules WHERE bucket = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// Replicate latest object states (including delete markers) monotonically by `seq` to remote targets.
fn cmd_sync_replication(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                        crypto: const object_service::CryptoConfig&,
                        sum: ReplicationSummary&) -> kboot_ddd::DomainError {
    sum = ReplicationSummary { .. };
    var rules: RepRule[>..] = [];
    let sr, er = kboot_orm::db_prepare(db,
        "SELECT bucket, rule_id, prefix, target_endpoint, target_bucket, target_ak, target_sk, target_region FROM kfs_replication_rules WHERE enabled = 1");
    if kboot_ddd::is_err(er) { return er; }
    while kboot_orm::sqlite_step(sr) == kboot_orm::SQLITE_ROW {
        var b: u8[>..] = []; bucket_service::col_str(sr, 0, b);
        var rid: u8[>..] = []; bucket_service::col_str(sr, 1, rid);
        var pfx: u8[>..] = []; bucket_service::col_str(sr, 2, pfx);
        var ep: u8[>..] = []; bucket_service::col_str(sr, 3, ep);
        var tb: u8[>..] = []; bucket_service::col_str(sr, 4, tb);
        var ak: u8[>..] = []; bucket_service::col_str(sr, 5, ak);
        var sk: u8[>..] = []; bucket_service::col_str(sr, 6, sk);
        var rg: u8[>..] = []; bucket_service::col_str(sr, 7, rg);
        rules.push(RepRule {
            bucket: kboot_ddd::clip(b[..], 63),
            rule_id: kboot_ddd::clip(rid[..], 63),
            prefix: kboot_ddd::clip(pfx[..], 255),
            endpoint: kboot_ddd::clip(ep[..], 255),
            tbucket: kboot_ddd::clip(tb[..], 63),
            ak: kboot_ddd::clip(ak[..], 63),
            sk: kboot_ddd::clip(sk[..], 127),
            region: kboot_ddd::clip(rg[..], 31),
        });
    }
    kboot_orm::sqlite_finalize(sr);

    for ri in rules.len {
        let rr = rules[ri];
        let so, eo = kboot_orm::db_prepare(db,
            "SELECT o.obj_key, o.version_id, o.is_delete_marker, o.seq, o.content_type FROM kfs_objects o LEFT JOIN kfs_replication_ledger l ON o.bucket=l.bucket AND o.obj_key=l.obj_key AND o.version_id=l.version_id AND l.rule_id = ? WHERE o.bucket = ? AND o.is_latest = 1 AND (l.target_seq IS NULL OR l.target_seq < o.seq) ORDER BY o.seq ASC");
        if kboot_ddd::is_err(eo) { continue; }
        let _ = kboot_orm::sqlite_bind_text(so, 1, rr.rule_id[..]);
        let _ = kboot_orm::sqlite_bind_text(so, 2, rr.bucket[..]);
        var items: RepItem[>..] = [];
        while kboot_orm::sqlite_step(so) == kboot_orm::SQLITE_ROW {
            var k: u8[>..] = []; bucket_service::col_str(so, 0, k);
            if rr.prefix.len > 0 && !starts_with(k[..], rr.prefix[..]) { continue; }
            var v: u8[>..] = []; bucket_service::col_str(so, 1, v);
            let dm = kboot_orm::sqlite_col_int(so, 2) != 0;
            let sq = kboot_orm::sqlite_col_int(so, 3);
            var ct: u8[>..] = []; bucket_service::col_str(so, 4, ct);
            items.push(RepItem {
                key: kboot_ddd::clip(k[..], 511),
                vid: kboot_ddd::clip(v[..], 63),
                is_dm: dm, seq: sq,
                ct: kboot_ddd::clip(ct[..], 127),
            });
        }
        kboot_orm::sqlite_finalize(so);

        for ii in items.len {
            let it = items[ii];
            var ok_rep = false;
            if it.is_dm {
                let st = peer_rpc::s3_remote_delete(rr.endpoint[..], rr.tbucket[..], it.key[..], rr.region[..], rr.ak[..], rr.sk[..]);
                if st == 200 || st == 204 || st == 404 {
                    ok_rep = true;
                    sum.deletes_replicated += 1;
                }
            } else {
                var obj = object_ctx::ObjectAggregate { .. };
                var pl: u8[>..] = [];
                var rmet = shard_store::ReadMetrics { .. };
                let gerr = object_service::qry_get_object(db, pool, crypto, rr.bucket[..], it.key[..], it.vid[..], "", "", obj, pl, rmet);
                if !kboot_ddd::is_err(gerr) {
                    let st = peer_rpc::s3_remote_put(rr.endpoint[..], rr.tbucket[..], it.key[..], rr.region[..], rr.ak[..], rr.sk[..], it.ct[..], pl[..]);
                    if st >= 200 && st < 300 {
                        ok_rep = true;
                        sum.objects_replicated += 1;
                    }
                }
            }
            if ok_rep {
                let sl, esl = kboot_orm::db_prepare(db,
                    "INSERT OR REPLACE INTO kfs_replication_ledger (bucket, obj_key, version_id, rule_id, target_seq, status, updated_at_ms) VALUES (?, ?, ?, ?, ?, 'Completed', ?)");
                if !kboot_ddd::is_err(esl) {
                    let _ = kboot_orm::sqlite_bind_text(sl, 1, rr.bucket[..]);
                    let _ = kboot_orm::sqlite_bind_text(sl, 2, it.key[..]);
                    let _ = kboot_orm::sqlite_bind_text(sl, 3, it.vid[..]);
                    let _ = kboot_orm::sqlite_bind_text(sl, 4, rr.rule_id[..]);
                    let _ = kboot_orm::sqlite_bind_int(sl, 5, it.seq);
                    let _ = kboot_orm::sqlite_bind_int(sl, 6, kboot_ddd::now_ms());
                    let _ = kboot_orm::sqlite_step(sl);
                    kboot_orm::sqlite_finalize(sl);
                }
            } else {
                sum.failed += 1;
            }
        }
    }
    return kboot_ddd::ok_err();
}

// Export IAM users & Bucket metadata as a JSON bundle for Multi-Site Replication.
fn qry_export_site_bundle(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.append("{\"users\":[");
    let su, eu = kboot_orm::db_prepare(db,
        "SELECT access_key, secret_key, role, policy_json, enabled FROM kfs_iam_users ORDER BY access_key");
    if kboot_ddd::is_err(eu) { return eu; }
    var ucnt: i64 = 0;
    while kboot_orm::sqlite_step(su) == kboot_orm::SQLITE_ROW {
        if ucnt > 0 { out.push(','); }
        var ak: u8[>..] = []; bucket_service::col_str(su, 0, ak);
        var sk: u8[>..] = []; bucket_service::col_str(su, 1, sk);
        var rl: u8[>..] = []; bucket_service::col_str(su, 2, rl);
        var pol: u8[>..] = []; bucket_service::col_str(su, 3, pol);
        let en = kboot_orm::sqlite_col_int(su, 4) != 0;
        out.append("{\"access_key\":"); json::format_string(out, ak[..]);
        out.append(",\"secret_key\":"); json::format_string(out, sk[..]);
        out.append(",\"role\":"); json::format_string(out, rl[..]);
        out.append(",\"policy_json\":"); json::format_string(out, pol[..]);
        out.append(",\"enabled\":"); out.append(if en { "true" } else { "false" });
        out.push('}');
        ucnt += 1;
    }
    kboot_orm::sqlite_finalize(su);

    out.append("],\"buckets\":[");
    let sb, eb = kboot_orm::db_prepare(db,
        "SELECT name, region, versioning, object_lock_enabled, policy_json, pab_block_public_acls, pab_ignore_public_acls, pab_block_public_policy, pab_restrict_public_buckets FROM kfs_buckets ORDER BY name");
    if kboot_ddd::is_err(eb) { return eb; }
    var bcnt: i64 = 0;
    while kboot_orm::sqlite_step(sb) == kboot_orm::SQLITE_ROW {
        if bcnt > 0 { out.push(','); }
        var nm: u8[>..] = []; bucket_service::col_str(sb, 0, nm);
        var rg: u8[>..] = []; bucket_service::col_str(sb, 1, rg);
        var vr: u8[>..] = []; bucket_service::col_str(sb, 2, vr);
        let ol = kboot_orm::sqlite_col_int(sb, 3) != 0;
        var bp: u8[>..] = []; bucket_service::col_str(sb, 4, bp);
        let p1 = kboot_orm::sqlite_col_int(sb, 5) != 0;
        let p2 = kboot_orm::sqlite_col_int(sb, 6) != 0;
        let p3 = kboot_orm::sqlite_col_int(sb, 7) != 0;
        let p4 = kboot_orm::sqlite_col_int(sb, 8) != 0;
        out.append("{\"name\":"); json::format_string(out, nm[..]);
        out.append(",\"region\":"); json::format_string(out, rg[..]);
        out.append(",\"versioning\":"); json::format_string(out, vr[..]);
        out.append(",\"object_lock\":"); out.append(if ol { "true" } else { "false" });
        out.append(",\"policy_json\":"); json::format_string(out, bp[..]);
        out.append(",\"pab_block_public_acls\":"); out.append(if p1 { "true" } else { "false" });
        out.append(",\"pab_ignore_public_acls\":"); out.append(if p2 { "true" } else { "false" });
        out.append(",\"pab_block_public_policy\":"); out.append(if p3 { "true" } else { "false" });
        out.append(",\"pab_restrict_public_buckets\":"); out.append(if p4 { "true" } else { "false" });
        out.push('}');
        bcnt += 1;
    }
    kboot_orm::sqlite_finalize(sb);
    out.append("]}");
    return kboot_ddd::ok_err();
}

// Idempotently merge a site-replication JSON bundle onto this node.
fn cmd_apply_site_bundle(db: const kboot_orm::Db&, bundle_json: const u8[:],
                         users_synced: i64&, buckets_synced: i64&) -> kboot_ddd::DomainError {
    users_synced = 0;
    buckets_synced = 0;
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(bundle_json, nodes, jbuf);
    if jerr.len > 0 || !doc {
        return kboot_ddd::err_validation("site_bundle", "invalid JSON bundle");
    }
    let users = json::member(doc, "users");
    if users {
        var cur = users.first;
        while cur {
            let ak, ok1 = json::as_string(json::member(cur, "access_key"));
            let sk, ok2 = json::as_string(json::member(cur, "secret_key"));
            let rl, _ = json::as_string(json::member(cur, "role"));
            let pol, _ = json::as_string(json::member(cur, "policy_json"));
            let en_v, has_en = json::as_bool(json::member(cur, "enabled"));
            if ok1 && ok2 {
                if !kboot_ddd::is_err(admin_service::cmd_create_iam_user(db, ak, sk, rl, pol)) {
                    if has_en && !en_v {
                        let sd, esd = kboot_orm::db_prepare(db, "UPDATE kfs_iam_users SET enabled = 0 WHERE access_key = ?");
                        if !kboot_ddd::is_err(esd) {
                            let _ = kboot_orm::sqlite_bind_text(sd, 1, ak);
                            let _ = kboot_orm::sqlite_step(sd);
                            kboot_orm::sqlite_finalize(sd);
                        }
                    }
                    users_synced += 1;
                }
            }
            cur .= cur.next;
        }
    }
    let corr = kboot_ddd::correlation_new("site-sync", "system", "site");
    let bkts = json::member(doc, "buckets");
    if bkts {
        var cur = bkts.first;
        while cur {
            let nm, ok1 = json::as_string(json::member(cur, "name"));
            let rg, _ = json::as_string(json::member(cur, "region"));
            let vr, _ = json::as_string(json::member(cur, "versioning"));
            let ol, _ = json::as_bool(json::member(cur, "object_lock"));
            let bp, _ = json::as_string(json::member(cur, "policy_json"));
            let p1, _ = json::as_bool(json::member(cur, "pab_block_public_acls"));
            let p2, _ = json::as_bool(json::member(cur, "pab_ignore_public_acls"));
            let p3, _ = json::as_bool(json::member(cur, "pab_block_public_policy"));
            let p4, _ = json::as_bool(json::member(cur, "pab_restrict_public_buckets"));
            if ok1 && nm.len > 0 {
                var b = bucket_ctx::BucketAggregate { .. };
                let _ = bucket_service::cmd_create_bucket(db, nm, if rg.len > 0 { rg } else { "us-east-1" }, "kfsadmin", ol, corr, b);
                if vr == "Enabled" || vr == "Suspended" {
                    let _ = bucket_service::cmd_put_bucket_versioning(db, nm, vr, corr);
                }
                // Apply PublicAccessBlock BEFORE bucket policy so PAB-protected buckets stay private on replica!
                let pab = bucket_ctx::PublicAccessBlock {
                    block_public_acls: p1,
                    ignore_public_acls: p2,
                    block_public_policy: p3,
                    restrict_public_buckets: p4,
                };
                let _ = bucket_service::cmd_put_bucket_pab(db, nm, pab);
                if bp.len > 0 {
                    let _ = bucket_service::cmd_put_bucket_policy(db, nm, bp);
                }
                buckets_synced += 1;
            }
            cur .= cur.next;
        }
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. ILM Remote Tiering (Register Warm/Cold Tier & Transition Objects)
// ---------------------------------------------------------------------------

fn cmd_register_tier(db: const kboot_orm::Db&, tier_name: const u8[:], endpoint: const u8[:],
                     remote_bucket: const u8[:], ak: const u8[:], sk: const u8[:],
                     region: const u8[:]) -> kboot_ddd::DomainError {
    if tier_name.len == 0 || endpoint.len == 0 || remote_bucket.len == 0 {
        return kboot_ddd::err_validation("tier", "tier_name, endpoint, remote_bucket required");
    }
    let reg = if region.len > 0 { region } else { "us-east-1" };
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_tiers (tier_name, endpoint, remote_bucket, access_key, secret_key, region, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, tier_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, endpoint);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, remote_bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ak);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, sk);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, reg);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_list_tiers_json(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT tier_name, endpoint, remote_bucket, region FROM kfs_tiers ORDER BY tier_name");
    if kboot_ddd::is_err(err) { return err; }
    out.append("{\"tiers\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var tn: u8[>..] = []; bucket_service::col_str(stmt, 0, tn);
        var ep: u8[>..] = []; bucket_service::col_str(stmt, 1, ep);
        var rb: u8[>..] = []; bucket_service::col_str(stmt, 2, rb);
        var rg: u8[>..] = []; bucket_service::col_str(stmt, 3, rg);
        out.append("{\"tier_name\":"); json::format_string(out, tn[..]);
        out.append(",\"endpoint\":"); json::format_string(out, ep[..]);
        out.append(",\"remote_bucket\":"); json::format_string(out, rb[..]);
        out.append(",\"region\":"); json::format_string(out, rg[..]);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

// Transition object's raw stored bytes to remote S3 tier and free local erasure shards!
fn cmd_transition_to_tier(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                          bucket: const u8[:], key: const u8[:], tier_name: const u8[:]) -> kboot_ddd::DomainError {
    var obj = object_ctx::ObjectAggregate { .. };
    var stored_len: i64 = 0;
    let found, err = object_service::qry_get_object_meta(db, bucket, key, "", obj, stored_len);
    if kboot_ddd::is_err(err) { return err; }
    if !found || obj.is_delete_marker { return kboot_ddd::err_not_found("NoSuchKey", key); }

    let st_t, et = kboot_orm::db_prepare(db,
        "SELECT endpoint, remote_bucket, access_key, secret_key, region FROM kfs_tiers WHERE tier_name = ?");
    if kboot_ddd::is_err(et) { return et; }
    let _ = kboot_orm::sqlite_bind_text(st_t, 1, tier_name);
    if kboot_orm::sqlite_step(st_t) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st_t);
        return kboot_ddd::err_not_found("TierNotFound", tier_name);
    }
    var ep: u8[>..] = []; bucket_service::col_str(st_t, 0, ep);
    var rb: u8[>..] = []; bucket_service::col_str(st_t, 1, rb);
    var ak: u8[>..] = []; bucket_service::col_str(st_t, 2, ak);
    var sk: u8[>..] = []; bucket_service::col_str(st_t, 3, sk);
    var rg: u8[>..] = []; bucket_service::col_str(st_t, 4, rg);
    kboot_orm::sqlite_finalize(st_t);

    var obj_pool_id: u8[>..] = []; var old_tn: u8[>..] = []; var old_tk: u8[>..] = [];
    var is_comp = false; var kms_kid: u8[>..] = [];
    object_service::qry_object_ext(db, bucket, key, obj.version_id[..], obj_pool_id, old_tn, old_tk, is_comp, kms_kid);

    var src_pool = shard_store::DrivePool { .. };
    let _ = object_service::load_pool_by_id(db, pool, obj_pool_id[..], src_pool);
    var raw: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    let rerr = shard_store::get_content(src_pool, obj.content_id[..], stored_len, obj.erasure_k, obj.erasure_m, obj.shard_size, false, raw, rmet);
    if kboot_ddd::is_err(rerr) { return rerr; }

    var tkey: u8[>..] = [];
    format(tkey, "kfs-tier/", bucket, "/", obj.content_id[..]);
    let st = peer_rpc::s3_remote_put(ep[..], rb[..], tkey[..], rg[..], ak[..], sk[..], "application/octet-stream", raw[..]);
    if st < 200 || st >= 300 {
        return kboot_ddd::err_infra("TierUploadFailed", "remote tier rejected object upload");
    }

    let ue, eue = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_object_ext (bucket, obj_key, version_id, pool_id, tier_name, tier_key, compressed, kms_key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(bucket, obj_key, version_id) DO UPDATE SET tier_name = excluded.tier_name, tier_key = excluded.tier_key");
    if kboot_ddd::is_err(eue) { return eue; }
    let _ = kboot_orm::sqlite_bind_text(ue, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(ue, 2, key);
    let _ = kboot_orm::sqlite_bind_text(ue, 3, obj.version_id[..]);
    let _ = kboot_orm::sqlite_bind_text(ue, 4, obj_pool_id[..]);
    let _ = kboot_orm::sqlite_bind_text(ue, 5, tier_name);
    let _ = kboot_orm::sqlite_bind_text(ue, 6, tkey[..]);
    let _ = kboot_orm::sqlite_bind_int(ue, 7, if is_comp { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(ue, 8, kms_kid[..]);
    let rc_ue = kboot_orm::sqlite_step(ue);
    kboot_orm::sqlite_finalize(ue);
    if rc_ue != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("TierMetaFailed", "failed persisting remote tier metadata");
    }

    // Free local erasure shards only when no other live object/part still references content_id
    if object_service::content_id_refcount(db, obj.content_id[..]) <= 1 {
        shard_store::delete_content(src_pool, obj.content_id[..], obj.erasure_k + obj.erasure_m);
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 5. S3 Select Query Handler
// ---------------------------------------------------------------------------

fn qry_s3_select(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                 crypto: const object_service::CryptoConfig&,
                 bucket: const u8[:], key: const u8[:], sql: const u8[:],
                 is_json_in: bool, has_csv_header: bool, out_json: bool,
                 out: u8[>..]&, scanned: i64&, matched: i64&) -> kboot_ddd::DomainError {
    var obj = object_ctx::ObjectAggregate { .. };
    var data: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    let gerr = object_service::qry_get_object(db, pool, crypto, bucket, key, "", "", "", obj, data, rmet);
    if kboot_ddd::is_err(gerr) { return gerr; }
    return enterprise_ctx::s3_select_exec(data[..], sql, is_json_in, has_csv_header, out_json, out, scanned, matched);
}

// ---------------------------------------------------------------------------
// 6. OIDC HS256 JWT Verification & STS AssumeRoleWithWebIdentity
// Anchored in StsSessionAndKmsEnvelope.tla
// ---------------------------------------------------------------------------

struct StsCredentials {
    access_key: u8[..63] = "",
    secret_key: u8[..127] = "",
    session_token: u8[..127] = "",
    role: u8[..31] = "user",
    subject: u8[..127] = "",
    expires_at_sec: i64 = 0,
}

fn b64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var std_b64: u8[>..] = [];
    for c in src {
        if c == '-' { std_b64.push('+'); }
        else if c == '_' { std_b64.push('/'); }
        else { std_b64.push(c); }
    }
    while (std_b64.len % 4) != 0 {
        std_b64.push('=');
    }
    return base64::decode(out, std_b64[..]);
}

// Encode a 32-byte unsigned big-endian integer as ASN.1 DER INTEGER
fn der_push_uint32(raw32: const u8[:], out: u8[>..]&) {
    var start: i64 = 0;
    while start < 31 && raw32[start] == 0 { start += 1; }
    let need_pad = (raw32[start] & 0x80) != 0;
    let body_len = (32 - start) + (if need_pad { 1 } else { 0 });
    out.push(0x02);
    out.push(body_len as! u8);
    if need_pad { out.push(0x00); }
    out.append(raw32[start..32]);
}

// Convert IEEE P1363 64-byte ES256 (r || s) JWT signature to ASN.1 DER for Pure-K ECDSA P-256 verification.
fn p1363_to_der_sig(raw64: const u8[:], der_out: u8[>..]&) -> bool {
    der_out.clear();
    if raw64.len != 64 { return false; }
    var body: u8[>..] = [];
    der_push_uint32(raw64[..32], body);
    der_push_uint32(raw64[32..64], body);
    der_out.push(0x30);
    der_out.push(body.len as! u8);
    der_out.append(body[..]);
    return true;
}

var g_jwks_cache_url: u8[..255] = "";
var g_jwks_cache_body: u8[..8191] = "";
var g_jwks_cache_ms: i64 = 0;
var g_jwks_cache_ok: bool = false;

// Extract P-256 JWK (x, y) either from inline "<x_b64u>.<y_b64u>" or from a TTL-cached live JWKS URL!
fn resolve_es256_pubkey(jwk_cfg: const u8[:], want_kid: const u8[:], pub65_out: u8[>..]&) -> bool {
    pub65_out.clear();
    if jwk_cfg.len == 0 { return false; }
    var xb: u8[..127] = "";
    var yb: u8[..127] = "";
    if starts_with(jwk_cfg, "http://") || starts_with(jwk_cfg, "https://") {
        let now_m = kboot_ddd::now_ms();
        let ttl: i64 = if g_jwks_cache_ok { 60000 } else { 5000 };
        var jwks_body: u8[>..] = [];
        if g_jwks_cache_url[..] == jwk_cfg && (now_m - g_jwks_cache_ms) < ttl {
            if !g_jwks_cache_ok { return false; }
            jwks_body.append(g_jwks_cache_body[..]);
        } else {
            let st = peer_rpc::http_call("GET", jwk_cfg, "", "", 4000, jwks_body);
            g_jwks_cache_url = kboot_ddd::clip(jwk_cfg, 255);
            g_jwks_cache_ms = now_m;
            if st != 200 || jwks_body.len == 0 || jwks_body.len > 8191 {
                g_jwks_cache_ok = false;
                g_jwks_cache_body = "";
                return false;
            }
            g_jwks_cache_ok = true;
            g_jwks_cache_body = kboot_ddd::clip(jwks_body[..], 8191);
        }
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(jwks_body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { return false; }
        let keys = json::member(doc, "keys");
        if !keys || !keys.first { return false; }
        var cur = keys.first;
        while cur {
            let crv, _ = json::as_string(json::member(cur, "crv"));
            let kid, _ = json::as_string(json::member(cur, "kid"));
            let x, okx = json::as_string(json::member(cur, "x"));
            let y, oky = json::as_string(json::member(cur, "y"));
            let kid_ok = want_kid.len == 0 || kid == want_kid;
            if (crv == "P-256" || crv.len == 0) && kid_ok && okx && oky {
                xb = kboot_ddd::clip(x, 127);
                yb = kboot_ddd::clip(y, 127);
                break;
            }
            cur .= cur.next;
        }
    } else {
        let dot = find(jwk_cfg, ".");
        if dot <= 0 || dot + 1 >= jwk_cfg.len { return false; }
        xb = kboot_ddd::clip(jwk_cfg[..dot], 127);
        yb = kboot_ddd::clip(jwk_cfg[dot + 1..], 127);
    }
    if xb.len == 0 || yb.len == 0 { return false; }
    var xraw: u8[>..] = [];
    var yraw: u8[>..] = [];
    if !b64url_decode(xb[..], xraw) || xraw.len != 32 { return false; }
    if !b64url_decode(yb[..], yraw) || yraw.len != 32 { return false; }
    pub65_out.push(0x04);
    pub65_out.append(xraw[..]);
    pub65_out.append(yraw[..]);
    return true;
}

fn extract_jwt_header(hdr_b64: const u8[:], alg_out: u8[..15]&, kid_out: u8[..63]&) -> bool {
    alg_out = "";
    kid_out = "";
    var hdr_raw: u8[>..] = [];
    if !b64url_decode(hdr_b64, hdr_raw) { return false; }
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(hdr_raw[..], nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let a, ok = json::as_string(json::member(doc, "alg"));
    if !ok || a.len == 0 { return false; }
    alg_out = kboot_ddd::clip(a, 15);
    let k, okk = json::as_string(json::member(doc, "kid"));
    if okk && k.len > 0 { kid_out = kboot_ddd::clip(k, 63); }
    return true;
}

// Verify OIDC JWT supporting BOTH HS256 (HMAC-SHA256) and ES256 (Pure-K ECDSA P-256 + JWKS)!
fn verify_oidc_jwt_any(token: const u8[:], secret: const u8[:], jwk_cfg: const u8[:], now_sec: i64,
                       sub_out: u8[>..]&, role_out: u8[>..]&,
                       policy_out: u8[>..]&) -> kboot_ddd::DomainError {
    sub_out.clear(); role_out.clear(); policy_out.clear();
    let d1 = find(token, ".");
    if d1 <= 0 { return kboot_ddd::err_forbidden("malformed JWT"); }
    let d2_rel = find(token[d1 + 1..], ".");
    if d2_rel <= 0 { return kboot_ddd::err_forbidden("malformed JWT"); }
    let d2 = d1 + 1 + d2_rel;
    let hdr_b64 = token[..d1];
    let signing_in = token[..d2];
    let payload_b64 = token[d1 + 1..d2];
    let sig_b64 = token[d2 + 1..];

    var alg: u8[..15] = "";
    var kid: u8[..63] = "";
    if !extract_jwt_header(hdr_b64, alg, kid) {
        return kboot_ddd::err_forbidden("malformed JWT header");
    }

    var got_sig: u8[>..] = [];
    if !b64url_decode(sig_b64, got_sig) {
        return kboot_ddd::err_forbidden("invalid JWT signature encoding");
    }

    if alg[..] == "ES256" {
        var pub65: u8[>..] = [];
        if !resolve_es256_pubkey(jwk_cfg, kid[..], pub65) {
            return kboot_ddd::err_forbidden("OIDC ES256 JWKS public key unavailable");
        }
        var der_sig: u8[>..] = [];
        if !p1363_to_der_sig(got_sig[..], der_sig) {
            return kboot_ddd::err_forbidden("invalid ES256 JWT signature length");
        }
        if !crypto_tls::ecdsa_verify_p256(pub65[..], signing_in, der_sig[..]) {
            return kboot_ddd::err_forbidden("JWT ES256 ECDSA P-256 signature verification failed");
        }
    } else if alg[..] == "HS256" {
        if secret.len < 8 {
            return kboot_ddd::err_forbidden("OIDC HS256 JWT verification secret is not configured");
        }
        if got_sig.len != 32 {
            return kboot_ddd::err_forbidden("invalid HS256 JWT signature length");
        }
        let exp_sig = kboot_auth::hmac_sha256(secret, signing_in);
        if !kboot_auth::ct_eq(got_sig[..], exp_sig[..]) {
            return kboot_ddd::err_forbidden("JWT HMAC-SHA256 signature verification failed");
        }
    } else {
        return kboot_ddd::err_forbidden("unsupported JWT signing algorithm");
    }

    var payload_raw: u8[>..] = [];
    if !b64url_decode(payload_b64, payload_raw) {
        return kboot_ddd::err_forbidden("invalid JWT payload encoding");
    }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(payload_raw[..], nodes, jbuf);
    if jerr.len > 0 || !doc {
        return kboot_ddd::err_forbidden("invalid JWT JSON claims");
    }
    let exp, has_exp = json::as_i64(json::member(doc, "exp"));
    if !has_exp || now_sec > exp {
        return kboot_ddd::err_forbidden("OIDC WebIdentityToken has expired");
    }
    let nbf, has_nbf = json::as_i64(json::member(doc, "nbf"));
    if has_nbf && now_sec < nbf {
        return kboot_ddd::err_forbidden("OIDC WebIdentityToken not yet valid");
    }
    var exp_iss: u8[>..] = [];
    let _ = env("KFS_OIDC_ISS", exp_iss);
    if exp_iss.len > 0 {
        let iss, has_iss = json::as_string(json::member(doc, "iss"));
        if !has_iss || iss != exp_iss[..] {
            return kboot_ddd::err_forbidden("OIDC token issuer mismatch");
        }
    }
    var exp_aud: u8[>..] = [];
    let _ = env("KFS_OIDC_AUD", exp_aud);
    if exp_aud.len > 0 {
        let aud, has_aud = json::as_string(json::member(doc, "aud"));
        if !has_aud || aud != exp_aud[..] {
            return kboot_ddd::err_forbidden("OIDC token audience mismatch");
        }
    }
    let sub, ok_sub = json::as_string(json::member(doc, "sub"));
    if !ok_sub || sub.len == 0 {
        return kboot_ddd::err_forbidden("OIDC token missing subject claim");
    }
    let role, has_r = json::as_string(json::member(doc, "role"));
    let pol, has_p = json::as_string(json::member(doc, "policy_json"));
    sub_out.append(sub);
    // Least-privilege default when OIDC token omits explicit role claim
    if has_r && role.len > 0 { role_out.append(role); } else { role_out.append("user"); }
    if has_p { policy_out.append(pol); }
    return kboot_ddd::ok_err();
}

fn verify_oidc_jwt_hs256(token: const u8[:], secret: const u8[:], now_sec: i64,
                         sub_out: u8[>..]&, role_out: u8[>..]&,
                         policy_out: u8[>..]&) -> kboot_ddd::DomainError {
    return verify_oidc_jwt_any(token, secret, "", now_sec, sub_out, role_out, policy_out);
}

@kboot_ddd::CommandHandler("AssumeRoleWithWebIdentityEx")
fn cmd_assume_role_web_identity_ex(db: const kboot_orm::Db&, jwt_token: const u8[:],
                                   oidc_secret: const u8[:], oidc_jwk_cfg: const u8[:],
                                   duration_sec: i64, now_sec: i64,
                                   out: StsCredentials&) -> kboot_ddd::DomainError {
    out = StsCredentials { .. };
    var sub: u8[>..] = [];
    var role: u8[>..] = [];
    var pol: u8[>..] = [];
    let verr = verify_oidc_jwt_any(jwt_token, oidc_secret, oidc_jwk_cfg, now_sec, sub, role, pol);
    if kboot_ddd::is_err(verr) { return verr; }

    var dur = duration_sec;
    if dur <= 0 { dur = 3600; }
    if dur > 43200 { dur = 43200; }
    let exp = now_sec + dur;

    var u1: u8[>..] = []; kboot_ddd::uuid_v4(u1);
    var u2: u8[>..] = []; kboot_ddd::uuid_v4(u2);
    var u3: u8[>..] = []; kboot_ddd::uuid_v4(u3);
    var ak: u8[>..] = []; format(ak, "KFSSTS", u1[..14]);
    var sk: u8[>..] = []; format(sk, "sk_", u2[..]);
    var st: u8[>..] = []; format(st, "st_", u3[..]);

    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_sts_sessions (access_key, secret_key, session_token, role, policy_json, subject, expires_at_sec, revoked, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ak[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, sk[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, st[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, role[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, pol[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, sub[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);

    out = StsCredentials {
        access_key: kboot_ddd::clip(ak[..], 63),
        secret_key: kboot_ddd::clip(sk[..], 127),
        session_token: kboot_ddd::clip(st[..], 127),
        role: kboot_ddd::clip(role[..], 31),
        subject: kboot_ddd::clip(sub[..], 127),
        expires_at_sec: exp,
    };
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("AssumeRoleWithWebIdentity")
fn cmd_assume_role_web_identity(db: const kboot_orm::Db&, jwt_token: const u8[:],
                                oidc_secret: const u8[:], duration_sec: i64, now_sec: i64,
                                out: StsCredentials&) -> kboot_ddd::DomainError {
    return cmd_assume_role_web_identity_ex(db, jwt_token, oidc_secret, "", duration_sec, now_sec, out);
}

// Verify STS temporary credentials against expiry & revocation invariants!
fn qry_verify_sts_session(db: const kboot_orm::Db&, access_key: const u8[:],
                          session_token: const u8[:], now_sec: i64,
                          secret_out: u8[>..]&, role_out: u8[>..]&,
                          policy_out: u8[>..]&) -> bool {
    secret_out.clear(); role_out.clear(); policy_out.clear();
    if access_key.len == 0 || session_token.len == 0 { return false; }
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT secret_key, session_token, role, policy_json, expires_at_sec, revoked FROM kfs_sts_sessions WHERE access_key = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, access_key);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false;
    }
    var sk: u8[>..] = []; bucket_service::col_str(stmt, 0, sk);
    var tok: u8[>..] = []; bucket_service::col_str(stmt, 1, tok);
    var rl: u8[>..] = []; bucket_service::col_str(stmt, 2, rl);
    var pol: u8[>..] = []; bucket_service::col_str(stmt, 3, pol);
    let exp = kboot_orm::sqlite_col_int(stmt, 4);
    let rev = kboot_orm::sqlite_col_int(stmt, 5) != 0;
    kboot_orm::sqlite_finalize(stmt);

    if !kboot_auth::ct_eq(tok[..], session_token) { return false; }
    let spec = enterprise_ctx::spec_sts_session_valid(rev, exp, now_sec);
    if !spec.satisfied { return false; }
    secret_out.append(sk[..]);
    role_out.append(rl[..]);
    policy_out.append(pol[..]);
    return true;
}

fn cmd_revoke_sts_session(db: const kboot_orm::Db&, access_key: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "UPDATE kfs_sts_sessions SET revoked = 1 WHERE access_key = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, access_key);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 7. OpenStack Keystone v3 & Swift Token Management
// ---------------------------------------------------------------------------

fn cmd_keystone_issue_token(db: const kboot_orm::Db&, username: const u8[:], password: const u8[:],
                            project: const u8[:], root_ak: const u8[:], root_sk: const u8[:],
                            now_sec: i64, token_out: u8[>..]&) -> kboot_ddd::DomainError {
    var role: u8[>..] = [];
    if username == root_ak && kboot_auth::ct_eq(password, root_sk) {
        role.append("admin");
    } else {
        var u = iam_ctx::IamUserAggregate { .. };
        let found, qerr = admin_service::qry_get_iam_user(db, username, u);
        if kboot_ddd::is_err(qerr) || !found || !u.enabled || !kboot_auth::ct_eq(password, u.secret_key[..]) {
            return kboot_ddd::err_forbidden("invalid Keystone credentials");
        }
        role.append(u.role[..]);
    }
    var tid: u8[>..] = [];
    kboot_ddd::uuid_v4(tid);
    format(token_out, "gAAAAABkfs_", tid[..]);
    let proj = if project.len > 0 { project } else { "default" };

    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_swift_tokens (token, access_key, role, project, expires_at_sec, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, token_out[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, username);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, role[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, proj);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, now_sec + 3600);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_keystone_validate_token(db: const kboot_orm::Db&, token: const u8[:], now_sec: i64,
                               ak_out: u8[>..]&, role_out: u8[>..]&) -> bool {
    ak_out.clear(); role_out.clear();
    if token.len == 0 { return false; }
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT access_key, role, expires_at_sec FROM kfs_swift_tokens WHERE token = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, token);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false;
    }
    bucket_service::col_str(stmt, 0, ak_out);
    bucket_service::col_str(stmt, 1, role_out);
    let exp = kboot_orm::sqlite_col_int(stmt, 2);
    kboot_orm::sqlite_finalize(stmt);
    return now_sec <= exp;
}

// ---------------------------------------------------------------------------
// 8. S3 Tables — Apache Iceberg REST Catalog
// ---------------------------------------------------------------------------

fn cmd_iceberg_create_ns(db: const kboot_orm::Db&, ns: const u8[:], props_json: const u8[:]) -> kboot_ddd::DomainError {
    if ns.len == 0 || ns.len > 127 { return kboot_ddd::err_validation("namespace", "invalid Iceberg namespace"); }
    let props = if props_json.len > 0 { props_json } else { "{}" };
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_iceberg_namespaces (namespace, properties_json, created_at_ms) VALUES (?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, props);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, kboot_ddd::now_ms());
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("NamespaceExists", ns); }
    return kboot_ddd::ok_err();
}

fn qry_iceberg_list_ns_json(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace FROM kfs_iceberg_namespaces ORDER BY namespace");
    if kboot_ddd::is_err(err) { return err; }
    out.append("{\"namespaces\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var ns: u8[>..] = []; bucket_service::col_str(stmt, 0, ns);
        out.push('['); json::format_string(out, ns[..]); out.push(']');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_iceberg_create_table(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                            schema_json: const u8[:], out_json: u8[>..]&) -> kboot_ddd::DomainError {
    if ns.len == 0 || name.len == 0 { return kboot_ddd::err_validation("table", "namespace and name required"); }
    var loc: u8[>..] = [];
    format(loc, "s3://iceberg-warehouse/", ns, "/", name);
    var tid: u8[>..] = [];
    kboot_ddd::uuid_v4(tid);
    let now_m = kboot_ddd::now_ms();
    let sch = if schema_json.len > 0 { schema_json } else { "{\"type\":\"struct\",\"schema-id\":0,\"fields\":[]}" };

    var meta: u8[>..] = [];
    meta.append("{\"format-version\":2,\"table-uuid\":"); json::format_string(meta, tid[..]);
    meta.append(",\"location\":"); json::format_string(meta, loc[..]);
    meta.append(",\"last-updated-ms\":"); format(meta, now_m);
    meta.append(",\"current-schema-id\":0,\"schemas\":["); meta.append(sch);
    meta.append("],\"current-snapshot-id\":0,\"snapshots\":[]}");

    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_iceberg_tables (namespace, table_name, location, metadata_json, schema_json, current_snapshot_id, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, loc[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, meta[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, sch);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, now_m);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now_m);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("TableExists", name); }

    out_json.append("{\"metadata-location\":");
    var mloc: u8[>..] = []; format(mloc, loc[..], "/metadata/v1.metadata.json");
    json::format_string(out_json, mloc[..]);
    out_json.append(",\"metadata\":"); out_json.append(meta[..]);
    out_json.push('}');
    return kboot_ddd::ok_err();
}

fn qry_iceberg_list_tables_json(db: const kboot_orm::Db&, ns: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT table_name FROM kfs_iceberg_tables WHERE namespace = ? ORDER BY table_name");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    out.append("{\"identifiers\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var tn: u8[>..] = []; bucket_service::col_str(stmt, 0, tn);
        out.append("{\"namespace\":["); json::format_string(out, ns);
        out.append("],\"name\":"); json::format_string(out, tn[..]);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn qry_iceberg_load_table_json(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                               out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT location, metadata_json, version FROM kfs_iceberg_tables WHERE namespace = ? AND table_name = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return kboot_ddd::err_not_found("NoSuchTable", name);
    }
    var loc: u8[>..] = []; bucket_service::col_str(stmt, 0, loc);
    var meta: u8[>..] = []; bucket_service::col_str(stmt, 1, meta);
    let ver = kboot_orm::sqlite_col_int(stmt, 2);
    kboot_orm::sqlite_finalize(stmt);

    var mloc: u8[>..] = []; format(mloc, loc[..], "/metadata/v", ver, ".metadata.json");
    out.append("{\"metadata-location\":"); json::format_string(out, mloc[..]);
    out.append(",\"metadata\":"); out.append(meta[..]);
    out.push('}');
    return kboot_ddd::ok_err();
}

// Atomic Iceberg optimistic-concurrency snapshot commit
fn cmd_iceberg_commit_table(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                            snapshot_id: i64, manifest_path: const u8[:],
                            out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sq, eq = kboot_orm::db_prepare(db,
        "SELECT location, schema_json, version FROM kfs_iceberg_tables WHERE namespace = ? AND table_name = ?");
    if kboot_ddd::is_err(eq) { return eq; }
    let _ = kboot_orm::sqlite_bind_text(sq, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(sq, 2, name);
    if kboot_orm::sqlite_step(sq) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(sq);
        return kboot_ddd::err_not_found("NoSuchTable", name);
    }
    var loc: u8[>..] = []; bucket_service::col_str(sq, 0, loc);
    var sch: u8[>..] = []; bucket_service::col_str(sq, 1, sch);
    let old_ver = kboot_orm::sqlite_col_int(sq, 2);
    kboot_orm::sqlite_finalize(sq);

    let now_m = kboot_ddd::now_ms();
    let new_ver = old_ver + 1;
    let eff_snap = if snapshot_id > 0 { snapshot_id } else { now_m };
    var meta: u8[>..] = [];
    meta.append("{\"format-version\":2,\"location\":"); json::format_string(meta, loc[..]);
    meta.append(",\"last-updated-ms\":"); format(meta, now_m);
    meta.append(",\"current-schema-id\":0,\"schemas\":["); meta.append(sch[..]);
    meta.append("],\"current-snapshot-id\":"); format(meta, eff_snap);
    meta.append(",\"snapshots\":[{\"snapshot-id\":"); format(meta, eff_snap);
    meta.append(",\"timestamp-ms\":"); format(meta, now_m);
    meta.append(",\"manifest-list\":"); json::format_string(meta, manifest_path);
    meta.append("}]}");

    let su, eu = kboot_orm::db_prepare(db,
        "UPDATE kfs_iceberg_tables SET metadata_json = ?, current_snapshot_id = ?, version = ?, updated_at_ms = ? WHERE namespace = ? AND table_name = ? AND version = ?");
    if kboot_ddd::is_err(eu) { return eu; }
    let _ = kboot_orm::sqlite_bind_text(su, 1, meta[..]);
    let _ = kboot_orm::sqlite_bind_int(su, 2, eff_snap);
    let _ = kboot_orm::sqlite_bind_int(su, 3, new_ver);
    let _ = kboot_orm::sqlite_bind_int(su, 4, now_m);
    let _ = kboot_orm::sqlite_bind_text(su, 5, ns);
    let _ = kboot_orm::sqlite_bind_text(su, 6, name);
    let _ = kboot_orm::sqlite_bind_int(su, 7, old_ver);
    let _ = kboot_orm::sqlite_step(su);
    kboot_orm::sqlite_finalize(su);
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_concurrency("Iceberg table commit conflict");
    }

    var mloc: u8[>..] = []; format(mloc, loc[..], "/metadata/v", new_ver, ".metadata.json");
    out.append("{\"metadata-location\":"); json::format_string(out, mloc[..]);
    out.append(",\"metadata\":"); out.append(meta[..]);
    out.push('}');
    return kboot_ddd::ok_err();
}

fn cmd_iceberg_drop_table(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "DELETE FROM kfs_iceberg_tables WHERE namespace = ? AND table_name = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 9. S3 Vectors (Vector Buckets, Indexes, Put/Get/Delete, Top-K Similarity Search)
// ---------------------------------------------------------------------------

fn cmd_create_vector_bucket(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    if name.len < 3 || name.len > 63 { return kboot_ddd::err_validation("vectorBucketName", "invalid vector bucket name"); }
    let stmt, err = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO kfs_vector_buckets (name, created_at_ms) VALUES (?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_list_vector_buckets_json(db: const kboot_orm::Db&, out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT name, created_at_ms FROM kfs_vector_buckets ORDER BY name");
    if kboot_ddd::is_err(err) { return err; }
    out.append("{\"vectorBuckets\":[");
    var cnt: i64 = 0;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        if cnt > 0 { out.push(','); }
        var nm: u8[>..] = []; bucket_service::col_str(stmt, 0, nm);
        let ts = kboot_orm::sqlite_col_int(stmt, 1);
        out.append("{\"vectorBucketName\":"); json::format_string(out, nm[..]);
        out.append(",\"creationTime\":"); format(out, ts / 1000);
        out.push('}');
        cnt += 1;
    }
    kboot_orm::sqlite_finalize(stmt);
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_create_vector_index(db: const kboot_orm::Db&, bucket: const u8[:], index_name: const u8[:],
                           dim: i64, metric: const u8[:]) -> kboot_ddd::DomainError {
    if bucket.len == 0 || index_name.len == 0 || dim <= 0 || dim > 4096 {
        return kboot_ddd::err_validation("index", "invalid vector index parameters");
    }
    let m = if metric == "euclidean" { "euclidean" } else { "cosine" };
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_vector_indexes (bucket, index_name, dimension, metric, created_at_ms) VALUES (?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, index_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, dim);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, m);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_put_vector(db: const kboot_orm::Db&, bucket: const u8[:], index_name: const u8[:],
                  vec_key: const u8[:], vec_csv: const u8[:], meta_json: const u8[:]) -> kboot_ddd::DomainError {
    // Check index exists & dimension matches
    let si, ei = kboot_orm::db_prepare(db, "SELECT dimension FROM kfs_vector_indexes WHERE bucket = ? AND index_name = ?");
    if kboot_ddd::is_err(ei) { return ei; }
    let _ = kboot_orm::sqlite_bind_text(si, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(si, 2, index_name);
    if kboot_orm::sqlite_step(si) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(si);
        return kboot_ddd::err_not_found("IndexNotFound", index_name);
    }
    let dim = kboot_orm::sqlite_col_int(si, 0);
    kboot_orm::sqlite_finalize(si);

    var vals: f64[>..] = [];
    if !enterprise_ctx::parse_f64_vec(vec_csv, vals) || vals.len != dim {
        return kboot_ddd::err_validation("vector", "vector dimension mismatch or invalid float");
    }
    let mj = if meta_json.len > 0 { meta_json } else { "{}" };
    if mj.len > 511 {
        return kboot_ddd::err_validation("metadata_json", "vector metadata_json exceeds 511 bytes");
    }
    var mnodes: json::Node[>..] = []; var mjbuf: u8[>..] = [];
    let mdoc, mjerr = json::parse(mj, mnodes, mjbuf);
    if mjerr.len > 0 || !mdoc {
        return kboot_ddd::err_validation("metadata_json", "vector metadata_json must be valid JSON");
    }
    let stmt, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kfs_vectors (bucket, index_name, vec_key, vec_csv, metadata_json, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, index_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, vec_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, vec_csv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, mj);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_delete_vector(db: const kboot_orm::Db&, bucket: const u8[:], index_name: const u8[:],
                     vec_key: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "DELETE FROM kfs_vectors WHERE bucket = ? AND index_name = ? AND vec_key = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, index_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, vec_key);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn meta_matches_filter(meta_json: const u8[:], fk: const u8[:], fv: const u8[:]) -> bool {
    if fk.len == 0 { return true; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(meta_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let got, ok = json::as_string(json::member(doc, fk));
    return ok && got == fv;
}

fn qry_query_vectors_json(db: const kboot_orm::Db&, bucket: const u8[:], index_name: const u8[:],
                          query_csv: const u8[:], top_k: i64,
                          filter_key: const u8[:], filter_val: const u8[:],
                          out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let si, ei = kboot_orm::db_prepare(db, "SELECT dimension, metric FROM kfs_vector_indexes WHERE bucket = ? AND index_name = ?");
    if kboot_ddd::is_err(ei) { return ei; }
    let _ = kboot_orm::sqlite_bind_text(si, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(si, 2, index_name);
    if kboot_orm::sqlite_step(si) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(si);
        return kboot_ddd::err_not_found("IndexNotFound", index_name);
    }
    let dim = kboot_orm::sqlite_col_int(si, 0);
    var metric: u8[>..] = []; bucket_service::col_str(si, 1, metric);
    kboot_orm::sqlite_finalize(si);

    var qvec: f64[>..] = [];
    if !enterprise_ctx::parse_f64_vec(query_csv, qvec) || qvec.len != dim {
        return kboot_ddd::err_validation("queryVector", "query vector dimension mismatch");
    }

    var scored: ScoredVec[>..] = [];
    let sq, eq = kboot_orm::db_prepare(db,
        "SELECT vec_key, vec_csv, metadata_json FROM kfs_vectors WHERE bucket = ? AND index_name = ?");
    if kboot_ddd::is_err(eq) { return eq; }
    let _ = kboot_orm::sqlite_bind_text(sq, 1, bucket);
    let _ = kboot_orm::sqlite_bind_text(sq, 2, index_name);
    while kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
        var vk: u8[>..] = []; bucket_service::col_str(sq, 0, vk);
        var vc: u8[>..] = []; bucket_service::col_str(sq, 1, vc);
        var mj: u8[>..] = []; bucket_service::col_str(sq, 2, mj);
        if !meta_matches_filter(mj[..], filter_key, filter_val) { continue; }
        var v: f64[>..] = [];
        if !enterprise_ctx::parse_f64_vec(vc[..], v) || v.len != dim { continue; }
        let d = enterprise_ctx::vector_distance(metric[..], qvec[..], v[..]);
        scored.push(ScoredVec {
            key: kboot_ddd::clip(vk[..], 127),
            dist: d,
            meta: kboot_ddd::clip(mj[..], 511),
        });
    }
    kboot_orm::sqlite_finalize(sq);

    // Simple ascending insertion sort by distance
    for i in 1..scored.len {
        let cur = scored[i];
        var j = i - 1;
        while j >= 0 && scored[j].dist > cur.dist {
            scored[j + 1] = scored[j];
            j -= 1;
        }
        scored[j + 1] = cur;
    }

    let k = if top_k > 0 && top_k < scored.len { top_k } else { scored.len };
    out.append("{\"vectors\":[");
    for i in k {
        if i > 0 { out.push(','); }
        out.append("{\"key\":"); json::format_string(out, scored[i].key[..]);
        out.append(",\"distance\":"); format(out, scored[i].dist);
        out.append(",\"metadata\":"); out.append(scored[i].meta[..]);
        out.push('}');
    }
    out.append("]}");
    return kboot_ddd::ok_err();
}
