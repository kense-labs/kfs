// Integration Tests: KFS CQRS Application Layer (SQLite WAL + 4-Drive RS(2+2))
// Covers: Bucket CRUD & NonEmpty guard, Conditional Put/CAS, Versioning & DeleteMarkers,
// Authoritative Quota Ledger, Conditional Bulk Delete, WORM Object Lock, Multipart Upload,
// Lifecycle ILM Sweeper, Online SSE-S3 Key Rotation, and Cluster Erasure Heal.

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kfs from "..";
import kfs.src.domain.bucket_ctx;
import kfs.src.domain.object_ctx;
import kfs.src.domain.multipart_ctx;
import kfs.src.infrastructure.shard_store;
import kfs.src.infrastructure.schema;
import kfs.src.application.bucket_service;
import kfs.src.application.object_service;
import kfs.src.application.multipart_service;
import kfs.src.application.admin_service;

fn make_test_env(tag: const u8[:]) -> kboot_orm::Db, shard_store::DrivePool {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let root = str("/tmp/kfs-app-", tag, "-", uid[0..8]);
    let csv = str(root[..], "/d0,", root[..], "/d1,", root[..], "/d2,", root[..], "/d3");
    let pool, perr = shard_store::pool_from_csv(csv[..], 2);
    assert(!kboot_ddd::is_err(perr));
    assert(shard_store::pool_init_dirs(pool) == 4);
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    return db, pool;
}

fn test_bucket_quota_versioning_cas_and_bulk_delete() {
    var db, pool = make_test_env("core");
    defer kboot_orm::db_close(db);
    let crypto = object_service::CryptoConfig {
        default_sse_s3: true,
        master_key: "kfs-test-master-key-32-bytes-01!",
        key_id: "k1",
        prev_master_key: "",
        prev_key_id: "",
    };
    let corr = kboot_ddd::correlation_new("test", "admin", "core");

    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "alpha", "us-east-1", "kfsadmin", false, corr, b)));
    // Set hard quota = 100 bytes
    assert(!kboot_ddd::is_err(bucket_service::cmd_put_bucket_quota(db, "alpha", 100, corr)));

    // PutObject with If-None-Match: * succeeds first time, fails 412 second time!
    var popts = object_service::PutObjectOpts { if_none_match: "*", content_type: "text/plain", .. };
    var o1 = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "alpha", "k1", "012345678901234567890123456789012345678901234567890123456789", popts, corr, o1))); // 60 bytes
    assert(o1.size_bytes == 60 && o1.sse_mode[..] == "AES256");

    var o_dup = object_ctx::ObjectAggregate { .. };
    let e_dup = object_service::cmd_put_object(db, pool, crypto, "alpha", "k1", "nope", popts, corr, o_dup);
    assert(kboot_ddd::is_err(e_dup) && e_dup.code[..] == "PreconditionFailed");

    // Non-empty bucket CANNOT be deleted!
    let e_delb = bucket_service::cmd_delete_bucket(db, "alpha", corr);
    assert(kboot_ddd::is_err(e_delb) && e_delb.code[..] == "BucketNotEmpty");

    // Put 50 more bytes (60 + 50 = 110 > 100) MUST fail BucketQuotaExceeded!
    var plain_opts = object_service::PutObjectOpts { .. };
    var o2 = object_ctx::ObjectAggregate { .. };
    let e_q = object_service::cmd_put_object(db, pool, crypto, "alpha", "k2", "01234567890123456789012345678901234567890123456789", plain_opts, corr, o2);
    assert(kboot_ddd::is_err(e_q) && e_q.code[..] == "BucketQuotaExceeded");

    // Put 40 bytes (60 + 40 = 100 <= 100) succeeds!
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "alpha", "k2", "0123456789012345678901234567890123456789", plain_opts, corr, o2)));

    // Conditional Bulk Delete: wrong ETag -> PreconditionFailed, right ETag -> Deleted, missing -> NoSuchKey
    var bitems: object_service::BulkDeleteReqItem[>..] = [];
    bitems.push(object_service::BulkDeleteReqItem { key: "k1", has_etag: true, etag: "wrong_etag", .. });
    bitems.push(object_service::BulkDeleteReqItem { key: "k2", has_etag: true, etag: o2.etag, .. });
    bitems.push(object_service::BulkDeleteReqItem { key: "missing", has_etag: true, etag: "*", .. });
    var bres: object_service::BulkDeleteRespItem[>..] = [];
    assert(!kboot_ddd::is_err(object_service::cmd_delete_objects_bulk(db, pool, "alpha", bitems[..], false, false, corr, bres)));
    assert(bres.len == 3);
    assert(!bres[0].ok && bres[0].err_code[..] == "PreconditionFailed");
    assert(bres[1].ok);
    assert(!bres[2].ok && bres[2].err_code[..] == "NoSuchKey");

    // Verify quota ledger accurately refunded 40 bytes (now used = 60)!
    var bcheck = bucket_ctx::BucketAggregate { .. };
    let bf, _ = bucket_service::qry_get_bucket(db, "alpha", bcheck);
    assert(bf && bcheck.used_bytes == 60 && bcheck.object_count == 1);

    // Online Key Rotation k1 -> k2!
    let new_mk = "kfs-rotated-master-key-32bytes!!";
    var rsum = admin_service::KeyRotationSummary { .. };
    assert(!kboot_ddd::is_err(admin_service::cmd_rotate_sse_key(db, pool, crypto.master_key[..], "k1", new_mk, "k2", rsum)));
    assert(rsum.objects_scanned == 1 && rsum.objects_rotated == 1 && rsum.objects_failed == 0);

    // Reading with new key works; reading with ONLY old key fails!
    let crypto_new = object_service::CryptoConfig { default_sse_s3: true, master_key: new_mk, key_id: "k2", .. };
    var gout_meta = object_ctx::ObjectAggregate { .. };
    var gout_data: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(object_service::qry_get_object(db, pool, crypto_new, "alpha", "k1", "", "", "", gout_meta, gout_data, rmet)));
    assert(gout_data.len == 60 && gout_meta.sse_key_id[..] == "k2");
    assert(kboot_ddd::is_err(object_service::qry_get_object(db, pool, crypto, "alpha", "k1", "", "", "", gout_meta, gout_data, rmet)));
}

fn test_worm_versioning_multipart_lifecycle_and_heal() {
    var db, pool = make_test_env("ent");
    defer kboot_orm::db_close(db);
    let crypto = object_service::CryptoConfig { .. };
    let corr = kboot_ddd::correlation_new("test", "admin", "ent");

    // 1. Object Lock bucket (automatically enables Versioning)
    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "vault", "us-east-1", "kfsadmin", true, corr, b)));
    assert(b.object_lock_enabled && b.versioning[..] == "Enabled");

    let future_ts = kboot_ddd::now_sec() + 3600;
    var wopts = object_service::PutObjectOpts { retention_mode: "COMPLIANCE", retain_until_sec: future_ts, .. };
    var v1 = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "vault", "doc.txt", "version-one", wopts, corr, v1)));
    assert(v1.version_id[..] != "null");

    // Put v2 with GOVERNANCE
    var gopts = object_service::PutObjectOpts { retention_mode: "GOVERNANCE", retain_until_sec: future_ts, .. };
    var v2 = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "vault", "doc.txt", "version-two", gopts, corr, v2)));
    assert(v2.version_id[..] != v1.version_id[..]);

    // Deleting without versionId creates a DeleteMarker (does not delete locked versions!)
    var dres = object_service::DeleteObjectResult { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_delete_object(db, pool, "vault", "doc.txt", "", false, false, corr, dres)));
    assert(dres.delete_marker);

    // Physical delete of COMPLIANCE v1 fails even with bypass!
    var d1 = object_service::DeleteObjectResult { .. };
    assert(kboot_ddd::is_err(object_service::cmd_delete_object(db, pool, "vault", "doc.txt", v1.version_id[..], true, true, corr, d1)));

    // Physical delete of GOVERNANCE v2 fails without bypass, SUCCEEDS with bypass!
    var d2 = object_service::DeleteObjectResult { .. };
    assert(kboot_ddd::is_err(object_service::cmd_delete_object(db, pool, "vault", "doc.txt", v2.version_id[..], false, true, corr, d2)));
    assert(!kboot_ddd::is_err(object_service::cmd_delete_object(db, pool, "vault", "doc.txt", v2.version_id[..], true, true, corr, d2)));

    // 2. Multipart Upload end-to-end
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_create_upload(db, "vault", "big.bin", "application/octet-stream", "{}", "NONE", "", "", corr, up)));
    var et1: u8[>..] = []; var et2: u8[>..] = [];
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "vault", "big.bin", up.upload_id[..], 1, "PART_ONE_DATA_", "", et1)));
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "vault", "big.bin", up.upload_id[..], 2, "PART_TWO_DATA!", "", et2)));

    var specs: multipart_ctx::CompletedPartSpec[>..] = [];
    specs.push(multipart_ctx::CompletedPartSpec { part_number: 1, etag: kboot_ddd::clip(et1[..], 63) });
    specs.push(multipart_ctx::CompletedPartSpec { part_number: 2, etag: kboot_ddd::clip(et2[..], 63) });
    var completed = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_complete_upload(db, pool, crypto, "vault", "big.bin", up.upload_id[..], specs[..], "", corr, completed)));
    assert(ends_with(completed.etag[..], "-2") && completed.size_bytes == 28);

    // Double complete AND post-complete abort MUST fail (mutual exclusion!)
    assert(kboot_ddd::is_err(multipart_service::cmd_complete_upload(db, pool, crypto, "vault", "big.bin", up.upload_id[..], specs[..], "", corr, completed)));
    assert(kboot_ddd::is_err(multipart_service::cmd_abort_upload(db, pool, "vault", "big.bin", up.upload_id[..], corr)));

    // Verify assembled bytes
    var gm = object_ctx::ObjectAggregate { .. };
    var gd: u8[>..] = [];
    var rm = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(object_service::qry_get_object(db, pool, crypto, "vault", "big.bin", "", "", "", gm, gd, rm)));
    assert(gd[..] == "PART_ONE_DATA_PART_TWO_DATA!");

    // 3. Corrupt 2 shards of `big.bin`'s first composite part and run full cluster `cmd_heal_all`!
    var bparts: object_service::ObjectPartMeta[>..] = [];
    assert(!kboot_ddd::is_err(object_service::qry_object_parts(db, "vault", "big.bin", completed.version_id[..], bparts)));
    assert(bparts.len == 2);
    var d0: u8[>..] = []; var f0: u8[>..] = [];
    var d2p: u8[>..] = []; var f2p: u8[>..] = [];
    shard_store::shard_file_path(pool.drives[0].path[..], bparts[0].content_id[..], 0, d0, f0);
    shard_store::shard_file_path(pool.drives[2].path[..], bparts[0].content_id[..], 2, d2p, f2p);
    assert(delete_file(f0[..]));
    assert(write_file(f2p[..], "corrupt-bitrot-garbage"));

    var hsum = admin_service::HealSummary { .. };
    assert(!kboot_ddd::is_err(admin_service::cmd_heal_all(db, pool, hsum)));
    assert(hsum.objects_scanned >= 2 && hsum.objects_degraded == 1 && hsum.shards_repaired == 2 && hsum.unrecoverable_objects == 0);

    // 4. Lifecycle ILM sweep: expires unlocked `big.bin` while skipping COMPLIANCE-locked `doc.txt`!
    var rules: bucket_ctx::LifecycleRule[>..] = [];
    rules.push(bucket_ctx::LifecycleRule { id: "expire-all", prefix: "", enabled: true, expiration_days: 1, noncurrent_days: 1, abort_mpu_days: 1 });
    assert(!kboot_ddd::is_err(bucket_service::cmd_put_lifecycle_rules(db, "vault", rules[..])));
    var lsum = admin_service::LifecycleSummary { .. };
    let future_ms = kboot_ddd::now_ms() + 100000;
    assert(!kboot_ddd::is_err(admin_service::cmd_run_lifecycle_sweep(db, pool, future_ms, 1, corr, lsum)));
    assert(lsum.objects_expired >= 1 && lsum.worm_skipped >= 1);
}
