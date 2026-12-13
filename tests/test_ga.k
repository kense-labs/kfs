// Pure-K Enterprise GA Unit & Integration Tests:
//  - Raft Consensus Domain Invariants & SQLite WAL State Machine Replay
//  - Streaming Composite Multipart (> 1 MiB O(1) RAM complete, Range Partitioning, Refcounted GC)
//  - Outbox Exponential Backoff, DeadLetter Guard & Token-Bucket Tenant Rate Limiter
//  - OIDC ES256 (Pure-K ECDSA P-256) JWT + JWK Public Key Verification

import std;
import os;
import base64;
import crypto_tls;
import kboot_ddd;
import kboot_orm;
import kfs from "..";
import kfs.src.domain.bucket_ctx;
import kfs.src.domain.object_ctx;
import kfs.src.domain.multipart_ctx;
import kfs.src.domain.raft_ctx;
import kfs.src.infrastructure.shard_store;
import kfs.src.infrastructure.schema;
import kfs.src.application.bucket_service;
import kfs.src.application.object_service;
import kfs.src.application.multipart_service;
import kfs.src.application.enterprise_service;
import kfs.src.application.raft_service;

fn ga_b64url(data: const u8[:], out: u8[>..]&) {
    out.clear();
    var std_b: u8[>..] = [];
    base64::encode(std_b, data);
    for c in std_b[..] {
        if c == '+' { out.push('-'); }
        else if c == '/' { out.push('_'); }
        else if c == '=' { continue; }
        else { out.push(c); }
    }
}

// Convert ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363 (r || s) for ES256 JWT
fn der_to_p1363(der: const u8[:], out64: u8[64]&) -> bool {
    if der.len < 8 || der[0] != 0x30 || der[2] != 0x02 { return false; }
    let rlen = der[3] as i64;
    let rstart: i64 = 4;
    let soff = rstart + rlen;
    if soff + 2 >= der.len || der[soff] != 0x02 { return false; }
    let slen = der[soff + 1] as i64;
    let sstart = soff + 2;
    if sstart + slen != der.len { return false; }
    for i in 64 { out64[i] = 0; }
    var r_src = rstart; var r_n = rlen;
    if r_n == 33 && der[r_src] == 0 { r_src += 1; r_n = 32; }
    if r_n > 32 { return false; }
    for i in r_n { out64[32 - r_n + i] = der[r_src + i]; }
    var s_src = sstart; var s_n = slen;
    if s_n == 33 && der[s_src] == 0 { s_src += 1; s_n = 32; }
    if s_n > 32 { return false; }
    for i in s_n { out64[64 - s_n + i] = der[s_src + i]; }
    return true;
}

fn test_raft_consensus_invariants_and_replay() {
    assert(raft_ctx::raft_quorum(1) == 1);
    assert(raft_ctx::raft_quorum(3) == 2);
    assert(raft_ctx::raft_quorum(5) == 3);

    // Election safety: cannot vote for two different candidates in same term
    assert(raft_ctx::spec_raft_can_grant_vote(1, "", 1, "n1", 1, 5, 1, 5));
    assert(!raft_ctx::spec_raft_can_grant_vote(1, "n1", 1, "n2", 1, 5, 1, 5));
    // Stale candidate log must be rejected
    assert(!raft_ctx::spec_raft_can_grant_vote(1, "", 2, "n2", 1, 4, 1, 5));
    assert(!raft_ctx::spec_raft_can_grant_vote(1, "", 2, "n2", 1, 10, 2, 1));
    assert(raft_ctx::spec_raft_can_grant_vote(1, "", 2, "n2", 2, 1, 1, 10));

    // Figure 8 commit guard: leader in term 2 cannot directly commit term-1 entry until a term-2 entry reaches quorum
    let matches: i64[2] = [2, 1];
    let terms_old: i64[2] = [1, 1];
    assert(raft_ctx::calc_commit_index(2, 0, 2, matches[..], terms_old[..], 3) == 0);
    let terms_cur: i64[2] = [1, 2];
    assert(raft_ctx::calc_commit_index(2, 0, 2, matches[..], terms_cur[..], 3) == 2);

    // Full SQLite WAL AppendEntries + deterministic replay of CREATE_BUCKET
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var st = raft_service::RaftNodeState { .. };
    raft_service::init_node_state("n2", "n1=http://10.0.0.1:9000,n2=http://10.0.0.2:9000,n3=http://10.0.0.3:9000", st);

    var vresp: u8[>..] = [];
    raft_service::handle_request_vote(db, st, "{\"term\":1,\"candidate_id\":\"n1\",\"last_log_index\":0,\"last_log_term\":0}", vresp);
    assert(find(vresp[..], "\"vote_granted\":true") > 0);
    // Reject second candidate in same term
    raft_service::handle_request_vote(db, st, "{\"term\":1,\"candidate_id\":\"n3\",\"last_log_index\":0,\"last_log_term\":0}", vresp);
    assert(find(vresp[..], "\"vote_granted\":false") > 0);

    // Leader appends CREATE_BUCKET entry & commits -> Follower deterministically creates bucket!
    var aresp: u8[>..] = [];
    raft_service::handle_append_entries(db, st,
        "{\"term\":1,\"leader_id\":\"n1\",\"leader_endpoint\":\"http://10.0.0.1:9000\",\"prev_log_index\":0,\"prev_log_term\":0,\"leader_commit\":1,\"entries\":[{\"index\":1,\"term\":1,\"op_kind\":\"CREATE_BUCKET\",\"payload_json\":\"{\\\"name\\\":\\\"raft-bkt\\\",\\\"region\\\":\\\"us-east-1\\\"}\"}]}",
        aresp);
    assert(find(aresp[..], "\"success\":true") > 0);
    var b = bucket_ctx::BucketAggregate { .. };
    let found, _ = bucket_service::qry_get_bucket(db, "raft-bkt", b);
    assert(found);
}

fn test_streaming_multipart_range_and_gc() {
    // Pure range partitioning across 3 parts of sizes [100, 200, 150]
    let sizes: i64[3] = [100, 200, 150];
    var plan: raft_ctx::PartSlicePlan[>..] = [];
    let total = raft_ctx::plan_multipart_range(sizes[..], 80, 319, plan);
    assert(total == 240);
    assert(plan.len == 3);
    assert(plan[0].part_idx == 0 && plan[0].local_start == 80 && plan[0].local_len == 20);
    assert(plan[1].part_idx == 1 && plan[1].local_start == 0 && plan[1].local_len == 200);
    assert(plan[2].part_idx == 2 && plan[2].local_start == 0 && plan[2].local_len == 20);

    // Integration: Zero-concatenation CompleteMultipartUpload (> 1 MiB) + Read + Delete Refcounted GC
    var base: u8[>..] = [];
    format(base, "/tmp/kfs_ga_mp_", kboot_ddd::now_ms());
    let csv = str(base[..], "/d0,", base[..], "/d1");
    let pool, pe = shard_store::pool_from_csv(csv[..], 1);
    assert(!kboot_ddd::is_err(pe));
    assert(shard_store::pool_init_dirs(pool) == 2);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let corr = kboot_ddd::correlation_new("test", "admin", "mp");
    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "stream-bkt", "us-east-1", "kfsadmin", false, corr, b)));

    var up = multipart_ctx::MultipartUploadAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_create_upload(db, "stream-bkt", "big.bin", "application/octet-stream", "{}", "NONE", "", "", corr, up)));

    // Upload 2 parts of 600 KiB each (= 1.2 MiB > 1 MiB -> triggers O(1) RAM zero-concatenation path!)
    var p1: u8[>..] = []; p1.resize(614400, 0x41);
    var p2: u8[>..] = []; p2.resize(614400, 0x42);
    var e1: u8[>..] = []; var e2: u8[>..] = [];
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "stream-bkt", "big.bin", up.upload_id[..], 1, p1[..], "", e1)));
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "stream-bkt", "big.bin", up.upload_id[..], 2, p2[..], "", e2)));

    var reqs: multipart_ctx::CompletedPartSpec[2] = [
        multipart_ctx::CompletedPartSpec { part_number: 1, etag: kboot_ddd::clip(e1[..], 63) },
        multipart_ctx::CompletedPartSpec { part_number: 2, etag: kboot_ddd::clip(e2[..], 63) },
    ];
    var crypto = object_service::CryptoConfig { .. };
    var out_obj = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_complete_upload(db, pool, crypto, "stream-bkt", "big.bin", up.upload_id[..], reqs[..], "", corr, out_obj)));
    assert(starts_with(out_obj.content_id[..], "mp:"));
    assert(out_obj.size_bytes == 1228800);

    var parts: object_service::ObjectPartMeta[>..] = [];
    assert(!kboot_ddd::is_err(object_service::qry_object_parts(db, "stream-bkt", "big.bin", out_obj.version_id[..], parts)));
    assert(parts.len == 2);
    assert(object_service::content_id_refcount(db, parts[0].content_id[..]) == 1);

    // Delete object -> refcount drops to 0 and part shards are GC'd cleanly!
    var dres = object_service::DeleteObjectResult { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_delete_object(db, pool, "stream-bkt", "big.bin", "", false, false, corr, dres)));
    assert(object_service::content_id_refcount(db, parts[0].content_id[..]) == 0);
}

fn test_outbox_backoff_rate_limit_and_es256_oidc() {
    // Exponential backoff & never-re-deliver invariant
    assert(raft_ctx::calc_outbox_backoff_ms(1) == 500);
    assert(raft_ctx::calc_outbox_backoff_ms(2) == 1000);
    assert(raft_ctx::calc_outbox_backoff_ms(3) == 2000);
    assert(raft_ctx::spec_outbox_next_status("Pending", 1, 200) == "Delivered");
    assert(raft_ctx::spec_outbox_next_status("Delivered", 2, 500) == "Delivered");
    assert(raft_ctx::spec_outbox_next_status("Pending", 6, 500) == "DeadLetter");

    // Token-bucket rate limiter never negative & enforces burst limit
    var tb = raft_ctx::TokenBucket { actor: "t1", tokens: 3, capacity: 3, refill_per_sec: 10, last_refill_ms: 1000 };
    assert(raft_ctx::token_bucket_allow(tb, 1000));
    assert(raft_ctx::token_bucket_allow(tb, 1000));
    assert(raft_ctx::token_bucket_allow(tb, 1000));
    assert(!raft_ctx::token_bucket_allow(tb, 1000));
    assert(tb.tokens == 0);
    // After 200ms at 10 req/s -> 2 tokens refilled
    assert(raft_ctx::token_bucket_allow(tb, 1200));

    // Pure-K OIDC ES256 (ECDSA P-256) JWT sign + JWK verify!
    var sec1: u8[121] = [0; 121];
    assert(crypto_tls::ecdsa_generate_sec1(sec1[..]));
    let priv32 = sec1[7..39];
    let pub65 = sec1[56..121]; // 0x04 || x(32) || y(32)
    assert(pub65[0] == 0x04);
    var xb: u8[>..] = []; ga_b64url(pub65[1..33], xb);
    var yb: u8[>..] = []; ga_b64url(pub65[33..65], yb);
    var jwk_xy: u8[>..] = []; format(jwk_xy, xb[..], ".", yb[..]);

    var hdr_b: u8[>..] = []; ga_b64url("{\"alg\":\"ES256\",\"typ\":\"JWT\"}", hdr_b);
    var pl_b: u8[>..] = []; ga_b64url("{\"sub\":\"es256-user@corp\",\"role\":\"admin\",\"exp\":1780000000}", pl_b);
    var signing: u8[>..] = []; format(signing, hdr_b[..], ".", pl_b[..]);
    var der_sig: u8[>..] = [];
    assert(crypto_tls::ecdsa_sign_p256(priv32, pub65, signing[..], der_sig));
    var p1363: u8[64] = [0; 64];
    assert(der_to_p1363(der_sig[..], p1363));
    var sig_b: u8[>..] = []; ga_b64url(p1363[..], sig_b);
    var jwt: u8[>..] = []; format(jwt, signing[..], ".", sig_b[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var creds = enterprise_service::StsCredentials { .. };
    let err = enterprise_service::cmd_assume_role_web_identity_ex(db, jwt[..], "", jwk_xy[..], 600, 1770000000, creds);
    assert(!kboot_ddd::is_err(err));
    assert(creds.role[..] == "admin");
    assert(creds.subject[..] == "es256-user@corp");

    // Tampered ES256 JWT must fail closed!
    jwt[jwt.len - 2] = if jwt[jwt.len - 2] == 'A' { 'B' } else { 'A' };
    var bad_creds = enterprise_service::StsCredentials { .. };
    assert(kboot_ddd::is_err(enterprise_service::cmd_assume_role_web_identity_ex(db, jwt[..], "", jwk_xy[..], 600, 1770000000, bad_creds)));
}
