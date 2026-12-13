// Unit Tests: KFS Pure DDD Domain Layer (Zero I/O)
// Covers: GF(2^8) Cauchy Reed-Solomon MDS Codec, Bucket/Object validation,
// Byte Ranges, Conditional Preconditions, Object Lock WORM, Multipart, IAM/PAB.

import std;
import kboot_ddd;
import kfs from "..";
import kfs.src.domain.erasure_ctx;
import kfs.src.domain.bucket_ctx;
import kfs.src.domain.object_ctx;
import kfs.src.domain.multipart_ctx;
import kfs.src.domain.iam_ctx;

fn test_erasure_rs_mds_all_combinations() {
    // Test RS(2,2): verify ALL C(4,2) = 6 pairs of 2-drive losses reconstruct bit-exact!
    let cfg = erasure_ctx::ErasureConfig { data_shards: 2, parity_shards: 2 };
    assert(!kboot_ddd::is_err(erasure_ctx::config_validate(cfg)));
    assert(erasure_ctx::read_quorum(cfg) == 2);
    assert(erasure_ctx::write_quorum(cfg) == 3);

    var payload: u8[>..] = [];
    for i in 1031 {
        payload.push(((i * 73 + 19) & 0xFF) as! u8);
    }
    var orig_shards: u8[>..] = [];
    let slen, eerr = erasure_ctx::rs_encode(cfg, payload[..], orig_shards);
    assert(!kboot_ddd::is_err(eerr) && slen == 516);

    for drop1 in 4 {
        for drop2 in drop1 + 1..4 {
            var work: u8[>..] = [];
            work.append(orig_shards[..]);
            // Corrupt both dropped shards with garbage
            for b in slen {
                work[drop1 * slen + b] = 0xDE;
                work[drop2 * slen + b] = 0xAD;
            }
            var pres: bool[4] = [true, true, true, true];
            pres[drop1] = false;
            pres[drop2] = false;

            var recovered: u8[>..] = [];
            let derr = erasure_ctx::rs_decode_and_repair(cfg, payload.len, slen, pres[..], work, recovered);
            assert(!kboot_ddd::is_err(derr));
            assert(recovered[..] == payload[..]);
            // Verify repaired shards match original shards bit-for-bit!
            assert(work[..] == orig_shards[..]);
        }
    }

    // Losing 3 of 4 drives (< k=2) MUST fail closed
    var fail_pres: bool[4] = [false, false, false, true];
    var fail_out: u8[>..] = [];
    assert(kboot_ddd::is_err(erasure_ctx::rs_decode_and_repair(cfg, payload.len, slen, fail_pres[..], orig_shards, fail_out)));

    // Test RS(4,2): verify ALL C(6,2) = 15 pairs of 2-drive losses on 6 drives!
    let cfg6 = erasure_ctx::ErasureConfig { data_shards: 4, parity_shards: 2 };
    assert(erasure_ctx::write_quorum(cfg6) == 5);
    var sh6: u8[>..] = [];
    let slen6, e6 = erasure_ctx::rs_encode(cfg6, payload[..], sh6);
    assert(!kboot_ddd::is_err(e6));
    for d1 in 6 {
        for d2 in d1 + 1..6 {
            var w6: u8[>..] = []; w6.append(sh6[..]);
            for b in slen6 { w6[d1 * slen6 + b] = 0xFF; w6[d2 * slen6 + b] = 0x00; }
            var p6: bool[6] = [true, true, true, true, true, true];
            p6[d1] = false; p6[d2] = false;
            var rec6: u8[>..] = [];
            assert(!kboot_ddd::is_err(erasure_ctx::rs_decode_and_repair(cfg6, payload.len, slen6, p6[..], w6, rec6)));
            assert(rec6[..] == payload[..]);
            assert(w6[..] == sh6[..]);
        }
    }

    // Edge cases: 0-byte and 1-byte payloads
    var sh0: u8[>..] = [];
    let sl0, e0 = erasure_ctx::rs_encode(cfg, "", sh0);
    assert(!kboot_ddd::is_err(e0) && sl0 == 0);
    var sh1: u8[>..] = [];
    let sl1, e1 = erasure_ctx::rs_encode(cfg, "Z", sh1);
    assert(!kboot_ddd::is_err(e1) && sl1 == 1);
    var p1: bool[4] = [false, false, true, true];
    var rec1: u8[>..] = [];
    assert(!kboot_ddd::is_err(erasure_ctx::rs_decode_and_repair(cfg, 1, sl1, p1[..], sh1, rec1)));
    assert(rec1[..] == "Z");
}

fn test_bucket_and_object_rules() {
    // S3 bucket naming
    assert(bucket_ctx::bucket_name_valid("my-bucket-01"));
    assert(bucket_ctx::bucket_name_valid("data.lake.2026"));
    assert(!bucket_ctx::bucket_name_valid("ab"));
    assert(!bucket_ctx::bucket_name_valid("UpperCase"));
    assert(!bucket_ctx::bucket_name_valid("-leading"));
    assert(!bucket_ctx::bucket_name_valid("trailing-"));
    assert(!bucket_ctx::bucket_name_valid("a..b"));
    assert(!bucket_ctx::bucket_name_valid("192.168.1.1"));
    assert(!bucket_ctx::bucket_name_valid("xn--punycode"));

    // Object key rules (RustFS / S3 parity)
    assert(object_ctx::object_key_valid("dir/sub/file.bin"));
    assert(object_ctx::object_key_valid("dir/"));
    assert(!object_ctx::object_key_valid(""));
    assert(!object_ctx::object_key_valid("/leading"));
    assert(!object_ctx::object_key_valid("a//b"));
    assert(!object_ctx::object_key_valid("a/./b"));
    assert(!object_ctx::object_key_valid("a/../b"));

    // Tag & lifecycle ID validation
    assert(bucket_ctx::tag_kv_valid("env", "prod-us_1:a/b@c"));
    assert(!bucket_ctx::tag_kv_valid("bad$key", "v"));
    assert(bucket_ctx::lifecycle_rule_id_valid("expire-logs-30d"));
    assert(!bucket_ctx::lifecycle_rule_id_valid("bad\nheader"));

    // Byte range parser
    let r1 = object_ctx::parse_byte_range("bytes=0-4", 10);
    assert(r1.valid && r1.satisfiable && r1.start == 0 && r1.end == 4);
    let r2 = object_ctx::parse_byte_range("bytes=7-", 10);
    assert(r2.valid && r2.satisfiable && r2.start == 7 && r2.end == 9);
    let r3 = object_ctx::parse_byte_range("bytes=-3", 10);
    assert(r3.valid && r3.satisfiable && r3.start == 7 && r3.end == 9);
    let r4 = object_ctx::parse_byte_range("bytes=20-30", 10);
    assert(r4.valid && !r4.satisfiable);

    // Conditional write/read preconditions
    assert(object_ctx::eval_conditional_write("*", "", false, "") == 0);
    assert(object_ctx::eval_conditional_write("*", "", true, "abc") == 412);
    assert(object_ctx::eval_conditional_write("", "\"abc\"", true, "abc") == 0);
    assert(object_ctx::eval_conditional_write("", "\"xyz\"", true, "abc") == 412);
    assert(object_ctx::eval_conditional_read("", "\"abc\"", 0, 0, "abc", 100) == 304);
    assert(object_ctx::eval_conditional_read("\"xyz\"", "", 0, 0, "abc", 100) == 412);
}

fn test_worm_object_lock_and_bucket_quota() {
    let corr = kboot_ddd::correlation_new("user", "tester", "kfs");
    var evs = kboot_ddd::EventCollector { .. };
    var b, berr = bucket_ctx::bucket_create("worm-bkt", "us-east-1", "kfsadmin", true, evs, corr);
    assert(!kboot_ddd::is_err(berr) && b.object_lock_enabled && b.versioning[..] == "Enabled");
    // Cannot suspend versioning on an Object Lock bucket
    assert(kboot_ddd::is_err(bucket_ctx::bucket_set_versioning(b, "Suspended", evs, corr)));
    // Quota checks
    assert(!kboot_ddd::is_err(bucket_ctx::bucket_set_quota(b, 1000, evs, corr)));
    b.used_bytes = 600;
    assert(bucket_ctx::spec_quota_allows(b, 400).satisfied);
    assert(!bucket_ctx::spec_quota_allows(b, 401).satisfied);
    assert(!bucket_ctx::spec_bucket_empty_for_delete(1, 0).satisfied);
    assert(!bucket_ctx::spec_bucket_empty_for_delete(0, 1).satisfied);
    assert(bucket_ctx::spec_bucket_empty_for_delete(0, 0).satisfied);

    // WORM COMPLIANCE invariants
    var obj = object_ctx::ObjectAggregate {
        bucket: "worm-bkt", key: "ledger.dat", version_id: "v1",
        retention_mode: "COMPLIANCE", retain_until_sec: 2000, legal_hold: false, ..
    };
    // COMPLIANCE blocks delete even with bypass
    assert(kboot_ddd::is_err(object_ctx::worm_can_delete(obj, 1500, true, true)));
    // COMPLIANCE cannot shorten or downgrade
    assert(kboot_ddd::is_err(object_ctx::worm_update_retention(obj, "COMPLIANCE", 1800, 1500, true, true)));
    assert(kboot_ddd::is_err(object_ctx::worm_update_retention(obj, "GOVERNANCE", 2500, 1500, true, true)));
    // COMPLIANCE CAN extend
    assert(!kboot_ddd::is_err(object_ctx::worm_update_retention(obj, "COMPLIANCE", 2500, 1500, false, false)));
    assert(obj.retain_until_sec == 2500);
    // Allowed after expiry
    assert(!kboot_ddd::is_err(object_ctx::worm_can_delete(obj, 2501, false, false)));

    // LegalHold blocks even after retention expires AND with bypass!
    obj.legal_hold = true;
    assert(kboot_ddd::is_err(object_ctx::worm_can_delete(obj, 99999, true, true)));

    // GOVERNANCE bypass
    var gobj = object_ctx::ObjectAggregate {
        bucket: "worm-bkt", key: "gov.dat", version_id: "v1",
        retention_mode: "GOVERNANCE", retain_until_sec: 2000, legal_hold: false, ..
    };
    assert(kboot_ddd::is_err(object_ctx::worm_can_delete(gobj, 1500, false, true)));
    assert(kboot_ddd::is_err(object_ctx::worm_can_delete(gobj, 1500, true, false)));
    assert(!kboot_ddd::is_err(object_ctx::worm_can_delete(gobj, 1500, true, true)));
}

fn test_iam_policy_and_multipart_invariants() {
    let pub_pol = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::pub/*\"}]}";
    let pab_off = bucket_ctx::PublicAccessBlock { .. };
    let pab_on = bucket_ctx::PublicAccessBlock { restrict_public_buckets: true, block_public_policy: true, .. };
    let anon = iam_ctx::AuthPrincipal { authenticated: false, .. };

    assert(iam_ctx::policy_grants_public_access(pub_pol));
    assert(iam_ctx::authorize_s3(anon, "s3:GetObject", "pub", "index.html", pub_pol, pab_off));
    assert(!iam_ctx::authorize_s3(anon, "s3:PutObject", "pub", "index.html", pub_pol, pab_off));
    assert(!iam_ctx::authorize_s3(anon, "s3:GetObject", "pub", "index.html", pub_pol, pab_on));

    // Explicit Deny overrides Allow
    let deny_pol = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"arn:aws:s3:::app/*\"},{\"Effect\":\"Deny\",\"Action\":\"s3:DeleteObject\",\"Resource\":\"arn:aws:s3:::app/secret/*\"}]}";
    let alice = iam_ctx::AuthPrincipal { authenticated: true, is_root: false, access_key: "alice", role: "user", policy_json: deny_pol };
    assert(iam_ctx::authorize_s3(alice, "s3:PutObject", "app", "secret/k", "", pab_off));
    assert(!iam_ctx::authorize_s3(alice, "s3:DeleteObject", "app", "secret/k", "", pab_off));
    assert(iam_ctx::authorize_s3(alice, "s3:DeleteObject", "app", "public/k", "", pab_off));

    // Multipart invariants
    let corr = kboot_ddd::correlation_new("u", "alice", "kfs");
    var evs = kboot_ddd::EventCollector { .. };
    var up, merr = multipart_ctx::multipart_create("app", "big.bin", "application/octet-stream", "{}", "NONE", "", "", evs, corr);
    assert(!kboot_ddd::is_err(merr) && up.status[..] == "Active");
    let uploaded: multipart_ctx::MultipartPart[2] = [
        multipart_ctx::MultipartPart { part_number: 1, etag: "aaa", .. },
        multipart_ctx::MultipartPart { part_number: 2, etag: "bbb", .. },
    ];
    let bad_order: multipart_ctx::CompletedPartSpec[2] = [
        multipart_ctx::CompletedPartSpec { part_number: 2, etag: "\"bbb\"" },
        multipart_ctx::CompletedPartSpec { part_number: 1, etag: "\"aaa\"" },
    ];
    assert(kboot_ddd::is_err(multipart_ctx::validate_complete_parts(bad_order[..], uploaded[..])));
    let good_order: multipart_ctx::CompletedPartSpec[2] = [
        multipart_ctx::CompletedPartSpec { part_number: 1, etag: "\"aaa\"" },
        multipart_ctx::CompletedPartSpec { part_number: 2, etag: "\"bbb\"" },
    ];
    assert(!kboot_ddd::is_err(multipart_ctx::validate_complete_parts(good_order[..], uploaded[..])));
    assert(!kboot_ddd::is_err(multipart_ctx::multipart_mark_completed(up, "abc-2", evs, corr)));
    // Cannot abort after complete (mutual exclusion!)
    assert(kboot_ddd::is_err(multipart_ctx::multipart_mark_aborted(up, evs, corr)));
}
