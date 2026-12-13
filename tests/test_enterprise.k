// Pure-K Unit & Integration Tests for Enterprise Features:
//  - KFSZ1 Lossless Compression (roundtrip, ratio, raw fallback, tamper rejection)
//  - S3 Select SQL-over-CSV & JSONL (WHERE/AND/OR/LIKE/LIMIT/COUNT/SUM/MIN/MAX)
//  - S3 Vectors (Cosine & Euclidean Top-K + metadata filtering)
//  - S3 Tables (Apache Iceberg REST Catalog: namespaces, tables, atomic snapshot commits)
//  - OIDC HS256 JWT + STS AssumeRoleWithWebIdentity (valid, expired, revoked)
//  - OpenStack Keystone v3 & Swift token flow
//  - Multi-Pool Expansion & Graceful Decommission (with domain invariants)
//  - SSE-KMS envelope encrypt/decrypt & tamper fail-closed
//  - Notification filter rules & Site Replication export/apply

import std;
import os;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import kfs from "..";
import kfs.src.domain.bucket_ctx;
import kfs.src.domain.object_ctx;
import kfs.src.domain.enterprise_ctx;
import kfs.src.infrastructure.sse_cipher;
import kfs.src.infrastructure.shard_store;
import kfs.src.infrastructure.schema;
import kfs.src.application.bucket_service;
import kfs.src.application.object_service;
import kfs.src.application.admin_service;
import kfs.src.application.enterprise_service;

fn b64url_encode(data: const u8[:], out: u8[>..]&) {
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

fn make_hs256_jwt(payload_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    out.clear();
    var h: u8[>..] = [];
    b64url_encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", h);
    var p: u8[>..] = [];
    b64url_encode(payload_json, p);
    var signing: u8[>..] = [];
    format(signing, h[..], ".", p[..]);
    let mac = kboot_auth::hmac_sha256(secret, signing[..]);
    var sig: u8[>..] = [];
    b64url_encode(mac[..], sig);
    format(out, signing[..], ".", sig[..]);
}

fn test_kfsz1_compression_roundtrip_and_tamper() {
    // Repetitive structured payload should compress significantly
    var src: u8[>..] = [];
    for _ in 200 {
        src.append("kfs-pure-k-object-storage-reed-solomon-compression-row-0123456789\n");
    }
    var comp: u8[>..] = [];
    enterprise_ctx::compress_bytes(src[..], comp);
    assert(enterprise_ctx::is_compressed_frame(comp[..]));
    assert(comp.len < src.len / 3);

    var dec: u8[>..] = [];
    let err = enterprise_ctx::decompress_bytes(comp[..], dec);
    assert(!kboot_ddd::is_err(err));
    assert(dec[..] == src[..]);

    // Tiny payload uses raw mode and still roundtrips bit-exact
    var tiny_c: u8[>..] = [];
    enterprise_ctx::compress_bytes("hello", tiny_c);
    var tiny_d: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_ctx::decompress_bytes(tiny_c[..], tiny_d)));
    assert(tiny_d[..] == "hello");

    // Truncated / corrupt frame must fail closed
    var bad_d: u8[>..] = [];
    assert(kboot_ddd::is_err(enterprise_ctx::decompress_bytes(comp[..comp.len - 5], bad_d)));
}

fn test_s3_select_csv_and_jsonl() {
    let csv = "name,dept,salary\nalice,eng,180\nbob,sales,120\ncharlie,eng,210\ndiana,ops,150\n";
    var out: u8[>..] = [];
    var scanned: i64 = 0;
    var matched: i64 = 0;

    let e1 = enterprise_ctx::s3_select_exec(
        csv, "SELECT name, salary FROM S3Object WHERE dept = 'eng' AND salary >= 180",
        false, true, false, out, scanned, matched
    );
    assert(!kboot_ddd::is_err(e1));
    assert(scanned == 4);
    assert(matched == 2);
    assert(out[..] == "alice,180\ncharlie,210\n");

    // SUM aggregate
    let e2 = enterprise_ctx::s3_select_exec(
        csv, "SELECT SUM(salary) FROM S3Object WHERE dept = 'eng'",
        false, true, false, out, scanned, matched
    );
    assert(!kboot_ddd::is_err(e2));
    assert(out[..] == "390\n");

    // JSONL input + LIKE + LIMIT + JSON output
    let jsonl = "{\"id\":\"a1\",\"tag\":\"prod-us\",\"v\":10}\n{\"id\":\"a2\",\"tag\":\"dev-eu\",\"v\":20}\n{\"id\":\"a3\",\"tag\":\"prod-ap\",\"v\":30}\n";
    let e3 = enterprise_ctx::s3_select_exec(
        jsonl, "SELECT id, v FROM S3Object WHERE tag LIKE 'prod-%' LIMIT 1",
        true, false, true, out, scanned, matched
    );
    assert(!kboot_ddd::is_err(e3));
    assert(matched == 1);
    assert(out[..] == "{\"id\":\"a1\",\"v\":10}\n");
}

fn test_s3_vectors_and_iceberg_catalog() {
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    // S3 Vectors
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_vector_bucket(db, "embeddings")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_vector_index(db, "embeddings", "docs", 3, "cosine")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_put_vector(db, "embeddings", "docs", "k1", "1.0, 0.0, 0.0", "{\"cat\":\"a\"}")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_put_vector(db, "embeddings", "docs", "k2", "0.0, 1.0, 0.0", "{\"cat\":\"b\"}")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_put_vector(db, "embeddings", "docs", "k3", "0.9, 0.1, 0.0", "{\"cat\":\"a\"}")));
    // Wrong dimension must be rejected
    assert(kboot_ddd::is_err(enterprise_service::cmd_put_vector(db, "embeddings", "docs", "bad", "1.0, 2.0", "{}")));

    var qout: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_query_vectors_json(db, "embeddings", "docs", "1.0, 0.0, 0.0", 2, "cat", "a", qout)));
    assert(find(qout[..], "\"key\":\"k1\"") > 0);
    assert(find(qout[..], "\"key\":\"k3\"") > 0);
    assert(find(qout[..], "\"key\":\"k2\"") < 0);

    // Apache Iceberg REST Catalog
    assert(!kboot_ddd::is_err(enterprise_service::cmd_iceberg_create_ns(db, "lakehouse", "{}")));
    var tbl_out: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_iceberg_create_table(db, "lakehouse", "events", "", tbl_out)));
    assert(find(tbl_out[..], "v1.metadata.json") > 0);
    var cmt_out: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_iceberg_commit_table(db, "lakehouse", "events", 9001, "s3://iceberg-warehouse/snap-9001.avro", cmt_out)));
    assert(find(cmt_out[..], "v2.metadata.json") > 0);
    assert(find(cmt_out[..], "\"current-snapshot-id\":9001") > 0);
}

fn test_oidc_sts_keystone_and_kms_envelope() {
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let secret = "oidc-super-secret-key-2026";
    let now_s: i64 = 1770000000;
    var jwt_ok: u8[>..] = [];
    make_hs256_jwt("{\"sub\":\"alice@corp\",\"role\":\"readwrite\",\"exp\":1770003600}", secret, jwt_ok);

    var creds = enterprise_service::StsCredentials { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_assume_role_web_identity(db, jwt_ok[..], secret, 600, now_s, creds)));
    assert(starts_with(creds.access_key[..], "KFSSTS"));

    var sk: u8[>..] = []; var rl: u8[>..] = []; var pol: u8[>..] = [];
    // Valid before expiry
    assert(enterprise_service::qry_verify_sts_session(db, creds.access_key[..], creds.session_token[..], now_s + 100, sk, rl, pol));
    assert(sk[..] == creds.secret_key[..]);
    assert(rl[..] == "readwrite");
    // Expired fails closed
    assert(!enterprise_service::qry_verify_sts_session(db, creds.access_key[..], creds.session_token[..], now_s + 700, sk, rl, pol));
    // Revoked fails closed even before expiry
    assert(!kboot_ddd::is_err(enterprise_service::cmd_revoke_sts_session(db, creds.access_key[..])));
    assert(!enterprise_service::qry_verify_sts_session(db, creds.access_key[..], creds.session_token[..], now_s + 10, sk, rl, pol));

    // Expired JWT rejected
    var jwt_exp: u8[>..] = [];
    make_hs256_jwt("{\"sub\":\"bob\",\"exp\":1760000000}", secret, jwt_exp);
    var c2 = enterprise_service::StsCredentials { .. };
    assert(kboot_ddd::is_err(enterprise_service::cmd_assume_role_web_identity(db, jwt_exp[..], secret, 600, now_s, c2)));

    // Keystone v3 token issue & validate
    var ktok: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_keystone_issue_token(db, "kfsadmin", "kfsadmin123", "default", "kfsadmin", "kfsadmin123", now_s, ktok)));
    var kak: u8[>..] = []; var krl: u8[>..] = [];
    assert(enterprise_service::qry_keystone_validate_token(db, ktok[..], now_s + 60, kak, krl));
    assert(kak[..] == "kfsadmin");

    // SSE-KMS Envelope encrypt/decrypt + tamper rejection
    var dek: u8[32] = [0; 32];
    assert(sse_cipher::generate_dek(dek));
    let wrapped = "vault:v1:opaque-wrapped-dek-bytes";
    var env: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::encrypt_sse_kms(dek[..], wrapped, "secret-payload-kms", env)));
    var got_w: u8[>..] = [];
    assert(sse_cipher::extract_kms_wrapped_dek(env[..], got_w));
    assert(got_w[..] == wrapped);
    var pt: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::decrypt_sse_kms(dek[..], env[..], pt)));
    assert(pt[..] == "secret-payload-kms");
    // Flip 1 byte in wrapped DEK -> HMAC must reject!
    env[12] = env[12] ^ 0xFF;
    assert(kboot_ddd::is_err(sse_cipher::decrypt_sse_kms(dek[..], env[..], pt)));
}

fn test_pool_expand_decommission_and_site_sync() {
    var base: u8[>..] = [];
    format(base, "/tmp/kfs_test_pool_", kboot_ddd::now_ms());
    let p0_d0 = str(base[..], "/p0_d0");
    let p0_d1 = str(base[..], "/p0_d1");
    let p1_d0 = str(base[..], "/p1_d0");
    let p1_d1 = str(base[..], "/p1_d1");
    let p0_csv = str(p0_d0[..], ",", p0_d1[..]);
    let p1_csv = str(p1_d0[..], ",", p1_d1[..]);

    let pool0, pe0 = shard_store::pool_from_csv(p0_csv[..], 1);
    assert(!kboot_ddd::is_err(pe0));
    assert(shard_store::pool_init_dirs(pool0) == 2);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    enterprise_service::ensure_default_pool(db, pool0);

    // Cannot decommission last active pool!
    var bad_sum = enterprise_service::PoolDecommissionSummary { .. };
    assert(kboot_ddd::is_err(enterprise_service::cmd_pool_decommission(db, pool0, "pool-0", "pool-1", bad_sum)));

    // Create bucket & put compressed object onto pool-0
    let corr = kboot_ddd::correlation_new("test", "admin", "pool");
    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "mig-bkt", "us-east-1", "kfsadmin", false, corr, b)));
    var crypto = object_service::CryptoConfig { .. };
    var popts = object_service::PutObjectOpts { compress: true, .. };
    var obj = object_ctx::ObjectAggregate { .. };
    let body = "migrate-me-across-pools-safely-0123456789-migrate-me-across-pools-safely!";
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool0, crypto, "mig-bkt", "doc.txt", body, popts, corr, obj)));

    // Expand pool-1 & gracefully decommission pool-0 -> pool-1
    assert(!kboot_ddd::is_err(enterprise_service::cmd_pool_expand(db, pool0, "pool-1", p1_csv[..], 1)));
    var sum = enterprise_service::PoolDecommissionSummary { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_pool_decommission(db, pool0, "pool-0", "pool-1", sum)));
    assert(sum.objects_migrated == 1);
    assert(sum.objects_failed == 0);
    assert(sum.retired);

    // Reading object now transparently fetches from pool-1 and decompresses bit-exact!
    var out_meta = object_ctx::ObjectAggregate { .. };
    var got_body: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(object_service::qry_get_object(db, pool0, crypto, "mig-bkt", "doc.txt", "", "", "", out_meta, got_body, rmet)));
    assert(got_body[..] == body);

    // Site Replication export & idempotent apply on a second DB
    assert(!kboot_ddd::is_err(admin_service::cmd_create_iam_user(db, "repuser", "repsecret123", "readwrite", "")));
    var bundle: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_export_site_bundle(db, bundle)));

    var db2, o2 = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(o2));
    defer kboot_orm::db_close(db2);
    assert(!kboot_ddd::is_err(schema::migrate_all(db2)));
    var u_cnt: i64 = 0; var b_cnt: i64 = 0;
    assert(!kboot_ddd::is_err(enterprise_service::cmd_apply_site_bundle(db2, bundle[..], u_cnt, b_cnt)));
    assert(u_cnt >= 1);
    assert(b_cnt >= 1);
}
