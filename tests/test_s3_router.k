// Integration Tests: KFS S3 HTTP Router, SigV4 Middleware, XML Codec, Admin & Console

import std;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kfs from "..";
import kfs.src.infrastructure.crypto_hash;
import kfs.src.infrastructure.shard_store;
import kfs.src.infrastructure.schema;
import kfs.src.interfaces.s3_router;

fn sign_req(req: kboot_http::Request&, ak: const u8[:], sk: const u8[:]) {
    let now_s = kboot_ddd::now_sec();
    var amz_d: u8[>..] = [];
    crypto_hash::format_amz_date(now_s, amz_d);
    let ds = amz_d[0..8];
    var body_sha: u8[>..] = [];
    crypto_hash::sha256_hex(req.body[..], body_sha);
    req.headers.push(kboot_http::HeaderKV { name: "Host", value: "127.0.0.1:9000" });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-content-sha256", value: kboot_ddd::clip(body_sha[..], 511) });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-date", value: kboot_ddd::clip(amz_d[..], 511) });

    let tgt = req.raw_target[..];
    let qm = find(tgt, "?");
    let rp = if qm >= 0 { tgt[..qm] } else { tgt };
    let rq = if qm >= 0 { tgt[qm + 1..] } else { "" };

    var sig: u8[>..] = [];
    crypto_hash::sigv4_compute_signature(
        sk, amz_d[..], ds, "us-east-1", "s3",
        req.method[..], rp, rq, "",
        "host;x-amz-content-sha256;x-amz-date", req, body_sha[..], sig
    );
    var auth: u8[>..] = [];
    format(auth, "AWS4-HMAC-SHA256 Credential=", ak, "/", ds, "/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", sig[..]);
    req.headers.push(kboot_http::HeaderKV { name: "Authorization", value: kboot_ddd::clip(auth[..], 511) });
}

fn init_req(req: kboot_http::Request&, method: const u8[:], target: const u8[:], body: const u8[:]) {
    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(target, 1023);
    let qm = find(target, "?");
    req.path = kboot_ddd::clip(if qm >= 0 { target[..qm] } else { target }, 511);
    req.query = kboot_ddd::clip(if qm >= 0 { target[qm + 1..] } else { "" }, 511);
    req.body.append(body);
}

fn test_s3_router_end_to_end() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let root = str("/tmp/kfs-router-", uid[0..8]);
    let csv = str(root[..], "/d0,", root[..], "/d1,", root[..], "/d2,", root[..], "/d3");
    let pool, _ = shard_store::pool_from_csv(csv[..], 2);
    assert(shard_store::pool_init_dirs(pool) == 4);

    var db, _ = kboot_orm::db_open_sqlite(":memory:");
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var ctx = s3_router::ServerCtx {
        region: "us-east-1",
        root_access_key: "kfsadmin",
        root_secret_key: "kfsadmin123",
        pool: pool,
        ..
    };
    var stats = s3_router::ServerStats { .. };
    var req = kboot_http::Request { .. };
    var resp = kboot_http::Response { .. };

    // 1. Health, Metrics & Console
    init_req(req, "GET", "/minio/health/live", "");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200);

    kboot_http::resp_reset(resp);
    init_req(req, "GET", "/kfs/console", "");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);
    kboot_http::resp_reset(resp);
    init_req(req, "GET", "/kfs/console", "");
    req.headers.push(kboot_http::HeaderKV { name: "Authorization", value: "Bearer kfsadmin123" });
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200 && find(resp.body[..], "RS(2+2)") >= 0);

    // 2. Unauthenticated CreateBucket denied 403
    kboot_http::resp_reset(resp);
    init_req(req, "PUT", "/demo", "");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);

    // 3. Authenticated CreateBucket + PutObject + HeadObject + Range GetObject + ListObjectsV2
    kboot_http::resp_reset(resp);
    init_req(req, "PUT", "/demo", "");
    sign_req(req, "kfsadmin", "kfsadmin123");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200);

    kboot_http::resp_reset(resp);
    init_req(req, "PUT", "/demo/logs/app.txt", "0123456789ABCDEF");
    req.headers.push(kboot_http::HeaderKV { name: "Content-Type", value: "text/plain" });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-meta-author", value: "kfs-tester" });
    sign_req(req, "kfsadmin", "kfsadmin123");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200);

    // Range GET bytes=4-9 -> 206 "456789"
    kboot_http::resp_reset(resp);
    init_req(req, "GET", "/demo/logs/app.txt", "");
    req.headers.push(kboot_http::HeaderKV { name: "Range", value: "bytes=4-9" });
    sign_req(req, "kfsadmin", "kfsadmin123");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 206 && resp.body[..] == "456789");

    // ListObjectsV2 with delimiter=/ -> CommonPrefixes <Prefix>logs/</Prefix>
    kboot_http::resp_reset(resp);
    init_req(req, "GET", "/demo?list-type=2&delimiter=%2F", "");
    sign_req(req, "kfsadmin", "kfsadmin123");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200 && find(resp.body[..], "<Prefix>logs/</Prefix>") >= 0);

    // CopyObject with REPLACE metadata
    kboot_http::resp_reset(resp);
    init_req(req, "PUT", "/demo/copy.txt", "");
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-copy-source", value: "/demo/logs/app.txt" });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-metadata-directive", value: "REPLACE" });
    req.headers.push(kboot_http::HeaderKV { name: "Content-Type", value: "text/csv" });
    sign_req(req, "kfsadmin", "kfsadmin123");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200 && find(resp.body[..], "<CopyObjectResult") >= 0);

    // Admin status endpoint via Bearer token
    kboot_http::resp_reset(resp);
    init_req(req, "GET", "/kfs/admin/v1/status", "");
    req.headers.push(kboot_http::HeaderKV { name: "Authorization", value: "Bearer kfsadmin123" });
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 200 && find(resp.body[..], "\"objects\":2") >= 0);
}
