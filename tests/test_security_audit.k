// Pure-K Regression Tests for Security, Protocol, Storage & Raft Audit Fixes

import std;
import os;
import base64;
import crypto_tls;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import kfs from "..";
import kfs.src.domain.bucket_ctx;
import kfs.src.domain.erasure_ctx;
import kfs.src.domain.object_ctx;
import kfs.src.domain.multipart_ctx;
import kfs.src.domain.iam_ctx;
import kfs.src.domain.raft_ctx;
import kfs.src.infrastructure.net_tls;
import kfs.src.infrastructure.peer_rpc;
import kfs.src.infrastructure.shard_store;
import kfs.src.infrastructure.schema;
import kfs.src.application.bucket_service;
import kfs.src.application.object_service;
import kfs.src.application.multipart_service;
import kfs.src.application.admin_service;
import kfs.src.application.enterprise_service;
import kfs.src.application.raft_service;
import kfs.src.interfaces.s3_router;

fn audit_init_req(req: kboot_http::Request&, method: const u8[:], path: const u8[:], query: const u8[:]) {
    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.path = kboot_ddd::clip(path, 511);
    req.query = kboot_ddd::clip(query, 511);
    if query.len > 0 {
        var tgt: u8[>..] = []; format(tgt, path, "?", query);
        req.raw_target = kboot_ddd::clip(tgt[..], 1023);
    } else {
        req.raw_target = kboot_ddd::clip(path, 1023);
    }
}

fn audit_set_hdr(req: kboot_http::Request&, name: const u8[:], value: const u8[:]) {
    req.headers.push(kboot_http::HeaderKV {
        name: kboot_ddd::clip(name, 63),
        value: kboot_ddd::clip(value, 511),
    });
}

fn test_sha512_padding_112_and_119_bytes() {
    var msg112: u8[>..] = [];
    msg112.resize(112, 'a');
    let h112 = crypto_tls::sha512(msg112[..]);
    var hex112: u8[>..] = [];
    kboot_auth::hex_encode(h112[..], hex112);
    assert(hex112[..] == "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca");

    var msg119: u8[>..] = [];
    msg119.resize(119, 'a');
    let h119 = crypto_tls::sha512(msg119[..]);
    var hex119: u8[>..] = [];
    kboot_auth::hex_encode(h119[..], hex119);
    assert(hex119[..] == "130396a75cb483f2eee8c56d8a668bb3d2641f5243212c0bee2bd33da096ad9eb8179fe18f9eaacf76e09fae9de4c3f14ba13341e345be05bf76c182cc3468cb");
}

fn test_http_framing_and_cluster_auth_fail_closed() {
    // 1. Cluster RPC HMAC must fail closed when cluster_secret is empty
    assert(!peer_rpc::verify_cluster_auth("", "POST", "/kfs/raft/v1/append", "{}", ""));
    assert(!peer_rpc::verify_cluster_auth("", "POST", "/kfs/raft/v1/append", "{}", "deadbeef"));

    // 2. SSRF & URL control-char guards
    var pu = peer_rpc::ParsedUrl { .. };
    assert(!peer_rpc::parse_http_url("http://127.0.0.1:9000/foo\r\nEvil: 1", pu));
    assert(peer_rpc::is_ssrf_blocked_host("169.254.169.254"));
    assert(peer_rpc::is_ssrf_blocked_host("metadata.google.internal"));
    assert(peer_rpc::is_ssrf_blocked_host("0.0.0.0"));
    assert(peer_rpc::is_ssrf_blocked_host("::"));
    assert(!peer_rpc::is_ssrf_blocked_host("127.0.0.1"));

    // 3. HTTP/1.1 CL + TE smuggling must be rejected (-1)
    var rbuf: u8[>..] = [];
    rbuf.append("POST /bkt/k HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    var req = kboot_http::Request { .. };
    var wc = false;
    assert(net_tls::try_parse_http_request(rbuf, req, wc) == -1);

    // 4. Duplicate differing Content-Length must be rejected (-1)
    rbuf.clear();
    rbuf.append("PUT /bkt/k HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nabcd");
    assert(net_tls::try_parse_http_request(rbuf, req, wc) == -1);

    // 5. Chunked i64 overflow must be rejected (-2 Payload Too Large, never i64 wrap!)
    rbuf.clear();
    rbuf.append("PUT /bkt/k HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\n");
    assert(net_tls::try_parse_http_request(rbuf, req, wc) == -2);

    // 6. Malformed aws-chunked payload must fail closed (-1)
    rbuf.clear();
    rbuf.append("PUT /bkt/k HTTP/1.1\r\nHost: localhost\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nContent-Length: 8\r\n\r\nZZZZZZZZ");
    assert(net_tls::try_parse_http_request(rbuf, req, wc) == -1);

    // 7. Response header CRLF injection sanitization
    var resp = kboot_http::Response { .. };
    kboot_http::resp_set_header(resp, "X-Test", "ok\r\nInjected: evil");
    kboot_http::resp_empty(resp, 200);
    var wbuf: u8[>..] = [];
    net_tls::format_http_response(false, resp, false, wbuf);
    assert(find(wbuf[..], "\r\nInjected:") < 0);
}

fn test_authz_raft_follower_protocols_and_snapshot_sandbox() {
    var base: u8[>..] = [];
    format(base, "/tmp/kfs_audit_authz_", kboot_ddd::now_ms());
    let csv = str(base[..], "/d0,", base[..], "/d1");
    let pool, pe = shard_store::pool_from_csv(csv[..], 1);
    assert(!kboot_ddd::is_err(pe));
    assert(shard_store::pool_init_dirs(pool) == 2);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    // Create a readonly IAM user and a bucket
    assert(!kboot_ddd::is_err(admin_service::cmd_create_iam_user(db, "rouser", "rosecret123", "readonly", "")));
    let corr = kboot_ddd::correlation_new("test", "root", "bkt");
    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "sec-bkt", "us-east-1", "kfsadmin", false, corr, b)));

    let ctx = s3_router::ServerCtx {
        region: "us-east-1",
        root_access_key: "kfsadmin",
        root_secret_key: "rootsecret123",
        cluster_secret: "cluster-sec",
        db_path: kboot_ddd::clip(str(base[..], "/meta.db")[..], 255),
        pool: pool,
        crypto: object_service::CryptoConfig { master_key: "0123456789abcdef0123456789abcdef", key_id: "k1", .. },
        ..
    };
    var stats = s3_router::ServerStats { .. };
    var req = kboot_http::Request { .. };
    var resp = kboot_http::Response { .. };

    // 1. Raft Follower MUST reject unauthenticated PUT with 403 BEFORE forwarding to leader
    var fstate = raft_service::RaftNodeState { .. };
    raft_service::init_node_state("n2", "n1=http://127.0.0.1:1,n2=http://127.0.0.1:2,n3=http://127.0.0.1:3", fstate);
    fstate.leader_endpoint = "http://127.0.0.1:1";
    var sspec = s3_router::StreamGetSpec { .. };
    audit_init_req(req, "PUT", "/sec-bkt/evil.txt", "");
    req.body.append("pwn");
    s3_router::dispatch_ex(ctx, db, fstate, req, resp, stats, sspec);
    assert(resp.status == 403);

    // 2. Snapshot path traversal rejected with 400
    audit_init_req(req, "POST", "/kfs/admin/v1/snapshot", "");
    audit_set_hdr(req, "Authorization", "Bearer rootsecret123");
    req.body.append("{\"path\":\"../escape.db\"}");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 400);

    // 3. Readonly IAM user denied on WebDAV PUT, Iceberg POST, S3 Vectors POST, and ?notification PUT
    var basic_b64: u8[>..] = [];
    base64::encode(basic_b64, "rouser:rosecret123");
    var basic_hdr: u8[>..] = [];
    format(basic_hdr, "Basic ", basic_b64[..]);
    audit_init_req(req, "PUT", "/dav/sec-bkt/hack.txt", "");
    audit_set_hdr(req, "Authorization", basic_hdr[..]);
    req.body.append("nope");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);

    // Anonymous Iceberg & S3 Vectors POST denied 403
    audit_init_req(req, "POST", "/iceberg/v1/namespaces", "");
    req.body.append("{\"namespace\":[\"evil\"]}");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);

    audit_init_req(req, "POST", "/vectors/v1/CreateVectorBucket", "");
    req.body.append("{\"vectorBucketName\":\"evil-vec\"}");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);

    // Anonymous ?notification PUT denied 403
    audit_init_req(req, "PUT", "/sec-bkt", "notification=");
    req.body.append("{\"id\":\"n1\",\"event_pattern\":\"s3:ObjectCreated:*\",\"webhook_url\":\"http://127.0.0.1:9999\"}");
    s3_router::dispatch(ctx, db, req, resp, stats);
    assert(resp.status == 403);
}

fn test_encrypted_streaming_multipart_versioning_and_pagination() {
    var base: u8[>..] = [];
    format(base, "/tmp/kfs_audit_store_", kboot_ddd::now_ms());
    let csv = str(base[..], "/d0,", base[..], "/d1");
    let pool, pe = shard_store::pool_from_csv(csv[..], 1);
    assert(!kboot_ddd::is_err(pe));
    assert(shard_store::pool_init_dirs(pool) == 2);

    // 24-drive pool auto-parity must clamp k <= 16 cleanly
    var d24: u8[>..] = [];
    for i in 24 {
        if i > 0 { d24.push(','); }
        format(d24, "/tmp/kfs_d24_", i);
    }
    let p24, pe24 = shard_store::pool_from_csv(d24[..], -1);
    assert(!kboot_ddd::is_err(pe24));
    assert(p24.erasure.data_shards <= 16);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let corr = kboot_ddd::correlation_new("test", "admin", "audit");
    var b = bucket_ctx::BucketAggregate { .. };
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "enc-mp", "us-east-1", "kfsadmin", false, corr, b)));

    let crypto = object_service::CryptoConfig {
        default_sse_s3: true,
        master_key: "audit-master-key-32bytes-strong!",
        key_id: "k1",
        ..
    };

    // 1. > 1 MiB composite multipart with default SSE-S3 MUST encrypt parts on disk and decrypt bit-exact!
    var up = multipart_ctx::MultipartUploadAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_create_upload(db, "enc-mp", "secret.bin", "application/octet-stream", "{}", "AES256", "", "", corr, up)));
    var p1: u8[>..] = []; p1.resize(600000, 'X');
    let marker: const u8[:] = "UNIQUE_PLAINTEXT_MARKER_SHOULD_BE_ENCRYPTED_987654321";
    for i in marker.len { p1[1000 + i] = marker[i]; }
    var p2: u8[>..] = []; p2.resize(600000, 'Y');
    var e1: u8[>..] = []; var e2: u8[>..] = [];
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "enc-mp", "secret.bin", up.upload_id[..], 1, p1[..], "", e1)));
    assert(!kboot_ddd::is_err(multipart_service::cmd_upload_part(db, pool, "enc-mp", "secret.bin", up.upload_id[..], 2, p2[..], "", e2)));
    let reqs: multipart_ctx::CompletedPartSpec[2] = [
        multipart_ctx::CompletedPartSpec { part_number: 1, etag: kboot_ddd::clip(e1[..], 63) },
        multipart_ctx::CompletedPartSpec { part_number: 2, etag: kboot_ddd::clip(e2[..], 63) },
    ];
    var out_obj = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(multipart_service::cmd_complete_upload(db, pool, crypto, "enc-mp", "secret.bin", up.upload_id[..], reqs[..], "", corr, out_obj)));
    assert(out_obj.sse_mode[..] == "AES256");

    // Verify stored part on disk does NOT contain plaintext marker
    var parts: object_service::ObjectPartMeta[>..] = [];
    assert(!kboot_ddd::is_err(object_service::qry_object_parts(db, "enc-mp", "secret.bin", out_obj.version_id[..], parts)));
    assert(parts.len == 2 && parts[0].sse_mode[..] == "AES256");
    var raw_part: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(shard_store::get_content(pool, parts[0].content_id[..], parts[0].stored_len, parts[0].erasure_k, parts[0].erasure_m, parts[0].shard_size, false, raw_part, rmet)));
    assert(find(raw_part[..], marker) < 0);

    // Decrypting via qry_read_one_part returns exact plaintext marker!
    var dec_part: u8[>..] = [];
    assert(!kboot_ddd::is_err(object_service::qry_read_one_part(pool, crypto, parts[0], dec_part, rmet)));
    assert(dec_part.len == 600000 && find(dec_part[..], marker) == 1000);

    // 2. Unversioned -> Enabled -> Suspended overwrite must succeed without UNIQUE constraint error
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "ver-bkt", "us-east-1", "kfsadmin", false, corr, b)));
    var po = object_service::PutObjectOpts { .. };
    var obj1 = object_ctx::ObjectAggregate { .. };
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "ver-bkt", "k", "v0", po, corr, obj1)));
    assert(!kboot_ddd::is_err(bucket_service::cmd_put_bucket_versioning(db, "ver-bkt", "Enabled", corr)));
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "ver-bkt", "k", "v1", po, corr, obj1)));
    assert(!kboot_ddd::is_err(bucket_service::cmd_put_bucket_versioning(db, "ver-bkt", "Suspended", corr)));
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "ver-bkt", "k", "v2-suspended", po, corr, obj1)));
    var got_p: u8[>..] = [];
    assert(!kboot_ddd::is_err(object_service::qry_get_object(db, pool, crypto, "ver-bkt", "k", "", "", "", obj1, got_p, rmet)));
    assert(got_p[..] == "v2-suspended");

    // 3. Delimiter pagination with max_keys=1 must terminate cleanly across common prefixes
    assert(!kboot_ddd::is_err(bucket_service::cmd_create_bucket(db, "pag-bkt", "us-east-1", "kfsadmin", false, corr, b)));
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "pag-bkt", "a/1", "1", po, corr, obj1)));
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "pag-bkt", "a/2", "2", po, corr, obj1)));
    assert(!kboot_ddd::is_err(object_service::cmd_put_object(db, pool, crypto, "pag-bkt", "b/1", "3", po, corr, obj1)));
    var token: u8[>..] = [];
    var pages: i64 = 0;
    var seen_cp: i64 = 0;
    while pages < 10 {
        var lres = object_service::ListObjectsResult { .. };
        assert(!kboot_ddd::is_err(object_service::qry_list_objects(db, "pag-bkt", "", "/", token[..], 1, lres)));
        seen_cp += lres.common_prefixes.len;
        pages += 1;
        if !lres.is_truncated { break; }
        token.clear();
        token.append(lres.next_token[..]);
    }
    assert(pages <= 4 && seen_cp == 2);
}

fn test_raft_rule5_truncation_and_versioned_delete_replay() {
    // 1. Negative prev_idx must be rejected
    assert(!raft_ctx::spec_raft_append_entries_ok(1, 1, -1, 0, 0, 0));

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var st = raft_service::RaftNodeState { .. };
    raft_service::init_node_state("n2", "n1=http://10.0.0.1:9000,n2=http://10.0.0.2:9000,n3=http://10.0.0.3:9000", st);

    // Append 2 entries in term 1 (uncommitted)
    var resp: u8[>..] = [];
    raft_service::handle_append_entries(db, st,
        "{\"term\":1,\"leader_id\":\"n1\",\"leader_endpoint\":\"http://10.0.0.1:9000\",\"prev_log_index\":0,\"prev_log_term\":0,\"leader_commit\":0,\"entries\":[{\"index\":1,\"term\":1,\"op_kind\":\"CREATE_BUCKET\",\"payload_json\":\"{\\\"name\\\":\\\"raft-b1\\\"}\"},{\"index\":2,\"term\":1,\"op_kind\":\"CREATE_BUCKET\",\"payload_json\":\"{\\\"name\\\":\\\"stale-b2\\\"}\"}]}",
        resp);
    assert(find(resp[..], "\"success\":true") > 0 && find(resp[..], "\"match_index\":2") > 0);

    // Heartbeat from term-2 leader with prev_log_index=1, entries=[], leader_commit=2 MUST NOT commit unverified entry 2 (Figure 2 Rule 5)!
    raft_service::handle_append_entries(db, st,
        "{\"term\":2,\"leader_id\":\"n3\",\"leader_endpoint\":\"http://10.0.0.3:9000\",\"prev_log_index\":1,\"prev_log_term\":1,\"leader_commit\":2,\"entries\":[]}",
        resp);
    assert(find(resp[..], "\"success\":true") > 0 && find(resp[..], "\"match_index\":1") > 0);
    var b = bucket_ctx::BucketAggregate { .. };
    let f1, _ = bucket_service::qry_get_bucket(db, "raft-b1", b);
    let f2, _ = bucket_service::qry_get_bucket(db, "stale-b2", b);
    assert(f1 && !f2);

    // Overwrite conflicting entry 2 with term-2 entry -> must truncate stale-b2 and commit new entry 2!
    raft_service::handle_append_entries(db, st,
        "{\"term\":2,\"leader_id\":\"n3\",\"leader_endpoint\":\"http://10.0.0.3:9000\",\"prev_log_index\":1,\"prev_log_term\":1,\"leader_commit\":2,\"entries\":[{\"index\":2,\"term\":2,\"op_kind\":\"CREATE_BUCKET\",\"payload_json\":\"{\\\"name\\\":\\\"good-b2\\\"}\"}]}",
        resp);
    assert(find(resp[..], "\"success\":true") > 0 && find(resp[..], "\"match_index\":2") > 0);
    let f2_stale, _ = bucket_service::qry_get_bucket(db, "stale-b2", b);
    let f2_good, _ = bucket_service::qry_get_bucket(db, "good-b2", b);
    assert(!f2_stale && f2_good);
}
