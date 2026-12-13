// Integration Tests: Pure-K Crypto (MD5, CRC32C, SigV4, Presigned),
// Authenticated SSE-S3/SSE-C Cipher, and 4-Drive RS(2+2) Shard Store Bitrot & Heal.

import std;
import os;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kfs from "..";
import kfs.src.infrastructure.crypto_hash;
import kfs.src.infrastructure.sse_cipher;
import kfs.src.infrastructure.shard_store;

fn test_md5_crc32c_and_dates() {
    var h: u8[>..] = [];
    crypto_hash::md5_hex("", h);
    assert(h[..] == "d41d8cd98f00b204e9800998ecf8427e");
    h.clear(); crypto_hash::md5_hex("abc", h);
    assert(h[..] == "900150983cd24fb0d6963f7d28e17f72");
    h.clear(); crypto_hash::md5_hex("abcdefghijklmnopqrstuvwxyz", h);
    assert(h[..] == "c3fcd3d76192e4007dfb496cca67e13b");

    // Castagnoli CRC32C standard check value for "123456789" is 0xe3069283
    var ch: u8[>..] = [];
    crypto_hash::crc32c_hex("123456789", ch);
    assert(ch[..] == "e3069283");

    // Date formatting & parsing roundtrip
    let ts: i64 = 1797141600; // 2026-12-13T06:00:00Z
    var iso: u8[>..] = [];
    crypto_hash::format_iso8601(ts, iso);
    let parsed, ok = crypto_hash::parse_iso_or_amz_date(iso[..]);
    assert(ok && parsed == ts);

    var amz: u8[>..] = [];
    crypto_hash::format_amz_date(ts, amz);
    let p2, ok2 = crypto_hash::parse_iso_or_amz_date(amz[..]);
    assert(ok2 && p2 == ts);
}

fn test_sigv4_header_and_presigned() {
    let ak = "kfsadmin";
    let sk = "kfsadmin123";
    let now_s: i64 = 1797141600;
    var amz_d: u8[>..] = [];
    crypto_hash::format_amz_date(now_s, amz_d);
    let date_stamp = amz_d[0..8];

    // 1. Header SigV4 PUT with payload hash
    let body = "hello-sigv4-payload";
    var body_sha: u8[>..] = [];
    crypto_hash::sha256_hex(body, body_sha);

    var req = kboot_http::Request { .. };
    req.method = "PUT";
    req.raw_target = "/mybkt/dir/hello.txt";
    req.path = "/mybkt/dir/hello.txt";
    req.body.append(body);
    req.headers.push(kboot_http::HeaderKV { name: "Host", value: "127.0.0.1:9000" });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-content-sha256", value: kboot_ddd::clip(body_sha[..], 511) });
    req.headers.push(kboot_http::HeaderKV { name: "x-amz-date", value: kboot_ddd::clip(amz_d[..], 511) });

    var sig: u8[>..] = [];
    crypto_hash::sigv4_compute_signature(
        sk, amz_d[..], date_stamp, "us-east-1", "s3",
        "PUT", "/mybkt/dir/hello.txt", "", "",
        "host;x-amz-content-sha256;x-amz-date", req, body_sha[..], sig
    );
    var auth_hdr: u8[>..] = [];
    format(auth_hdr, "AWS4-HMAC-SHA256 Credential=", ak, "/", date_stamp, "/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", sig[..]);
    req.headers.push(kboot_http::HeaderKV { name: "Authorization", value: kboot_ddd::clip(auth_hdr[..], 511) });

    let parsed = crypto_hash::parse_sigv4_request(req);
    assert(parsed.valid && !parsed.is_presigned && parsed.access_key[..] == ak);
    assert(crypto_hash::verify_sigv4(req, parsed, sk, now_s));
    assert(!crypto_hash::verify_sigv4(req, parsed, "wrongsecret", now_s));
    assert(!crypto_hash::verify_sigv4(req, parsed, sk, now_s + 2000)); // clock skew > 15 min rejected!

    // Tampered body MUST fail payload SHA-256 check
    req.body[0] = 'X';
    assert(!crypto_hash::verify_sigv4(req, parsed, sk, now_s));

    // 2. Presigned GET URL verification & expiry
    var preq = kboot_http::Request { .. };
    preq.method = "GET";
    preq.path = "/mybkt/secret.bin";
    preq.headers.push(kboot_http::HeaderKV { name: "Host", value: "127.0.0.1:9000" });
    var qbase: u8[>..] = [];
    format(qbase, "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=", ak, "%2F", date_stamp, "%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=", amz_d[..], "&X-Amz-Expires=60&X-Amz-SignedHeaders=host");
    var psig: u8[>..] = [];
    crypto_hash::sigv4_compute_signature(
        sk, amz_d[..], date_stamp, "us-east-1", "s3",
        "GET", "/mybkt/secret.bin", qbase[..], "X-Amz-Signature",
        "host", preq, "UNSIGNED-PAYLOAD", psig
    );
    var full_q: u8[>..] = [];
    format(full_q, qbase[..], "&X-Amz-Signature=", psig[..]);
    preq.query = kboot_ddd::clip(full_q[..], 511);
    var full_tgt: u8[>..] = [];
    format(full_tgt, "/mybkt/secret.bin?", full_q[..]);
    preq.raw_target = kboot_ddd::clip(full_tgt[..], 1023);

    let pp = crypto_hash::parse_sigv4_request(preq);
    assert(pp.valid && pp.is_presigned && pp.expires_sec == 60);
    assert(crypto_hash::verify_sigv4(preq, pp, sk, now_s + 30));
    assert(!crypto_hash::verify_sigv4(preq, pp, sk, now_s + 61)); // expired!
}

fn test_sse_s3_and_sse_c() {
    let mk1 = "kfs-master-key-0123456789abcdef!";
    let mk2 = "kfs-wrong--key-0123456789abcdef!";
    let pt = "TOP_SECRET_OBJECT_BODY_NEVER_PLAINTEXT_ON_DISK";

    var env: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::encrypt_sse_s3(mk1, "k1", pt, env)));
    assert(find(env[..], "TOP_SECRET") < 0);

    var kid: u8[>..] = [];
    assert(sse_cipher::peek_sse_s3_key_id(env[..], kid) && kid[..] == "k1");

    var dec: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(mk1, "k1", env[..], dec)));
    assert(dec[..] == pt);

    // Wrong key & wrong key_id rejected
    var bad_dec: u8[>..] = str("untouched");
    assert(kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(mk2, "k1", env[..], bad_dec)));
    assert(bad_dec[..] == "untouched");
    assert(kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(mk1, "k2", env[..], bad_dec)));

    // Single-bit ciphertext tamper rejected
    var tampered: u8[>..] = []; tampered.append(env[..]);
    tampered[env.len - 40] = tampered[env.len - 40] ^ 1;
    assert(kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(mk1, "k1", tampered[..], bad_dec)));

    // SSE-C 256-bit customer key
    let raw_ck = "0123456789abcdef0123456789abcdef";
    var ck_b64: u8[>..] = []; base64::encode(ck_b64, raw_ck);
    var ck_md5: u8[>..] = []; crypto_hash::md5_b64(raw_ck, ck_md5);
    var parsed_k: u8[>..] = []; var parsed_m: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::parse_ssec_headers("AES256", ck_b64[..], ck_md5[..], parsed_k, parsed_m)));
    assert(parsed_k[..] == raw_ck);

    var c_env: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::encrypt_sse_c(parsed_k[..], pt, c_env)));
    assert(find(c_env[..], "TOP_SECRET") < 0);
    var c_dec: u8[>..] = [];
    assert(!kboot_ddd::is_err(sse_cipher::decrypt_sse_c(parsed_k[..], c_env[..], c_dec)));
    assert(c_dec[..] == pt);
    assert(kboot_ddd::is_err(sse_cipher::decrypt_sse_c("ffffffffffffffffffffffffffffffff", c_env[..], bad_dec)));
}

fn test_multidrive_shard_store_bitrot_and_heal() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let root = str("/tmp/kfs-unit-shards-", uid[0..8]);
    let csv = str(root[..], "/d0,", root[..], "/d1,", root[..], "/d2,", root[..], "/d3");
    let pool, perr = shard_store::pool_from_csv(csv[..], 2);
    assert(!kboot_ddd::is_err(perr) && pool.drive_count == 4 && pool.erasure.data_shards == 2 && pool.erasure.parity_shards == 2);
    assert(shard_store::pool_init_dirs(pool) == 4);

    var payload: u8[>..] = [];
    for i in 4099 { payload.push(((i * 37 + 11) & 0xFF) as! u8); }

    let cid = "ab123456-unit-test-cid";
    let slen, written, werr = shard_store::put_content(pool, cid, payload[..]);
    assert(!kboot_ddd::is_err(werr) && written == 4);

    // 1. Corrupt shard 0 on drive 0 (silent bitrot) AND delete shard 1 on drive 1!
    var d0: u8[>..] = []; var f0: u8[>..] = [];
    shard_store::shard_file_path(pool.drives[0].path[..], cid, 0, d0, f0);
    var raw0: u8[>..] = [];
    assert(read_file(f0[..], raw0));
    raw0[raw0.len - 5] = raw0[raw0.len - 5] ^ 0xFF;
    assert(write_file(f0[..], raw0[..]));

    var d1: u8[>..] = []; var f1: u8[>..] = [];
    shard_store::shard_file_path(pool.drives[1].path[..], cid, 1, d1, f1);
    assert(delete_file(f1[..]));

    // 2. Read with auto_repair=true: MUST detect 1 bitrot + 1 missing, reconstruct bit-exact, and repair BOTH!
    var out: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(shard_store::get_content(pool, cid, payload.len, 2, 2, slen, true, out, rmet)));
    assert(out[..] == payload[..]);
    assert(rmet.bitrot_detected == 1 && rmet.missing_detected == 1 && rmet.repaired_shards == 2);

    // 3. Subsequent read is 100% healthy with 0 bitrot & 0 missing!
    var out2: u8[>..] = [];
    var rmet2 = shard_store::ReadMetrics { .. };
    assert(!kboot_ddd::is_err(shard_store::get_content(pool, cid, payload.len, 2, 2, slen, true, out2, rmet2)));
    assert(out2[..] == payload[..] && rmet2.bitrot_detected == 0 && rmet2.missing_detected == 0);

    // Cleanup
    shard_store::delete_content(pool, cid, 4);
}
