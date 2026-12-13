// Infrastructure Layer: Pure-K Synchronous HTTP/1.1 Peer RPC, External KMS (Vault Transit),
// Outbound AWS SigV4 S3 Client (Bucket Replication & ILM Tiering), Site Sync & Webhook Delivery.

namespace peer_rpc;

import std;
import net;
import json;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import crypto_tls;
import src.infrastructure.crypto_hash;

// Process-global Pure-K TLS 1.3 / mTLS client credentials for outbound https:// RPC, KMS, Replication & Webhooks
var g_tls_ca_der: u8[..4095] = "";
var g_tls_cli_der: u8[..4095] = "";
var g_tls_cli_key: u8[..255] = "";

fn set_tls_client_pki(ca_der: const u8[:], cli_der: const u8[:], cli_key: const u8[:]) {
    g_tls_ca_der = kboot_ddd::clip(ca_der, 4095);
    g_tls_cli_der = kboot_ddd::clip(cli_der, 4095);
    g_tls_cli_key = kboot_ddd::clip(cli_key, 255);
}

struct ParsedUrl {
    valid: bool = false,
    is_tls: bool = false,
    host: u8[..127] = "",
    port: i32 = 80,
    path: u8[..511] = "/",
}

fn has_ctrl_or_space(s: const u8[:]) -> bool {
    for c in s {
        if c <= 32 || c == 127 { return true; }
    }
    return false;
}

fn has_crlf_or_nul(s: const u8[:]) -> bool {
    for c in s {
        if c == '\r' || c == '\n' || c == 0 { return true; }
    }
    return false;
}

fn valid_kms_key_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 { return false; }
    for c in name {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_';
        if !ok { return false; }
    }
    return true;
}

fn is_ssrf_blocked_host(host: const u8[:]) -> bool {
    if host == "169.254.169.254" || host == "169.254.170.2" ||
       host == "metadata.google.internal" || host == "0.0.0.0" || host == "::" ||
       starts_with(host, "169.254.") {
        return true;
    }
    return false;
}

fn parse_http_url(raw: const u8[:], out: ParsedUrl&) -> bool {
    out = ParsedUrl { .. };
    if raw.len == 0 || has_ctrl_or_space(raw) { return false; }
    let is_tls = starts_with(raw, "https://");
    if !is_tls && !starts_with(raw, "http://") { return false; }
    out.is_tls = is_tls;
    let rest = if is_tls { raw[8..] } else { raw[7..] };
    let def_port: i32 = if is_tls { 443 } else { 80 };
    let slash = find(rest, "/");
    let hostport = if slash < 0 { rest } else { rest[..slash] };
    let path = if slash < 0 { "/" } else { rest[slash..] };
    if hostport.len == 0 || hostport.len > 127 || path.len > 511 { return false; }
    let colon = find(hostport, ":");
    if colon >= 0 {
        let h = hostport[..colon];
        let p, ok = parse_int(hostport[colon + 1..], 10);
        if h.len == 0 || !ok || p <= 0 || p > 65535 { return false; }
        out.host = kboot_ddd::clip(h, 127);
        out.port = p as! i32;
    } else {
        out.host = kboot_ddd::clip(hostport, 127);
        out.port = def_port;
    }
    out.path = kboot_ddd::clip(path, 511);
    out.valid = true;
    return true;
}

fn decode_chunked_resp(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < raw.len {
        let crlf = find(raw[pos..], "\r\n");
        if crlf < 0 || crlf > 1024 { return false; }
        var sz_line = raw[pos..pos + crlf];
        let semi = find(sz_line, ";");
        if semi >= 0 { sz_line = sz_line[..semi]; }
        let trimmed = trim(sz_line);
        if trimmed.len == 0 || trimmed.len > 16 { return false; }
        let csz, ok = parse_int(trimmed, 16);
        if !ok || csz < 0 || csz > 268435456 { return false; }
        pos += crlf + 2;
        if csz == 0 { return true; }
        if raw.len - pos < 2 || csz > raw.len - pos - 2 { return false; }
        if raw[pos + csz] != '\r' || raw[pos + csz + 1] != '\n' { return false; }
        if out.len > 268435456 - csz { return false; }
        out.append(raw[pos..pos + csz]);
        pos += csz + 2;
    }
    return false;
}

fn tls_write_chunked(fd: i64, ch: crypto_tls::Channel&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let rem = data.len - off;
        let take = if rem > 16000 { 16000 } else { rem };
        if !crypto_tls::send(fd, ch, data[off..off + take]) { return false; }
        off += take;
    }
    return true;
}

fn parse_http_resp_raw(is_head: bool, raw: const u8[:], resp_body_out: u8[>..]&) -> i32 {
    resp_body_out.clear();
    let sep = find(raw, "\r\n\r\n");
    if sep < 12 { return -1; }
    let hdrs = raw[..sep];
    let body_raw = raw[sep + 4..];

    let sp1 = find(hdrs, " ");
    if sp1 < 0 || sp1 + 4 > hdrs.len { return -1; }
    let st_i, sok = parse_int(hdrs[sp1 + 1..sp1 + 4], 10);
    if !sok { return -1; }

    if is_head { return st_i as! i32; }

    var is_chunked = false;
    var clen: i64 = -1;
    var hpos: i64 = 0;
    while hpos < hdrs.len {
        let nl = find(hdrs[hpos..], "\r\n");
        let end = if nl < 0 { hdrs.len } else { hpos + nl };
        let line = hdrs[hpos..end];
        let col = find(line, ":");
        if col > 0 {
            let k = trim(line[..col]);
            let v = trim(line[col + 1..]);
            if kboot_http::eq_fold(k, "transfer-encoding") && kboot_http::find_fold(v, "chunked") >= 0 {
                is_chunked = true;
            } else if kboot_http::eq_fold(k, "content-length") {
                let cv, cok = parse_int(v, 10);
                if cok && cv >= 0 { clen = cv; }
            }
        }
        if nl < 0 { break; }
        hpos = end + 2;
    }

    if is_chunked {
        if !decode_chunked_resp(body_raw, resp_body_out) { return -1; }
    } else if clen >= 0 {
        if body_raw.len < clen { return -1; }
        resp_body_out.append(body_raw[..clen]);
    } else {
        resp_body_out.append(body_raw);
    }
    return st_i as! i32;
}

// Perform a non-blocking async HTTP/1.1 request on task_scope (for Raft, Outbox, Follower forwarding).
// Falls back to synchronous TLS 1.3 handshake/transfer when URL is https://.
async fn http_call_async(method: const u8[:], url: const u8[:], extra_headers: const u8[:],
                         req_body: const u8[:], timeout_ms: i32, resp_body_out: u8[>..]&) -> i32 {
    var pu = ParsedUrl { .. };
    if !parse_http_url(url, pu) { resp_body_out.clear(); return -1; }
    if pu.is_tls {
        var tmp: u8[>..] = [];
        let st_t = http_call(method, url, extra_headers, req_body, timeout_ms, tmp);
        resp_body_out.clear();
        resp_body_out.append(tmp[..]);
        return st_t;
    }
    let fd = await net::connect_tcp_async(pu.host[..], pu.port, timeout_ms);
    if fd <= 0 { resp_body_out.clear(); return -1; }
    defer net::close(fd);

    var req_buf: u8[>..] = [];
    format(req_buf, method, " ", pu.path[..], " HTTP/1.1\r\nHost: ", pu.host[..], ":", pu.port,
           "\r\nConnection: close\r\nContent-Length: ", req_body.len, "\r\n");
    if extra_headers.len > 0 { req_buf.append(extra_headers); }
    req_buf.append("\r\n");
    if req_body.len > 0 { req_buf.append(req_body); }

    var woff: i64 = 0;
    while woff < req_buf.len {
        let wn = await net::write_async(fd, req_buf[woff..], timeout_ms);
        if wn <= 0 { resp_body_out.clear(); return -1; }
        woff += wn;
    }
    var raw: u8[>..] = [];
    while raw.len < 268435456 {
        let n = await net::read_async(fd, raw, 65536, timeout_ms);
        if n <= 0 { break; }
    }
    return parse_http_resp_raw(method == "HEAD", raw[..], resp_body_out);
}

// Perform a synchronous HTTP/1.1 or Pure-K TLS 1.3 / mTLS request.
// Returns HTTP status code (>= 100), or -1 on transport/TLS verification failure.
fn http_call(method: const u8[:], url: const u8[:], extra_headers: const u8[:],
             req_body: const u8[:], timeout_ms: i32, resp_body_out: u8[>..]&) -> i32 {
    resp_body_out.clear();
    var pu = ParsedUrl { .. };
    if !parse_http_url(url, pu) { return -1; }
    let fd = net::connect_tcp(pu.host[..], pu.port, timeout_ms);
    if fd <= 0 { return -1; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, timeout_ms, timeout_ms);

    var req_buf: u8[>..] = [];
    format(req_buf, method, " ", pu.path[..], " HTTP/1.1\r\nHost: ", pu.host[..], ":", pu.port,
           "\r\nConnection: close\r\nContent-Length: ", req_body.len, "\r\n");
    if extra_headers.len > 0 {
        req_buf.append(extra_headers);
    }
    req_buf.append("\r\n");
    if req_body.len > 0 {
        req_buf.append(req_body);
    }

    var raw: u8[>..] = [];
    if pu.is_tls {
        var ch = crypto_tls::Channel { .. };
        if !crypto_tls::tls13_client_handshake_mtls(
            fd, pu.host[..], g_tls_ca_der[..], g_tls_cli_der[..], g_tls_cli_key[..], ch
        ) {
            return -1;
        }
        if !tls_write_chunked(fd, ch, req_buf[..]) { return -1; }
        var chunk: u8[>..] = [];
        while raw.len < 268435456 {
            chunk.clear();
            if !crypto_tls::receive(fd, ch, chunk) { break; }
            if chunk.len > 0 { raw.append(chunk[..]); }
        }
        let _ = crypto_tls::shutdown(fd, ch);
    } else {
        if !net::write_all(fd, req_buf[..]) { return -1; }
        while raw.len < 268435456 {
            let n = net::read(fd, raw, 65536);
            if n <= 0 { break; }
        }
    }
    return parse_http_resp_raw(method == "HEAD", raw[..], resp_body_out);
}

// ---------------------------------------------------------------------------
// Inter-Node Cluster HMAC Authentication (Zero-Trust Peer Shard & Site RPC)
// ---------------------------------------------------------------------------

fn sign_cluster_auth(secret: const u8[:], method: const u8[:], path: const u8[:],
                     body: const u8[:], hex_out: u8[>..]&) {
    hex_out.clear();
    var body_sha: u8[>..] = [];
    crypto_hash::sha256_hex(body, body_sha);
    var msg: u8[>..] = [];
    format(msg, method, "\n", path, "\n", body_sha[..]);
    let mac = kboot_auth::hmac_sha256(secret, msg[..]);
    kboot_auth::hex_encode(mac[..], hex_out);
}

fn verify_cluster_auth(secret: const u8[:], method: const u8[:], path: const u8[:],
                       body: const u8[:], got_hex: const u8[:]) -> bool {
    // Fail closed: cluster/Raft RPC endpoints MUST require a configured cluster_secret
    if secret.len == 0 { return false; }
    if got_hex.len != 64 { return false; }
    var exp: u8[>..] = [];
    sign_cluster_auth(secret, method, path, body, exp);
    return kboot_auth::ct_eq(exp[..], got_hex);
}

// ---------------------------------------------------------------------------
// Remote Peer Drive Shard Operations (`http://host:port/kfs/rpc/v1/shard/<idx>`)
// ---------------------------------------------------------------------------

fn remote_shard_url(drive_root: const u8[:], content_id: const u8[:], shard_idx: i64, out: u8[>..]&) {
    out.clear();
    let pfx = if content_id.len >= 2 { content_id[..2] } else { "00" };
    format(out, drive_root, "/", pfx, "/", content_id, ".s", shard_idx);
}

fn remote_shard_ping(drive_root: const u8[:], secret: const u8[:]) -> bool {
    var url: u8[>..] = [];
    format(url, drive_root, "/health");
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) { return false; }
    var sig: u8[>..] = [];
    sign_cluster_auth(secret, "HEAD", pu.path[..], "", sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "X-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    var body: u8[>..] = [];
    let st = http_call("HEAD", url[..], hdrs[..], "", 2500, body);
    return st == 200;
}

fn remote_shard_put(drive_root: const u8[:], secret: const u8[:],
                    content_id: const u8[:], shard_idx: i64, framed_bytes: const u8[:]) -> bool {
    var url: u8[>..] = [];
    remote_shard_url(drive_root, content_id, shard_idx, url);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) { return false; }
    var sig: u8[>..] = [];
    sign_cluster_auth(secret, "PUT", pu.path[..], framed_bytes, sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/octet-stream\r\nX-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    var body: u8[>..] = [];
    let st = http_call("PUT", url[..], hdrs[..], framed_bytes, 5000, body);
    return st == 200 || st == 201 || st == 204;
}

// Returns 1 if shard fetched, 0 if missing (404), -1 on network/server failure.
fn remote_shard_get(drive_root: const u8[:], secret: const u8[:],
                    content_id: const u8[:], shard_idx: i64, raw_out: u8[>..]&) -> i32 {
    raw_out.clear();
    var url: u8[>..] = [];
    remote_shard_url(drive_root, content_id, shard_idx, url);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) { return -1; }
    var sig: u8[>..] = [];
    sign_cluster_auth(secret, "GET", pu.path[..], "", sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "X-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    let st = http_call("GET", url[..], hdrs[..], "", 5000, raw_out);
    if st == 200 { return 1; }
    if st == 404 { raw_out.clear(); return 0; }
    raw_out.clear();
    return -1;
}

fn remote_shard_delete(drive_root: const u8[:], secret: const u8[:],
                       content_id: const u8[:], shard_idx: i64) {
    var url: u8[>..] = [];
    remote_shard_url(drive_root, content_id, shard_idx, url);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) { return; }
    var sig: u8[>..] = [];
    sign_cluster_auth(secret, "DELETE", pu.path[..], "", sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "X-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    var body: u8[>..] = [];
    let _ = http_call("DELETE", url[..], hdrs[..], "", 3000, body);
}

// ---------------------------------------------------------------------------
// External KMS Client (HashiCorp Vault Transit API — Fail-Closed DEK Wrap/Unwrap)
// Anchored in StsSessionAndKmsEnvelope.tla (`KmsUnreachableFailsClosed`).
// ---------------------------------------------------------------------------

fn kms_wrap_dek(endpoint: const u8[:], token: const u8[:], key_name: const u8[:],
                dek: const u8[:], wrapped_out: u8[>..]&) -> kboot_ddd::DomainError {
    wrapped_out.clear();
    if endpoint.len == 0 || !valid_kms_key_name(key_name) || has_crlf_or_nul(token) || dek.len != 32 {
        return kboot_ddd::err_infra("KMSUnavailable", "external KMS endpoint/key not configured or invalid");
    }
    var b64_dek: u8[>..] = [];
    base64::encode(b64_dek, dek);
    var req_json: u8[>..] = [];
    req_json.append("{\"plaintext\":");
    json::format_string(req_json, b64_dek[..]);
    req_json.push('}');

    var url: u8[>..] = [];
    format(url, endpoint, "/v1/transit/encrypt/", key_name);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/json\r\nX-Vault-Token: ", token, "\r\n");

    var resp_body: u8[>..] = [];
    let st = http_call("POST", url[..], hdrs[..], req_json[..], 4000, resp_body);
    if st != 200 {
        return kboot_ddd::err_infra("KMSUnavailable", "external KMS encrypt call failed");
    }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(resp_body[..], nodes, jbuf);
    if jerr.len > 0 || !doc {
        return kboot_ddd::err_infra("KMSBadResponse", "invalid JSON from external KMS");
    }
    let data = json::member(doc, "data");
    let ct, ok = json::as_string(json::member(data, "ciphertext"));
    if !ok || ct.len == 0 {
        return kboot_ddd::err_infra("KMSBadResponse", "missing ciphertext in KMS encrypt response");
    }
    wrapped_out.append(ct);
    return kboot_ddd::ok_err();
}

fn extract_kms_field(resp_body: const u8[:], field: const u8[:], out: u8[..1023]&) -> bool {
    out = "";
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(resp_body, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let data = json::member(doc, "data");
    let v, ok = json::as_string(json::member(data, field));
    if !ok || v.len == 0 { return false; }
    out = kboot_ddd::clip(v, 1023);
    return true;
}

fn kms_unwrap_dek(endpoint: const u8[:], token: const u8[:], key_name: const u8[:],
                  wrapped_dek: const u8[:], dek_out: u8[>..]&) -> kboot_ddd::DomainError {
    dek_out.clear();
    if endpoint.len == 0 || !valid_kms_key_name(key_name) || has_crlf_or_nul(token) || wrapped_dek.len == 0 {
        return kboot_ddd::err_infra("KMSUnavailable", "external KMS endpoint/key not configured or invalid");
    }
    var req_json: u8[>..] = [];
    req_json.append("{\"ciphertext\":");
    json::format_string(req_json, wrapped_dek);
    req_json.push('}');

    var url: u8[>..] = [];
    format(url, endpoint, "/v1/transit/decrypt/", key_name);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/json\r\nX-Vault-Token: ", token, "\r\n");

    var resp_body: u8[>..] = [];
    let st = http_call("POST", url[..], hdrs[..], req_json[..], 4000, resp_body);
    if st != 200 {
        return kboot_ddd::err_forbidden("external KMS decrypt failed or key inaccessible");
    }
    var pt_b64: u8[..1023] = "";
    if !extract_kms_field(resp_body[..], "plaintext", pt_b64) {
        return kboot_ddd::err_forbidden("external KMS returned invalid DEK plaintext");
    }
    var tmp_dek: u8[>..] = [];
    if !base64::decode(tmp_dek, pt_b64[..]) || tmp_dek.len != 32 {
        return kboot_ddd::err_forbidden("external KMS returned invalid DEK plaintext");
    }
    dek_out.append(tmp_dek[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Outbound AWS SigV4-Signed S3 Client (Bucket Replication & ILM Remote Tiering)
// ---------------------------------------------------------------------------

fn build_sigv4_headers(method: const u8[:], host_hdr: const u8[:], uri_path: const u8[:],
                       region: const u8[:], ak: const u8[:], sk: const u8[:],
                       body: const u8[:], content_type: const u8[:], hdrs_out: u8[>..]&) {
    hdrs_out.clear();
    let now_s = kboot_ddd::now_sec();
    var amz_date: u8[>..] = [];
    crypto_hash::format_amz_date(now_s, amz_date);
    let date_stamp = if amz_date.len >= 8 { amz_date[..8] } else { "20260101" };

    var payload_sha: u8[>..] = [];
    crypto_hash::sha256_hex(body, payload_sha);

    var canon: u8[>..] = [];
    format(canon, method, "\n", uri_path, "\n\nhost:", host_hdr,
           "\nx-amz-content-sha256:", payload_sha[..],
           "\nx-amz-date:", amz_date[..],
           "\n\nhost;x-amz-content-sha256;x-amz-date\n", payload_sha[..]);
    var canon_sha: u8[>..] = [];
    crypto_hash::sha256_hex(canon[..], canon_sha);

    var scope: u8[>..] = [];
    format(scope, date_stamp, "/", region, "/s3/aws4_request");
    var sts: u8[>..] = [];
    format(sts, "AWS4-HMAC-SHA256\n", amz_date[..], "\n", scope[..], "\n", canon_sha[..]);

    var k_sec: u8[>..] = [];
    format(k_sec, "AWS4", sk);
    let k_date = kboot_auth::hmac_sha256(k_sec[..], date_stamp);
    let k_reg = kboot_auth::hmac_sha256(k_date[..], region);
    let k_svc = kboot_auth::hmac_sha256(k_reg[..], "s3");
    let k_sign = kboot_auth::hmac_sha256(k_svc[..], "aws4_request");
    let sig_raw = kboot_auth::hmac_sha256(k_sign[..], sts[..]);
    var sig_hex: u8[>..] = [];
    kboot_auth::hex_encode(sig_raw[..], sig_hex);

    if content_type.len > 0 {
        format(hdrs_out, "Content-Type: ", content_type, "\r\n");
    }
    format(hdrs_out, "x-amz-content-sha256: ", payload_sha[..],
           "\r\nx-amz-date: ", amz_date[..],
           "\r\nAuthorization: AWS4-HMAC-SHA256 Credential=", ak, "/", scope[..],
           ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", sig_hex[..], "\r\n");
}

fn uri_encode_s3_key(key: const u8[:], out: u8[>..]&) {
    out.clear();
    let hex: const u8[:] = "0123456789ABCDEF";
    for c in key {
        let unres = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                    c == '.' || c == '~' || c == '/';
        if unres {
            out.push(c);
        } else {
            out.push('%');
            out.push(hex[((c as i64) >> 4) & 0xF]);
            out.push(hex[(c as i64) & 0xF]);
        }
    }
}

fn s3_remote_put(endpoint: const u8[:], bucket: const u8[:], key: const u8[:],
                 region: const u8[:], ak: const u8[:], sk: const u8[:],
                 content_type: const u8[:], payload: const u8[:]) -> i32 {
    var enc_key: u8[>..] = [];
    uri_encode_s3_key(key, enc_key);
    var url: u8[>..] = [];
    format(url, endpoint, "/", bucket, "/", enc_key[..]);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) || is_ssrf_blocked_host(pu.host[..]) { return -1; }
    var host_hdr: u8[>..] = [];
    format(host_hdr, pu.host[..], ":", pu.port);
    var hdrs: u8[>..] = [];
    build_sigv4_headers("PUT", host_hdr[..], pu.path[..], region, ak, sk, payload, content_type, hdrs);
    var resp: u8[>..] = [];
    return http_call("PUT", url[..], hdrs[..], payload, 10000, resp);
}

fn s3_remote_get(endpoint: const u8[:], bucket: const u8[:], key: const u8[:],
                 region: const u8[:], ak: const u8[:], sk: const u8[:],
                 body_out: u8[>..]&) -> i32 {
    var enc_key: u8[>..] = [];
    uri_encode_s3_key(key, enc_key);
    var url: u8[>..] = [];
    format(url, endpoint, "/", bucket, "/", enc_key[..]);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) || is_ssrf_blocked_host(pu.host[..]) { return -1; }
    var host_hdr: u8[>..] = [];
    format(host_hdr, pu.host[..], ":", pu.port);
    var hdrs: u8[>..] = [];
    build_sigv4_headers("GET", host_hdr[..], pu.path[..], region, ak, sk, "", "", hdrs);
    return http_call("GET", url[..], hdrs[..], "", 10000, body_out);
}

fn s3_remote_delete(endpoint: const u8[:], bucket: const u8[:], key: const u8[:],
                    region: const u8[:], ak: const u8[:], sk: const u8[:]) -> i32 {
    var enc_key: u8[>..] = [];
    uri_encode_s3_key(key, enc_key);
    var url: u8[>..] = [];
    format(url, endpoint, "/", bucket, "/", enc_key[..]);
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) || is_ssrf_blocked_host(pu.host[..]) { return -1; }
    var host_hdr: u8[>..] = [];
    format(host_hdr, pu.host[..], ":", pu.port);
    var hdrs: u8[>..] = [];
    build_sigv4_headers("DELETE", host_hdr[..], pu.path[..], region, ak, sk, "", "", hdrs);
    var resp: u8[>..] = [];
    return http_call("DELETE", url[..], hdrs[..], "", 10000, resp);
}

// ---------------------------------------------------------------------------
// Webhook Event Delivery & Site Replication Push
// ---------------------------------------------------------------------------

fn deliver_webhook_json(url: const u8[:], payload_json: const u8[:]) -> i32 {
    var pu = ParsedUrl { .. };
    if !parse_http_url(url, pu) || is_ssrf_blocked_host(pu.host[..]) { return -1; }
    var resp: u8[>..] = [];
    return http_call("POST", url, "Content-Type: application/json\r\n", payload_json, 4000, resp);
}

async fn deliver_webhook_json_async(url: const u8[:], payload_json: const u8[:]) -> i32 {
    var pu = ParsedUrl { .. };
    if !parse_http_url(url, pu) || is_ssrf_blocked_host(pu.host[..]) { return -1; }
    var resp: u8[>..] = [];
    return await http_call_async("POST", url, "Content-Type: application/json\r\n", payload_json, 4000, resp);
}

fn site_sync_push(peer_endpoint: const u8[:], secret: const u8[:], bundle_json: const u8[:]) -> i32 {
    var url: u8[>..] = [];
    format(url, peer_endpoint, "/kfs/rpc/v1/site/apply");
    var pu = ParsedUrl { .. };
    if !parse_http_url(url[..], pu) { return -1; }
    var sig: u8[>..] = [];
    sign_cluster_auth(secret, "POST", pu.path[..], bundle_json, sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/json\r\nX-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    var resp: u8[>..] = [];
    return http_call("POST", url[..], hdrs[..], bundle_json, 8000, resp);
}
