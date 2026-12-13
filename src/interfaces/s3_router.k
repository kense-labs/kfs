// Interfaces Layer: Complete S3-Compatible HTTP Router, Admin REST API,
// Health/Prometheus Probes & Embedded Zero-Dependency Web Console.

namespace s3_router;

import std;
import json;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.multipart_ctx;
import src.domain.iam_ctx;
import src.domain.raft_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.sse_cipher;
import src.infrastructure.shard_store;
import src.infrastructure.peer_rpc;
import src.infrastructure.net_tls;
import src.application.bucket_service;
import src.application.object_service;
import src.application.multipart_service;
import src.application.admin_service;
import src.application.enterprise_service;
import src.application.raft_service;
import src.interfaces.s3_xml;
import src.interfaces.s3_auth;
import src.interfaces.protocol_router;

struct ServerCtx {
    region: u8[..31] = "us-east-1",
    root_access_key: u8[..63] = "kfsadmin",
    root_secret_key: u8[..127] = "kfsadmin123",
    cluster_secret: u8[..127] = "",
    oidc_secret: u8[..127] = "",
    oidc_jwk_cfg: u8[..255] = "",
    domain: u8[..127] = "",
    max_qps: i64 = 0,
    enable_streaming: bool = true,
    audit_log_path: u8[..255] = "",
    db_path: u8[..255] = "",
    pool: shard_store::DrivePool = shard_store::DrivePool { .. },
    crypto: object_service::CryptoConfig = object_service::CryptoConfig { .. },
}

struct StreamGetSpec {
    active: bool = false,
    bucket: u8[..63] = "",
    key: u8[..511] = "",
    version_id: u8[..63] = "",
    range_start: i64 = 0,
    range_end: i64 = -1,
    ssec_raw_key: u8[..32] = "",
}

var g_rate_buckets: raft_ctx::TokenBucket[32] = [raft_ctx::TokenBucket { .. }; 32];

fn check_tenant_rate_limit(actor: const u8[:], max_qps: i64) -> bool {
    if max_qps <= 0 { return true; }
    let now_m = kboot_ddd::now_ms();
    let eff = if actor.len > 0 { actor } else { "anonymous" };
    var slot: i64 = -1;
    var oldest_idx: i64 = 0;
    var oldest_ms: i64 = g_rate_buckets[0].last_refill_ms;
    for i in 32 {
        if g_rate_buckets[i].actor[..] == eff {
            slot = i;
            break;
        }
        if slot < 0 && g_rate_buckets[i].actor.len == 0 {
            slot = i;
        }
        if g_rate_buckets[i].last_refill_ms < oldest_ms {
            oldest_ms = g_rate_buckets[i].last_refill_ms;
            oldest_idx = i;
        }
    }
    let evicted = slot < 0;
    if evicted { slot = oldest_idx; }
    if g_rate_buckets[slot].actor[..] != eff {
        // Use conservative initial tokens on LRU eviction to prevent multi-key thrashing bypass
        let init_toks: i64 = if evicted { 1 } else { max_qps };
        g_rate_buckets[slot] = raft_ctx::TokenBucket {
            actor: kboot_ddd::clip(eff, 63),
            tokens: init_toks,
            capacity: max_qps,
            refill_per_sec: max_qps,
            last_refill_ms: now_m,
        };
    }
    return raft_ctx::token_bucket_allow(g_rate_buckets[slot], now_m);
}

// Resolve Virtual-Host Style S3 bucket from Host header (`<bucket>.<domain>` or `<bucket>.s3.localhost`).
fn extract_vhost_bucket(host_hdr: const u8[:], cfg_domain: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if host_hdr.len == 0 { return false; }
    var h = trim(host_hdr);
    let col = find(h, ":");
    if col > 0 { h = h[..col]; }
    if cfg_domain.len > 0 {
        var suf: u8[>..] = []; format(suf, ".", cfg_domain);
        if h.len > suf.len && ends_with(h, suf[..]) {
            let b = h[..h.len - suf.len];
            if b.len >= 3 && find(b, ".") < 0 {
                out.append(b);
                return true;
            }
        }
    }
    if h.len > 13 && ends_with(h, ".s3.localhost") {
        let b = h[..h.len - 13];
        if b.len >= 3 && find(b, ".") < 0 {
            out.append(b);
            return true;
        }
    }
    return false;
}

// Forward mutating S3 request from Raft Follower to current Raft Leader transparently.
fn forward_write_to_leader(ctx: const ServerCtx&, leader_ep: const u8[:],
                           method: const u8[:], path: const u8[:], query: const u8[:],
                           req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    if leader_ep.len == 0 { return false; }
    var url: u8[>..] = [];
    format(url, leader_ep, path);
    if query.len > 0 { format(url, "?", query); }
    var pu = peer_rpc::ParsedUrl { .. };
    if !peer_rpc::parse_http_url(url[..], pu) { return false; }
    var host_hdr: u8[>..] = [];
    format(host_hdr, pu.host[..], ":", pu.port);
    var hdrs: u8[>..] = [];
    peer_rpc::build_sigv4_headers(
        method, host_hdr[..], path, ctx.region[..],
        ctx.root_access_key[..], ctx.root_secret_key[..],
        req.body[..], kboot_http::req_header(req, "Content-Type"), hdrs
    );
    var rbody: u8[>..] = [];
    let st = peer_rpc::http_call(method, url[..], hdrs[..], req.body[..], 10000, rbody);
    if st < 100 { return false; }
    resp.status = st;
    resp.content_type = "application/xml";
    resp.handled = true;
    resp.body.clear();
    resp.body.append(rbody[..]);
    kboot_http::resp_set_header(resp, "x-kfs-raft-forwarded", "true");
    return true;
}

fn make_ectx(ctx: const ServerCtx&) -> protocol_router::EnterpriseCtx {
    return protocol_router::EnterpriseCtx {
        region: ctx.region,
        root_access_key: ctx.root_access_key,
        root_secret_key: ctx.root_secret_key,
        cluster_secret: ctx.cluster_secret,
        oidc_secret: ctx.oidc_secret,
        oidc_jwk_cfg: ctx.oidc_jwk_cfg,
        pool: ctx.pool,
        crypto: ctx.crypto,
    };
}

struct ServerStats {
    requests_total: i64 = 0,
    bitrot_detected: i64 = 0,
    shards_repaired: i64 = 0,
}

fn reply_xml(resp: kboot_http::Response&, status: i32, req_id: const u8[:], xml: const u8[:]) {
    resp.status = status;
    resp.content_type = "application/xml";
    resp.handled = true;
    kboot_http::resp_set_header(resp, "x-amz-request-id", req_id);
    resp.body.clear();
    resp.body.append(xml);
}

fn reply_s3_err(resp: kboot_http::Response&, status: i32, code: const u8[:], msg: const u8[:],
                resource: const u8[:], req_id: const u8[:]) {
    resp.headers.clear();
    var xml: u8[>..] = [];
    s3_xml::format_error_xml(code, msg, resource, req_id, xml);
    reply_xml(resp, status, req_id, xml[..]);
}

fn reply_domain_err(resp: kboot_http::Response&, err: const kboot_ddd::DomainError&,
                    resource: const u8[:], req_id: const u8[:]) {
    var xml: u8[>..] = [];
    let status = s3_xml::map_domain_err_to_s3(err, resource, req_id, xml);
    reply_xml(resp, status, req_id, xml[..]);
}

fn has_query_flag(req: const kboot_http::Request&, name: const u8[:]) -> bool {
    var dummy: u8[>..] = [];
    return kboot_http::req_query(req, name, dummy);
}

fn query_str(req: const kboot_http::Request&, name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    return kboot_http::req_query(req, name, out);
}

// Strip AWS streaming token `aws-chunked` from a Content-Encoding header value.
fn strip_aws_chunked_encoding(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var pos: i64 = 0;
    while pos < raw.len {
        let comma = find(raw[pos..], ",");
        let end = if comma < 0 { raw.len } else { pos + comma };
        let tok = trim(raw[pos..end]);
        if tok.len > 0 && !kboot_http::eq_fold(tok, "aws-chunked") {
            if out.len > 0 { out.append(", "); }
            out.append(tok);
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
}

// Extract all `x-amz-meta-*` request headers plus standard S3 object HTTP headers into a compact JSON string.
fn extract_user_meta_json_ex(req: const kboot_http::Request&, include_tagging: bool, out: u8[>..]&) {
    out.clear();
    out.push('{');
    var cnt: i64 = 0;
    for i in req.headers.len {
        let hn = req.headers[i].name[..];
        if hn.len > 11 && kboot_http::eq_fold(hn[..11], "x-amz-meta-") {
            var low_k: u8[>..] = [];
            for j in 11..hn.len {
                low_k.push(kboot_http::ascii_lower(hn[j]));
            }
            if cnt > 0 { out.push(','); }
            json::format_string(out, low_k[..]);
            out.push(':');
            json::format_string(out, req.headers[i].value[..]);
            cnt += 1;
        }
    }
    let std_hdrs: const u8[:][5] = ["Cache-Control", "Expires", "Content-Disposition", "Content-Encoding", "Content-Language"];
    let std_keys: const u8[:][5] = ["__hdr_cache_control", "__hdr_expires", "__hdr_content_disposition", "__hdr_content_encoding", "__hdr_content_language"];
    for si in 5 {
        let hv = kboot_http::req_header(req, std_hdrs[si]);
        if hv.len > 0 {
            if si == 3 {
                var clean_ce: u8[>..] = [];
                strip_aws_chunked_encoding(hv, clean_ce);
                if clean_ce.len > 0 {
                    if cnt > 0 { out.push(','); }
                    json::format_string(out, std_keys[si]);
                    out.push(':');
                    json::format_string(out, clean_ce[..]);
                    cnt += 1;
                }
            } else {
                if cnt > 0 { out.push(','); }
                json::format_string(out, std_keys[si]);
                out.push(':');
                json::format_string(out, hv);
                cnt += 1;
            }
        }
    }
    let acl_v = trim(kboot_http::req_header(req, "x-amz-acl"));
    if acl_v.len > 0 {
        if cnt > 0 { out.push(','); }
        json::format_string(out, "__hdr_acl");
        out.push(':');
        json::format_string(out, acl_v);
        cnt += 1;
    }
    if include_tagging {
        let tv = kboot_http::req_header(req, "x-amz-tagging");
        if tv.len > 0 {
            if cnt > 0 { out.push(','); }
            json::format_string(out, "__hdr_tagging");
            out.push(':');
            json::format_string(out, tv);
            cnt += 1;
        }
    }
    out.push('}');
}

fn extract_user_meta_json(req: const kboot_http::Request&, out: u8[>..]&) {
    extract_user_meta_json_ex(req, false, out);
}

fn extract_stored_tagging(user_meta_json: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if user_meta_json.len <= 2 { return false; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(user_meta_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let n = json::member(doc, "__hdr_tagging");
    if !n { return false; }
    let v, ok = json::as_string(n);
    if !ok || v.len == 0 { return false; }
    out.append(v);
    return true;
}

// Re-emit stored user metadata JSON as `x-amz-meta-*` and standard HTTP response headers.
fn apply_user_meta_headers(resp: kboot_http::Response&, user_meta_json: const u8[:]) {
    if user_meta_json.len <= 2 { return; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(user_meta_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return; }
    var cur = doc.first;
    while cur {
        let v, vok = json::as_string(cur);
        if vok && cur.key.len > 0 {
            if cur.key == "__hdr_cache_control" { kboot_http::resp_set_header(resp, "Cache-Control", v); }
            else if cur.key == "__hdr_expires" { kboot_http::resp_set_header(resp, "Expires", v); }
            else if cur.key == "__hdr_content_disposition" { kboot_http::resp_set_header(resp, "Content-Disposition", v); }
            else if cur.key == "__hdr_content_encoding" { kboot_http::resp_set_header(resp, "Content-Encoding", v); }
            else if cur.key == "__hdr_content_language" { kboot_http::resp_set_header(resp, "Content-Language", v); }
            else if cur.key == "__hdr_tagging" || cur.key == "__hdr_acl" { /* internal metadata carriers */ }
            else {
                var hname: u8[>..] = [];
                format(hname, "x-amz-meta-", cur.key);
                kboot_http::resp_set_header(resp, hname[..], v);
            }
        }
        cur .= cur.next;
    }
}

// Apply S3 GetObject `response-*` query parameter header overrides.
fn apply_response_query_overrides(req: const kboot_http::Request&, resp: kboot_http::Response&, ct_out: u8[>..]&) {
    var v: u8[>..] = [];
    if query_str(req, "response-content-type", v) && v.len > 0 {
        ct_out.clear(); ct_out.append(v[..]);
        kboot_http::resp_set_header(resp, "Content-Type", v[..]);
    }
    if query_str(req, "response-content-language", v) && v.len > 0 {
        kboot_http::resp_set_header(resp, "Content-Language", v[..]);
    }
    if query_str(req, "response-expires", v) && v.len > 0 {
        kboot_http::resp_set_header(resp, "Expires", v[..]);
    }
    if query_str(req, "response-cache-control", v) && v.len > 0 {
        kboot_http::resp_set_header(resp, "Cache-Control", v[..]);
    }
    if query_str(req, "response-content-disposition", v) && v.len > 0 {
        kboot_http::resp_set_header(resp, "Content-Disposition", v[..]);
    }
    if query_str(req, "response-content-encoding", v) && v.len > 0 {
        kboot_http::resp_set_header(resp, "Content-Encoding", v[..]);
    }
}

fn cors_match_headers_list(blk: const u8[:], req_hdrs: const u8[:]) -> bool {
    if req_hdrs.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < req_hdrs.len {
        let comma = find(req_hdrs[pos..], ",");
        let end = if comma < 0 { req_hdrs.len } else { pos + comma };
        let h_raw = trim(req_hdrs[pos..end]);
        if h_raw.len > 0 {
            var h_low: u8[>..] = [];
            for c in h_raw { h_low.push(kboot_http::ascii_lower(c)); }
            var matched = false;
            var acur: i64 = 0;
            var ah: u8[>..] = [];
            while s3_xml::xml_next_block(blk, "AllowedHeader", acur, ah) {
                var pat_low: u8[>..] = [];
                for c in trim(ah[..]) { pat_low.push(kboot_http::ascii_lower(c)); }
                if iam_ctx::wildcard_match(pat_low[..], h_low[..]) {
                    matched = true;
                    break;
                }
            }
            if !matched { return false; }
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return true;
}

fn eval_cors_xml(cors_xml: const u8[:], origin: const u8[:], req_method: const u8[:], req_hdrs: const u8[:],
                 allow_origin_out: u8[>..]&, allow_methods_out: u8[>..]&, allow_headers_out: u8[>..]&,
                 expose_headers_out: u8[>..]&, max_age_out: u8[>..]&) -> bool {
    allow_origin_out.clear(); allow_methods_out.clear(); allow_headers_out.clear();
    expose_headers_out.clear(); max_age_out.clear();
    if cors_xml.len == 0 || origin.len == 0 || req_method.len == 0 { return false; }
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    while s3_xml::xml_next_block(cors_xml, "CORSRule", cur, blk) {
        var orig_ok = false;
        var orig_star = false;
        var ocur: i64 = 0;
        var ao: u8[>..] = [];
        while s3_xml::xml_next_block(blk[..], "AllowedOrigin", ocur, ao) {
            let pat = trim(ao[..]);
            if pat == "*" {
                orig_ok = true;
                orig_star = true;
                break;
            }
            if iam_ctx::wildcard_match(pat, origin) {
                orig_ok = true;
                break;
            }
        }
        if !orig_ok { continue; }

        var meth_ok = false;
        var methods_csv: u8[>..] = [];
        var mcur: i64 = 0;
        var am: u8[>..] = [];
        while s3_xml::xml_next_block(blk[..], "AllowedMethod", mcur, am) {
            let m = trim(am[..]);
            if m.len == 0 { continue; }
            if methods_csv.len > 0 { methods_csv.append(", "); }
            methods_csv.append(m);
            if kboot_http::eq_fold(m, req_method) { meth_ok = true; }
        }
        if !meth_ok { continue; }
        if !cors_match_headers_list(blk[..], req_hdrs) { continue; }

        if orig_star { allow_origin_out.append("*"); } else { allow_origin_out.append(origin); }
        allow_methods_out.append(methods_csv[..]);
        if req_hdrs.len > 0 { allow_headers_out.append(req_hdrs); }
        var ecur: i64 = 0;
        var eh: u8[>..] = [];
        while s3_xml::xml_next_block(blk[..], "ExposeHeader", ecur, eh) {
            let e = trim(eh[..]);
            if e.len > 0 {
                if expose_headers_out.len > 0 { expose_headers_out.append(", "); }
                expose_headers_out.append(e);
            }
        }
        var ma: u8[>..] = [];
        if s3_xml::xml_tag_value(blk[..], "MaxAgeSeconds", ma) {
            max_age_out.append(trim(ma[..]));
        }
        return true;
    }
    return false;
}

fn validate_cors_xml(cors_xml: const u8[:]) -> bool {
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    var rule_cnt: i64 = 0;
    while s3_xml::xml_next_block(cors_xml, "CORSRule", cur, blk) {
        rule_cnt += 1;
        var has_orig = false;
        var ocur: i64 = 0;
        var ao: u8[>..] = [];
        while s3_xml::xml_next_block(blk[..], "AllowedOrigin", ocur, ao) {
            // AWS S3 allows at most one '*' wildcard per AllowedOrigin
            var stars: i64 = 0;
            for c in trim(ao[..]) { if c == '*' { stars += 1; } }
            if stars > 1 { return false; }
            has_orig = true;
        }
        if !has_orig { return false; }
        var has_meth = false;
        var mcur: i64 = 0;
        var am: u8[>..] = [];
        while s3_xml::xml_next_block(blk[..], "AllowedMethod", mcur, am) {
            let m = trim(am[..]);
            if m != "GET" && m != "PUT" && m != "HEAD" && m != "POST" && m != "DELETE" { return false; }
            has_meth = true;
        }
        if !has_meth { return false; }
    }
    return rule_cnt > 0;
}

fn attach_cors_headers_for_bucket(db: const kboot_orm::Db&, bucket: const u8[:],
                                  req: const kboot_http::Request&, resp: kboot_http::Response&) {
    if bucket.len == 0 { return; }
    let origin = trim(kboot_http::req_header(req, "Origin"));
    if origin.len == 0 { return; }
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, _ = bucket_service::qry_get_bucket(db, bucket, b);
    if !bf || b.cors_json.len == 0 { return; }
    let acrm = trim(kboot_http::req_header(req, "Access-Control-Request-Method"));
    let check_m = if acrm.len > 0 { acrm } else { req.method[..] };
    let acrh = trim(kboot_http::req_header(req, "Access-Control-Request-Headers"));
    var ao: u8[>..] = []; var am: u8[>..] = []; var ah: u8[>..] = [];
    var eh: u8[>..] = []; var ma: u8[>..] = [];
    if eval_cors_xml(b.cors_json[..], origin, check_m, acrh, ao, am, ah, eh, ma) {
        kboot_http::resp_set_header(resp, "Access-Control-Allow-Origin", ao[..]);
        kboot_http::resp_set_header(resp, "Access-Control-Allow-Methods", am[..]);
        if ah.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Allow-Headers", ah[..]); }
        if eh.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Expose-Headers", eh[..]); }
        if ma.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Max-Age", ma[..]); }
        kboot_http::resp_set_header(resp, "Vary", "Origin, Access-Control-Request-Headers, Access-Control-Request-Method");
    }
}

fn set_object_common_headers(resp: kboot_http::Response&, obj: const object_ctx::ObjectAggregate&) {
    var qetag: u8[>..] = [];
    format(qetag, "\"", obj.etag[..], "\"");
    kboot_http::resp_set_header(resp, "ETag", qetag[..]);
    var hdate: u8[>..] = [];
    crypto_hash::format_http_date(obj.meta.updated_at_ms / 1000, hdate);
    kboot_http::resp_set_header(resp, "Last-Modified", hdate[..]);
    kboot_http::resp_set_header(resp, "Accept-Ranges", "bytes");
    if obj.version_id.len > 0 && obj.version_id[..] != "null" {
        kboot_http::resp_set_header(resp, "x-amz-version-id", obj.version_id[..]);
    }
    if obj.sse_mode[..] == "AES256" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption", "AES256");
    } else if obj.sse_mode[..] == "aws:kms" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption", "aws:kms");
        if obj.sse_key_id.len > 0 {
            kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-aws-kms-key-id", obj.sse_key_id[..]);
        }
    } else if obj.sse_mode[..] == "SSE-C" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-customer-algorithm", "AES256");
        var md5_raw: u8[>..] = [];
        if kboot_auth::hex_decode(obj.ssec_key_md5[..], md5_raw) {
            var md5_b64: u8[>..] = [];
            base64::encode(md5_b64, md5_raw[..]);
            kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-customer-key-MD5", md5_b64[..]);
        }
    }
    if obj.crc32c_hex.len > 0 {
        kboot_http::resp_set_header(resp, "x-amz-checksum-crc32c-hex", obj.crc32c_hex[..]);
    }
    if obj.retention_mode.len > 0 && obj.retain_until_sec > 0 {
        kboot_http::resp_set_header(resp, "x-amz-object-lock-mode", obj.retention_mode[..]);
        var rts: u8[>..] = [];
        crypto_hash::format_iso8601(obj.retain_until_sec, rts);
        kboot_http::resp_set_header(resp, "x-amz-object-lock-retain-until-date", rts[..]);
    }
    if obj.legal_hold {
        kboot_http::resp_set_header(resp, "x-amz-object-lock-legal-hold", "ON");
    }
    apply_user_meta_headers(resp, obj.user_meta_json[..]);
}

fn emit_lifecycle_expiration_header(db: const kboot_orm::Db&, bucket: const u8[:],
                                    obj: const object_ctx::ObjectAggregate&,
                                    resp: kboot_http::Response&) {
    if !obj.is_latest || obj.is_delete_marker { return; }
    var rules: bucket_ctx::LifecycleRule[>..] = [];
    let _ = bucket_service::qry_list_lifecycle_rules(db, bucket, rules);
    if rules.len == 0 { return; }

    var tags_loaded = false;
    var obj_tags: bucket_service::TagKV[>..] = [];
    var has_match = false;
    var best_exp: i64 = 0;
    var best_id: u8[..256] = "";
    let created_sec = obj.meta.created_at_ms / 1000;

    for i in rules.len {
        let r = rules[i];
        if !r.enabled { continue; }
        if r.expiration_days <= 0 && r.expiration_date_sec <= 0 { continue; }
        if r.prefix.len > 0 && !starts_with(obj.key[..], r.prefix[..]) { continue; }
        if r.filter_tags_json.len > 0 {
            if !tags_loaded {
                let _ = object_service::qry_get_object_tags(db, bucket, obj.key[..], obj.version_id[..], obj_tags);
                tags_loaded = true;
            }
            if !bucket_service::lifecycle_tags_match(r.filter_tags_json[..], obj_tags[..]) { continue; }
        }
        // AWS S3 rounds expiration up to the next midnight UTC
        let cand_exp = if r.expiration_days > 0 {
            ((created_sec / 86400) + r.expiration_days + 1) * 86400
        } else {
            r.expiration_date_sec
        };
        if !has_match || cand_exp < best_exp {
            has_match = true;
            best_exp = cand_exp;
            best_id = r.id;
        }
    }
    if !has_match { return; }
    var dt_s: u8[>..] = [];
    crypto_hash::format_http_date(best_exp, dt_s);
    var hdr: u8[>..] = [];
    format(hdr, "expiry-date=\"", dt_s[..], "\", rule-id=\"", best_id[..], "\"");
    kboot_http::resp_set_header(resp, "x-amz-expiration", hdr[..]);
}

// Parse `x-amz-copy-source: /bucket/key?versionId=...`
fn parse_copy_source(raw_in: const u8[:], sb_out: u8[>..]&, sk_out: u8[>..]&, sv_out: u8[>..]&) -> bool {
    sb_out.clear(); sk_out.clear(); sv_out.clear();
    var s = trim(raw_in);
    if starts_with(s, "/") { s = s[1..]; }
    let qm = find(s, "?");
    let path_part = if qm >= 0 { s[..qm] } else { s };
    if qm >= 0 {
        let q = s[qm + 1..];
        let vi = find(q, "versionId=");
        if vi >= 0 {
            let rest = q[vi + 10..];
            let amp = find(rest, "&");
            let val = if amp >= 0 { rest[..amp] } else { rest };
            kboot_http::url_decode(val, sv_out, false);
        }
    }
    let sl = find(path_part, "/");
    if sl <= 0 || sl + 1 >= path_part.len { return false; }
    kboot_http::url_decode(path_part[..sl], sb_out, false);
    kboot_http::url_decode(path_part[sl + 1..], sk_out, false);
    return sb_out.len > 0 && sk_out.len > 0;
}

// Extract SSE-C customer key headers if present.
// Returns: 0 = no SSE-C headers, 1 = valid SSE-C parsed, -1 = invalid SSE-C headers (err written).
fn extract_ssec(req: const kboot_http::Request&, raw_key_out: u8[>..]&,
                key_md5_hex_out: u8[>..]&, err_out: kboot_ddd::DomainError&) -> i32 {
    let algo = trim(kboot_http::req_header(req, "x-amz-server-side-encryption-customer-algorithm"));
    let kb64 = trim(kboot_http::req_header(req, "x-amz-server-side-encryption-customer-key"));
    let kmd5 = trim(kboot_http::req_header(req, "x-amz-server-side-encryption-customer-key-MD5"));
    if algo.len == 0 && kb64.len == 0 && kmd5.len == 0 { return 0; }
    err_out = sse_cipher::parse_ssec_headers(algo, kb64, kmd5, raw_key_out, key_md5_hex_out);
    return if kboot_ddd::is_err(err_out) { -1 } else { 1 };
}

fn extract_copy_src_ssec(req: const kboot_http::Request&, raw_key_out: u8[>..]&,
                         key_md5_hex_out: u8[>..]&, err_out: kboot_ddd::DomainError&) -> i32 {
    let algo = trim(kboot_http::req_header(req, "x-amz-copy-source-server-side-encryption-customer-algorithm"));
    let kb64 = trim(kboot_http::req_header(req, "x-amz-copy-source-server-side-encryption-customer-key"));
    let kmd5 = trim(kboot_http::req_header(req, "x-amz-copy-source-server-side-encryption-customer-key-MD5"));
    if algo.len == 0 && kb64.len == 0 && kmd5.len == 0 { return 0; }
    err_out = sse_cipher::parse_ssec_headers(algo, kb64, kmd5, raw_key_out, key_md5_hex_out);
    return if kboot_ddd::is_err(err_out) { -1 } else { 1 };
}

fn emit_sse_response_headers(resp: kboot_http::Response&, sse_mode: const u8[:],
                             sse_key_id: const u8[:], ssec_key_md5: const u8[:]) {
    if sse_mode == "AES256" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption", "AES256");
    } else if sse_mode == "aws:kms" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption", "aws:kms");
        if sse_key_id.len > 0 {
            kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-aws-kms-key-id", sse_key_id);
        }
    } else if sse_mode == "SSE-C" {
        kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-customer-algorithm", "AES256");
        var md5_raw: u8[>..] = [];
        if kboot_auth::hex_decode(ssec_key_md5, md5_raw) {
            var md5_b64: u8[>..] = [];
            base64::encode(md5_b64, md5_raw[..]);
            kboot_http::resp_set_header(resp, "x-amz-server-side-encryption-customer-key-MD5", md5_b64[..]);
        }
    }
}

fn emit_checksum_header(resp: kboot_http::Response&, algo: const u8[:], val_b64: const u8[:]) {
    if algo.len == 0 || val_b64.len == 0 { return; }
    if algo == "SHA256" { kboot_http::resp_set_header(resp, "x-amz-checksum-sha256", val_b64); }
    else if algo == "CRC64NVME" { kboot_http::resp_set_header(resp, "x-amz-checksum-crc64nvme", val_b64); }
    else if algo == "CRC32" { kboot_http::resp_set_header(resp, "x-amz-checksum-crc32", val_b64); }
    else if algo == "CRC32C" { kboot_http::resp_set_header(resp, "x-amz-checksum-crc32c", val_b64); }
}

fn compute_and_verify_checksum(req: const kboot_http::Request&, body: const u8[:],
                               default_algo: const u8[:],
                               algo_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    algo_out.clear(); val_out.clear();
    let req_algo = trim(kboot_http::req_header(req, "x-amz-checksum-algorithm"));
    let h_sha = trim(kboot_http::req_header(req, "x-amz-checksum-sha256"));
    let h_c64 = trim(kboot_http::req_header(req, "x-amz-checksum-crc64nvme"));
    let h_c32 = trim(kboot_http::req_header(req, "x-amz-checksum-crc32"));
    let h_c32c = trim(kboot_http::req_header(req, "x-amz-checksum-crc32c"));

    var algo: u8[..15] = "";
    if req_algo.len > 0 {
        if kboot_http::eq_fold(req_algo, "SHA256") { algo = "SHA256"; }
        else if kboot_http::eq_fold(req_algo, "CRC64NVME") { algo = "CRC64NVME"; }
        else if kboot_http::eq_fold(req_algo, "CRC32") { algo = "CRC32"; }
        else if kboot_http::eq_fold(req_algo, "CRC32C") { algo = "CRC32C"; }
        else { return false; }
    } else if h_sha.len > 0 { algo = "SHA256"; }
    else if h_c64.len > 0 { algo = "CRC64NVME"; }
    else if h_c32.len > 0 { algo = "CRC32"; }
    else if h_c32c.len > 0 { algo = "CRC32C"; }
    else if default_algo.len > 0 { algo = kboot_ddd::clip(default_algo, 15); }
    else { return true; }

    var calc: u8[>..] = [];
    var provided: u8[..63] = "";
    if algo[..] == "SHA256" {
        crypto_hash::sha256_b64(body, calc);
        provided = kboot_ddd::clip(h_sha, 63);
    } else if algo[..] == "CRC64NVME" {
        crypto_hash::crc64nvme_b64(body, calc);
        provided = kboot_ddd::clip(h_c64, 63);
    } else if algo[..] == "CRC32" {
        crypto_hash::crc32_b64(body, calc);
        provided = kboot_ddd::clip(h_c32, 63);
    } else if algo[..] == "CRC32C" {
        crypto_hash::crc32c_b64(body, calc);
        provided = kboot_ddd::clip(h_c32c, 63);
    }
    if provided.len > 0 && !kboot_auth::ct_eq(provided[..], calc[..]) {
        return false;
    }
    algo_out.append(algo[..]);
    val_out.append(calc[..]);
    return true;
}

fn validate_write_sse_headers(sc: i32, sse_hdr: const u8[:], kms_kid_h: const u8[:],
                              msg_out: u8[>..]&) -> bool {
    msg_out.clear();
    if sse_hdr.len > 0 && sse_hdr != "AES256" && sse_hdr != "aws:kms" {
        msg_out.append("The encryption method specified is not supported");
        return false;
    }
    if sc == 1 && (sse_hdr.len > 0 || kms_kid_h.len > 0) {
        msg_out.append("Server Side Encryption with Customer provided key cannot be combined with SSE-S3 or SSE-KMS");
        return false;
    }
    if kms_kid_h.len > 0 && sse_hdr != "aws:kms" {
        msg_out.append("x-amz-server-side-encryption-aws-kms-key-id requires x-amz-server-side-encryption: aws:kms");
        return false;
    }
    return true;
}

fn check_s3_authz_req(db: const kboot_orm::Db&, principal: const iam_ctx::AuthPrincipal&,
                      action: const u8[:], bucket: const u8[:], key: const u8[:],
                      req: const kboot_http::Request&) -> bool {
    var b = bucket_ctx::BucketAggregate { .. };
    var pol: u8[..4095] = "";
    var pab = bucket_ctx::PublicAccessBlock { .. };
    var b_acl: u8[..31] = "private";
    if bucket.len > 0 {
        let bf, _ = bucket_service::qry_get_bucket(db, bucket, b);
        if bf {
            pol = b.policy_json;
            pab = b.pab;
            var bcfg = bucket_service::BucketConfig { .. };
            let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg);
            b_acl = bcfg.acl;
        }
    }
    let cond_ctx = iam_ctx::PolicyCondCtx {
        acl: kboot_ddd::clip(trim(kboot_http::req_header(req, "x-amz-acl")), 63),
        sse: kboot_ddd::clip(trim(kboot_http::req_header(req, "x-amz-server-side-encryption")), 31),
        ssec_algo: kboot_ddd::clip(trim(kboot_http::req_header(req, "x-amz-server-side-encryption-customer-algorithm")), 31),
    };
    if iam_ctx::authorize_s3_ex(principal, action, bucket, key, pol[..], pab, cond_ctx) {
        return true;
    }
    // Anonymous canned bucket/object ACL grants when not blocked by PublicAccessBlock
    if !principal.authenticated && !pab.ignore_public_acls {
        if action == "s3:ListBucket" {
            if b_acl[..] == "public-read" || b_acl[..] == "public-read-write" { return true; }
        } else if action == "s3:PutObject" || action == "s3:DeleteObject" {
            if b_acl[..] == "public-read-write" { return true; }
        } else if action == "s3:GetObject" && key.len > 0 {
            var o_acl = object_ctx::ObjectAggregate { .. };
            let of_acl, _ = object_service::qry_head_object(db, bucket, key, "", o_acl);
            if of_acl {
                var oacl_v: u8[>..] = [];
                if o_acl.user_meta_json.len > 2 {
                    var onodes: json::Node[>..] = [];
                    var ojbuf: u8[>..] = [];
                    let odoc, ojerr = json::parse(o_acl.user_meta_json[..], onodes, ojbuf);
                    if ojerr.len == 0 && odoc {
                        let an = json::member(odoc, "__hdr_acl");
                        let av, aok = json::as_string(an);
                        if aok { oacl_v.append(av); }
                    }
                }
                if oacl_v[..] == "public-read" || oacl_v[..] == "public-read-write" { return true; }
            }
        }
    }
    return false;
}

fn check_s3_authz(db: const kboot_orm::Db&, principal: const iam_ctx::AuthPrincipal&,
                  action: const u8[:], bucket: const u8[:], key: const u8[:]) -> bool {
    let empty_req = kboot_http::Request { .. };
    return check_s3_authz_req(db, principal, action, bucket, key, empty_req);
}

// ---------------------------------------------------------------------------
// S3 Browser-Based POST Object (`POST /{bucket}` multipart/form-data)
// ---------------------------------------------------------------------------

struct PostFormField {
    name: u8[..127] = "",
    v0: i64 = 0,
    v1: i64 = 0,
    covered: bool = false,
}

fn post_find_field(fields: const PostFormField[:], name_low: const u8[:]) -> i64 {
    for i in fields.len {
        if fields[i].name[..] == name_low { return i; }
    }
    return -1;
}

fn post_extract_param(hdr: const u8[:], pname: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pat: u8[>..] = [];
    format(pat, pname, "=\"");
    let idx = find(hdr, pat[..]);
    if idx < 0 { return false; }
    let s = idx + pat.len;
    let q = find(hdr[s..], "\"");
    if q < 0 { return false; }
    out.append(hdr[s..s + q]);
    return true;
}

fn post_replace_filename(raw_key: const u8[:], fname: const u8[:], out: u8[>..]&) {
    out.clear();
    let idx = find(raw_key, "${filename}");
    if idx < 0 {
        out.append(raw_key);
        return;
    }
    out.append(raw_key[..idx]);
    out.append(fname);
    out.append(raw_key[idx + 11..]);
}

fn post_is_strict_iso_z(s_in: const u8[:]) -> bool {
    let s = trim(s_in);
    if s.len < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[s.len - 1] != 'Z' {
        return false;
    }
    return true;
}

fn is_json_arr(n: json::Node?) -> bool {
    guard n else { return false; }
    match n.val {
        Arr => { return true; },
        _ => { return false; },
    }
}

fn is_json_obj(n: json::Node?) -> bool {
    guard n else { return false; }
    match n.val {
        Obj => { return true; },
        _ => { return false; },
    }
}

fn post_json_int_or_str(node: json::Node?, out_val: i64&) -> bool {
    if !node { return false; }
    let iv, iok = json::as_i64(node);
    if iok { out_val = iv; return true; }
    let sv, sok = json::as_string(node);
    if sok {
        let pv, pok = parse_int(trim(sv), 10);
        if pok { out_val = pv; return true; }
    }
    return false;
}

fn handle_post_object(ctx: ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::Request&,
                      resp: kboot_http::Response&, bucket: const u8[:],
                      corr: const kboot_ddd::CorrelationContext&, req_id: const u8[:]) {
    let path = req.path[..];
    var b = bucket_ctx::BucketAggregate { .. };
    let bf, _ = bucket_service::qry_get_bucket(db, bucket, b);
    if !bf { reply_s3_err(resp, 404, "NoSuchBucket", "The specified bucket does not exist", path, req_id); return; }

    // 1. Extract multipart boundary
    let ct_hdr = kboot_http::req_header(req, "Content-Type");
    let b_idx = find(ct_hdr, "boundary=");
    if b_idx < 0 {
        reply_s3_err(resp, 400, "MalformedPOSTRequest", "Missing multipart boundary", path, req_id); return;
    }
    var bnd_raw = trim(ct_hdr[b_idx + 9..]);
    let semi = find(bnd_raw, ";");
    if semi >= 0 { bnd_raw = trim(bnd_raw[..semi]); }
    if bnd_raw.len >= 2 && bnd_raw[0] == '"' && bnd_raw[bnd_raw.len - 1] == '"' {
        bnd_raw = bnd_raw[1..bnd_raw.len - 1];
    }
    if bnd_raw.len == 0 {
        reply_s3_err(resp, 400, "MalformedPOSTRequest", "Empty multipart boundary", path, req_id); return;
    }
    var delim: u8[>..] = [];
    format(delim, "--", bnd_raw);

    // 2. Parse multipart/form-data fields + file slice (zero-copy into req.body!)
    let body = req.body[..];
    var fields: PostFormField[>..] = [];
    var has_file = false;
    var file_v0: i64 = 0;
    var file_v1: i64 = 0;
    var file_name: u8[>..] = [];
    var file_part_ct: u8[>..] = [];

    var pos = find(body, delim[..]);
    if pos < 0 {
        reply_s3_err(resp, 400, "MalformedPOSTRequest", "Boundary not found in POST body", path, req_id); return;
    }
    while pos >= 0 {
        pos += delim.len;
        if pos + 2 <= body.len && body[pos] == '-' && body[pos + 1] == '-' { break; }
        if pos + 2 <= body.len && body[pos] == '\r' && body[pos + 1] == '\n' { pos += 2; }
        else if pos < body.len && body[pos] == '\n' { pos += 1; }

        let next_rel = find(body[pos..], delim[..]);
        if next_rel < 0 { break; }
        let part_end_raw = pos + next_rel;
        var part_end = part_end_raw;
        if part_end >= pos + 2 && body[part_end - 2] == '\r' && body[part_end - 1] == '\n' {
            part_end -= 2;
        } else if part_end >= pos + 1 && body[part_end - 1] == '\n' {
            part_end -= 1;
        }

        let hdr_sep = find(body[pos..part_end], "\r\n\r\n");
        var val_start: i64 = 0;
        var phdr_end: i64 = 0;
        if hdr_sep >= 0 {
            phdr_end = pos + hdr_sep;
            val_start = phdr_end + 4;
        } else {
            let hdr_sep2 = find(body[pos..part_end], "\n\n");
            if hdr_sep2 < 0 { pos = part_end_raw; continue; }
            phdr_end = pos + hdr_sep2;
            val_start = phdr_end + 2;
        }

        let phdrs = body[pos..phdr_end];
        var fname_raw: u8[>..] = [];
        if post_extract_param(phdrs, "name", fname_raw) {
            var nlow: u8[>..] = [];
            for c in fname_raw[..] { nlow.push(kboot_http::ascii_lower(c)); }
            if nlow[..] == "file" {
                has_file = true;
                file_v0 = val_start;
                file_v1 = part_end;
                let _ = post_extract_param(phdrs, "filename", file_name);
                // Extract part Content-Type if present
                var hp: i64 = 0;
                while hp < phdrs.len {
                    let nl = find(phdrs[hp..], "\n");
                    let le = if nl < 0 { phdrs.len } else { hp + nl };
                    let ln = trim(phdrs[hp..le]);
                    if ln.len > 13 && kboot_http::eq_fold(ln[..13], "content-type:") {
                        file_part_ct.clear();
                        file_part_ct.append(trim(ln[13..]));
                    }
                    if nl < 0 { break; }
                    hp = le + 1;
                }
                break; // Per AWS S3 POST spec, fields after `file` are ignored
            } else if fields.len < 64 {
                fields.push(PostFormField {
                    name: kboot_ddd::clip(nlow[..], 127),
                    v0: val_start,
                    v1: part_end,
                    covered: false,
                });
            }
        }
        pos = part_end_raw;
    }

    if !has_file {
        reply_s3_err(resp, 400, "MalformedPOSTRequest", "Missing file field in multipart POST", path, req_id); return;
    }
    let key_idx = post_find_field(fields[..], "key");
    if key_idx < 0 || fields[key_idx].v1 <= fields[key_idx].v0 {
        reply_s3_err(resp, 400, "InvalidArgument", "Bucket POST must contain a field named 'key'", path, req_id); return;
    }
    var eff_key: u8[>..] = [];
    post_replace_filename(body[fields[key_idx].v0..fields[key_idx].v1], file_name[..], eff_key);
    if eff_key.len == 0 {
        reply_s3_err(resp, 400, "InvalidArgument", "Object key must be non-empty", path, req_id); return;
    }

    let ak_idx = post_find_field(fields[..], "awsaccesskeyid");
    let pol_idx = post_find_field(fields[..], "policy");
    let sig_idx = post_find_field(fields[..], "signature");
    let file_len = file_v1 - file_v0;

    if pol_idx >= 0 || ak_idx >= 0 || sig_idx >= 0 {
        if pol_idx < 0 || ak_idx < 0 || sig_idx < 0 {
            reply_s3_err(resp, 400, "InvalidArgument", "Authenticated POST requires AWSAccessKeyId, policy, and signature", path, req_id); return;
        }
        let ak = body[fields[ak_idx].v0..fields[ak_idx].v1];
        let pol_b64 = body[fields[pol_idx].v0..fields[pol_idx].v1];
        let sig = body[fields[sig_idx].v0..fields[sig_idx].v1];

        // Resolve secret key
        var sk_buf: u8[>..] = [];
        if ak == ctx.root_access_key[..] {
            sk_buf.append(ctx.root_secret_key[..]);
        } else {
            var u = iam_ctx::IamUserAggregate { .. };
            let uf, _ = admin_service::qry_get_iam_user(db, ak, u);
            if uf && u.enabled { sk_buf.append(u.secret_key[..]); }
        }
        if sk_buf.len == 0 {
            reply_s3_err(resp, 403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.", path, req_id); return;
        }
        var exp_sig: u8[>..] = [];
        crypto_hash::hmac_sha1_b64(sk_buf[..], pol_b64, exp_sig);
        if !kboot_auth::ct_eq(sig, exp_sig[..]) {
            reply_s3_err(resp, 403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided.", path, req_id); return;
        }

        // Decode & parse policy JSON
        var pol_raw: u8[>..] = [];
        if !base64::decode(pol_raw, pol_b64) {
            reply_s3_err(resp, 400, "InvalidPolicyDocument", "Policy is not valid base64", path, req_id); return;
        }
        var nodes: json::Node[>..] = [];
        var jbuf: u8[>..] = [];
        let pdoc, jerr = json::parse(pol_raw[..], nodes, jbuf);
        if jerr.len > 0 || !pdoc {
            reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid JSON policy document", path, req_id); return;
        }
        // Strict case-sensitive "expiration" and "conditions"
        let exp_node = json::member(pdoc, "expiration");
        let exp_s, exp_ok = json::as_string(exp_node);
        if !exp_ok || !post_is_strict_iso_z(exp_s) {
            reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid or missing policy expiration", path, req_id); return;
        }
        let exp_ts, ts_ok = crypto_hash::parse_iso_or_amz_date(exp_s);
        if !ts_ok {
            reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid policy expiration date format", path, req_id); return;
        }
        if kboot_ddd::now_sec() > exp_ts {
            reply_s3_err(resp, 403, "AccessDenied", "Invalid according to Policy: Policy expired.", path, req_id); return;
        }
        let conds = json::member(pdoc, "conditions");
        if !conds || !is_json_arr(conds) || !conds.first {
            reply_s3_err(resp, 400, "InvalidPolicyDocument", "Policy must contain a non-empty conditions array", path, req_id); return;
        }

        var bucket_covered = false;
        var cnode = conds.first;
        while cnode {
            if is_json_obj(cnode) {
                var kv = cnode.first;
                if !kv { reply_s3_err(resp, 400, "InvalidPolicyDocument", "Empty condition object", path, req_id); return; }
                var fk: u8[>..] = [];
                for ch in kv.key { fk.push(kboot_http::ascii_lower(ch)); }
                let want, wok = json::as_string(kv);
                if !wok { reply_s3_err(resp, 400, "InvalidPolicyDocument", "Condition value must be a string", path, req_id); return; }
                if fk[..] == "bucket" {
                    if bucket != want { reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed: bucket", path, req_id); return; }
                    bucket_covered = true;
                } else {
                    let fi = post_find_field(fields[..], fk[..]);
                    if fi < 0 { reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed: missing form field", path, req_id); return; }
                    let actual: const u8[:] = if fk[..] == "key" { eff_key[..] } else { body[fields[fi].v0..fields[fi].v1] };
                    if actual != want { reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed: exact match", path, req_id); return; }
                    fields[fi].covered = true;
                }
            } else if is_json_arr(cnode) {
                let a0 = cnode.first;
                let a1 = if a0 { a0.next } else { a0 };
                let a2 = if a1 { a1.next } else { a1 };
                let a3 = if a2 { a2.next } else { a2 };
                let op_s, op_ok = json::as_string(a0);
                if !op_ok || !a1 || !a2 || a3 {
                    reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid condition array arity", path, req_id); return;
                }
                if kboot_http::eq_fold(op_s, "content-length-range") {
                    var min_l: i64 = 0; var max_l: i64 = 0;
                    if !post_json_int_or_str(a1, min_l) || !post_json_int_or_str(a2, max_l) || min_l < 0 || max_l < min_l {
                        reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid content-length-range arguments", path, req_id); return;
                    }
                    if file_len < min_l {
                        reply_s3_err(resp, 400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size", path, req_id); return;
                    }
                    if file_len > max_l {
                        reply_s3_err(resp, 400, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size", path, req_id); return;
                    }
                } else if kboot_http::eq_fold(op_s, "eq") || kboot_http::eq_fold(op_s, "starts-with") {
                    let fraw, fok = json::as_string(a1);
                    let want, wok = json::as_string(a2);
                    if !fok || !wok || fraw.len < 2 || fraw[0] != '$' {
                        reply_s3_err(resp, 400, "InvalidPolicyDocument", "Invalid eq/starts-with condition", path, req_id); return;
                    }
                    var fk: u8[>..] = [];
                    for ch in fraw[1..] { fk.push(kboot_http::ascii_lower(ch)); }
                    let is_sw = kboot_http::eq_fold(op_s, "starts-with");
                    if fk[..] == "bucket" {
                        let m = if is_sw { starts_with(bucket, want) } else { bucket == want };
                        if !m { reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed: bucket", path, req_id); return; }
                        bucket_covered = true;
                    } else {
                        let fi = post_find_field(fields[..], fk[..]);
                        if fi < 0 {
                            if is_sw && want.len == 0 { cnode .= cnode.next; continue; }
                            reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed: missing form field", path, req_id); return;
                        }
                        let actual: const u8[:] = if fk[..] == "key" { eff_key[..] } else { body[fields[fi].v0..fields[fi].v1] };
                        let m = if is_sw { starts_with(actual, want) } else { actual == want };
                        if !m { reply_s3_err(resp, 403, "AccessDenied", "Policy condition failed", path, req_id); return; }
                        fields[fi].covered = true;
                    }
                } else {
                    reply_s3_err(resp, 400, "InvalidPolicyDocument", "Unsupported policy condition operator", path, req_id); return;
                }
            } else {
                reply_s3_err(resp, 400, "InvalidPolicyDocument", "Condition must be object or array", path, req_id); return;
            }
            cnode .= cnode.next;
        }
        if !bucket_covered {
            reply_s3_err(resp, 403, "AccessDenied", "Invalid according to Policy: Policy Condition failed: bucket", path, req_id); return;
        }
        for fi in fields.len {
            let fnm = fields[fi].name[..];
            if fnm == "awsaccesskeyid" || fnm == "policy" || fnm == "signature" || fnm == "submit" || starts_with(fnm, "x-ignore-") {
                continue;
            }
            if !fields[fi].covered {
                reply_s3_err(resp, 403, "AccessDenied", "Invalid according to Policy: Extra input fields", path, req_id); return;
            }
        }
    } else {
        // Unauthenticated POST: requires public-read-write bucket ACL
        var bcfg_u = bucket_service::BucketConfig { .. };
        let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg_u);
        if bcfg_u.acl[..] != "public-read-write" || b.pab.ignore_public_acls {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id); return;
        }
    }

    // 3. Build object metadata, SSE options, and commit object
    var um: u8[>..] = [];
    um.push('{');
    var um_cnt: i64 = 0;
    for fi in fields.len {
        let fnm = fields[fi].name[..];
        let fval = body[fields[fi].v0..fields[fi].v1];
        if fnm.len > 11 && starts_with(fnm, "x-amz-meta-") {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, fnm[11..]); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        } else if fnm == "cache-control" {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, "__hdr_cache_control"); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        } else if fnm == "expires" {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, "__hdr_expires"); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        } else if fnm == "content-disposition" {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, "__hdr_content_disposition"); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        } else if fnm == "content-encoding" {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, "__hdr_content_encoding"); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        } else if fnm == "content-language" {
            if um_cnt > 0 { um.push(','); }
            json::format_string(um, "__hdr_content_language"); um.push(':'); json::format_string(um, fval); um_cnt += 1;
        }
    }
    um.push('}');

    var ct_val: u8[..127] = "application/octet-stream";
    let ct_idx = post_find_field(fields[..], "content-type");
    if ct_idx >= 0 && fields[ct_idx].v1 > fields[ct_idx].v0 {
        ct_val = kboot_ddd::clip(body[fields[ct_idx].v0..fields[ct_idx].v1], 127);
    } else if file_part_ct.len > 0 {
        ct_val = kboot_ddd::clip(file_part_ct[..], 127);
    }

    // SSE from POST form fields (or bucket default encryption)
    var ssec_k: u8[>..] = []; var ssec_m: u8[>..] = [];
    let c_alg_i = post_find_field(fields[..], "x-amz-server-side-encryption-customer-algorithm");
    let c_key_i = post_find_field(fields[..], "x-amz-server-side-encryption-customer-key");
    let c_md5_i = post_find_field(fields[..], "x-amz-server-side-encryption-customer-key-md5");
    var has_ssec = false;
    if c_alg_i >= 0 || c_key_i >= 0 || c_md5_i >= 0 {
        let ca: const u8[:] = if c_alg_i >= 0 { trim(body[fields[c_alg_i].v0..fields[c_alg_i].v1]) } else { "" };
        let ck: const u8[:] = if c_key_i >= 0 { trim(body[fields[c_key_i].v0..fields[c_key_i].v1]) } else { "" };
        let cm: const u8[:] = if c_md5_i >= 0 { trim(body[fields[c_md5_i].v0..fields[c_md5_i].v1]) } else { "" };
        let perr = sse_cipher::parse_ssec_headers(ca, ck, cm, ssec_k, ssec_m);
        if kboot_ddd::is_err(perr) { reply_domain_err(resp, perr, path, req_id); return; }
        has_ssec = true;
    }
    let sse_i = post_find_field(fields[..], "x-amz-server-side-encryption");
    let kms_i = post_find_field(fields[..], "x-amz-server-side-encryption-aws-kms-key-id");
    var sse_m_buf: u8[..15] = if has_ssec { "SSE-C" }
        else if sse_i >= 0 { kboot_ddd::clip(trim(body[fields[sse_i].v0..fields[sse_i].v1]), 15) }
        else { "" };
    var kms_kid_buf: u8[..127] = if kms_i >= 0 { kboot_ddd::clip(trim(body[fields[kms_i].v0..fields[kms_i].v1]), 127) } else { "" };
    if sse_m_buf.len == 0 {
        var bcfg_s = bucket_service::BucketConfig { .. };
        let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg_s);
        if bcfg_s.sse_algo.len > 0 {
            sse_m_buf = bcfg_s.sse_algo;
            if kms_kid_buf.len == 0 && bcfg_s.kms_key_id.len > 0 { kms_kid_buf = bcfg_s.kms_key_id; }
        }
    }

    var popts = object_service::PutObjectOpts {
        content_type: ct_val,
        user_meta_json: kboot_ddd::clip(um[..], 2047),
        sse_mode: sse_m_buf,
        ssec_raw_key: kboot_ddd::clip(ssec_k[..], 32),
        ssec_key_md5: kboot_ddd::clip(ssec_m[..], 32),
        kms_key_id: kms_kid_buf,
        ..
    };
    var out_obj = object_ctx::ObjectAggregate { .. };
    let err = object_service::cmd_put_object(db, ctx.pool, ctx.crypto, bucket, eff_key[..], body[file_v0..file_v1], popts, corr, out_obj);
    if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id); return; }

    let tag_i = post_find_field(fields[..], "tagging");
    if tag_i >= 0 && fields[tag_i].v1 > fields[tag_i].v0 {
        var ptags: bucket_service::TagKV[>..] = [];
        if s3_xml::parse_tagging_xml(body[fields[tag_i].v0..fields[tag_i].v1], ptags) && ptags.len > 0 {
            let terr = object_service::cmd_put_object_tags(db, bucket, eff_key[..], out_obj.version_id[..], ptags[..]);
            if kboot_ddd::is_err(terr) { reply_domain_err(resp, terr, path, req_id); return; }
        }
    }

    var qet: u8[>..] = []; format(qet, "\"", out_obj.etag[..], "\"");
    kboot_http::resp_set_header(resp, "x-amz-request-id", req_id);
    kboot_http::resp_set_header(resp, "ETag", qet[..]);
    if out_obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", out_obj.version_id[..]); }
    emit_sse_response_headers(resp, out_obj.sse_mode[..], out_obj.sse_key_id[..], out_obj.ssec_key_md5[..]);

    let redir_i = post_find_field(fields[..], "success_action_redirect");
    if redir_i >= 0 && fields[redir_i].v1 > fields[redir_i].v0 {
        var loc: u8[>..] = [];
        format(loc, body[fields[redir_i].v0..fields[redir_i].v1], "?bucket=", bucket, "&key=");
        s3_xml::url_encode_s3(eff_key[..], loc);
        format(loc, "&etag=%22", out_obj.etag[..], "%22");
        kboot_http::resp_set_header(resp, "Location", loc[..]);
        kboot_http::resp_empty(resp, 303);
        return;
    }
    let sas_i = post_find_field(fields[..], "success_action_status");
    if sas_i >= 0 {
        let sas = trim(body[fields[sas_i].v0..fields[sas_i].v1]);
        if sas == "201" {
            var xml: u8[>..] = [];
            format(xml, s3_xml::XML_HDR, "<PostResponse><Location>/", bucket, "/", eff_key[..], "</Location><Bucket>");
            s3_xml::xml_escape(bucket, xml);
            xml.append("</Bucket><Key>"); s3_xml::xml_escape(eff_key[..], xml);
            xml.append("</Key><ETag>&quot;"); s3_xml::xml_escape(out_obj.etag[..], xml);
            xml.append("&quot;</ETag></PostResponse>");
            reply_xml(resp, 201, req_id, xml[..]);
            return;
        }
        if sas == "200" {
            kboot_http::resp_empty(resp, 200);
            return;
        }
    }
    kboot_http::resp_empty(resp, 204);
}

// ---------------------------------------------------------------------------
// Embedded Zero-Dependency Web Console (`/kfs/console`)
// ---------------------------------------------------------------------------

fn render_console_html(db: const kboot_orm::Db&, pool: const shard_store::DrivePool&,
                       stats: const ServerStats&, out: u8[>..]&) {
    var buckets: bucket_ctx::BucketAggregate[>..] = [];
    let _ = bucket_service::qry_list_buckets(db, buckets);
    var total_bytes: i64 = 0;
    var total_objs: i64 = 0;
    for i in buckets.len { total_bytes += buckets[i].used_bytes; total_objs += buckets[i].object_count; }
    let hdrv = shard_store::pool_healthy_drive_count(pool);

    out.clear();
    out.append("<!doctype html><html><head><meta charset='utf-8'><title>KFS Console</title>");
    out.append("<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem}h1{color:#38bdf8}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin:1.5rem 0}.card{background:#1e293b;padding:1rem;border-radius:.75rem;border:1px solid #334155}.v{font-size:1.6rem;font-weight:700;color:#f8fafc}table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:.5rem;overflow:hidden}th,td{padding:.7rem 1rem;border-bottom:1px solid #334155;text-align:left}th{background:#0b1220;color:#94a3b8}</style></head><body>");
    out.append("<h1>KFS — Pure-K S3 Object Storage Console</h1>");
    format(out,
        "<div class='grid'>",
        "<div class='card'><div>Erasure Geometry</div><div class='v'>RS(", pool.erasure.data_shards, "+", pool.erasure.parity_shards, ")</div></div>",
        "<div class='card'><div>Healthy Drives</div><div class='v'>", hdrv, " / ", pool.drive_count, "</div></div>",
        "<div class='card'><div>Buckets / Objects</div><div class='v'>", buckets.len, " / ", total_objs, "</div></div>",
        "<div class='card'><div>Stored Bytes / Repaired</div><div class='v'>", total_bytes, " B / ", stats.shards_repaired, "</div></div>",
        "</div><h2>Buckets</h2><table><tr><th>Name</th><th>Region</th><th>Versioning</th><th>Object Lock</th><th>Objects</th><th>Used Bytes</th><th>Quota</th></tr>"
    );
    for i in buckets.len {
        let b = buckets[i];
        out.append("<tr><td>"); s3_xml::xml_escape(b.name[..], out);
        out.append("</td><td>"); s3_xml::xml_escape(b.region[..], out);
        out.append("</td><td>"); s3_xml::xml_escape(b.versioning[..], out);
        out.append("</td><td>"); out.append(if b.object_lock_enabled { "Enabled" } else { "Off" });
        format(out, "</td><td>", b.object_count, "</td><td>", b.used_bytes, "</td><td>", b.hard_quota_bytes, "</td></tr>");
    }
    out.append("</table></body></html>");
}

// ---------------------------------------------------------------------------
// Admin API Dispatcher (`/kfs/admin/v1/*`)
// ---------------------------------------------------------------------------

fn parse_header_tags(raw: const u8[:], out: bucket_service::TagKV[>..]&) {
    if raw.len == 0 { return; }
    var pos: i64 = 0;
    while pos < raw.len {
        let amp = find(raw[pos..], "&");
        let end = if amp < 0 { raw.len } else { pos + amp };
        let part = raw[pos..end];
        if part.len > 0 {
            let eq = find(part, "=");
            var k: u8[>..] = []; var v: u8[>..] = [];
            if eq >= 0 {
                kboot_http::url_decode(part[..eq], k, true);
                kboot_http::url_decode(part[eq + 1..], v, true);
            } else {
                kboot_http::url_decode(part, k, true);
            }
            out.push(bucket_service::TagKV {
                key: kboot_ddd::clip(k[..], 129),
                value: kboot_ddd::clip(v[..], 257),
            });
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
}

fn handle_admin(ctx: ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::Request&,
                resp: kboot_http::Response&, principal: const iam_ctx::AuthPrincipal&,
                req_id: const u8[:], stats: ServerStats&) {
    if !principal.is_root && principal.role[..] != "admin" {
        kboot_http::resp_json(resp, 403, "{\"error\":\"AccessDenied\",\"message\":\"admin privileges required\"}");
        return;
    }
    let path = req.path[..];
    let method = req.method[..];
    kboot_http::resp_set_header(resp, "x-amz-request-id", req_id);

    if method == "GET" && path == "/kfs/admin/v1/status" {
        var j: u8[>..] = [];
        admin_service::render_cluster_status_json(db, ctx.pool, j);
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/kfs/admin/v1/heal" {
        var sum = admin_service::HealSummary { .. };
        let err = admin_service::cmd_heal_all(db, ctx.pool, sum);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 500, "{\"error\":\"heal_failed\"}");
            return;
        }
        stats.bitrot_detected += sum.bitrot_shards_found;
        stats.shards_repaired += sum.shards_repaired;
        var j: u8[>..] = [];
        format(j, "{\"objects_scanned\":", sum.objects_scanned,
            ",\"objects_degraded\":", sum.objects_degraded,
            ",\"bitrot_shards_found\":", sum.bitrot_shards_found,
            ",\"missing_shards_found\":", sum.missing_shards_found,
            ",\"shards_repaired\":", sum.shards_repaired,
            ",\"unrecoverable_objects\":", sum.unrecoverable_objects, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/kfs/admin/v1/lifecycle/run" {
        var day_s: i64 = 86400;
        var qd: u8[>..] = [];
        if query_str(req, "day_secs", qd) {
            let v, ok = parse_int(qd[..], 10);
            if ok && v > 0 { day_s = v; }
        }
        let corr = kboot_ddd::correlation_new("admin", principal.access_key[..], "lifecycle");
        var sum = admin_service::LifecycleSummary { .. };
        let _ = admin_service::cmd_run_lifecycle_sweep(db, ctx.pool, kboot_ddd::now_ms(), day_s, corr, sum);
        var j: u8[>..] = [];
        format(j, "{\"buckets_scanned\":", sum.buckets_scanned,
            ",\"objects_expired\":", sum.objects_expired,
            ",\"noncurrent_purged\":", sum.noncurrent_purged,
            ",\"mpus_aborted\":", sum.mpus_aborted,
            ",\"worm_skipped\":", sum.worm_skipped, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/kfs/admin/v1/users" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return; }
        let ak, ok1 = json::as_string(json::member(doc, "access_key"));
        let sk, ok2 = json::as_string(json::member(doc, "secret_key"));
        let role, _ = json::as_string(json::member(doc, "role"));
        let pol, _ = json::as_string(json::member(doc, "policy_json"));
        if !ok1 || !ok2 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_credentials\"}"); return; }
        let err = admin_service::cmd_create_iam_user(db, ak, sk, role, pol);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 400, "{\"error\":\"user_create_failed\"}");
            return;
        }
        kboot_http::resp_json(resp, 201, "{\"status\":\"created\"}");
        return;
    }
    if method == "GET" && path == "/kfs/admin/v1/users" {
        var users: iam_ctx::IamUserAggregate[>..] = [];
        let _ = admin_service::qry_list_iam_users(db, users);
        var j: u8[>..] = [];
        j.append("{\"users\":[");
        for i in users.len {
            if i > 0 { j.push(','); }
            j.append("{\"access_key\":"); json::format_string(j, users[i].access_key[..]);
            j.append(",\"role\":"); json::format_string(j, users[i].role[..]);
            j.append(",\"enabled\":"); j.append(if users[i].enabled { "true" } else { "false" });
            j.push('}');
        }
        j.append("]}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "DELETE" && starts_with(path, "/kfs/admin/v1/users/") {
        let ak = path[20..];
        let _ = admin_service::cmd_delete_iam_user(db, ak);
        kboot_http::resp_json(resp, 200, "{\"status\":\"deleted\"}");
        return;
    }
    if method == "PUT" && path == "/kfs/admin/v1/quota" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return; }
        let bname, ok1 = json::as_string(json::member(doc, "bucket"));
        let qbytes, ok2 = json::as_i64(json::member(doc, "hard_quota_bytes"));
        if !ok1 || !ok2 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_fields\"}"); return; }
        let corr = kboot_ddd::correlation_new("admin", principal.access_key[..], bname);
        let err = bucket_service::cmd_put_bucket_quota(db, bname, qbytes, corr);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 400, "{\"error\":\"quota_update_failed\"}");
            return;
        }
        var j: u8[>..] = [];
        format(j, "{\"bucket\":\"", bname, "\",\"hard_quota_bytes\":", qbytes, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/kfs/admin/v1/keys/rotate" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return; }
        let old_k, ok1 = json::as_string(json::member(doc, "old_key"));
        let old_id, ok2 = json::as_string(json::member(doc, "old_key_id"));
        let new_k, ok3 = json::as_string(json::member(doc, "new_key"));
        let new_id, ok4 = json::as_string(json::member(doc, "new_key_id"));
        if !(ok1 && ok2 && ok3 && ok4) { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_key_fields\"}"); return; }
        var sum = admin_service::KeyRotationSummary { .. };
        let err = admin_service::cmd_rotate_sse_key(db, ctx.pool, old_k, old_id, new_k, new_id, sum);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 400, "{\"error\":\"rotation_failed\"}");
            return;
        }
        // Atomically activate new key in live server context with zero-downtime fallback
        ctx.crypto.prev_master_key = ctx.crypto.master_key;
        ctx.crypto.prev_key_id = ctx.crypto.key_id;
        ctx.crypto.master_key = kboot_ddd::clip(new_k, 127);
        ctx.crypto.key_id = kboot_ddd::clip(new_id, 31);
        var j: u8[>..] = [];
        format(j, "{\"objects_scanned\":", sum.objects_scanned,
            ",\"objects_rotated\":", sum.objects_rotated,
            ",\"objects_failed\":", sum.objects_failed, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/kfs/admin/v1/snapshot" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return; }
        let dst, ok1 = json::as_string(json::member(doc, "path"));
        if !ok1 || dst.len == 0 || dst.len > 127 || find(dst, "/") >= 0 || find(dst, "\\") >= 0 || find(dst, "..") >= 0 {
            kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_snapshot_filename\"}");
            return;
        }
        // Restrict HTTP snapshot targets to `<data_dir>/snapshots/<safe_filename>` (prevents arbitrary file overwrite)
        let dbp = ctx.db_path[..];
        var last_sl: i64 = -1;
        for i in dbp.len { if dbp[i] == '/' { last_sl = i; } }
        var snap_dir: u8[>..] = [];
        if last_sl > 0 { format(snap_dir, dbp[..last_sl], "/snapshots"); } else { snap_dir.append("./snapshots"); }
        let _ = net_tls::mkdir_p(snap_dir[..]);
        var safe_dst: u8[>..] = [];
        format(safe_dst, snap_dir[..], "/", dst);
        let err = net_tls::sqlite_snapshot(ctx.db_path[..], safe_dst[..]);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 500, "{\"error\":\"snapshot_failed\"}");
            return;
        }
        var out_j: u8[>..] = [];
        out_j.append("{\"status\":\"snapshot_saved\",\"path\":");
        json::format_string(out_j, safe_dst[..]);
        out_j.push('}');
        kboot_http::resp_json(resp, 200, out_j[..]);
        return;
    }
    let ectx = make_ectx(ctx);
    if protocol_router::handle_admin_enterprise(ectx, db, req, resp) {
        return;
    }
    kboot_http::resp_json(resp, 404, "{\"error\":\"admin_route_not_found\"}");
}

// ---------------------------------------------------------------------------
// Main S3 + Health + Console + Admin HTTP Request Dispatcher
// ---------------------------------------------------------------------------

fn dispatch(ctx: ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::Request&,
            resp: kboot_http::Response&, stats: ServerStats&) {
    var dummy_raft = raft_service::RaftNodeState { .. };
    var dummy_stream = StreamGetSpec { .. };
    dispatch_ex(ctx, db, dummy_raft, req, resp, stats, dummy_stream);
}

fn dispatch_ex(ctx: ServerCtx&, db: const kboot_orm::Db&, raft_state: raft_service::RaftNodeState&,
               req: const kboot_http::Request&, resp: kboot_http::Response&,
               stats: ServerStats&, stream_out: StreamGetSpec&) {
    dispatch_inner(ctx, db, raft_state, req, resp, stats, stream_out);
    if req.method[..] != "OPTIONS" && trim(kboot_http::req_header(req, "Origin")).len > 0 {
        var vhost_bkt: u8[>..] = [];
        let is_vhost = extract_vhost_bucket(kboot_http::req_header(req, "Host"), ctx.domain[..], vhost_bkt);
        let p = req.path[..];
        let tr = if p.len > 0 && p[0] == '/' { p[1..] } else { p };
        var bkt_c: u8[..63] = "";
        if is_vhost {
            bkt_c = kboot_ddd::clip(vhost_bkt[..], 63);
        } else {
            let sl = find(tr, "/");
            bkt_c = kboot_ddd::clip(if sl >= 0 { tr[..sl] } else { tr }, 63);
        }
        attach_cors_headers_for_bucket(db, bkt_c[..], req, resp);
    }
}

fn dispatch_inner(ctx: ServerCtx&, db: const kboot_orm::Db&, raft_state: raft_service::RaftNodeState&,
                  req: const kboot_http::Request&, resp: kboot_http::Response&,
                  stats: ServerStats&, stream_out: StreamGetSpec&) {
    stream_out = StreamGetSpec { .. };
    stats.requests_total += 1;
    var req_id: u8[>..] = [];
    kboot_ddd::fast_trace_id("kfs", req_id);
    let path = req.path[..];
    let method = req.method[..];

    // 0. Unauthenticated CORS Preflight (OPTIONS /{bucket}[/{key}])
    if method == "OPTIONS" && !starts_with(path, "/kfs/") && !starts_with(path, "/dav") {
        var vh_o: u8[>..] = [];
        let is_vh_o = extract_vhost_bucket(kboot_http::req_header(req, "Host"), ctx.domain[..], vh_o);
        let tr_o = if path.len > 0 && path[0] == '/' { path[1..] } else { path };
        var bkt_o: u8[..63] = "";
        if is_vh_o { bkt_o = kboot_ddd::clip(vh_o[..], 63); }
        else {
            let sl_o = find(tr_o, "/");
            bkt_o = kboot_ddd::clip(if sl_o >= 0 { tr_o[..sl_o] } else { tr_o }, 63);
        }
        let origin = trim(kboot_http::req_header(req, "Origin"));
        let acrm = trim(kboot_http::req_header(req, "Access-Control-Request-Method"));
        let acrh = trim(kboot_http::req_header(req, "Access-Control-Request-Headers"));
        if origin.len == 0 || acrm.len == 0 {
            reply_s3_err(resp, 400, "BadRequest", "Insufficient information. Origin and Access-Control-Request-Method headers needed.", path, req_id[..]);
            return;
        }
        var b_o = bucket_ctx::BucketAggregate { .. };
        let bf_o, _ = bucket_service::qry_get_bucket(db, bkt_o[..], b_o);
        var ao: u8[>..] = []; var am: u8[>..] = []; var ah: u8[>..] = [];
        var eh: u8[>..] = []; var ma: u8[>..] = [];
        if bf_o && b_o.cors_json.len > 0 && eval_cors_xml(b_o.cors_json[..], origin, acrm, acrh, ao, am, ah, eh, ma) {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_set_header(resp, "Access-Control-Allow-Origin", ao[..]);
            kboot_http::resp_set_header(resp, "Access-Control-Allow-Methods", am[..]);
            if ah.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Allow-Headers", ah[..]); }
            if eh.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Expose-Headers", eh[..]); }
            if ma.len > 0 { kboot_http::resp_set_header(resp, "Access-Control-Max-Age", ma[..]); }
            kboot_http::resp_set_header(resp, "Vary", "Origin, Access-Control-Request-Headers, Access-Control-Request-Method");
            kboot_http::resp_empty(resp, 200);
            return;
        }
        reply_s3_err(resp, 403, "AccessForbidden", "CORSResponse: This CORS request is not allowed.", path, req_id[..]);
        return;
    }

    // 1. Health & Readiness probes (unauthenticated per Kubernetes / MinIO / RustFS convention)
    if method == "GET" && (path == "/healthz" || path == "/minio/health/live" || path == "/minio/health/ready" || path == "/minio/health/cluster") {
        let hdrv = shard_store::pool_healthy_drive_count(ctx.pool);
        let ok_quorum = hdrv >= ctx.pool.erasure.data_shards;
        let code: i32 = if ok_quorum { 200 } else { 503 };
        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        kboot_http::resp_text(resp, code, if ok_quorum { "ok\n" } else { "degraded\n" });
        return;
    }

    // 2. Prometheus Metrics
    if method == "GET" && (path == "/minio/v2/metrics/cluster" || path == "/metrics") {
        var prom: u8[>..] = [];
        admin_service::render_prometheus_metrics(db, ctx.pool, stats.requests_total, stats.bitrot_detected, stats.shards_repaired, prom);
        resp.status = 200;
        resp.content_type = "text/plain; version=0.0.4; charset=utf-8";
        resp.handled = true;
        resp.body.clear();
        resp.body.append(prom[..]);
        return;
    }

    // 3. Embedded Web Console (requires admin authentication to prevent unauthenticated bucket/quota disclosure)
    if method == "GET" && (path == "/kfs/console" || path == "/kfs/console/") {
        let con_auth = s3_auth::authenticate_request(db, req, ctx.root_access_key[..], ctx.root_secret_key[..], kboot_ddd::now_sec());
        if !con_auth.ok || !con_auth.principal.authenticated || (!con_auth.principal.is_root && con_auth.principal.role[..] != "admin") {
            kboot_http::resp_set_header(resp, "WWW-Authenticate", "Bearer realm=\"KFS Console\"");
            kboot_http::resp_text(resp, 403, "Forbidden: admin authentication required for KFS Console\n");
            return;
        }
        var html: u8[>..] = [];
        render_console_html(db, ctx.pool, stats, html);
        kboot_http::resp_html(resp, 200, html[..]);
        return;
    }

    // 3b. Inter-Node Cluster RPC, Raft Consensus RPC, OpenStack Keystone/Swift, and AWS STS
    let ectx_pre = make_ectx(ctx);
    if protocol_router::handle_cluster_rpc(ectx_pre, db, req, resp) { return; }
    if protocol_router::handle_raft_rpc(ectx_pre, db, raft_state, req, resp) { return; }
    if protocol_router::handle_keystone_and_swift(ectx_pre, db, req, resp) { return; }
    if protocol_router::handle_sts(ectx_pre, db, req, resp, req_id[..]) { return; }

    // 3c. WebDAV Gateway (supports HTTP Basic Auth or SigV4)
    if path == "/dav" || starts_with(path, "/dav/") {
        let dav_auth = s3_auth::authenticate_request(db, req, ctx.root_access_key[..], ctx.root_secret_key[..], kboot_ddd::now_sec());
        let _ = protocol_router::handle_webdav(ectx_pre, db, req, resp, dav_auth.principal);
        return;
    }

    // 4. Authenticate Request (SigV4 Header, SigV4 Presigned URL, STS Token, Admin Bearer, or Anonymous)
    let auth = s3_auth::authenticate_request(db, req, ctx.root_access_key[..], ctx.root_secret_key[..], kboot_ddd::now_sec());
    if !auth.ok {
        reply_s3_err(resp, 403, auth.err_code[..], auth.err_msg[..], path, req_id[..]);
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], auth.principal, method, path, "s3:Authenticate", 403);
        return;
    }
    let principal = auth.principal;

    // 4a. Tenant Token-Bucket QPS Rate Limiter (returns S3 503 SlowDown)
    if ctx.max_qps > 0 && !starts_with(path, "/kfs/admin/v1/") {
        let rl_actor = if principal.authenticated { principal.access_key[..] } else { "anonymous" };
        if !check_tenant_rate_limit(rl_actor, ctx.max_qps) {
            reply_s3_err(resp, 503, "SlowDown", "Please reduce your request rate.", path, req_id[..]);
            return;
        }
    }

    // 4b. S3 Tables (Apache Iceberg REST Catalog) & S3 Vectors API
    if protocol_router::handle_iceberg(db, req, resp, principal) { return; }
    if protocol_router::handle_vectors(db, req, resp, principal) { return; }

    // 5. Admin API routes
    if starts_with(path, "/kfs/admin/v1/") {
        handle_admin(ctx, db, req, resp, principal, req_id[..], stats);
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "kfs:Admin", resp.status);
        return;
    }

    let corr = kboot_ddd::correlation_new("s3", if principal.authenticated { principal.access_key[..] } else { "anonymous" }, "kfs");

    // 6. Virtual-Host Style resolution (`Host: <bucket>.<domain>`) & Service-level GET / (ListBuckets)
    var vhost_bkt: u8[>..] = [];
    let is_vhost = extract_vhost_bucket(kboot_http::req_header(req, "Host"), ctx.domain[..], vhost_bkt);

    if !is_vhost && (path == "/" || path.len == 0) {
        if method == "GET" {
            if !principal.authenticated || !check_s3_authz(db, principal, "s3:ListAllMyBuckets", "", "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", "/", req_id[..]);
                s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:ListAllMyBuckets", 403);
                return;
            }
            var buckets: bucket_ctx::BucketAggregate[>..] = [];
            let err = bucket_service::qry_list_buckets(db, buckets);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, "/", req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_list_buckets_xml(principal.access_key[..], buckets[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:ListAllMyBuckets", 200);
            return;
        }
        reply_s3_err(resp, 405, "MethodNotAllowed", "Method Not Allowed", path, req_id[..]);
        return;
    }

    // 7. Split path into `bucket` and `key` (supports both Path-Style and Virtual-Host Style!)
    let trimmed = if path.len > 0 && path[0] == '/' { path[1..] } else { path };
    var bucket_buf: u8[..63] = "";
    var key_buf: u8[..511] = "";
    if is_vhost {
        bucket_buf = kboot_ddd::clip(vhost_bkt[..], 63);
        key_buf = kboot_ddd::clip(trimmed, 511);
    } else {
        let sl = find(trimmed, "/");
        bucket_buf = kboot_ddd::clip(if sl >= 0 { trimmed[..sl] } else { trimmed }, 63);
        key_buf = kboot_ddd::clip(if sl >= 0 { trimmed[sl + 1..] } else { "" }, 511);
    }
    let bucket = bucket_buf[..];
    let key = key_buf[..];

    // 7a. Enforce x-amz-expected-bucket-owner header (403 AccessDenied on owner mismatch)
    let exp_owner = trim(kboot_http::req_header(req, "x-amz-expected-bucket-owner"));
    if exp_owner.len > 0 && bucket.len > 0 {
        var b_eo = bucket_ctx::BucketAggregate { .. };
        let b_eo_f, _ = bucket_service::qry_get_bucket(db, bucket, b_eo);
        if b_eo_f && b_eo.owner_id[..] != exp_owner {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            return;
        }
    }

    // 7b. Raft HA Follower-to-Leader Transparent Forwarding for S3 Mutations
    // Enforce full S3 authentication + IAM/bucket-policy authorization on the Follower BEFORE forwarding!
    if raft_state.enabled && raft_state.role != raft_ctx::ROLE_LEADER && (method == "PUT" || method == "DELETE") {
        let fwd_action: const u8[:] = if key.len == 0 {
            if method == "PUT" { "s3:CreateBucket" } else { "s3:DeleteBucket" }
        } else {
            if method == "PUT" { "s3:PutObject" } else { "s3:DeleteObject" }
        };
        if !principal.authenticated || !check_s3_authz(db, principal, fwd_action, bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, fwd_action, 403);
            return;
        }
        var fwd_path: u8[>..] = [];
        format(fwd_path, "/", bucket);
        if key.len > 0 { format(fwd_path, "/", key); }
        if forward_write_to_leader(ctx, raft_state.leader_endpoint[..], method, fwd_path[..], req.query[..], req, resp) {
            return;
        }
        reply_s3_err(resp, 503, "ServiceUnavailable", "Raft cluster leader election in progress; retry shortly", path, req_id[..]);
        return;
    }

    // =========================================================================
    // A. BUCKET-LEVEL OPERATIONS (`key.len == 0`)
    // =========================================================================
    if key.len == 0 {
        // Subresources: ?notification and ?replication (enforce IAM & bucket-policy authorization)
        if has_query_flag(req, "notification") || has_query_flag(req, "replication") {
            let sub_act: const u8[:] = if has_query_flag(req, "notification") {
                if method == "GET" { "s3:GetBucketNotification" } else { "s3:PutBucketNotification" }
            } else {
                if method == "GET" { "s3:GetReplicationConfiguration" }
                else if method == "DELETE" { "s3:DeleteReplicationConfiguration" }
                else { "s3:PutReplicationConfiguration" }
            };
            if !check_s3_authz(db, principal, sub_act, bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
                return;
            }
            if protocol_router::handle_bucket_enterprise_sub(db, req, resp, bucket, req_id[..]) {
                return;
            }
        }
        // Subresource: ?versioning
        if has_query_flag(req, "versioning") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketVersioning", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, e = bucket_service::qry_get_bucket(db, bucket, b);
                if kboot_ddd::is_err(e) || !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var xml: u8[>..] = [];
                s3_xml::format_versioning_xml(b.versioning[..], xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketVersioning", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var st: u8[>..] = [];
                if !s3_xml::xml_tag_value(req.body[..], "Status", st) {
                    reply_s3_err(resp, 400, "MalformedXML", "Missing <Status> in VersioningConfiguration", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_versioning(db, bucket, trim(st[..]), corr);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
        }

        // Subresource: ?location
        if has_query_flag(req, "location") && method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetBucketLocation", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var b = bucket_ctx::BucketAggregate { .. };
            let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
            if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_location_xml(b.region[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // Subresource: ?tagging
        if has_query_flag(req, "tagging") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketTagging", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b_t = bucket_ctx::BucketAggregate { .. };
                let bf_t, _ = bucket_service::qry_get_bucket(db, bucket, b_t);
                if !bf_t { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var tags: bucket_service::TagKV[>..] = [];
                let err = bucket_service::qry_get_bucket_tags(db, bucket, tags);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                if tags.len == 0 {
                    reply_s3_err(resp, 404, "NoSuchTagSet", "The TagSet does not exist", path, req_id[..]); return;
                }
                var xml: u8[>..] = [];
                s3_xml::format_tagging_xml(tags[..], xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketTagging", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var tags: bucket_service::TagKV[>..] = [];
                if !s3_xml::parse_tagging_xml(req.body[..], tags) {
                    reply_s3_err(resp, 400, "MalformedXML", "Invalid Tagging XML", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_tags(db, bucket, tags[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:PutBucketTagging", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var empty_tags: bucket_service::TagKV[>..] = [];
                let err = bucket_service::cmd_put_bucket_tags(db, bucket, empty_tags[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?policy
        if has_query_flag(req, "policy") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketPolicy", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                if b.policy_json.len == 0 {
                    reply_s3_err(resp, 404, "NoSuchBucketPolicy", "The bucket policy does not exist", path, req_id[..]); return;
                }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_json(resp, 200, b.policy_json[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketPolicy", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
                let pdoc, jerr = json::parse(req.body[..], nodes, jbuf);
                if jerr.len > 0 || !pdoc || !iam_ctx::policy_doc_valid(req.body[..]) { reply_s3_err(resp, 400, "MalformedPolicy", "Policy document is malformed or uses Allow with NotPrincipal", path, req_id[..]); return; }
                let err = bucket_service::cmd_put_bucket_policy(db, bucket, req.body[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:DeleteBucketPolicy", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_policy(db, bucket, "");
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?acl (Bucket Canned ACLs)
        if has_query_flag(req, "acl") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketAcl", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var xml: u8[>..] = [];
                format(xml, s3_xml::XML_HDR, "<AccessControlPolicy xmlns=\"", s3_xml::S3_NS, "\"><Owner><ID>",
                    b.owner_id[..], "</ID><DisplayName>", b.owner_id[..],
                    "</DisplayName></Owner><AccessControlList><Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"CanonicalUser\"><ID>",
                    b.owner_id[..], "</ID><DisplayName>", b.owner_id[..],
                    "</DisplayName></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>");
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketAcl", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                let acl_h = trim(kboot_http::req_header(req, "x-amz-acl"));
                var eff_acl: u8[..31] = if acl_h.len > 0 { kboot_ddd::clip(acl_h, 31) } else { "private" };
                if acl_h.len == 0 && req.body.len > 0 {
                    if find(req.body[..], "AllUsers") >= 0 {
                        eff_acl = if find(req.body[..], "WRITE") >= 0 { "public-read-write" } else { "public-read" };
                    } else if find(req.body[..], "AuthenticatedUsers") >= 0 {
                        eff_acl = "authenticated-read";
                    }
                }
                let is_pub_acl = eff_acl[..] == "public-read" || eff_acl[..] == "public-read-write" || eff_acl[..] == "authenticated-read";
                if is_pub_acl && b.pab.block_public_acls {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied: PublicAccessBlock blocks public ACLs", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_acl(db, bucket, eff_acl[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
        }

        // Subresource: ?policyStatus
        if has_query_flag(req, "policyStatus") && method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetBucketPolicyStatus", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var b = bucket_ctx::BucketAggregate { .. };
            let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
            if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
            var bcfg = bucket_service::BucketConfig { .. };
            let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg);
            let acl_pub = !b.pab.ignore_public_acls &&
                (bcfg.acl[..] == "public-read" || bcfg.acl[..] == "public-read-write" || bcfg.acl[..] == "authenticated-read");
            let pol_pub = !b.pab.restrict_public_buckets && b.policy_json.len > 0 &&
                iam_ctx::policy_grants_public_access(b.policy_json[..]);
            var xml: u8[>..] = [];
            s3_xml::format_policy_status_xml(acl_pub || pol_pub, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // Subresource: ?encryption (Bucket Default Server-Side Encryption)
        if has_query_flag(req, "encryption") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetEncryptionConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var bcfg = bucket_service::BucketConfig { .. };
                let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg);
                if bcfg.sse_algo.len == 0 {
                    reply_s3_err(resp, 404, "ServerSideEncryptionConfigurationNotFoundError", "The server side encryption configuration was not found", path, req_id[..]); return;
                }
                var xml: u8[>..] = [];
                s3_xml::format_bucket_encryption_xml(bcfg.sse_algo[..], bcfg.kms_key_id[..], xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutEncryptionConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var algo: u8[>..] = [];
                var kid: u8[>..] = [];
                if !s3_xml::xml_tag_value(req.body[..], "SSEAlgorithm", algo) {
                    reply_s3_err(resp, 400, "MalformedXML", "Missing SSEAlgorithm in ServerSideEncryptionConfiguration", path, req_id[..]); return;
                }
                let a = trim(algo[..]);
                let has_kid = s3_xml::xml_tag_value(req.body[..], "KMSMasterKeyID", kid) && trim(kid[..]).len > 0;
                if a != "AES256" && a != "aws:kms" {
                    reply_s3_err(resp, 400, "MalformedXML", "Invalid SSEAlgorithm; must be AES256 or aws:kms", path, req_id[..]); return;
                }
                if a == "AES256" && has_kid {
                    reply_s3_err(resp, 400, "InvalidArgument", "KMSMasterKeyID is only valid with aws:kms SSEAlgorithm", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_encryption(db, bucket, a, if has_kid { trim(kid[..]) } else { "" });
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:PutEncryptionConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_delete_bucket_encryption(db, bucket);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?cors
        if has_query_flag(req, "cors") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketCORS", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                if b.cors_json.len == 0 {
                    reply_s3_err(resp, 404, "NoSuchCORSConfiguration", "The CORS configuration does not exist", path, req_id[..]); return;
                }
                reply_xml(resp, 200, req_id[..], b.cors_json[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketCORS", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                if !validate_cors_xml(req.body[..]) {
                    reply_s3_err(resp, 400, "MalformedXML", "Invalid CORSConfiguration XML", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_cors(db, bucket, req.body[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:PutBucketCORS", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_bucket_cors(db, bucket, "");
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?logging
        if has_query_flag(req, "logging") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketLogging", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var bcfg = bucket_service::BucketConfig { .. };
                let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg);
                if bcfg.logging_xml.len > 0 {
                    reply_xml(resp, 200, req_id[..], bcfg.logging_xml[..]);
                } else {
                    var xml: u8[>..] = [];
                    format(xml, s3_xml::XML_HDR, "<BucketLoggingStatus xmlns=\"", s3_xml::S3_NS, "\"/>");
                    reply_xml(resp, 200, req_id[..], xml[..]);
                }
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketLogging", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var tb: u8[>..] = [];
                if s3_xml::xml_tag_value(req.body[..], "TargetBucket", tb) && trim(tb[..]).len > 0 {
                    var tb_agg = bucket_ctx::BucketAggregate { .. };
                    let tf, _ = bucket_service::qry_get_bucket(db, trim(tb[..]), tb_agg);
                    if !tf {
                        reply_s3_err(resp, 400, "InvalidTargetBucketForLogging", "The target bucket for logging does not exist", path, req_id[..]); return;
                    }
                }
                let err = bucket_service::cmd_put_bucket_logging(db, bucket, req.body[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
        }

        // Subresource: ?publicAccessBlock
        if has_query_flag(req, "publicAccessBlock") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketPublicAccessBlock", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                var bcfg = bucket_service::BucketConfig { .. };
                let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg);
                if !bcfg.pab_set {
                    reply_s3_err(resp, 404, "NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found", path, req_id[..]); return;
                }
                var xml: u8[>..] = [];
                s3_xml::format_pab_xml(b.pab, xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketPublicAccessBlock", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var pab = bucket_ctx::PublicAccessBlock { .. };
                let _ = s3_xml::parse_pab_xml(req.body[..], pab);
                let err = bucket_service::cmd_put_bucket_pab(db, bucket, pab);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                let _ = bucket_service::cmd_set_bucket_pab_flag(db, bucket, true);
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:PutBucketPublicAccessBlock", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                let empty_pab = bucket_ctx::PublicAccessBlock { .. };
                let err = bucket_service::cmd_put_bucket_pab(db, bucket, empty_pab);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                let _ = bucket_service::cmd_set_bucket_pab_flag(db, bucket, false);
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?object-lock
        if has_query_flag(req, "object-lock") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketObjectLockConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
                if !b.object_lock_enabled {
                    reply_s3_err(resp, 404, "ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist", path, req_id[..]); return;
                }
                var xml: u8[>..] = [];
                s3_xml::format_object_lock_xml(b, xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutBucketObjectLockConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var ole: u8[>..] = [];
                if !s3_xml::xml_tag_value(req.body[..], "ObjectLockEnabled", ole) || trim(ole[..]) != "Enabled" {
                    reply_s3_err(resp, 400, "MalformedXML", "ObjectLockEnabled must be 'Enabled'", path, req_id[..]); return;
                }
                var mode: u8[>..] = [];
                var days_s: u8[>..] = [];
                var years_s: u8[>..] = [];
                let has_mode = s3_xml::xml_tag_value(req.body[..], "Mode", mode);
                let has_days = s3_xml::xml_tag_value(req.body[..], "Days", days_s);
                let has_years = s3_xml::xml_tag_value(req.body[..], "Years", years_s);
                let has_rule = find(req.body[..], "<Rule>") >= 0 || find(req.body[..], "<DefaultRetention>") >= 0;
                if has_days && has_years {
                    reply_s3_err(resp, 400, "MalformedXML", "Cannot specify both Days and Years in DefaultRetention", path, req_id[..]); return;
                }
                var days: i64 = 0;
                if has_rule || has_mode || has_days || has_years {
                    let tm = trim(mode[..]);
                    if tm != "GOVERNANCE" && tm != "COMPLIANCE" {
                        reply_s3_err(resp, 400, "MalformedXML", "DefaultRetention Mode must be GOVERNANCE or COMPLIANCE", path, req_id[..]); return;
                    }
                    if has_days {
                        let v, ok = parse_int(trim(days_s[..]), 10);
                        if !ok || v <= 0 {
                            reply_s3_err(resp, 400, "InvalidRetentionPeriod", "Default retention period must be a positive integer value", path, req_id[..]); return;
                        }
                        days = v;
                    } else if has_years {
                        let v, ok = parse_int(trim(years_s[..]), 10);
                        if !ok || v <= 0 {
                            reply_s3_err(resp, 400, "InvalidRetentionPeriod", "Default retention period must be a positive integer value", path, req_id[..]); return;
                        }
                        days = v * 365;
                    } else {
                        reply_s3_err(resp, 400, "MalformedXML", "DefaultRetention requires Days or Years", path, req_id[..]); return;
                    }
                }
                let err = bucket_service::cmd_put_bucket_object_lock(db, bucket, trim(mode[..]), days);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
        }

        // Subresource: ?lifecycle
        if has_query_flag(req, "lifecycle") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetLifecycleConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var rules: bucket_ctx::LifecycleRule[>..] = [];
                let err = bucket_service::qry_list_lifecycle_rules(db, bucket, rules);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                if rules.len == 0 {
                    reply_s3_err(resp, 404, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist", path, req_id[..]); return;
                }
                var xml: u8[>..] = [];
                s3_xml::format_lifecycle_xml(rules[..], xml);
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            if method == "PUT" {
                if !check_s3_authz(db, principal, "s3:PutLifecycleConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var rules: bucket_ctx::LifecycleRule[>..] = [];
                if !s3_xml::parse_lifecycle_xml(req.body[..], rules) {
                    reply_s3_err(resp, 400, "MalformedXML", "Invalid LifecycleConfiguration XML", path, req_id[..]); return;
                }
                let err = bucket_service::cmd_put_lifecycle_rules(db, bucket, rules[..]);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 200);
                return;
            }
            if method == "DELETE" {
                if !check_s3_authz(db, principal, "s3:PutLifecycleConfiguration", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var empty_r: bucket_ctx::LifecycleRule[>..] = [];
                let _ = bucket_service::cmd_put_lifecycle_rules(db, bucket, empty_r[..]);
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }

        // Subresource: ?uploads (ListMultipartUploads)
        if has_query_flag(req, "uploads") && method == "GET" {
            if !check_s3_authz(db, principal, "s3:ListBucketMultipartUploads", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var pfx: u8[>..] = [];
            let _ = query_str(req, "prefix", pfx);
            var ups: multipart_ctx::MultipartUploadAggregate[>..] = [];
            let err = multipart_service::qry_list_uploads(db, bucket, pfx[..], ups);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_list_uploads_xml(bucket, ups[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // Subresource: ?delete (POST /{bucket}?delete — Conditional Bulk DeleteObjects)
        if has_query_flag(req, "delete") && method == "POST" {
            // Enforce Content-MD5 or verified x-amz-checksum-* (RustFS parity!)
            let cmd5 = trim(kboot_http::req_header(req, "Content-MD5"));
            let csha = trim(kboot_http::req_header(req, "x-amz-checksum-sha256"));
            let ccrc = trim(kboot_http::req_header(req, "x-amz-checksum-crc32c"));
            let ccrc32 = trim(kboot_http::req_header(req, "x-amz-checksum-crc32"));
            let ccrc64 = trim(kboot_http::req_header(req, "x-amz-checksum-crc64nvme"));
            if cmd5.len == 0 && csha.len == 0 && ccrc.len == 0 && ccrc32.len == 0 && ccrc64.len == 0 {
                reply_s3_err(resp, 400, "MissingContentMD5", "Missing required header for this request: Content-MD5", path, req_id[..]);
                return;
            }
            if cmd5.len > 0 {
                var calc: u8[>..] = [];
                crypto_hash::md5_b64(req.body[..], calc);
                if !kboot_auth::ct_eq(cmd5, calc[..]) {
                    reply_s3_err(resp, 400, "BadDigest", "Content-MD5 mismatch on DeleteObjects", path, req_id[..]);
                    return;
                }
            }
            if csha.len > 0 {
                var calc_s: u8[>..] = [];
                crypto_hash::sha256_b64(req.body[..], calc_s);
                if !kboot_auth::ct_eq(csha, calc_s[..]) {
                    reply_s3_err(resp, 400, "BadDigest", "x-amz-checksum-sha256 mismatch on DeleteObjects", path, req_id[..]);
                    return;
                }
            }
            if ccrc.len > 0 {
                var calc_c: u8[>..] = [];
                crypto_hash::crc32c_b64(req.body[..], calc_c);
                if !kboot_auth::ct_eq(ccrc, calc_c[..]) {
                    reply_s3_err(resp, 400, "BadDigest", "x-amz-checksum-crc32c mismatch on DeleteObjects", path, req_id[..]);
                    return;
                }
            }
            if ccrc32.len > 0 {
                var calc_32: u8[>..] = [];
                crypto_hash::crc32_b64(req.body[..], calc_32);
                if !kboot_auth::ct_eq(ccrc32, calc_32[..]) {
                    reply_s3_err(resp, 400, "BadDigest", "x-amz-checksum-crc32 mismatch on DeleteObjects", path, req_id[..]);
                    return;
                }
            }
            if ccrc64.len > 0 {
                var calc_64: u8[>..] = [];
                crypto_hash::crc64nvme_b64(req.body[..], calc_64);
                if !kboot_auth::ct_eq(ccrc64, calc_64[..]) {
                    reply_s3_err(resp, 400, "BadDigest", "x-amz-checksum-crc64nvme mismatch on DeleteObjects", path, req_id[..]);
                    return;
                }
            }
            var quiet = false;
            var items: object_service::BulkDeleteReqItem[>..] = [];
            if !s3_xml::parse_delete_objects_xml(req.body[..], quiet, items) {
                reply_s3_err(resp, 400, "MalformedXML", "Invalid DeleteObjects XML body", path, req_id[..]);
                return;
            }
            let bypass = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-bypass-governance-retention")), "true");
            // Enforce per-item IAM/Bucket-Policy authorization (prevents explicit Deny bypass on specific prefixes!)
            var results: object_service::BulkDeleteRespItem[>..] = [];
            var allowed_items: object_service::BulkDeleteReqItem[>..] = [];
            var all_bypass_ok = true;
            for i in items.len {
                let k = items[i].key[..];
                if !check_s3_authz(db, principal, "s3:DeleteObject", bucket, k) {
                    results.push(object_service::BulkDeleteRespItem {
                        key: items[i].key,
                        version_id: items[i].version_id,
                        ok: false,
                        err_code: "AccessDenied",
                        err_msg: "Access Denied",
                        ..
                    });
                } else {
                    if bypass && !check_s3_authz(db, principal, "s3:BypassGovernanceRetention", bucket, k) {
                        all_bypass_ok = false;
                    }
                    allowed_items.push(items[i]);
                }
            }
            if allowed_items.len > 0 {
                var ok_res: object_service::BulkDeleteRespItem[>..] = [];
                let err = object_service::cmd_delete_objects_bulk(db, ctx.pool, bucket, allowed_items[..], bypass, all_bypass_ok, corr, ok_res);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                for i in ok_res.len { results.push(ok_res[i]); }
            }
            var xml: u8[>..] = [];
            s3_xml::format_delete_result_xml(results[..], quiet, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:DeleteObjects", 200);
            return;
        }

        // Subresource: ?versions (ListObjectVersions)
        if has_query_flag(req, "versions") && method == "GET" {
            if !check_s3_authz(db, principal, "s3:ListBucketVersions", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var pfx: u8[>..] = []; let _ = query_str(req, "prefix", pfx);
            var del: u8[>..] = []; let _ = query_str(req, "delimiter", del);
            var km: u8[>..] = []; let _ = query_str(req, "key-marker", km);
            var vm: u8[>..] = []; let _ = query_str(req, "version-id-marker", vm);
            var enc_t: u8[>..] = []; let has_enc = query_str(req, "encoding-type", enc_t) && enc_t.len > 0;
            if has_enc && enc_t[..] != "url" {
                reply_s3_err(resp, 400, "InvalidArgument", "Invalid Encoding Method specified in Request", path, req_id[..]); return;
            }
            var mk_s: u8[>..] = []; var max_k: i64 = 1000;
            if query_str(req, "max-keys", mk_s) {
                let v, ok = parse_int(mk_s[..], 10);
                if !ok || v < 0 || v > 2147483647 {
                    reply_s3_err(resp, 400, "InvalidArgument", "Argument max-keys must be an integer between 0 and 2147483647", path, req_id[..]); return;
                }
                max_k = v;
            }
            var b_own = bucket_ctx::BucketAggregate { .. };
            let _, _ = bucket_service::qry_get_bucket(db, bucket, b_own);
            var vres = object_service::ListVersionsResult { .. };
            let err = object_service::qry_list_object_versions_ex(db, bucket, pfx[..], del[..], km[..], vm[..], max_k, vres);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_list_versions_xml_ex(bucket, pfx[..], del[..], km[..], vm[..], max_k, has_enc, b_own.owner_id[..], vres, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // CreateBucket (PUT /{bucket})
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:CreateBucket", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var reg: u8[>..] = [];
            let has_loc = s3_xml::xml_tag_value(req.body[..], "LocationConstraint", reg) && trim(reg[..]).len > 0;
            if !has_loc {
                reg.clear();
                reg.append(ctx.region[..]);
            }
            let olock = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-bucket-object-lock-enabled")), "true");
            var existing_b = bucket_ctx::BucketAggregate { .. };
            let ex_found, _ = bucket_service::qry_get_bucket(db, bucket, existing_b);
            if ex_found {
                if existing_b.owner_id[..] == principal.access_key[..] {
                    // AWS S3 us-east-1 semantics: recreating own bucket without a non-default LocationConstraint returns 200 OK without modifying it.
                    if !has_loc || trim(reg[..]) == "us-east-1" {
                        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                        kboot_http::resp_set_header(resp, "Location", path);
                        kboot_http::resp_empty(resp, 200);
                        return;
                    }
                    reply_s3_err(resp, 409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.", path, req_id[..]);
                    return;
                }
                reply_s3_err(resp, 409, "BucketAlreadyExists", "The requested bucket name is not available.", path, req_id[..]);
                return;
            }
            var created = bucket_ctx::BucketAggregate { .. };
            let err = bucket_service::cmd_create_bucket(db, bucket, trim(reg[..]), principal.access_key[..], olock, corr, created);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            let init_acl = trim(kboot_http::req_header(req, "x-amz-acl"));
            if init_acl.len > 0 {
                let _ = bucket_service::cmd_put_bucket_acl(db, bucket, init_acl);
            }
            if raft_state.enabled && raft_state.role == raft_ctx::ROLE_LEADER {
                var rpl: u8[>..] = [];
                rpl.append("{\"name\":"); json::format_string(rpl, bucket);
                rpl.append(",\"region\":"); json::format_string(rpl, trim(reg[..]));
                rpl.append(",\"owner\":"); json::format_string(rpl, principal.access_key[..]);
                rpl.append(",\"object_lock\":"); rpl.append(if olock { "true" } else { "false" });
                rpl.push('}');
                let _ = raft_service::raft_propose(db, raft_state, ctx.cluster_secret[..], "CREATE_BUCKET", rpl[..]);
            }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_set_header(resp, "Location", path);
            kboot_http::resp_empty(resp, 200);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:CreateBucket", 200);
            return;
        }

        // HeadBucket (HEAD /{bucket})
        if method == "HEAD" {
            if !check_s3_authz(db, principal, "s3:ListBucket", bucket, "") {
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_empty(resp, 403);
                return;
            }
            var b = bucket_ctx::BucketAggregate { .. };
            let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            if !f { kboot_http::resp_empty(resp, 404); return; }
            kboot_http::resp_set_header(resp, "x-amz-bucket-region", b.region[..]);
            kboot_http::resp_empty(resp, 200);
            return;
        }

        // DeleteBucket (DELETE /{bucket})
        if method == "DELETE" {
            if !check_s3_authz(db, principal, "s3:DeleteBucket", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            // AWS S3 / RustFS parity: when bucket has 0 objects, abort any lingering active multipart uploads
            // (reclaiming staging shards -> activeMpus = 0) before invoking cmd_delete_bucket.
            var live_objs: i64 = 0;
            let so, eo = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kfs_objects WHERE bucket = ?");
            if !kboot_ddd::is_err(eo) {
                let _ = kboot_orm::sqlite_bind_text(so, 1, bucket);
                if kboot_orm::sqlite_step(so) == kboot_orm::SQLITE_ROW { live_objs = kboot_orm::sqlite_col_int(so, 0); }
                kboot_orm::sqlite_finalize(so);
            }
            if live_objs == 0 {
                var mpus: multipart_ctx::MultipartUploadAggregate[>..] = [];
                if !kboot_ddd::is_err(multipart_service::qry_list_uploads(db, bucket, "", mpus)) {
                    for mi in mpus.len {
                        let _ = multipart_service::cmd_abort_upload(db, ctx.pool, bucket, mpus[mi].key[..], mpus[mi].upload_id[..], corr);
                    }
                }
            }
            let err = bucket_service::cmd_delete_bucket(db, bucket, corr);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            if raft_state.enabled && raft_state.role == raft_ctx::ROLE_LEADER {
                var rpl: u8[>..] = [];
                rpl.append("{\"name\":"); json::format_string(rpl, bucket); rpl.push('}');
                let _ = raft_service::raft_propose(db, raft_state, ctx.cluster_secret[..], "DELETE_BUCKET", rpl[..]);
            }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 204);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:DeleteBucket", 204);
            return;
        }

        // ListObjects v1 & v2 (GET /{bucket})
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:ListBucket", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var lt: u8[>..] = []; let is_v2 = query_str(req, "list-type", lt) && lt[..] == "2";
            var pfx: u8[>..] = []; let _ = query_str(req, "prefix", pfx);
            var del: u8[>..] = []; let _ = query_str(req, "delimiter", del);
            var au_s: u8[>..] = [];
            if query_str(req, "allow-unordered", au_s) && kboot_http::eq_fold(trim(au_s[..]), "true") && del.len > 0 {
                reply_s3_err(resp, 400, "InvalidArgument", "allow-unordered cannot be used with delimiter", path, req_id[..]); return;
            }
            var enc_t: u8[>..] = []; let has_enc = query_str(req, "encoding-type", enc_t) && enc_t.len > 0;
            if has_enc && enc_t[..] != "url" {
                reply_s3_err(resp, 400, "InvalidArgument", "Invalid Encoding Method specified in Request", path, req_id[..]); return;
            }
            var fo_s: u8[>..] = [];
            let fetch_owner = query_str(req, "fetch-owner", fo_s) && kboot_http::eq_fold(trim(fo_s[..]), "true");
            var sa_param: u8[>..] = [];
            var has_sa = false;
            var ct: u8[>..] = [];
            var has_ct = false;
            var cursor: u8[>..] = [];
            if is_v2 {
                has_ct = query_str(req, "continuation-token", ct);
                has_sa = query_str(req, "start-after", sa_param);
                if has_ct && ct.len > 0 { cursor.append(ct[..]); }
                else if has_sa && sa_param.len > 0 { cursor.append(sa_param[..]); }
            } else {
                let _ = query_str(req, "marker", sa_param);
                cursor.append(sa_param[..]);
            }
            var mk_s: u8[>..] = []; var max_k: i64 = 1000;
            if query_str(req, "max-keys", mk_s) {
                let v, ok = parse_int(mk_s[..], 10);
                if !ok || v < 0 || v > 2147483647 {
                    reply_s3_err(resp, 400, "InvalidArgument", "Argument max-keys must be an integer between 0 and 2147483647", path, req_id[..]); return;
                }
                max_k = v;
            }
            var b_own = bucket_ctx::BucketAggregate { .. };
            let _, _ = bucket_service::qry_get_bucket(db, bucket, b_own);

            var res = object_service::ListObjectsResult { .. };
            let err = object_service::qry_list_objects(db, bucket, pfx[..], del[..], cursor[..], max_k, res);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            if is_v2 {
                s3_xml::format_list_objects_v2_xml_ex(bucket, pfx[..], del[..], max_k, sa_param[..], has_sa, ct[..], has_ct, fetch_owner, has_enc, b_own.owner_id[..], res, xml);
            } else {
                s3_xml::format_list_objects_v1_xml_ex(bucket, pfx[..], del[..], sa_param[..], max_k, has_enc, b_own.owner_id[..], res, xml);
            }
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // Browser-Based POST Object (`POST /{bucket}` multipart/form-data)
        if method == "POST" {
            handle_post_object(ctx, db, req, resp, bucket, corr, req_id[..]);
            return;
        }

        reply_s3_err(resp, 405, "MethodNotAllowed", "Method Not Allowed", path, req_id[..]);
        return;
    }

    // =========================================================================
    // B. OBJECT-LEVEL OPERATIONS (`key.len > 0`)
    // =========================================================================
    var q_vid: u8[>..] = []; let _ = query_str(req, "versionId", q_vid);
    var q_uid: u8[>..] = []; let has_uid = query_str(req, "uploadId", q_uid) && q_uid.len > 0;

    // 1. Multipart Upload: CreateMultipartUpload (POST /{bucket}/{key}?uploads)
    if has_query_flag(req, "uploads") && method == "POST" {
        if !check_s3_authz(db, principal, "s3:PutObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
        }
        var um: u8[>..] = []; extract_user_meta_json_ex(req, true, um);
        let ct = kboot_http::req_header(req, "Content-Type");
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
        let sse_hdr = trim(kboot_http::req_header(req, "x-amz-server-side-encryption"));
        var kms_kid_m: u8[..127] = kboot_ddd::clip(trim(kboot_http::req_header(req, "x-amz-server-side-encryption-aws-kms-key-id")), 127);
        var sse_vmsg: u8[>..] = [];
        if !validate_write_sse_headers(sc, sse_hdr, kms_kid_m[..], sse_vmsg) {
            reply_s3_err(resp, 400, "InvalidArgument", sse_vmsg[..], path, req_id[..]); return;
        }
        var sse_m_buf: u8[..15] = if sc == 1 { "SSE-C" }
            else if sse_hdr == "aws:kms" { "aws:kms" }
            else if sse_hdr == "AES256" { "AES256" }
            else { "" };
        if sse_m_buf.len == 0 {
            var bcfg_m = bucket_service::BucketConfig { .. };
            let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg_m);
            if bcfg_m.sse_algo.len > 0 {
                sse_m_buf = bcfg_m.sse_algo;
                if kms_kid_m.len == 0 && bcfg_m.kms_key_id.len > 0 { kms_kid_m = bcfg_m.kms_key_id; }
            } else if ctx.crypto.default_sse_s3 {
                sse_m_buf = "AES256";
            } else {
                sse_m_buf = "NONE";
            }
        }
        let eff_kid_m: const u8[:] = if sse_m_buf[..] == "aws:kms" {
                if kms_kid_m.len > 0 { kms_kid_m[..] } else { ctx.crypto.kms_key_name[..] }
            } else if sse_m_buf[..] == "AES256" { ctx.crypto.key_id[..] }
            else { "" };
        var up = multipart_ctx::MultipartUploadAggregate { .. };
        let err = multipart_service::cmd_create_upload(db, bucket, key, ct, um[..], sse_m_buf[..], eff_kid_m, ssec_md5[..], corr, up);
        if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
        // Persist MPU ChecksumAlgorithm and Object Lock headers in kfs_mpu_ext
        let ck_alg_raw = trim(kboot_http::req_header(req, "x-amz-checksum-algorithm"));
        var mext = multipart_service::MpuExt { .. };
        if ck_alg_raw.len > 0 {
            if kboot_http::eq_fold(ck_alg_raw, "SHA256") { mext.checksum_algo = "SHA256"; }
            else if kboot_http::eq_fold(ck_alg_raw, "CRC64NVME") { mext.checksum_algo = "CRC64NVME"; }
            else if kboot_http::eq_fold(ck_alg_raw, "CRC32") { mext.checksum_algo = "CRC32"; }
            else if kboot_http::eq_fold(ck_alg_raw, "CRC32C") { mext.checksum_algo = "CRC32C"; }
        }
        let m_rmode = trim(kboot_http::req_header(req, "x-amz-object-lock-mode"));
        let m_runtil_h = trim(kboot_http::req_header(req, "x-amz-object-lock-retain-until-date"));
        if m_rmode.len > 0 { mext.retention_mode = kboot_ddd::clip(m_rmode, 15); }
        if m_runtil_h.len > 0 {
            let mts, mok = crypto_hash::parse_iso_or_amz_date(m_runtil_h);
            if !mok { reply_s3_err(resp, 400, "InvalidArgument", "Invalid x-amz-object-lock-retain-until-date", path, req_id[..]); return; }
            mext.retain_until_sec = mts;
        }
        mext.legal_hold = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-object-lock-legal-hold")), "ON");
        if mext.checksum_algo.len > 0 || mext.retention_mode.len > 0 || mext.legal_hold {
            multipart_service::cmd_save_mpu_ext(db, up.upload_id[..], mext);
        }
        if mext.checksum_algo.len > 0 {
            kboot_http::resp_set_header(resp, "x-amz-checksum-algorithm", mext.checksum_algo[..]);
        }
        emit_sse_response_headers(resp, up.sse_mode[..], up.sse_key_id[..], up.ssec_key_md5[..]);
        var xml: u8[>..] = [];
        s3_xml::format_initiate_mpu_xml(bucket, key, up.upload_id[..], xml);
        reply_xml(resp, 200, req_id[..], xml[..]);
        return;
    }

    // 2. Multipart Upload operations with `?uploadId=...`
    if has_uid {
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:PutObject", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var pn_s: u8[>..] = [];
            if !query_str(req, "partNumber", pn_s) {
                reply_s3_err(resp, 400, "InvalidArgument", "Missing partNumber", path, req_id[..]); return;
            }
            let pnum, pok = parse_int(pn_s[..], 10);
            if !pok { reply_s3_err(resp, 400, "InvalidArgument", "Invalid partNumber", path, req_id[..]); return; }
            var dst_ssec_k: u8[>..] = []; var dst_ssec_m: u8[>..] = []; var dst_ssec_e = kboot_ddd::ok_err();
            let dsc = extract_ssec(req, dst_ssec_k, dst_ssec_m, dst_ssec_e);
            if dsc < 0 { reply_domain_err(resp, dst_ssec_e, path, req_id[..]); return; }
            var up_info = multipart_ctx::MultipartUploadAggregate { .. };
            let _ , _ = multipart_service::qry_get_upload(db, bucket, key, q_uid[..], up_info);
            var etag: u8[>..] = [];
            let copy_src = trim(kboot_http::req_header(req, "x-amz-copy-source"));
            if copy_src.len > 0 {
                var sb: u8[>..] = []; var sk: u8[>..] = []; var sv: u8[>..] = [];
                if !parse_copy_source(copy_src, sb, sk, sv) {
                    reply_s3_err(resp, 400, "InvalidArgument", "Malformed x-amz-copy-source", path, req_id[..]); return;
                }
                if !check_s3_authz(db, principal, "s3:GetObject", sb[..], sk[..]) {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied to copy source", path, req_id[..]); return;
                }
                var src_ssec_k: u8[>..] = []; var src_ssec_m: u8[>..] = []; var src_ssec_e = kboot_ddd::ok_err();
                let ssc = extract_copy_src_ssec(req, src_ssec_k, src_ssec_m, src_ssec_e);
                if ssc < 0 { reply_domain_err(resp, src_ssec_e, path, req_id[..]); return; }
                let crange = kboot_http::req_header(req, "x-amz-copy-source-range");
                let err = multipart_service::cmd_upload_part_copy_ex(db, ctx.pool, ctx.crypto, bucket, key, q_uid[..], pnum, sb[..], sk[..], sv[..], crange, src_ssec_k[..], src_ssec_m[..], dst_ssec_k[..], dst_ssec_m[..], etag);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                emit_sse_response_headers(resp, up_info.sse_mode[..], up_info.sse_key_id[..], up_info.ssec_key_md5[..]);
                var xml: u8[>..] = [];
                var ts: u8[>..] = []; crypto_hash::format_iso8601(kboot_ddd::now_sec(), ts);
                format(xml, s3_xml::XML_HDR, "<CopyPartResult xmlns=\"", s3_xml::S3_NS, "\"><LastModified>", ts[..], "</LastModified><ETag>&quot;", etag[..], "&quot;</ETag></CopyPartResult>");
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            var up_mext = multipart_service::MpuExt { .. };
            multipart_service::qry_get_mpu_ext(db, q_uid[..], up_mext);
            var part_ck_a: u8[>..] = []; var part_ck_v: u8[>..] = [];
            if !compute_and_verify_checksum(req, req.body[..], up_mext.checksum_algo[..], part_ck_a, part_ck_v) {
                reply_s3_err(resp, 400, "BadDigest", "Part checksum mismatch", path, req_id[..]); return;
            }
            let cmd5 = kboot_http::req_header(req, "Content-MD5");
            let err = multipart_service::cmd_upload_part_ex(db, ctx.pool, ctx.crypto, bucket, key, q_uid[..], pnum, req.body[..], cmd5, dst_ssec_k[..], dst_ssec_m[..], etag);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            if part_ck_a.len > 0 {
                multipart_service::cmd_save_part_checksum(db, q_uid[..], pnum, part_ck_a[..], part_ck_v[..]);
                emit_checksum_header(resp, part_ck_a[..], part_ck_v[..]);
            }
            var qet: u8[>..] = []; format(qet, "\"", etag[..], "\"");
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_set_header(resp, "ETag", qet[..]);
            emit_sse_response_headers(resp, up_info.sse_mode[..], up_info.sse_key_id[..], up_info.ssec_key_md5[..]);
            kboot_http::resp_empty(resp, 200);
            return;
        }
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:ListMultipartUploadParts", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var parts: multipart_ctx::MultipartPart[>..] = [];
            let err = multipart_service::qry_list_parts(db, bucket, key, q_uid[..], parts);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_list_parts_xml(bucket, key, q_uid[..], parts[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "POST" {
            if !check_s3_authz(db, principal, "s3:PutObject", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var specs: multipart_ctx::CompletedPartSpec[>..] = [];
            if !s3_xml::parse_complete_mpu_xml(req.body[..], specs) {
                reply_s3_err(resp, 400, "MalformedXML", "Invalid CompleteMultipartUpload XML", path, req_id[..]); return;
            }
            var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
            let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
            if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
            if sc == 1 {
                var up_chk = multipart_ctx::MultipartUploadAggregate { .. };
                let uf_chk, _ = multipart_service::qry_get_upload(db, bucket, key, q_uid[..], up_chk);
                if uf_chk && (up_chk.sse_mode[..] != "SSE-C" || !kboot_auth::ct_eq(ssec_md5[..], up_chk.ssec_key_md5[..])) {
                    reply_s3_err(resp, 400, "InvalidArgument", "SSE-C key provided on CompleteMultipartUpload does not match upload key", path, req_id[..]); return;
                }
            }
            var obj = object_ctx::ObjectAggregate { .. };
            var final_ck_a: u8[>..] = []; var final_ck_v: u8[>..] = [];
            let err = multipart_service::cmd_complete_upload_ex(
                db, ctx.pool, ctx.crypto, bucket, key, q_uid[..], specs[..], ssec_key[..],
                kboot_http::req_header(req, "If-None-Match"),
                kboot_http::req_header(req, "If-Match"),
                kboot_http::req_header(req, "x-amz-checksum-sha256"),
                true, corr, obj, final_ck_a, final_ck_v
            );
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var mpu_tag_raw: u8[>..] = [];
            if extract_stored_tagging(obj.user_meta_json[..], mpu_tag_raw) {
                var mpu_tags: bucket_service::TagKV[>..] = [];
                parse_header_tags(mpu_tag_raw[..], mpu_tags);
                if mpu_tags.len > 0 {
                    let _ = object_service::cmd_put_object_tags(db, bucket, key, obj.version_id[..], mpu_tags[..]);
                }
            }
            if obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", obj.version_id[..]); }
            emit_sse_response_headers(resp, obj.sse_mode[..], obj.sse_key_id[..], obj.ssec_key_md5[..]);
            emit_checksum_header(resp, final_ck_a[..], final_ck_v[..]);
            var xml: u8[>..] = [];
            s3_xml::format_complete_mpu_xml_ex(bucket, key, obj.etag[..], final_ck_a[..], final_ck_v[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "DELETE" {
            if !check_s3_authz(db, principal, "s3:AbortMultipartUpload", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            let err = multipart_service::cmd_abort_upload(db, ctx.pool, bucket, key, q_uid[..], corr);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 204);
            return;
        }
    }

    // 3. Object Subresource: ?tagging
    if has_query_flag(req, "tagging") {
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetObjectTagging", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var tags: bucket_service::TagKV[>..] = [];
            let err = object_service::qry_get_object_tags(db, bucket, key, q_vid[..], tags);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_tagging_xml(tags[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:PutObjectTagging", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var tags: bucket_service::TagKV[>..] = [];
            if !s3_xml::parse_tagging_xml(req.body[..], tags) {
                reply_s3_err(resp, 400, "MalformedXML", "Invalid Tagging XML", path, req_id[..]); return;
            }
            let err = object_service::cmd_put_object_tags(db, bucket, key, q_vid[..], tags[..]);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 200);
            return;
        }
        if method == "DELETE" {
            if !check_s3_authz(db, principal, "s3:DeleteObjectTagging", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var empty_t: bucket_service::TagKV[>..] = [];
            let err = object_service::cmd_put_object_tags(db, bucket, key, q_vid[..], empty_t[..]);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 204);
            return;
        }
    }

    // 3b. Object Subresource: ?acl (preserves object mtime / updated_at_ms!)
    if has_query_flag(req, "acl") {
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetObjectAcl", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var obj = object_ctx::ObjectAggregate { .. };
            let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
            if kboot_ddd::is_err(err) || !f { reply_domain_err(resp, err, path, req_id[..]); return; }
            var b_o = bucket_ctx::BucketAggregate { .. };
            let _, _ = bucket_service::qry_get_bucket(db, bucket, b_o);
            let own: const u8[:] = if b_o.owner_id.len > 0 { b_o.owner_id[..] } else { "kfsadmin" };
            var xml: u8[>..] = [];
            format(xml, s3_xml::XML_HDR, "<AccessControlPolicy xmlns=\"", s3_xml::S3_NS, "\"><Owner><ID>",
                own, "</ID><DisplayName>", own,
                "</DisplayName></Owner><AccessControlList><Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"CanonicalUser\"><ID>",
                own, "</ID><DisplayName>", own,
                "</DisplayName></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>");
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:PutObjectAcl", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var b_o = bucket_ctx::BucketAggregate { .. };
            let bf_o, _ = bucket_service::qry_get_bucket(db, bucket, b_o);
            if !bf_o { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
            var obj = object_ctx::ObjectAggregate { .. };
            let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
            if kboot_ddd::is_err(err) || !f { reply_domain_err(resp, err, path, req_id[..]); return; }
            let oacl = trim(kboot_http::req_header(req, "x-amz-acl"));
            let is_pub = oacl == "public-read" || oacl == "public-read-write" || oacl == "authenticated-read";
            if is_pub && b_o.pab.block_public_acls {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied: PublicAccessBlock blocks public ACLs", path, req_id[..]); return;
            }
            // Do NOT update object's updated_at_ms so LastModified/mtime is preserved per S3 spec!
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            if obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", obj.version_id[..]); }
            kboot_http::resp_empty(resp, 200);
            return;
        }
    }

    // 4. Object Subresource: ?retention (Object Lock WORM)
    if has_query_flag(req, "retention") {
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetObjectRetention", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var b_ol = bucket_ctx::BucketAggregate { .. };
            let bf_ol, _ = bucket_service::qry_get_bucket(db, bucket, b_ol);
            if !bf_ol { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
            if !b_ol.object_lock_enabled {
                reply_s3_err(resp, 400, "InvalidRequest", "Bucket is missing Object Lock Configuration", path, req_id[..]); return;
            }
            var obj = object_ctx::ObjectAggregate { .. };
            let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
            if kboot_ddd::is_err(err) || !f { reply_domain_err(resp, err, path, req_id[..]); return; }
            if obj.retention_mode.len == 0 {
                reply_s3_err(resp, 404, "NoSuchObjectLockConfiguration", "No retention set on object", path, req_id[..]); return;
            }
            var xml: u8[>..] = [];
            s3_xml::format_retention_xml(obj.retention_mode[..], obj.retain_until_sec, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:PutObjectRetention", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var mode: u8[>..] = []; var until_s: u8[>..] = [];
            if !s3_xml::xml_tag_value(req.body[..], "Mode", mode) || !s3_xml::xml_tag_value(req.body[..], "RetainUntilDate", until_s) {
                reply_s3_err(resp, 400, "MalformedXML", "Retention requires <Mode> and <RetainUntilDate>", path, req_id[..]); return;
            }
            let tm = trim(mode[..]);
            if tm != "GOVERNANCE" && tm != "COMPLIANCE" {
                reply_s3_err(resp, 400, "MalformedXML", "Retention Mode must be GOVERNANCE or COMPLIANCE", path, req_id[..]); return;
            }
            let ts, ts_ok = crypto_hash::parse_iso_or_amz_date(until_s[..]);
            if !ts_ok { reply_s3_err(resp, 400, "InvalidArgument", "Invalid RetainUntilDate format", path, req_id[..]); return; }
            let bypass = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-bypass-governance-retention")), "true");
            let can_bypass = check_s3_authz(db, principal, "s3:BypassGovernanceRetention", bucket, key);
            let err = object_service::cmd_put_object_retention(db, bucket, key, q_vid[..], trim(mode[..]), ts, bypass, can_bypass);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 200);
            return;
        }
    }

    // 5. Object Subresource: ?legal-hold (Object Lock WORM)
    if has_query_flag(req, "legal-hold") {
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetObjectLegalHold", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var b_ol = bucket_ctx::BucketAggregate { .. };
            let bf_ol, _ = bucket_service::qry_get_bucket(db, bucket, b_ol);
            if !bf_ol { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
            if !b_ol.object_lock_enabled {
                reply_s3_err(resp, 400, "InvalidRequest", "Bucket is missing Object Lock Configuration", path, req_id[..]); return;
            }
            var obj = object_ctx::ObjectAggregate { .. };
            let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
            if kboot_ddd::is_err(err) || !f { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_legal_hold_xml(obj.legal_hold, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:PutObjectLegalHold", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var st: u8[>..] = [];
            if !s3_xml::xml_tag_value(req.body[..], "Status", st) {
                reply_s3_err(resp, 400, "MalformedXML", "Missing <Status> in LegalHold", path, req_id[..]); return;
            }
            let s = trim(st[..]);
            if s != "ON" && s != "OFF" {
                reply_s3_err(resp, 400, "MalformedXML", "LegalHold Status must be ON or OFF", path, req_id[..]); return;
            }
            let err = object_service::cmd_put_object_legal_hold(db, bucket, key, q_vid[..], s == "ON");
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 200);
            return;
        }
    }

    // 5b. S3 Select (POST /{bucket}/{key}?select / ?select-type=2)
    if method == "POST" && (has_query_flag(req, "select") || has_query_flag(req, "select-type")) {
        if !check_s3_authz(db, principal, "s3:GetObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
        }
        let ectx_sel = make_ectx(ctx);
        if protocol_router::handle_s3_select(ectx_sel, db, req, resp, bucket, key, req_id[..]) {
            return;
        }
    }

    // 6. PutObject / CopyObject (PUT /{bucket}/{key})
    if method == "PUT" {
        if !check_s3_authz_req(db, principal, "s3:PutObject", bucket, key, req) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:PutObject", 403);
            return;
        }
        var um: u8[>..] = []; extract_user_meta_json(req, um);
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
        let sse_hdr = trim(kboot_http::req_header(req, "x-amz-server-side-encryption"));
        var kms_kid_buf: u8[..127] = kboot_ddd::clip(trim(kboot_http::req_header(req, "x-amz-server-side-encryption-aws-kms-key-id")), 127);
        var sse_vmsg: u8[>..] = [];
        if !validate_write_sse_headers(sc, sse_hdr, kms_kid_buf[..], sse_vmsg) {
            reply_s3_err(resp, 400, "InvalidArgument", sse_vmsg[..], path, req_id[..]); return;
        }
        var sse_m_buf: u8[..15] = if sc == 1 { "SSE-C" } else if sse_hdr == "aws:kms" { "aws:kms" } else if sse_hdr == "AES256" { "AES256" } else { "" };
        if sse_m_buf.len == 0 {
            var bcfg_p = bucket_service::BucketConfig { .. };
            let _ = bucket_service::qry_get_bucket_config(db, bucket, bcfg_p);
            if bcfg_p.sse_algo.len > 0 {
                sse_m_buf = bcfg_p.sse_algo;
                if kms_kid_buf.len == 0 && bcfg_p.kms_key_id.len > 0 {
                    kms_kid_buf = bcfg_p.kms_key_id;
                }
            }
        }
        let sse_m: const u8[:] = sse_m_buf[..];
        let kms_kid_h: const u8[:] = kms_kid_buf[..];
        let comp_h = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-kfs-compress")), "true");
        let pool_h = trim(kboot_http::req_header(req, "x-kfs-pool-id"));

        // Pre-validate x-amz-tagging header before committing object
        let hdr_tags_raw = kboot_http::req_header(req, "x-amz-tagging");
        var put_tags: bucket_service::TagKV[>..] = [];
        if hdr_tags_raw.len > 0 {
            parse_header_tags(hdr_tags_raw, put_tags);
            if put_tags.len > 10 {
                reply_s3_err(resp, 400, "InvalidTag", "Object tags cannot be greater than 10", path, req_id[..]); return;
            }
            for ti in put_tags.len {
                if !bucket_ctx::tag_kv_valid(put_tags[ti].key[..], put_tags[ti].value[..]) {
                    reply_s3_err(resp, 400, "InvalidTag", "Invalid object tag key or value", path, req_id[..]); return;
                }
                for tj in (ti + 1)..put_tags.len {
                    if put_tags[ti].key[..] == put_tags[tj].key[..] {
                        reply_s3_err(resp, 400, "InvalidTag", "Cannot provide multiple Tags with the same key", path, req_id[..]); return;
                    }
                }
            }
        }

        var rmode = trim(kboot_http::req_header(req, "x-amz-object-lock-mode"));
        var runtil: i64 = 0;
        let runtil_h = trim(kboot_http::req_header(req, "x-amz-object-lock-retain-until-date"));
        if runtil_h.len > 0 {
            let ts, ok = crypto_hash::parse_iso_or_amz_date(runtil_h);
            if !ok { reply_s3_err(resp, 400, "InvalidArgument", "Invalid x-amz-object-lock-retain-until-date", path, req_id[..]); return; }
            runtil = ts;
        }
        let lhold = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-object-lock-legal-hold")), "ON");

        var popts = object_service::PutObjectOpts {
            content_type: kboot_ddd::clip(kboot_http::req_header(req, "Content-Type"), 127),
            user_meta_json: kboot_ddd::clip(um[..], 2047),
            content_md5_b64: kboot_ddd::clip(kboot_http::req_header(req, "Content-MD5"), 63),
            checksum_crc32_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-crc32"), 31),
            checksum_crc32c_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-crc32c"), 31),
            checksum_sha256_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-sha256"), 63),
            checksum_crc64nvme_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-crc64nvme"), 31),
            if_none_match: kboot_ddd::clip(kboot_http::req_header(req, "If-None-Match"), 127),
            if_match: kboot_ddd::clip(kboot_http::req_header(req, "If-Match"), 127),
            sse_mode: kboot_ddd::clip(sse_m, 15),
            ssec_raw_key: kboot_ddd::clip(ssec_key[..], 32),
            ssec_key_md5: kboot_ddd::clip(ssec_md5[..], 32),
            kms_key_id: kboot_ddd::clip(kms_kid_h, 127),
            compress: comp_h,
            pool_id: kboot_ddd::clip(if pool_h.len > 0 { pool_h } else { "pool-0" }, 31),
            retention_mode: kboot_ddd::clip(rmode, 15),
            retain_until_sec: runtil,
            legal_hold: lhold,
            ..
        };

        let copy_src = trim(kboot_http::req_header(req, "x-amz-copy-source"));
        if copy_src.len > 0 {
            var sb: u8[>..] = []; var sk: u8[>..] = []; var sv: u8[>..] = [];
            if !parse_copy_source(copy_src, sb, sk, sv) {
                reply_s3_err(resp, 400, "InvalidArgument", "Malformed x-amz-copy-source", path, req_id[..]); return;
            }
            if !check_s3_authz(db, principal, "s3:GetObject", sb[..], sk[..]) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied to copy source", path, req_id[..]); return;
            }
            var src_ssec_k: u8[>..] = []; var src_ssec_m: u8[>..] = []; var src_ssec_e = kboot_ddd::ok_err();
            let ssc = extract_copy_src_ssec(req, src_ssec_k, src_ssec_m, src_ssec_e);
            if ssc < 0 { reply_domain_err(resp, src_ssec_e, path, req_id[..]); return; }

            var src_head = object_ctx::ObjectAggregate { .. };
            let sh_f, sh_e = object_service::qry_head_object(db, sb[..], sk[..], sv[..], src_head);
            if kboot_ddd::is_err(sh_e) || !sh_f { reply_domain_err(resp, sh_e, path, req_id[..]); return; }

            // Copy-Source Conditional Preconditions (`x-amz-copy-source-if-*`)
            let cs_im = trim(kboot_http::req_header(req, "x-amz-copy-source-if-match"));
            let cs_inm = trim(kboot_http::req_header(req, "x-amz-copy-source-if-none-match"));
            let cs_ims_ts, cs_ims_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "x-amz-copy-source-if-modified-since"));
            let cs_ius_ts, cs_ius_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "x-amz-copy-source-if-unmodified-since"));
            if cs_im.len > 0 && !object_ctx::etag_matches(cs_im, true, src_head.etag[..]) {
                reply_s3_err(resp, 412, "PreconditionFailed", "At least one of the preconditions you specified did not hold", path, req_id[..]); return;
            }
            if cs_inm.len > 0 && object_ctx::etag_matches(cs_inm, true, src_head.etag[..]) {
                reply_s3_err(resp, 412, "PreconditionFailed", "At least one of the preconditions you specified did not hold", path, req_id[..]); return;
            }
            if cs_ius_ok && cs_im.len == 0 && (src_head.meta.updated_at_ms / 1000) > cs_ius_ts {
                reply_s3_err(resp, 412, "PreconditionFailed", "At least one of the preconditions you specified did not hold", path, req_id[..]); return;
            }
            if cs_ims_ok && cs_inm.len == 0 && (src_head.meta.updated_at_ms / 1000) <= cs_ims_ts {
                reply_s3_err(resp, 412, "PreconditionFailed", "At least one of the preconditions you specified did not hold", path, req_id[..]); return;
            }

            let replace_meta = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-metadata-directive")), "REPLACE");
            let replace_tags = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-tagging-directive")), "REPLACE");
            let eff_dst_sse: const u8[:] = if sse_m.len > 0 { sse_m } else { "NONE" };
            if sb[..] == bucket && sk[..] == key && sv.len == 0 && !replace_meta && !replace_tags &&
               eff_dst_sse == src_head.sse_mode[..] &&
               (eff_dst_sse != "SSE-C" || kboot_auth::ct_eq(ssec_md5[..], src_head.ssec_key_md5[..])) {
                reply_s3_err(resp, 400, "InvalidRequest", "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.", path, req_id[..]); return;
            }
            var new_tags: bucket_service::TagKV[>..] = [];
            parse_header_tags(kboot_http::req_header(req, "x-amz-tagging"), new_tags);
            var out_obj = object_ctx::ObjectAggregate { .. };
            let err = object_service::cmd_copy_object(db, ctx.pool, ctx.crypto, sb[..], sk[..], sv[..], bucket, key, replace_meta, replace_tags, popts, src_ssec_k[..], src_ssec_m[..], new_tags[..], corr, out_obj);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            if out_obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", out_obj.version_id[..]); }
            emit_sse_response_headers(resp, out_obj.sse_mode[..], out_obj.sse_key_id[..], out_obj.ssec_key_md5[..]);
            var xml: u8[>..] = [];
            s3_xml::format_copy_object_xml(out_obj.etag[..], out_obj.meta.updated_at_ms, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:CopyObject", 200);
            return;
        }

        var put_ck_a: u8[>..] = []; var put_ck_v: u8[>..] = [];
        if !compute_and_verify_checksum(req, req.body[..], "", put_ck_a, put_ck_v) {
            reply_s3_err(resp, 400, "BadDigest", "Object checksum mismatch", path, req_id[..]); return;
        }
        var out_obj = object_ctx::ObjectAggregate { .. };
        let err = object_service::cmd_put_object(db, ctx.pool, ctx.crypto, bucket, key, req.body[..], popts, corr, out_obj);
        if kboot_ddd::is_err(err) {
            reply_domain_err(resp, err, path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:PutObject", resp.status);
            return;
        }
        if put_ck_a.len > 0 {
            object_service::cmd_save_object_checksum(db, bucket, key, out_obj.version_id[..], put_ck_a[..], put_ck_v[..]);
        }
        if put_tags.len > 0 {
            let terr = object_service::cmd_put_object_tags(db, bucket, key, out_obj.version_id[..], put_tags[..]);
            if kboot_ddd::is_err(terr) { reply_domain_err(resp, terr, path, req_id[..]); return; }
        }
        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        set_object_common_headers(resp, out_obj);
        emit_lifecycle_expiration_header(db, bucket, out_obj, resp);
        emit_checksum_header(resp, put_ck_a[..], put_ck_v[..]);
        kboot_http::resp_empty(resp, 200);
        if raft_state.enabled && raft_state.role == raft_ctx::ROLE_LEADER {
            var rpl: u8[>..] = [];
            rpl.append("{\"id\":"); json::format_string(rpl, out_obj.meta.id[..]);
            rpl.append(",\"bucket\":"); json::format_string(rpl, bucket);
            rpl.append(",\"key\":"); json::format_string(rpl, key);
            rpl.append(",\"version_id\":"); json::format_string(rpl, out_obj.version_id[..]);
            rpl.append(",\"content_id\":"); json::format_string(rpl, out_obj.content_id[..]);
            rpl.append(",\"size_bytes\":"); format(rpl, out_obj.size_bytes);
            rpl.append(",\"stored_len\":"); format(rpl, out_obj.stored_len);
            rpl.append(",\"etag\":"); json::format_string(rpl, out_obj.etag[..]);
            rpl.append(",\"sha256_hex\":"); json::format_string(rpl, out_obj.sha256_hex[..]);
            rpl.append(",\"crc32c_hex\":"); json::format_string(rpl, out_obj.crc32c_hex[..]);
            rpl.append(",\"content_type\":"); json::format_string(rpl, out_obj.content_type[..]);
            rpl.append(",\"user_meta_json\":"); json::format_string(rpl, out_obj.user_meta_json[..]);
            rpl.append(",\"sse_mode\":"); json::format_string(rpl, out_obj.sse_mode[..]);
            rpl.append(",\"sse_key_id\":"); json::format_string(rpl, out_obj.sse_key_id[..]);
            rpl.append(",\"erasure_k\":"); format(rpl, out_obj.erasure_k);
            rpl.append(",\"erasure_m\":"); format(rpl, out_obj.erasure_m);
            rpl.append(",\"shard_size\":"); format(rpl, out_obj.shard_size);
            rpl.append(",\"retention_mode\":"); json::format_string(rpl, out_obj.retention_mode[..]);
            rpl.append(",\"retain_until_sec\":"); format(rpl, out_obj.retain_until_sec);
            rpl.append(",\"legal_hold\":"); rpl.append(if out_obj.legal_hold { "true" } else { "false" });
            rpl.append(",\"seq\":"); format(rpl, out_obj.seq);
            rpl.push('}');
            let _ = raft_service::raft_propose(db, raft_state, ctx.cluster_secret[..], "PUT_OBJECT_META", rpl[..]);
        }
        enterprise_service::cmd_emit_object_event(db, bucket, key, "s3:ObjectCreated:Put", out_obj.size_bytes, out_obj.etag[..]);
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:PutObject", 200);
        return;
    }

    // 7. HeadObject (HEAD /{bucket}/{key})
    if method == "HEAD" {
        if !check_s3_authz(db, principal, "s3:GetObject", bucket, key) {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 403);
            return;
        }
        if trim(kboot_http::req_header(req, "x-amz-server-side-encryption")).len > 0 ||
           trim(kboot_http::req_header(req, "x-amz-server-side-encryption-aws-kms-key-id")).len > 0 {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 400);
            return;
        }
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 400);
            return;
        }
        var obj = object_ctx::ObjectAggregate { .. };
        let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        if kboot_ddd::is_err(err) || !f {
            if err.code[..] == "DeleteMarker" {
                kboot_http::resp_set_header(resp, "x-amz-delete-marker", "true");
            }
            kboot_http::resp_empty(resp, 404);
            return;
        }
        if obj.sse_mode[..] == "SSE-C" {
            if sc != 1 || !kboot_auth::ct_eq(ssec_md5[..], obj.ssec_key_md5[..]) {
                kboot_http::resp_empty(resp, 400);
                return;
            }
        } else if sc == 1 {
            kboot_http::resp_empty(resp, 400);
            return;
        }
        let ims_ts, ims_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "If-Modified-Since"));
        let ius_ts, ius_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "If-Unmodified-Since"));
        let cond = object_ctx::eval_conditional_read(
            kboot_http::req_header(req, "If-Match"),
            kboot_http::req_header(req, "If-None-Match"),
            if ims_ok { ims_ts } else { 0 },
            if ius_ok { ius_ts } else { 0 },
            obj.etag[..], obj.meta.updated_at_ms / 1000
        );
        if cond == 304 || cond == 412 {
            if cond == 304 {
                var qet304: u8[>..] = []; format(qet304, "\"", obj.etag[..], "\"");
                kboot_http::resp_set_header(resp, "ETag", qet304[..]);
                var hd304: u8[>..] = []; crypto_hash::format_http_date(obj.meta.updated_at_ms / 1000, hd304);
                kboot_http::resp_set_header(resp, "Last-Modified", hd304[..]);
            }
            kboot_http::resp_empty(resp, cond);
            return;
        }
        var cl_s: u8[>..] = []; format(cl_s, obj.size_bytes);
        kboot_http::resp_set_header(resp, "Content-Length", cl_s[..]);
        kboot_http::resp_set_header(resp, "Content-Type", obj.content_type[..]);
        set_object_common_headers(resp, obj);
        emit_lifecycle_expiration_header(db, bucket, obj, resp);
        if kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-checksum-mode")), "ENABLED") {
            var cka: u8[>..] = []; var ckv: u8[>..] = [];
            if object_service::qry_get_object_checksum(db, bucket, key, obj.version_id[..], cka, ckv) {
                emit_checksum_header(resp, cka[..], ckv[..]);
            }
        }
        let tcnt_h = object_service::qry_count_object_tags(db, bucket, key, obj.version_id[..]);
        if tcnt_h > 0 {
            var tc_s: u8[>..] = []; format(tc_s, tcnt_h);
            kboot_http::resp_set_header(resp, "x-amz-tagging-count", tc_s[..]);
        }
        resp.status = 200;
        resp.handled = true;
        return;
    }

    // 7a. GetObjectAttributes (GET /{bucket}/{key}?attributes)
    if method == "GET" && has_query_flag(req, "attributes") {
        if !check_s3_authz(db, principal, "s3:GetObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
        }
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
        var obj = object_ctx::ObjectAggregate { .. };
        let f, err = object_service::qry_head_object(db, bucket, key, q_vid[..], obj);
        if kboot_ddd::is_err(err) || !f { reply_domain_err(resp, err, path, req_id[..]); return; }
        if obj.sse_mode[..] == "SSE-C" {
            if sc != 1 || !kboot_auth::ct_eq(ssec_md5[..], obj.ssec_key_md5[..]) {
                reply_s3_err(resp, 400, "InvalidArgument", "The object was stored using SSE-C; valid customer key required", path, req_id[..]); return;
            }
        }
        let attrs_h = kboot_http::req_header(req, "x-amz-object-attributes");
        let want_etag = find(attrs_h, "ETag") >= 0;
        let want_ck = find(attrs_h, "Checksum") >= 0;
        let want_parts = find(attrs_h, "ObjectParts") >= 0;
        let want_sc = find(attrs_h, "StorageClass") >= 0;
        let want_sz = find(attrs_h, "ObjectSize") >= 0;

        var hdate: u8[>..] = [];
        crypto_hash::format_http_date(obj.meta.updated_at_ms / 1000, hdate);
        kboot_http::resp_set_header(resp, "Last-Modified", hdate[..]);
        if obj.version_id.len > 0 && obj.version_id[..] != "null" {
            kboot_http::resp_set_header(resp, "x-amz-version-id", obj.version_id[..]);
        }

        var xml: u8[>..] = [];
        format(xml, s3_xml::XML_HDR, "<GetObjectAttributesResponse xmlns=\"", s3_xml::S3_NS, "\">");
        if want_etag {
            xml.append("<ETag>"); s3_xml::xml_escape(obj.etag[..], xml); xml.append("</ETag>");
        }
        if want_ck {
            var cka: u8[>..] = []; var ckv: u8[>..] = [];
            if object_service::qry_get_object_checksum(db, bucket, key, obj.version_id[..], cka, ckv) {
                xml.append("<Checksum>");
                if cka[..] == "SHA256" { xml.append("<ChecksumSHA256>"); s3_xml::xml_escape(ckv[..], xml); xml.append("</ChecksumSHA256>"); }
                else if cka[..] == "CRC64NVME" { xml.append("<ChecksumCRC64NVME>"); s3_xml::xml_escape(ckv[..], xml); xml.append("</ChecksumCRC64NVME>"); }
                else if cka[..] == "CRC32" { xml.append("<ChecksumCRC32>"); s3_xml::xml_escape(ckv[..], xml); xml.append("</ChecksumCRC32>"); }
                else if cka[..] == "CRC32C" { xml.append("<ChecksumCRC32C>"); s3_xml::xml_escape(ckv[..], xml); xml.append("</ChecksumCRC32C>"); }
                xml.append("</Checksum>");
            }
        }
        if want_parts && starts_with(obj.content_id[..], "mp:") {
            var parts: object_service::ObjectPartMeta[>..] = [];
            let _ = object_service::qry_object_parts(db, bucket, key, obj.version_id[..], parts);
            var max_p: i64 = 1000;
            let mp_h = trim(kboot_http::req_header(req, "x-amz-max-parts"));
            if mp_h.len > 0 {
                let v, ok = parse_int(mp_h, 10);
                if ok && v > 0 { max_p = v; }
            }
            var marker_p: i64 = 0;
            let mk_h = trim(kboot_http::req_header(req, "x-amz-part-number-marker"));
            if mk_h.len > 0 {
                let v, ok = parse_int(mk_h, 10);
                if ok && v >= 0 { marker_p = v; }
            }
            var emitted: i64 = 0;
            var last_pn: i64 = marker_p;
            var is_trunc = false;
            var parts_xml: u8[>..] = [];
            for pi in parts.len {
                let p = parts[pi];
                if p.part_number <= marker_p { continue; }
                if emitted >= max_p {
                    is_trunc = true;
                    break;
                }
                format(parts_xml, "<Part><PartNumber>", p.part_number, "</PartNumber><Size>", p.size_bytes, "</Size>");
                var pca: u8[>..] = []; var pcv: u8[>..] = [];
                if object_service::qry_get_obj_part_checksum(db, bucket, key, obj.version_id[..], p.part_number, pca, pcv) {
                    if pca[..] == "SHA256" { parts_xml.append("<ChecksumSHA256>"); s3_xml::xml_escape(pcv[..], parts_xml); parts_xml.append("</ChecksumSHA256>"); }
                    else if pca[..] == "CRC64NVME" { parts_xml.append("<ChecksumCRC64NVME>"); s3_xml::xml_escape(pcv[..], parts_xml); parts_xml.append("</ChecksumCRC64NVME>"); }
                    else if pca[..] == "CRC32" { parts_xml.append("<ChecksumCRC32>"); s3_xml::xml_escape(pcv[..], parts_xml); parts_xml.append("</ChecksumCRC32>"); }
                    else if pca[..] == "CRC32C" { parts_xml.append("<ChecksumCRC32C>"); s3_xml::xml_escape(pcv[..], parts_xml); parts_xml.append("</ChecksumCRC32C>"); }
                }
                parts_xml.append("</Part>");
                last_pn = p.part_number;
                emitted += 1;
            }
            format(xml, "<ObjectParts><PartsCount>", parts.len, "</PartsCount>");
            format(xml, "<PartNumberMarker>", marker_p, "</PartNumberMarker>");
            if is_trunc { format(xml, "<NextPartNumberMarker>", last_pn, "</NextPartNumberMarker>"); }
            format(xml, "<MaxParts>", max_p, "</MaxParts><IsTruncated>", if is_trunc { "true" } else { "false" }, "</IsTruncated>");
            xml.append(parts_xml[..]);
            xml.append("</ObjectParts>");
        }
        if want_sc { xml.append("<StorageClass>STANDARD</StorageClass>"); }
        if want_sz { format(xml, "<ObjectSize>", obj.size_bytes, "</ObjectSize>"); }
        xml.append("</GetObjectAttributesResponse>");
        reply_xml(resp, 200, req_id[..], xml[..]);
        return;
    }

    // 7b. GetObjectTorrent (GET /{bucket}/{key}?torrent) — returns 404 NoSuchKey when torrent disabled
    if method == "GET" && has_query_flag(req, "torrent") {
        reply_s3_err(resp, 404, "NoSuchKey", "The specified key does not exist.", path, req_id[..]);
        return;
    }

    // 8. GetObject (GET /{bucket}/{key}) — Zero-Copy Streaming Multipart, Range, Conditional, Bitrot Read-Repair
    if method == "GET" {
        if !check_s3_authz(db, principal, "s3:GetObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 403);
            return;
        }
        if trim(kboot_http::req_header(req, "x-amz-server-side-encryption")).len > 0 ||
           trim(kboot_http::req_header(req, "x-amz-server-side-encryption-aws-kms-key-id")).len > 0 {
            reply_s3_err(resp, 400, "InvalidArgument", "x-amz-server-side-encryption header is not valid for GetObject", path, req_id[..]);
            return;
        }
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }

        let ims_ts, ims_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "If-Modified-Since"));
        let ius_ts, ius_ok = crypto_hash::parse_http_date(kboot_http::req_header(req, "If-Unmodified-Since"));
        var q_part_s: u8[>..] = [];
        let has_part_q = query_str(req, "partNumber", q_part_s) && q_part_s.len > 0;
        var req_part_num: i64 = 0;
        if has_part_q {
            let pv, pok = parse_int(trim(q_part_s[..]), 10);
            if !pok || pv < 1 {
                reply_s3_err(resp, 400, "InvalidArgument", "Invalid partNumber parameter", path, req_id[..]); return;
            }
            req_part_num = pv;
        }

        // O(1) RAM Streaming Fast Path for large composite multipart objects (> 1 MiB)
        if ctx.enable_streaming && !has_part_q {
            var hobj = object_ctx::ObjectAggregate { .. };
            let hfound, herr = object_service::qry_head_object(db, bucket, key, q_vid[..], hobj);
            if !kboot_ddd::is_err(herr) && hfound && starts_with(hobj.content_id[..], "mp:") && hobj.size_bytes > 1048576 {
                if hobj.sse_mode[..] == "SSE-C" {
                    if sc != 1 || !kboot_auth::ct_eq(ssec_md5[..], hobj.ssec_key_md5[..]) {
                        reply_s3_err(resp, 400, "InvalidArgument", "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.", path, req_id[..]);
                        return;
                    }
                } else if sc == 1 {
                    reply_s3_err(resp, 400, "InvalidRequest", "The object was not stored using SSE-C.", path, req_id[..]);
                    return;
                }
                let cond = object_ctx::eval_conditional_read(
                    kboot_http::req_header(req, "If-Match"),
                    kboot_http::req_header(req, "If-None-Match"),
                    if ims_ok { ims_ts } else { 0 },
                    if ius_ok { ius_ts } else { 0 },
                    hobj.etag[..], hobj.meta.updated_at_ms / 1000
                );
                if cond == 304 {
                    kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                    var qet304: u8[>..] = []; format(qet304, "\"", hobj.etag[..], "\"");
                    kboot_http::resp_set_header(resp, "ETag", qet304[..]);
                    var hd304: u8[>..] = []; crypto_hash::format_http_date(hobj.meta.updated_at_ms / 1000, hd304);
                    kboot_http::resp_set_header(resp, "Last-Modified", hd304[..]);
                    kboot_http::resp_empty(resp, 304);
                    return;
                }
                if cond == 412 { reply_s3_err(resp, 412, "PreconditionFailed", "Precondition Failed", path, req_id[..]); return; }
                var rs: i64 = 0;
                var re: i64 = hobj.size_bytes - 1;
                var st_code: i32 = 200;
                let range_hdr = trim(kboot_http::req_header(req, "Range"));
                if range_hdr.len > 0 {
                    let br = object_ctx::parse_byte_range(range_hdr, hobj.size_bytes);
                    if br.valid {
                        if !br.satisfiable {
                            var cr: u8[>..] = []; format(cr, "bytes */", hobj.size_bytes);
                            kboot_http::resp_set_header(resp, "Content-Range", cr[..]);
                            reply_s3_err(resp, 416, "InvalidRange", "The requested range is not satisfiable", path, req_id[..]);
                            return;
                        }
                        rs = br.start; re = br.end; st_code = 206;
                        var cr: u8[>..] = []; format(cr, "bytes ", rs, "-", re, "/", hobj.size_bytes);
                        kboot_http::resp_set_header(resp, "Content-Range", cr[..]);
                    }
                }
                let out_len = re - rs + 1;
                var cl_s: u8[>..] = []; format(cl_s, out_len);
                kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
                kboot_http::resp_set_header(resp, "Content-Length", cl_s[..]);
                set_object_common_headers(resp, hobj);
                emit_lifecycle_expiration_header(db, bucket, hobj, resp);
                if st_code == 200 && kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-checksum-mode")), "ENABLED") {
                    var cka_s: u8[>..] = []; var ckv_s: u8[>..] = [];
                    if object_service::qry_get_object_checksum(db, bucket, key, hobj.version_id[..], cka_s, ckv_s) {
                        emit_checksum_header(resp, cka_s[..], ckv_s[..]);
                    }
                }
                let tcnt_s = object_service::qry_count_object_tags(db, bucket, key, hobj.version_id[..]);
                if tcnt_s > 0 {
                    var tc_s: u8[>..] = []; format(tc_s, tcnt_s);
                    kboot_http::resp_set_header(resp, "x-amz-tagging-count", tc_s[..]);
                }
                var eff_ct_s: u8[>..] = []; eff_ct_s.append(hobj.content_type[..]);
                apply_response_query_overrides(req, resp, eff_ct_s);
                resp.status = st_code;
                resp.content_type = kboot_ddd::clip(eff_ct_s[..], 127);
                resp.handled = true;
                resp.body.clear();
                stream_out = StreamGetSpec {
                    active: true,
                    bucket: kboot_ddd::clip(bucket, 63),
                    key: kboot_ddd::clip(key, 511),
                    version_id: hobj.version_id,
                    range_start: rs,
                    range_end: re,
                    ssec_raw_key: kboot_ddd::clip(ssec_key[..], 32),
                };
                s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", st_code);
                return;
            }
        }

        var obj = object_ctx::ObjectAggregate { .. };
        var payload: u8[>..] = [];
        var rmet = shard_store::ReadMetrics { .. };
        let err = object_service::qry_get_object(db, ctx.pool, ctx.crypto, bucket, key, q_vid[..], ssec_key[..], ssec_md5[..], obj, payload, rmet);
        stats.bitrot_detected += rmet.bitrot_detected;
        stats.shards_repaired += rmet.repaired_shards;
        if kboot_ddd::is_err(err) {
            if err.code[..] == "DeleteMarker" {
                kboot_http::resp_set_header(resp, "x-amz-delete-marker", "true");
            }
            reply_domain_err(resp, err, path, req_id[..]);
            return;
        }

        let cond = object_ctx::eval_conditional_read(
            kboot_http::req_header(req, "If-Match"),
            kboot_http::req_header(req, "If-None-Match"),
            if ims_ok { ims_ts } else { 0 },
            if ius_ok { ius_ts } else { 0 },
            obj.etag[..], obj.meta.updated_at_ms / 1000
        );
        if cond == 304 {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            var qet304: u8[>..] = []; format(qet304, "\"", obj.etag[..], "\"");
            kboot_http::resp_set_header(resp, "ETag", qet304[..]);
            var hd304: u8[>..] = []; crypto_hash::format_http_date(obj.meta.updated_at_ms / 1000, hd304);
            kboot_http::resp_set_header(resp, "Last-Modified", hd304[..]);
            kboot_http::resp_empty(resp, 304);
            return;
        }
        if cond == 412 {
            reply_s3_err(resp, 412, "PreconditionFailed", "Precondition Failed", path, req_id[..]);
            return;
        }

        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        set_object_common_headers(resp, obj);
        emit_lifecycle_expiration_header(db, bucket, obj, resp);
        if trim(kboot_http::req_header(req, "Range")).len == 0 && !has_part_q && kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-checksum-mode")), "ENABLED") {
            var cka_g: u8[>..] = []; var ckv_g: u8[>..] = [];
            if object_service::qry_get_object_checksum(db, bucket, key, obj.version_id[..], cka_g, ckv_g) {
                emit_checksum_header(resp, cka_g[..], ckv_g[..]);
            }
        }
        let tcnt_g = object_service::qry_count_object_tags(db, bucket, key, obj.version_id[..]);
        if tcnt_g > 0 {
            var tc_s: u8[>..] = []; format(tc_s, tcnt_g);
            kboot_http::resp_set_header(resp, "x-amz-tagging-count", tc_s[..]);
        }
        var eff_ct: u8[>..] = []; eff_ct.append(obj.content_type[..]);
        apply_response_query_overrides(req, resp, eff_ct);

        // Handle ?partNumber=N on GET
        if has_part_q {
            if !starts_with(obj.content_id[..], "mp:") {
                if req_part_num > 1 {
                    reply_s3_err(resp, 400, "InvalidPart", "The requested part was not found", path, req_id[..]); return;
                }
                kboot_http::resp_bytes(resp, 200, eff_ct[..], payload[..]);
                return;
            }
            var gparts: object_service::ObjectPartMeta[>..] = [];
            let _ = object_service::qry_object_parts(db, bucket, key, obj.version_id[..], gparts);
            if req_part_num > gparts.len {
                reply_s3_err(resp, 400, "InvalidPart", "The requested part was not found", path, req_id[..]); return;
            }
            var poff: i64 = 0;
            for pi in (req_part_num - 1) { poff += gparts[pi].size_bytes; }
            let plen = gparts[req_part_num - 1].size_bytes;
            var mpc_s: u8[>..] = []; format(mpc_s, gparts.len);
            kboot_http::resp_set_header(resp, "x-amz-mp-parts-count", mpc_s[..]);
            if plen > 0 && poff + plen <= payload.len {
                var crp: u8[>..] = []; format(crp, "bytes ", poff, "-", poff + plen - 1, "/", payload.len);
                kboot_http::resp_set_header(resp, "Content-Range", crp[..]);
                kboot_http::resp_bytes(resp, 206, eff_ct[..], payload[poff..poff + plen]);
            } else {
                kboot_http::resp_bytes(resp, 200, eff_ct[..], "");
            }
            return;
        }

        let range_hdr = trim(kboot_http::req_header(req, "Range"));
        if range_hdr.len > 0 {
            let br = object_ctx::parse_byte_range(range_hdr, payload.len);
            if br.valid {
                if !br.satisfiable {
                    var cr: u8[>..] = []; format(cr, "bytes */", payload.len);
                    kboot_http::resp_set_header(resp, "Content-Range", cr[..]);
                    reply_s3_err(resp, 416, "InvalidRange", "The requested range is not satisfiable", path, req_id[..]);
                    return;
                }
                var cr: u8[>..] = []; format(cr, "bytes ", br.start, "-", br.end, "/", payload.len);
                kboot_http::resp_set_header(resp, "Content-Range", cr[..]);
                kboot_http::resp_bytes(resp, 206, eff_ct[..], payload[br.start..br.end + 1]);
                s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 206);
                return;
            }
        }

        kboot_http::resp_bytes(resp, 200, eff_ct[..], payload[..]);
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 200);
        return;
    }

    // 9. DeleteObject (DELETE /{bucket}/{key})
    if method == "DELETE" {
        var b_del_chk = bucket_ctx::BucketAggregate { .. };
        let bdf, _ = bucket_service::qry_get_bucket(db, bucket, b_del_chk);
        if !bdf {
            reply_s3_err(resp, 404, "NoSuchBucket", "The specified bucket does not exist", path, req_id[..]);
            return;
        }
        if !check_s3_authz(db, principal, "s3:DeleteObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:DeleteObject", 403);
            return;
        }
        let bypass = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-bypass-governance-retention")), "true");
        let can_bypass = check_s3_authz(db, principal, "s3:BypassGovernanceRetention", bucket, key);
        var dres = object_service::DeleteObjectResult { .. };
        let err = object_service::cmd_delete_object(db, ctx.pool, bucket, key, q_vid[..], bypass, can_bypass, corr, dres);
        if kboot_ddd::is_err(err) {
            reply_domain_err(resp, err, path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:DeleteObject", resp.status);
            return;
        }
        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        if dres.delete_marker {
            kboot_http::resp_set_header(resp, "x-amz-delete-marker", "true");
        }
        if dres.version_id.len > 0 && dres.version_id[..] != "null" {
            kboot_http::resp_set_header(resp, "x-amz-version-id", dres.version_id[..]);
        }
        kboot_http::resp_empty(resp, 204);
        if raft_state.enabled && raft_state.role == raft_ctx::ROLE_LEADER {
            var rpl: u8[>..] = [];
            rpl.append("{\"bucket\":"); json::format_string(rpl, bucket);
            rpl.append(",\"key\":"); json::format_string(rpl, key);
            rpl.append(",\"version_id\":"); json::format_string(rpl, dres.version_id[..]);
            rpl.append(",\"delete_marker\":"); rpl.append(if dres.delete_marker { "true" } else { "false" });
            rpl.push('}');
            let _ = raft_service::raft_propose(db, raft_state, ctx.cluster_secret[..], "DELETE_OBJECT_META", rpl[..]);
        }
        enterprise_service::cmd_emit_object_event(db, bucket, key, "s3:ObjectRemoved:Delete", 0, "");
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:DeleteObject", 204);
        return;
    }

    reply_s3_err(resp, 405, "MethodNotAllowed", "Method Not Allowed", path, req_id[..]);
}
