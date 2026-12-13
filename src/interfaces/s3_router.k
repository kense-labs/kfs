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

// Extract all `x-amz-meta-*` request headers into a compact JSON object string.
fn extract_user_meta_json(req: const kboot_http::Request&, out: u8[>..]&) {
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
    out.push('}');
}

// Re-emit stored user metadata JSON as `x-amz-meta-*` response headers.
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
            var hname: u8[>..] = [];
            format(hname, "x-amz-meta-", cur.key);
            kboot_http::resp_set_header(resp, hname[..], v);
        }
        cur .= cur.next;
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

fn check_s3_authz(db: const kboot_orm::Db&, principal: const iam_ctx::AuthPrincipal&,
                  action: const u8[:], bucket: const u8[:], key: const u8[:]) -> bool {
    var b = bucket_ctx::BucketAggregate { .. };
    var pol: u8[..4095] = "";
    var pab = bucket_ctx::PublicAccessBlock { .. };
    if bucket.len > 0 {
        let bf, _ = bucket_service::qry_get_bucket(db, bucket, b);
        if bf {
            pol = b.policy_json;
            pab = b.pab;
        }
    }
    return iam_ctx::authorize_s3(principal, action, bucket, key, pol[..], pab);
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
        let eq = find(part, "=");
        if eq > 0 {
            var k: u8[>..] = []; var v: u8[>..] = [];
            kboot_http::url_decode(part[..eq], k, true);
            kboot_http::url_decode(part[eq + 1..], v, true);
            out.push(bucket_service::TagKV {
                key: kboot_ddd::clip(k[..], 127),
                value: kboot_ddd::clip(v[..], 255),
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
    stream_out = StreamGetSpec { .. };
    stats.requests_total += 1;
    var req_id: u8[>..] = [];
    kboot_ddd::fast_trace_id("kfs", req_id);
    let path = req.path[..];
    let method = req.method[..];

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
                var tags: bucket_service::TagKV[>..] = [];
                let err = bucket_service::qry_get_bucket_tags(db, bucket, tags);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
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
                if jerr.len > 0 || !pdoc { reply_s3_err(resp, 400, "MalformedPolicy", "Policy must be valid JSON", path, req_id[..]); return; }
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

        // Subresource: ?publicAccessBlock
        if has_query_flag(req, "publicAccessBlock") {
            if method == "GET" {
                if !check_s3_authz(db, principal, "s3:GetBucketPublicAccessBlock", bucket, "") {
                    reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
                }
                var b = bucket_ctx::BucketAggregate { .. };
                let f, _ = bucket_service::qry_get_bucket(db, bucket, b);
                if !f { reply_s3_err(resp, 404, "NoSuchBucket", "Bucket not found", path, req_id[..]); return; }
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
                var mode: u8[>..] = [];
                var days_s: u8[>..] = [];
                let _ = s3_xml::xml_tag_value(req.body[..], "Mode", mode);
                let _ = s3_xml::xml_tag_value(req.body[..], "Days", days_s);
                var days: i64 = 0;
                if days_s.len > 0 {
                    let v, ok = parse_int(trim(days_s[..]), 10);
                    if ok { days = v; }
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
            if cmd5.len == 0 && csha.len == 0 && ccrc.len == 0 {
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
            var mk_s: u8[>..] = []; var max_k: i64 = 1000;
            if query_str(req, "max-keys", mk_s) { let v, ok = parse_int(mk_s[..], 10); if ok && v > 0 { max_k = v; } }
            var vers: object_ctx::ObjectAggregate[>..] = [];
            let err = object_service::qry_list_object_versions(db, bucket, pfx[..], max_k, vers);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            s3_xml::format_list_versions_xml(bucket, pfx[..], max_k, vers[..], xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            return;
        }

        // CreateBucket (PUT /{bucket})
        if method == "PUT" {
            if !check_s3_authz(db, principal, "s3:CreateBucket", bucket, "") {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
            }
            var reg: u8[>..] = [];
            if !s3_xml::xml_tag_value(req.body[..], "LocationConstraint", reg) || reg.len == 0 {
                reg.append(ctx.region[..]);
            }
            let olock = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-bucket-object-lock-enabled")), "true");
            var created = bucket_ctx::BucketAggregate { .. };
            let err = bucket_service::cmd_create_bucket(db, bucket, trim(reg[..]), principal.access_key[..], olock, corr, created);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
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
            var sa: u8[>..] = [];
            var ct: u8[>..] = [];
            if is_v2 {
                if query_str(req, "continuation-token", ct) && ct.len > 0 { sa.append(ct[..]); }
                else { let _ = query_str(req, "start-after", sa); }
            } else {
                let _ = query_str(req, "marker", sa);
            }
            var mk_s: u8[>..] = []; var max_k: i64 = 1000;
            if query_str(req, "max-keys", mk_s) { let v, ok = parse_int(mk_s[..], 10); if ok && v > 0 { max_k = v; } }

            var res = object_service::ListObjectsResult { .. };
            let err = object_service::qry_list_objects(db, bucket, pfx[..], del[..], sa[..], max_k, res);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var xml: u8[>..] = [];
            if is_v2 {
                s3_xml::format_list_objects_v2_xml(bucket, pfx[..], del[..], max_k, ct[..], res, xml);
            } else {
                s3_xml::format_list_objects_v1_xml(bucket, pfx[..], del[..], sa[..], max_k, res, xml);
            }
            reply_xml(resp, 200, req_id[..], xml[..]);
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
        var um: u8[>..] = []; extract_user_meta_json(req, um);
        let ct = kboot_http::req_header(req, "Content-Type");
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
        let sse_hdr = trim(kboot_http::req_header(req, "x-amz-server-side-encryption"));
        let sse_m: const u8[:] = if sc == 1 { "SSE-C" }
            else if sse_hdr == "aws:kms" { "aws:kms" }
            else if sse_hdr == "AES256" || ctx.crypto.default_sse_s3 { "AES256" }
            else { "NONE" };
        var up = multipart_ctx::MultipartUploadAggregate { .. };
        let err = multipart_service::cmd_create_upload(db, bucket, key, ct, um[..], sse_m, ctx.crypto.key_id[..], ssec_md5[..], corr, up);
        if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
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
                let crange = kboot_http::req_header(req, "x-amz-copy-source-range");
                let err = multipart_service::cmd_upload_part_copy(db, ctx.pool, ctx.crypto, bucket, key, q_uid[..], pnum, sb[..], sk[..], sv[..], crange, etag);
                if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
                var xml: u8[>..] = [];
                var ts: u8[>..] = []; crypto_hash::format_iso8601(kboot_ddd::now_sec(), ts);
                format(xml, s3_xml::XML_HDR, "<CopyPartResult xmlns=\"", s3_xml::S3_NS, "\"><LastModified>", ts[..], "</LastModified><ETag>&quot;", etag[..], "&quot;</ETag></CopyPartResult>");
                reply_xml(resp, 200, req_id[..], xml[..]);
                return;
            }
            let cmd5 = kboot_http::req_header(req, "Content-MD5");
            let err = multipart_service::cmd_upload_part(db, ctx.pool, bucket, key, q_uid[..], pnum, req.body[..], cmd5, etag);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            var qet: u8[>..] = []; format(qet, "\"", etag[..], "\"");
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_set_header(resp, "ETag", qet[..]);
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
            var obj = object_ctx::ObjectAggregate { .. };
            let err = multipart_service::cmd_complete_upload(db, ctx.pool, ctx.crypto, bucket, key, q_uid[..], specs[..], ssec_key[..], corr, obj);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            if obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", obj.version_id[..]); }
            var xml: u8[>..] = [];
            s3_xml::format_complete_mpu_xml(bucket, key, obj.etag[..], xml);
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

    // 4. Object Subresource: ?retention (Object Lock WORM)
    if has_query_flag(req, "retention") {
        if method == "GET" {
            if !check_s3_authz(db, principal, "s3:GetObjectRetention", bucket, key) {
                reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]); return;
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
        if !check_s3_authz(db, principal, "s3:PutObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:PutObject", 403);
            return;
        }
        var um: u8[>..] = []; extract_user_meta_json(req, um);
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }
        let sse_hdr = trim(kboot_http::req_header(req, "x-amz-server-side-encryption"));
        let sse_m: const u8[:] = if sc == 1 { "SSE-C" } else if sse_hdr == "aws:kms" { "aws:kms" } else if sse_hdr == "AES256" { "AES256" } else { "" };
        let kms_kid_h = trim(kboot_http::req_header(req, "x-amz-server-side-encryption-aws-kms-key-id"));
        let comp_h = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-kfs-compress")), "true");
        let pool_h = trim(kboot_http::req_header(req, "x-kfs-pool-id"));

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
            checksum_crc32c_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-crc32c"), 31),
            checksum_sha256_b64: kboot_ddd::clip(kboot_http::req_header(req, "x-amz-checksum-sha256"), 63),
            if_none_match: kboot_ddd::clip(kboot_http::req_header(req, "If-None-Match"), 127),
            if_match: kboot_ddd::clip(kboot_http::req_header(req, "If-Match"), 127),
            sse_mode: kboot_ddd::clip(sse_m, 15),
            ssec_raw_key: kboot_ddd::clip(ssec_key[..], 32),
            ssec_key_md5: kboot_ddd::clip(ssec_md5[..], 32),
            kms_key_id: kboot_ddd::clip(kms_kid_h, 63),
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
            let replace_meta = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-metadata-directive")), "REPLACE");
            let replace_tags = kboot_http::eq_fold(trim(kboot_http::req_header(req, "x-amz-tagging-directive")), "REPLACE");
            var new_tags: bucket_service::TagKV[>..] = [];
            parse_header_tags(kboot_http::req_header(req, "x-amz-tagging"), new_tags);
            var out_obj = object_ctx::ObjectAggregate { .. };
            let err = object_service::cmd_copy_object(db, ctx.pool, ctx.crypto, sb[..], sk[..], sv[..], bucket, key, replace_meta, replace_tags, popts, ssec_key[..], ssec_md5[..], new_tags[..], corr, out_obj);
            if kboot_ddd::is_err(err) { reply_domain_err(resp, err, path, req_id[..]); return; }
            if out_obj.version_id[..] != "null" { kboot_http::resp_set_header(resp, "x-amz-version-id", out_obj.version_id[..]); }
            var xml: u8[>..] = [];
            s3_xml::format_copy_object_xml(out_obj.etag[..], out_obj.meta.updated_at_ms, xml);
            reply_xml(resp, 200, req_id[..], xml[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:CopyObject", 200);
            return;
        }

        var out_obj = object_ctx::ObjectAggregate { .. };
        let err = object_service::cmd_put_object(db, ctx.pool, ctx.crypto, bucket, key, req.body[..], popts, corr, out_obj);
        if kboot_ddd::is_err(err) {
            reply_domain_err(resp, err, path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:PutObject", resp.status);
            return;
        }
        let hdr_tags_raw = kboot_http::req_header(req, "x-amz-tagging");
        if hdr_tags_raw.len > 0 {
            var put_tags: bucket_service::TagKV[>..] = [];
            parse_header_tags(hdr_tags_raw, put_tags);
            if put_tags.len > 0 {
                let _ = object_service::cmd_put_object_tags(db, bucket, key, out_obj.version_id[..], put_tags[..]);
            }
        }
        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        set_object_common_headers(resp, out_obj);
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
        let cond = object_ctx::eval_conditional_read(
            kboot_http::req_header(req, "If-Match"),
            kboot_http::req_header(req, "If-None-Match"),
            0, 0, obj.etag[..], obj.meta.updated_at_ms / 1000
        );
        if cond == 304 || cond == 412 {
            kboot_http::resp_empty(resp, cond);
            return;
        }
        var cl_s: u8[>..] = []; format(cl_s, obj.size_bytes);
        kboot_http::resp_set_header(resp, "Content-Length", cl_s[..]);
        kboot_http::resp_set_header(resp, "Content-Type", obj.content_type[..]);
        set_object_common_headers(resp, obj);
        resp.status = 200;
        resp.handled = true;
        return;
    }

    // 8. GetObject (GET /{bucket}/{key}) — Zero-Copy Streaming Multipart, Range, Conditional, Bitrot Read-Repair
    if method == "GET" {
        if !check_s3_authz(db, principal, "s3:GetObject", bucket, key) {
            reply_s3_err(resp, 403, "AccessDenied", "Access Denied", path, req_id[..]);
            s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 403);
            return;
        }
        var ssec_key: u8[>..] = []; var ssec_md5: u8[>..] = []; var ssec_err = kboot_ddd::ok_err();
        let sc = extract_ssec(req, ssec_key, ssec_md5, ssec_err);
        if sc < 0 { reply_domain_err(resp, ssec_err, path, req_id[..]); return; }

        // O(1) RAM Streaming Fast Path for large composite multipart objects (> 1 MiB)
        if ctx.enable_streaming {
            var hobj = object_ctx::ObjectAggregate { .. };
            let hfound, herr = object_service::qry_head_object(db, bucket, key, q_vid[..], hobj);
            if !kboot_ddd::is_err(herr) && hfound && starts_with(hobj.content_id[..], "mp:") && hobj.size_bytes > 1048576 {
                let cond = object_ctx::eval_conditional_read(
                    kboot_http::req_header(req, "If-Match"),
                    kboot_http::req_header(req, "If-None-Match"),
                    0, 0, hobj.etag[..], hobj.meta.updated_at_ms / 1000
                );
                if cond == 304 { kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]); kboot_http::resp_empty(resp, 304); return; }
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
                resp.status = st_code;
                resp.content_type = hobj.content_type;
                resp.handled = true;
                resp.body.clear();
                stream_out = StreamGetSpec {
                    active: true,
                    bucket: kboot_ddd::clip(bucket, 63),
                    key: kboot_ddd::clip(key, 511),
                    version_id: hobj.version_id,
                    range_start: rs,
                    range_end: re,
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
            0, 0, obj.etag[..], obj.meta.updated_at_ms / 1000
        );
        if cond == 304 {
            kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
            kboot_http::resp_empty(resp, 304);
            return;
        }
        if cond == 412 {
            reply_s3_err(resp, 412, "PreconditionFailed", "Precondition Failed", path, req_id[..]);
            return;
        }

        kboot_http::resp_set_header(resp, "x-amz-request-id", req_id[..]);
        set_object_common_headers(resp, obj);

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
                kboot_http::resp_bytes(resp, 206, obj.content_type[..], payload[br.start..br.end + 1]);
                s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 206);
                return;
            }
        }

        kboot_http::resp_bytes(resp, 200, obj.content_type[..], payload[..]);
        s3_auth::write_audit_event(ctx.audit_log_path[..], req_id[..], principal, method, path, "s3:GetObject", 200);
        return;
    }

    // 9. DeleteObject (DELETE /{bucket}/{key})
    if method == "DELETE" {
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
